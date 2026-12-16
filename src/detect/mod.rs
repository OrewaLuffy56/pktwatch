pub mod beacon;
pub mod rules;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use crate::config::{Config, Severity};
use crate::decode::analyzer::PacketAnalysis;
use crate::detect::beacon::BeaconEvaluation;
use crate::detect::rules::{AlertCandidate, RuleEngine};

const MAX_ACTIVE_DEDUP_KEYS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DedupKey {
    pub rule_id: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
}

#[derive(Debug, Clone)]
pub struct ActiveAlert {
    pub alert_id: u64,
    pub candidate: AlertCandidate,
    pub hit_count: u64,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
}

#[derive(Debug, Clone)]
pub enum AlertEvent {
    New(Box<ActiveAlert>),
    Deduplicated {
        alert_id: u64,
        rule_id: String,
        severity: Severity,
        hit_count: u64,
        last_seen_ns: i64,
        beacon_eval: Option<BeaconEvaluation>,
    },
}

struct DedupEntry {
    alert_id: u64,
    severity: Severity,
    hit_count: u64,
    last_seen_ns: i64,
    gen: u64,
}

pub struct AlertEngine {
    pub rules: RuleEngine,
    cooldown_ns: i64,
    next_alert_id: u64,
    next_gen: u64,
    dedup_table: HashMap<DedupKey, DedupEntry>,
    lru: VecDeque<(DedupKey, u64)>,
}

impl AlertEngine {
    pub fn new(config: Config, is_live: bool) -> Self {
        let cooldown_ns = i64::try_from(config.thresholds.alert_cooldown_secs)
            .unwrap_or(30)
            .saturating_mul(1_000_000_000);
        Self {
            rules: RuleEngine::new(config, is_live),
            cooldown_ns,
            next_alert_id: 1,
            next_gen: 1,
            dedup_table: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn evict_dedup_if_needed(&mut self) {
        let target = MAX_ACTIVE_DEDUP_KEYS.saturating_sub(1);
        while self.dedup_table.len() > target {
            let Some((old_k, old_g)) = self.lru.pop_front() else {
                break;
            };
            if let Some(entry) = self.dedup_table.get(&old_k) {
                if entry.gen == old_g {
                    self.dedup_table.remove(&old_k);
                }
            }
        }
    }

    pub fn process_packet(
        &mut self,
        analysis: &PacketAnalysis,
        correlated_domain: Option<&str>,
    ) -> Vec<AlertEvent> {
        let candidates = self.rules.evaluate(analysis, correlated_domain);
        let mut events = Vec::with_capacity(candidates.len());

        for mut cand in candidates {
            let key = DedupKey {
                rule_id: cand.rule_id.clone(),
                src_ip: cand.dedup_src_ip,
                dst_ip: cand.dst_ip,
            };

            let ts_ns = cand.timestamp_ns;
            let gen = self.next_gen;
            self.next_gen = self.next_gen.saturating_add(1);

            if let Some(existing) = self.dedup_table.get_mut(&key) {
                if ts_ns.saturating_sub(existing.last_seen_ns) <= self.cooldown_ns {
                    existing.hit_count = existing.hit_count.saturating_add(1);
                    existing.last_seen_ns = ts_ns;
                    if cand.severity > existing.severity {
                        existing.severity = cand.severity;
                    }
                    existing.gen = gen;
                    let alert_id = existing.alert_id;
                    let hit_count = existing.hit_count;
                    let sev = existing.severity;
                    self.lru.push_back((key, gen));
                    events.push(AlertEvent::Deduplicated {
                        alert_id,
                        rule_id: cand.rule_id,
                        severity: sev,
                        hit_count,
                        last_seen_ns: ts_ns,
                        beacon_eval: cand.beacon_eval,
                    });
                    continue;
                }
            }

            if !self.dedup_table.contains_key(&key)
                && self.dedup_table.len() >= MAX_ACTIVE_DEDUP_KEYS
            {
                self.evict_dedup_if_needed();
            }

            let alert_id = self.next_alert_id;
            self.next_alert_id = self.next_alert_id.saturating_add(1);
            cand.timestamp_ns = ts_ns;

            self.dedup_table.insert(
                key.clone(),
                DedupEntry {
                    alert_id,
                    severity: cand.severity,
                    hit_count: 1,
                    last_seen_ns: ts_ns,
                    gen,
                },
            );
            self.lru.push_back((key, gen));

            events.push(AlertEvent::New(Box::new(ActiveAlert {
                alert_id,
                candidate: cand,
                hit_count: 1,
                first_seen_ns: ts_ns,
                last_seen_ns: ts_ns,
            })));
        }

        events
    }
}
