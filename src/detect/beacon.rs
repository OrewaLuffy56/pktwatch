use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::{BeaconConfig, Severity};
use crate::decode::tcp_reassembly::FlowKey;

const BURST_MERGE_WINDOW_NS: i64 = 1_000_000_000; // 1.0s per-connection handshake+request grouping
const MAX_FLOW_BURST_CACHE: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BeaconTuple {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

pub fn is_beacon_excluded_target(src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> bool {
    let is_excluded_ip = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
            None => v6.is_unspecified() || v6.is_multicast(),
        },
    };
    is_excluded_ip(src_ip)
        || is_excluded_ip(dst_ip)
        || matches!(dst_port, 1900 | 5353 | 8008 | 8009)
}

#[derive(Debug, Clone)]
struct BeaconSample {
    event_id: u64,
    timestamp_ns: i64,
    payload_len: usize,
}

#[derive(Debug, Clone)]
struct TupleHistory {
    samples: VecDeque<BeaconSample>,
    gen: u64,
}

#[derive(Debug, Clone, Copy)]
struct ActiveBurst {
    timestamp_ns: i64,
    tuple: BeaconTuple,
    event_id: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeaconEvaluation {
    pub tuple: BeaconTuple,
    pub sample_count: usize,
    pub mean_interval_secs: f64,
    pub cv_timing: f64,
    pub mean_payload_bytes: f64,
    pub cv_size: f64,
    pub timing_score: f64,
    pub size_score: f64,
    pub count_confidence: f64,
    pub beacon_score: f64,
    pub severity: Option<Severity>,
}

pub struct BeaconTracker {
    config: BeaconConfig,
    histories: HashMap<BeaconTuple, TupleHistory>,
    lru_queue: VecDeque<(BeaconTuple, u64)>,
    active_bursts: HashMap<FlowKey, ActiveBurst>,
    burst_lru: VecDeque<FlowKey>,
    next_gen: u64,
    next_event_id: u64,
}

impl BeaconTracker {
    pub fn new(config: BeaconConfig) -> Self {
        Self {
            config,
            histories: HashMap::new(),
            lru_queue: VecDeque::new(),
            active_bursts: HashMap::new(),
            burst_lru: VecDeque::new(),
            next_gen: 1,
            next_event_id: 1,
        }
    }

    fn is_allowlisted(&self, tuple: &BeaconTuple, domain: Option<&str>) -> bool {
        if self.config.allowlist_ips.contains(&tuple.dst_ip) {
            return true;
        }
        if let Some(d) = domain {
            let lower = d.to_ascii_lowercase();
            if self.config.allowlist_domains.iter().any(|a| {
                lower == a.to_ascii_lowercase()
                    || lower.ends_with(&format!(".{}", a.to_ascii_lowercase()))
            }) {
                return true;
            }
        }
        false
    }

    fn evict_tuple_if_needed(&mut self) {
        let max_tuples = self.config.max_tuples.max(1);
        let target = max_tuples.saturating_sub(1);
        while self.histories.len() > target {
            let Some((old_key, old_gen)) = self.lru_queue.pop_front() else {
                break;
            };
            if let Some(entry) = self.histories.get(&old_key) {
                if entry.gen == old_gen {
                    self.histories.remove(&old_key);
                }
            }
        }
        if self.lru_queue.len() > max_tuples.saturating_mul(2).max(64) {
            let mut pairs: Vec<(u64, BeaconTuple)> =
                self.histories.iter().map(|(k, v)| (v.gen, *k)).collect();
            pairs.sort_unstable_by_key(|(g, _)| *g);
            self.lru_queue.clear();
            for (g, k) in pairs {
                self.lru_queue.push_back((k, g));
            }
        }
    }

    fn record_flow_burst(
        &mut self,
        flow: FlowKey,
        tuple: BeaconTuple,
        ts_ns: i64,
        payload_len: usize,
    ) -> bool {
        if let Some(burst) = self.active_bursts.get_mut(&flow) {
            if ts_ns.saturating_sub(burst.timestamp_ns) < BURST_MERGE_WINDOW_NS {
                if let Some(hist) = self.histories.get_mut(&burst.tuple) {
                    if let Some(sample) = hist
                        .samples
                        .iter_mut()
                        .rev()
                        .find(|s| s.event_id == burst.event_id)
                    {
                        sample.payload_len = sample.payload_len.saturating_add(payload_len);
                        return false; // Merged into active connection burst
                    }
                }
            }
        }

        let event_id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);

        if !self.active_bursts.contains_key(&flow) {
            while self.active_bursts.len() >= MAX_FLOW_BURST_CACHE {
                if let Some(old_flow) = self.burst_lru.pop_front() {
                    self.active_bursts.remove(&old_flow);
                } else {
                    break;
                }
            }
            self.burst_lru.push_back(flow);
        }
        self.active_bursts.insert(
            flow,
            ActiveBurst {
                timestamp_ns: ts_ns,
                tuple,
                event_id,
            },
        );

        let gen = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);

        if !self.histories.contains_key(&tuple) {
            if self.histories.len() >= self.config.max_tuples.max(1) {
                self.evict_tuple_if_needed();
            }
            self.histories.insert(
                tuple,
                TupleHistory {
                    samples: VecDeque::with_capacity(self.config.window_size.max(1)),
                    gen,
                },
            );
        }

        self.lru_queue.push_back((tuple, gen));
        if let Some(hist) = self.histories.get_mut(&tuple) {
            hist.gen = gen;
            let cap = self.config.window_size.max(1);
            if hist.samples.len() >= cap {
                hist.samples.pop_front();
            }
            hist.samples.push_back(BeaconSample {
                event_id,
                timestamp_ns: ts_ns,
                payload_len,
            });
        }
        true
    }

    pub fn record_outbound(
        &mut self,
        flow: FlowKey,
        ts_ns: i64,
        payload_len: usize,
        domain: Option<&str>,
    ) -> Option<BeaconEvaluation> {
        if payload_len == 0 {
            return None;
        }
        let tuple = BeaconTuple {
            src_ip: flow.src_ip,
            dst_ip: flow.dst_ip,
            dst_port: flow.dst_port,
        };
        if is_beacon_excluded_target(tuple.src_ip, tuple.dst_ip, tuple.dst_port)
            || self.is_allowlisted(&tuple, domain)
        {
            return None;
        }

        self.record_flow_burst(flow, tuple, ts_ns, payload_len);
        self.evaluate(&tuple)
    }

    pub fn evaluate(&self, tuple: &BeaconTuple) -> Option<BeaconEvaluation> {
        if is_beacon_excluded_target(tuple.src_ip, tuple.dst_ip, tuple.dst_port) {
            return None;
        }
        let hist = self.histories.get(tuple)?;
        let n_samples = hist.samples.len();
        if n_samples < self.config.min_samples.max(3) {
            return None;
        }

        let first_ts = hist.samples.front()?.timestamp_ns;
        let last_ts = hist.samples.back()?.timestamp_ns;
        let span_secs = (last_ts.saturating_sub(first_ts)) as f64 / 1_000_000_000.0;
        if span_secs < self.config.min_span_secs {
            return None;
        }

        let mut deltas = Vec::with_capacity(n_samples.saturating_sub(1));
        for pair in hist.samples.iter().collect::<Vec<_>>().windows(2) {
            if let [a, b] = pair {
                let dt = (b.timestamp_ns.saturating_sub(a.timestamp_ns)) as f64 / 1_000_000_000.0;
                deltas.push(dt.max(0.0));
            }
        }
        if deltas.len() < 2 {
            return None;
        }

        let mu_t = deltas.iter().sum::<f64>() / (deltas.len() as f64);
        if mu_t < self.config.min_mean_interval_secs || mu_t <= f64::EPSILON {
            return None;
        }

        let var_t = deltas
            .iter()
            .map(|&d| {
                let diff = d - mu_t;
                diff * diff
            })
            .sum::<f64>()
            / ((deltas.len() - 1) as f64);
        let sigma_t = var_t.sqrt();
        let cv_t = sigma_t / mu_t;

        let sizes: Vec<f64> = hist.samples.iter().map(|s| s.payload_len as f64).collect();
        let mu_s = sizes.iter().sum::<f64>() / (sizes.len() as f64);
        if mu_s <= f64::EPSILON {
            return None;
        }
        let var_s = sizes
            .iter()
            .map(|&s| {
                let diff = s - mu_s;
                diff * diff
            })
            .sum::<f64>()
            / ((sizes.len() - 1) as f64);
        let sigma_s = var_s.sqrt();
        let cv_s = sigma_s / mu_s;

        let timing_score = (1.0 - (cv_t / 0.35)).clamp(0.0, 1.0);
        let size_score = (1.0 - (cv_s / 0.30)).clamp(0.0, 1.0);
        let divisor = if self.config.confidence_divisor > 0.0 {
            self.config.confidence_divisor
        } else {
            12.0
        };
        let count_confidence = ((n_samples as f64) / divisor).clamp(0.0, 1.0);
        let beacon_score = (0.65 * timing_score + 0.35 * size_score) * count_confidence;

        let severity = if beacon_score >= self.config.critical_threshold {
            Some(Severity::Critical)
        } else if beacon_score >= self.config.warn_threshold {
            Some(Severity::Warn)
        } else {
            None
        };

        Some(BeaconEvaluation {
            tuple: *tuple,
            sample_count: n_samples,
            mean_interval_secs: mu_t,
            cv_timing: cv_t,
            mean_payload_bytes: mu_s,
            cv_size: cv_s,
            timing_score,
            size_score,
            count_confidence,
            beacon_score,
            severity,
        })
    }

    pub fn evaluations(&self) -> Vec<BeaconEvaluation> {
        let mut list: Vec<BeaconEvaluation> = self
            .histories
            .keys()
            .filter_map(|tuple| self.evaluate(tuple))
            .collect();
        list.sort_by(|a, b| {
            b.beacon_score
                .partial_cmp(&a.beacon_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn beacon_tracker_excludes_multicast_broadcast_unspecified_and_lan_discovery_ports() {
        let mut tracker = BeaconTracker::new(BeaconConfig::default());
        let src = IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123));

        let excluded_targets = [
            (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
            (IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900),
            (
                IpAddr::V6("ff02::fb".parse::<Ipv6Addr>().expect("v6")),
                5353,
            ),
            (IpAddr::V4(Ipv4Addr::BROADCAST), 67),
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 29, 71)), 8009),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 29, 71)), 8008),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 29, 86)), 5353),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 29, 1)), 1900),
        ];

        for i in 0..14i64 {
            let ts = 1_000_000_000 + i * 10_000_000_000;
            for &(dst, port) in &excluded_targets {
                let fk = FlowKey {
                    src_ip: src,
                    src_port: 40000,
                    dst_ip: dst,
                    dst_port: port,
                };
                assert!(is_beacon_excluded_target(src, dst, port));
                let eval = tracker.record_outbound(fk, ts, 128, None);
                assert!(
                    eval.is_none(),
                    "excluded target {dst}:{port} must not score as beacon"
                );
            }
        }
        assert!(tracker.evaluations().is_empty());

        // True external C2 periodic traffic still triggers cleanly
        let c2_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let mut fired = None;
        for i in 0..12i64 {
            let fk = FlowKey {
                src_ip: src,
                src_port: 51000 + u16::try_from(i).unwrap_or(0),
                dst_ip: c2_dst,
                dst_port: 443,
            };
            if let Some(ev) = tracker.record_outbound(fk, (i + 1) * 10_000_000_000, 128, None) {
                fired = Some(ev);
            }
        }
        let eval = fired.expect("periodic external HTTPS traffic must evaluate");
        assert!(eval.beacon_score >= 0.70);
        assert_eq!(tracker.evaluations().len(), 1);
    }
}
