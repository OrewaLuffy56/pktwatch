use std::collections::{HashMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::decode::ja4::{compute_ja4, Ja4Fingerprint, Ja4Protocol};
use crate::decode::tcp_reassembly::FlowKey;
use crate::decode::tls::{ClientHelloInfo, ServerHelloInfo};

pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const GROUP_SECP256R1_MLKEM768: u16 = 0x11EB;
pub const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ED;
pub const GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;

const DEFAULT_MAX_TLS_SESSIONS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamedGroupClass {
    HybridStandardRecommended,
    HybridStandard,
    ObsoleteDraftPqc,
    Classical,
}

pub fn classify_named_group(group: u16) -> NamedGroupClass {
    match group {
        GROUP_X25519_MLKEM768 => NamedGroupClass::HybridStandardRecommended,
        GROUP_SECP256R1_MLKEM768 | GROUP_SECP384R1_MLKEM1024 => NamedGroupClass::HybridStandard,
        GROUP_X25519_KYBER768_DRAFT00 => NamedGroupClass::ObsoleteDraftPqc,
        _ => NamedGroupClass::Classical,
    }
}

pub fn named_group_name(group: u16) -> &'static str {
    match group {
        GROUP_X25519_MLKEM768 => "X25519MLKEM768",
        GROUP_SECP256R1_MLKEM768 => "SecP256r1MLKEM768",
        GROUP_SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024",
        GROUP_X25519_KYBER768_DRAFT00 => "X25519Kyber768Draft00",
        0x001D => "X25519",
        0x001E => "X448",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        _ => "Other",
    }
}

pub fn is_weak_cipher_suite(cipher: u16) -> bool {
    matches!(
        cipher,
        0x0000..=0x001B // NULL, EXPORT, RC4, RC2, DES, 3DES, KRB5-DES/RC4, anon DH RC4/DES
        | 0x002C..=0x002E // PSK NULL
        | 0xC002 | 0xC003 | 0xC007 | 0xC008 // ECDHE_ECDSA NULL / RC4 / 3DES
        | 0xC00C | 0xC00D | 0xC011 | 0xC012 // ECDHE_RSA NULL / RC4 / 3DES
        | 0xC016 | 0xC017 | 0xC018 // ECDH_anon NULL / RC4 / 3DES
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqcAuditStatus {
    PqcProtected,
    PqcDowngrade,
    ClassicalOnly,
    ObsoleteDraftPqc,
    Pending,
}

impl fmt::Display for PqcAuditStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::PqcProtected => "PQC_PROTECTED",
            Self::PqcDowngrade => "PQC_DOWNGRADE",
            Self::ClassicalOnly => "CLASSICAL_ONLY",
            Self::ObsoleteDraftPqc => "OBSOLETE_DRAFT_PQC",
            Self::Pending => "PENDING",
        };
        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFlowAudit {
    pub flow_c2s: FlowKey,
    pub sni: Option<String>,
    pub ja4: Option<Ja4Fingerprint>,
    pub client_tls_version: Option<u16>,
    pub negotiated_tls_version: Option<u16>,
    pub client_offered_groups: Vec<u16>,
    pub client_key_share_groups: Vec<u16>,
    pub client_cipher_suites: Vec<u16>,
    pub negotiated_cipher_suite: Option<u16>,
    pub negotiated_group: Option<u16>,
    pub hrr_seen: bool,
    pub server_hello_seen: bool,
    pub client_offered_standard_pqc: bool,
    pub client_offered_draft_pqc: bool,
    pub status: PqcAuditStatus,
    pub last_seen_ns: i64,
}

impl TlsFlowAudit {
    fn new(flow_c2s: FlowKey, ts_ns: i64) -> Self {
        Self {
            flow_c2s,
            sni: None,
            ja4: None,
            client_tls_version: None,
            negotiated_tls_version: None,
            client_offered_groups: Vec::new(),
            client_key_share_groups: Vec::new(),
            client_cipher_suites: Vec::new(),
            negotiated_cipher_suite: None,
            negotiated_group: None,
            hrr_seen: false,
            server_hello_seen: false,
            client_offered_standard_pqc: false,
            client_offered_draft_pqc: false,
            status: PqcAuditStatus::Pending,
            last_seen_ns: ts_ns,
        }
    }

    fn recompute_status(&mut self) {
        if let Some(group) = self.negotiated_group {
            self.status = match classify_named_group(group) {
                NamedGroupClass::HybridStandardRecommended | NamedGroupClass::HybridStandard => {
                    PqcAuditStatus::PqcProtected
                }
                NamedGroupClass::ObsoleteDraftPqc => PqcAuditStatus::ObsoleteDraftPqc,
                NamedGroupClass::Classical => {
                    if self.client_offered_standard_pqc {
                        PqcAuditStatus::PqcDowngrade
                    } else {
                        PqcAuditStatus::ClassicalOnly
                    }
                }
            };
            return;
        }

        if self.server_hello_seen {
            // ServerHello without key_share (e.g., TLS 1.2 or HRR without group)
            if !self.hrr_seen {
                if self.client_offered_standard_pqc {
                    self.status = PqcAuditStatus::PqcDowngrade;
                } else {
                    self.status = PqcAuditStatus::ClassicalOnly;
                }
            }
            return;
        }

        // ClientHello only (no ServerHello yet)
        if self.client_offered_draft_pqc && !self.client_offered_standard_pqc {
            self.status = PqcAuditStatus::ObsoleteDraftPqc;
        } else {
            self.status = PqcAuditStatus::Pending;
        }
    }
}

pub struct PqcAuditor {
    max_sessions: usize,
    sessions: HashMap<FlowKey, TlsFlowAudit>,
    lru: VecDeque<FlowKey>,
}

impl Default for PqcAuditor {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TLS_SESSIONS)
    }
}

impl PqcAuditor {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            sessions: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn touch_or_insert(&mut self, flow_c2s: FlowKey, ts_ns: i64) -> &mut TlsFlowAudit {
        if !self.sessions.contains_key(&flow_c2s) {
            while self.sessions.len() >= self.max_sessions {
                if let Some(old_key) = self.lru.pop_front() {
                    self.sessions.remove(&old_key);
                } else {
                    break;
                }
            }
            self.sessions
                .insert(flow_c2s, TlsFlowAudit::new(flow_c2s, ts_ns));
            self.lru.push_back(flow_c2s);
        }
        self.sessions
            .entry(flow_c2s)
            .or_insert_with(|| TlsFlowAudit::new(flow_c2s, ts_ns))
    }

    pub fn on_client_hello(
        &mut self,
        flow_c2s: FlowKey,
        ch: &ClientHelloInfo,
        ts_ns: i64,
    ) -> TlsFlowAudit {
        self.ingest_client_hello(flow_c2s, ch, Ja4Protocol::Tcp, ts_ns, false)
    }

    pub fn on_quic_client_hello(
        &mut self,
        flow_c2s: FlowKey,
        ch: &ClientHelloInfo,
        ts_ns: i64,
    ) -> TlsFlowAudit {
        self.ingest_client_hello(flow_c2s, ch, Ja4Protocol::Quic, ts_ns, true)
    }

    fn ingest_client_hello(
        &mut self,
        flow_c2s: FlowKey,
        ch: &ClientHelloInfo,
        proto: Ja4Protocol,
        ts_ns: i64,
        force_pending: bool,
    ) -> TlsFlowAudit {
        let ja4 = compute_ja4(ch, proto);
        let client_tls_version = ch
            .supported_versions
            .iter()
            .copied()
            .filter(|v| !crate::decode::ja4::is_grease(*v))
            .max()
            .or(Some(ch.legacy_version));

        let offered_std_pqc = ch
            .supported_groups
            .iter()
            .chain(ch.key_share_groups.iter())
            .any(|&g| {
                matches!(
                    classify_named_group(g),
                    NamedGroupClass::HybridStandardRecommended | NamedGroupClass::HybridStandard
                )
            });

        let offered_draft_pqc = ch
            .supported_groups
            .iter()
            .chain(ch.key_share_groups.iter())
            .any(|&g| classify_named_group(g) == NamedGroupClass::ObsoleteDraftPqc);

        let entry = self.touch_or_insert(flow_c2s, ts_ns);
        entry.sni = ch.sni.clone().or_else(|| entry.sni.clone());
        entry.ja4 = Some(ja4);
        entry.client_tls_version = client_tls_version;
        entry.client_offered_groups = ch.supported_groups.clone();
        entry.client_key_share_groups = ch.key_share_groups.clone();
        entry.client_cipher_suites = ch.cipher_suites.clone();
        entry.client_offered_standard_pqc |= offered_std_pqc;
        entry.client_offered_draft_pqc |= offered_draft_pqc;
        entry.last_seen_ns = ts_ns;
        if force_pending {
            // QUIC ServerHello travels in encrypted Handshake packets and cannot be observed passively.
            entry.status = PqcAuditStatus::Pending;
        } else {
            entry.recompute_status();
        }
        entry.clone()
    }

    pub fn on_server_hello(
        &mut self,
        flow_s2c: FlowKey,
        sh: &ServerHelloInfo,
        ts_ns: i64,
    ) -> TlsFlowAudit {
        let flow_c2s = flow_s2c.reverse();
        let entry = self.touch_or_insert(flow_c2s, ts_ns);
        entry.server_hello_seen = true;
        entry.hrr_seen |= sh.is_hello_retry_request;
        entry.negotiated_cipher_suite = Some(sh.cipher_suite);
        entry.negotiated_tls_version = sh.selected_version.or(Some(sh.legacy_version));
        if let Some(group) = sh.key_share_group {
            entry.negotiated_group = Some(group);
        }
        entry.last_seen_ns = ts_ns;
        entry.recompute_status();
        entry.clone()
    }

    pub fn sessions(&self) -> impl Iterator<Item = &TlsFlowAudit> {
        self.sessions.values()
    }
}
