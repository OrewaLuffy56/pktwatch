use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;

use maxminddb::{geoip2, Reader};

use crate::decode::L4Proto;

pub const MAX_ENRICH_CACHE_ENTRIES: usize = 10_000;

/// Offline embedded IANA common TCP/UDP port -> service mapping (zero network calls).
pub fn iana_service_name(proto: L4Proto, port: u16) -> Option<&'static str> {
    match (proto, port) {
        (L4Proto::Tcp, 20) => Some("ftp-data"),
        (L4Proto::Tcp, 21) => Some("ftp"),
        (L4Proto::Tcp, 22) => Some("ssh"),
        (L4Proto::Tcp, 23) => Some("telnet"),
        (L4Proto::Tcp, 25) => Some("smtp"),
        (L4Proto::Tcp | L4Proto::Udp, 53) => Some("domain"),
        (L4Proto::Udp, 67) | (L4Proto::Udp, 68) => Some("bootps/dhcp"),
        (L4Proto::Udp, 69) => Some("tftp"),
        (L4Proto::Tcp, 80) => Some("http"),
        (L4Proto::Tcp, 88) | (L4Proto::Udp, 88) => Some("kerberos"),
        (L4Proto::Tcp, 110) => Some("pop3"),
        (L4Proto::Tcp | L4Proto::Udp, 111) => Some("sunrpc"),
        (L4Proto::Udp, 123) => Some("ntp"),
        (L4Proto::Tcp, 135) | (L4Proto::Udp, 135) => Some("epmap"),
        (L4Proto::Udp, 137) => Some("netbios-ns"),
        (L4Proto::Udp, 138) => Some("netbios-dgm"),
        (L4Proto::Tcp, 139) => Some("netbios-ssn"),
        (L4Proto::Tcp, 143) => Some("imap"),
        (L4Proto::Udp, 161) => Some("snmp"),
        (L4Proto::Udp, 162) => Some("snmptrap"),
        (L4Proto::Tcp, 179) => Some("bgp"),
        (L4Proto::Tcp, 389) | (L4Proto::Udp, 389) => Some("ldap"),
        (L4Proto::Tcp, 443) => Some("https"),
        (L4Proto::Udp, 443) => Some("https/quic"),
        (L4Proto::Tcp, 445) => Some("microsoft-ds"),
        (L4Proto::Tcp, 465) => Some("smtps"),
        (L4Proto::Udp, 500) => Some("isakmp"),
        (L4Proto::Udp, 514) => Some("syslog"),
        (L4Proto::Tcp, 587) => Some("submission"),
        (L4Proto::Tcp, 636) => Some("ldaps"),
        (L4Proto::Tcp | L4Proto::Udp, 853) => Some("domain-s"),
        (L4Proto::Tcp, 873) => Some("rsync"),
        (L4Proto::Tcp, 990) => Some("ftps"),
        (L4Proto::Tcp, 993) => Some("imaps"),
        (L4Proto::Tcp, 995) => Some("pop3s"),
        (L4Proto::Tcp | L4Proto::Udp, 1194) => Some("openvpn"),
        (L4Proto::Tcp, 1433) => Some("ms-sql-s"),
        (L4Proto::Tcp, 1521) => Some("oracle"),
        (L4Proto::Tcp, 1883) => Some("mqtt"),
        (L4Proto::Tcp, 2049) | (L4Proto::Udp, 2049) => Some("nfs"),
        (L4Proto::Tcp, 2375) => Some("docker"),
        (L4Proto::Tcp, 2376) => Some("docker-s"),
        (L4Proto::Tcp, 3000) => Some("grafana/dev"),
        (L4Proto::Tcp, 3306) => Some("mysql"),
        (L4Proto::Tcp | L4Proto::Udp, 3389) => Some("ms-wbt-server"),
        (L4Proto::Udp, 3478) => Some("stun"),
        (L4Proto::Udp, 4500) => Some("ipsec-nat-t"),
        (L4Proto::Udp, 4789) => Some("vxlan"),
        (L4Proto::Tcp | L4Proto::Udp, 5060) => Some("sip"),
        (L4Proto::Tcp, 5061) => Some("sips"),
        (L4Proto::Udp, 5353) => Some("mdns"),
        (L4Proto::Udp, 5355) => Some("llmnr"),
        (L4Proto::Tcp, 5432) => Some("postgresql"),
        (L4Proto::Tcp, 5672) => Some("amqp"),
        (L4Proto::Tcp, 5900) => Some("rfb/vnc"),
        (L4Proto::Tcp, 6379) => Some("redis"),
        (L4Proto::Tcp, 6443) => Some("kubernetes-api"),
        (L4Proto::Tcp, 8000) | (L4Proto::Tcp, 8080) => Some("http-alt"),
        (L4Proto::Tcp | L4Proto::Udp, 8443) => Some("https-alt"),
        (L4Proto::Tcp, 8883) => Some("secure-mqtt"),
        (L4Proto::Tcp, 9000) => Some("cslistener"),
        (L4Proto::Tcp, 9090) => Some("prometheus"),
        (L4Proto::Tcp, 9092) => Some("kafka"),
        (L4Proto::Tcp, 9200) => Some("elasticsearch"),
        (L4Proto::Tcp, 27017) => Some("mongodb"),
        (L4Proto::Udp, 51820) => Some("wireguard"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpEnrichment {
    pub asn_info: Option<String>,
    pub country: Option<String>,
}

fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

pub struct IpEnricher {
    readers: Vec<Reader<Vec<u8>>>,
    cache: HashMap<IpAddr, IpEnrichment>,
    lru: VecDeque<IpAddr>,
    max_cache_entries: usize,
    load_errors: usize,
}

impl Default for IpEnricher {
    fn default() -> Self {
        Self {
            readers: Vec::new(),
            cache: HashMap::new(),
            lru: VecDeque::new(),
            max_cache_entries: MAX_ENRICH_CACHE_ENTRIES,
            load_errors: 0,
        }
    }
}

impl IpEnricher {
    pub fn from_mmdb_paths(paths: &[PathBuf]) -> Self {
        let mut enricher = Self::default();
        for path in paths {
            match Reader::open_readfile(path) {
                Ok(reader) => enricher.readers.push(reader),
                Err(err) => {
                    enricher.load_errors = enricher.load_errors.saturating_add(1);
                    eprintln!(
                        "pktwatch: ignoring unreadable MMDB {}: {err}",
                        path.display()
                    );
                }
            }
        }
        enricher
    }

    pub fn from_readers(readers: Vec<Reader<Vec<u8>>>, max_cache_entries: usize) -> Self {
        Self {
            readers,
            cache: HashMap::new(),
            lru: VecDeque::new(),
            max_cache_entries: max_cache_entries.max(1),
            load_errors: 0,
        }
    }

    pub fn loaded_reader_count(&self) -> usize {
        self.readers.len()
    }

    pub fn load_error_count(&self) -> usize {
        self.load_errors
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    pub fn is_enabled(&self) -> bool {
        !self.readers.is_empty()
    }

    pub fn lookup(&mut self, ip: IpAddr) -> IpEnrichment {
        if self.readers.is_empty() || is_non_global_ip(ip) {
            return IpEnrichment::default();
        }
        if let Some(hit) = self.cache.get(&ip) {
            return hit.clone();
        }

        let mut asn_info: Option<String> = None;
        let mut country: Option<String> = None;

        for reader in &self.readers {
            if asn_info.is_none() {
                if let Ok(asn) = reader.lookup::<geoip2::Asn>(ip) {
                    asn_info = match (
                        asn.autonomous_system_number,
                        asn.autonomous_system_organization,
                    ) {
                        (Some(num), Some(org)) if !org.is_empty() => Some(format!("AS{num} {org}")),
                        (Some(num), _) => Some(format!("AS{num}")),
                        (None, Some(org)) if !org.is_empty() => Some(org.to_string()),
                        _ => None,
                    };
                }
            }
            if country.is_none() {
                if let Ok(city) = reader.lookup::<geoip2::City>(ip) {
                    let iso = city.country.and_then(|c| c.iso_code);
                    let city_name = city
                        .city
                        .and_then(|c| c.names)
                        .and_then(|names| names.get("en").copied());
                    country = match (iso, city_name) {
                        (Some(cc), Some(cn)) => Some(format!("{cc} ({cn})")),
                        (Some(cc), None) => Some(cc.to_string()),
                        (None, Some(cn)) => Some(cn.to_string()),
                        (None, None) => None,
                    };
                } else if let Ok(c) = reader.lookup::<geoip2::Country>(ip) {
                    country = c.country.and_then(|co| co.iso_code).map(|s| s.to_string());
                }
            }
        }

        let val = IpEnrichment { asn_info, country };
        if self.cache.len() >= self.max_cache_entries {
            if let Some(oldest) = self.lru.pop_front() {
                self.cache.remove(&oldest);
            }
        }
        self.lru.push_back(ip);
        self.cache.insert(ip, val.clone());
        val
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tempfile::TempDir;

    fn encode_mmdb_ctrl(type_id: u8, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if size < 29 {
            if type_id < 8 {
                out.push((type_id << 5) | (size as u8));
            } else {
                out.push(size as u8);
                out.push(type_id.saturating_sub(7));
            }
        } else {
            let ext_sz = size - 29;
            out.push((type_id << 5) | 29);
            out.push(ext_sz as u8);
        }
        out
    }

    fn encode_mmdb_str(s: &str) -> Vec<u8> {
        let mut out = encode_mmdb_ctrl(2, s.len());
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn encode_mmdb_u32(val: u32) -> Vec<u8> {
        let be = val.to_be_bytes();
        let trimmed: Vec<u8> = be.iter().copied().skip_while(|&b| b == 0).collect();
        let mut out = encode_mmdb_ctrl(6, trimmed.len());
        out.extend_from_slice(&trimmed);
        out
    }

    fn encode_mmdb_u16(val: u16) -> Vec<u8> {
        let be = val.to_be_bytes();
        let trimmed: Vec<u8> = be.iter().copied().skip_while(|&b| b == 0).collect();
        let mut out = encode_mmdb_ctrl(5, trimmed.len());
        out.extend_from_slice(&trimmed);
        out
    }

    fn build_minimal_asn_mmdb(asn_num: u32, org: &str) -> Vec<u8> {
        // 1 node (6 bytes for 24-bit left/right), both left and right map every IP directly to record `17` (data offset 1)
        let node_count = 1u32;
        let record_val = 1u32 + 16; // node_count + 16 + 0 = data section offset 0?
                                    // In maxminddb, `node = 1 + 16 = 17` decodes data at offset `node - node_count - 16 = 0`!
        let mut tree = Vec::new();
        tree.extend_from_slice(&record_val.to_be_bytes()[1..4]);
        tree.extend_from_slice(&record_val.to_be_bytes()[1..4]);

        let sep = [0u8; 16];

        // Data section offset 0: map with 2 pairs: autonomous_system_number, autonomous_system_organization
        let mut data = Vec::new();
        data.extend_from_slice(&encode_mmdb_ctrl(7, 2)); // Map(2)
        data.extend_from_slice(&encode_mmdb_str("autonomous_system_number"));
        data.extend_from_slice(&encode_mmdb_u32(asn_num));
        data.extend_from_slice(&encode_mmdb_str("autonomous_system_organization"));
        data.extend_from_slice(&encode_mmdb_str(org));

        // Metadata marker + minimal Metadata map
        let mut meta = Vec::new();
        meta.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        meta.extend_from_slice(&encode_mmdb_ctrl(7, 8)); // Map(8)
        meta.extend_from_slice(&encode_mmdb_str("binary_format_major_version"));
        meta.extend_from_slice(&encode_mmdb_u16(2));
        meta.extend_from_slice(&encode_mmdb_str("binary_format_minor_version"));
        meta.extend_from_slice(&encode_mmdb_u16(0));
        meta.extend_from_slice(&encode_mmdb_str("build_epoch"));
        meta.extend_from_slice(&encode_mmdb_ctrl(9, 1)); // u64(1 byte)
        meta.push(1);
        meta.extend_from_slice(&encode_mmdb_str("database_type"));
        meta.extend_from_slice(&encode_mmdb_str("GeoLite2-ASN"));
        meta.extend_from_slice(&encode_mmdb_str("description"));
        meta.extend_from_slice(&encode_mmdb_ctrl(7, 0));
        meta.extend_from_slice(&encode_mmdb_str("ip_version"));
        meta.extend_from_slice(&encode_mmdb_u16(6));
        meta.extend_from_slice(&encode_mmdb_str("languages"));
        meta.extend_from_slice(&encode_mmdb_ctrl(11, 0)); // array(0)
        meta.extend_from_slice(&encode_mmdb_str("node_count"));
        meta.extend_from_slice(&encode_mmdb_u32(node_count));
        meta.extend_from_slice(&encode_mmdb_str("record_size"));
        meta.extend_from_slice(&encode_mmdb_u16(24));

        // Wait: ip_version=6 means tree walks 96 bits of `::ffff:0:0/96` unless ipv4_start resolves inside tree;
        // ip_version=4 walks 32-bit IPv4 directly through node 0! Check both: use ip_version=4!
        let _ = meta;
        let mut out = Vec::new();
        out.extend_from_slice(&tree);
        out.extend_from_slice(&sep);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        out.extend_from_slice(&encode_mmdb_ctrl(7, 9)); // Map(9)
        out.extend_from_slice(&encode_mmdb_str("binary_format_major_version"));
        out.extend_from_slice(&encode_mmdb_u16(2));
        out.extend_from_slice(&encode_mmdb_str("binary_format_minor_version"));
        out.extend_from_slice(&encode_mmdb_u16(0));
        out.extend_from_slice(&encode_mmdb_str("build_epoch"));
        out.extend_from_slice(&encode_mmdb_ctrl(9, 1));
        out.push(1);
        out.extend_from_slice(&encode_mmdb_str("database_type"));
        out.extend_from_slice(&encode_mmdb_str("GeoLite2-ASN"));
        out.extend_from_slice(&encode_mmdb_str("description"));
        out.extend_from_slice(&encode_mmdb_ctrl(7, 0));
        out.extend_from_slice(&encode_mmdb_str("ip_version"));
        out.extend_from_slice(&encode_mmdb_u16(4));
        out.extend_from_slice(&encode_mmdb_str("languages"));
        out.extend_from_slice(&encode_mmdb_ctrl(11, 0));
        out.extend_from_slice(&encode_mmdb_str("node_count"));
        out.extend_from_slice(&encode_mmdb_u32(node_count));
        out.extend_from_slice(&encode_mmdb_str("record_size"));
        out.extend_from_slice(&encode_mmdb_u16(24));
        out
    }

    #[test]
    fn iana_service_table_covers_standard_tcp_and_udp_ports() {
        assert_eq!(iana_service_name(L4Proto::Tcp, 443), Some("https"));
        assert_eq!(iana_service_name(L4Proto::Udp, 443), Some("https/quic"));
        assert_eq!(iana_service_name(L4Proto::Tcp, 22), Some("ssh"));
        assert_eq!(iana_service_name(L4Proto::Udp, 53), Some("domain"));
        assert_eq!(iana_service_name(L4Proto::Tcp, 5432), Some("postgresql"));
        assert_eq!(iana_service_name(L4Proto::Udp, 51820), Some("wireguard"));
        assert_eq!(iana_service_name(L4Proto::Tcp, 65000), None);
    }

    #[test]
    fn enricher_handles_missing_corrupt_and_valid_mmdb_with_bounded_cache() {
        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("does_not_exist.mmdb");
        let corrupt = dir.path().join("corrupt.mmdb");
        std::fs::write(&corrupt, b"not a valid maxmind database").expect("write corrupt");

        let valid_mmdb = dir.path().join("asn.mmdb");
        let bytes = build_minimal_asn_mmdb(13335, "Cloudflare");
        std::fs::write(&valid_mmdb, bytes).expect("write valid mmdb");

        let mut enricher = IpEnricher::from_mmdb_paths(&[missing, corrupt, valid_mmdb]);
        assert_eq!(enricher.load_error_count(), 2);
        assert_eq!(enricher.loaded_reader_count(), 1);
        assert!(enricher.is_enabled());

        // Private IP skipped cleanly
        let priv_res = enricher.lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(priv_res, IpEnrichment::default());
        assert_eq!(enricher.cache_len(), 0);

        // Public IP resolved from MMDB and cached
        let pub_res = enricher.lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(pub_res.asn_info.as_deref(), Some("AS13335 Cloudflare"));
        assert_eq!(enricher.cache_len(), 1);

        // Bounded eviction check
        let reader = Reader::from_source(build_minimal_asn_mmdb(15169, "Google")).expect("reader");
        let mut bounded = IpEnricher::from_readers(vec![reader], 3);
        for last in 1..=10 {
            let _ = bounded.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, last)));
        }
        assert_eq!(bounded.cache_len(), 3);
    }
}
