use sha2::{Digest, Sha256};

use crate::decode::tls::ClientHelloInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ja4Protocol {
    Tcp,
    Quic,
    Dtls,
}

impl Ja4Protocol {
    fn as_char(self) -> char {
        match self {
            Self::Tcp => 't',
            Self::Quic => 'q',
            Self::Dtls => 'd',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4Fingerprint {
    pub ja4: String,
    pub ja4_raw: String,
    pub ja4_a: String,
    pub ja4_b_raw: String,
    pub ja4_b: String,
    pub ja4_c_raw: String,
    pub ja4_c: String,
}

pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

fn is_grease_alpn(entry: &[u8]) -> bool {
    if let [b0, b1] = entry {
        is_grease(u16::from_be_bytes([*b0, *b1]))
    } else {
        false
    }
}

fn map_tls_version(version: u16) -> &'static str {
    match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn first_alpn_chars(alpn_protocols: &[Vec<u8>]) -> String {
    let first_non_grease = alpn_protocols
        .iter()
        .find(|entry| !entry.is_empty() && !is_grease_alpn(entry));

    let Some(entry) = first_non_grease else {
        return "00".to_string();
    };
    let (Some(&first), Some(&last)) = (entry.first(), entry.last()) else {
        return "00".to_string();
    };

    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", char::from(first), char::from(last))
    } else {
        format!("{:x}{:x}", first >> 4, last & 0x0f)
    }
}

fn sha256_prefix_12(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

pub fn compute_ja4(ch: &ClientHelloInfo, proto: Ja4Protocol) -> Ja4Fingerprint {
    let highest_version = ch
        .supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(ch.legacy_version);
    let version_str = map_tls_version(highest_version);

    let sni_char = if ch.has_sni_ext { 'd' } else { 'i' };

    let mut ciphers: Vec<u16> = ch
        .cipher_suites
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let cipher_count = ciphers.len().min(99);

    let non_grease_exts: Vec<u16> = ch
        .extension_ids
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let ext_count = non_grease_exts.len().min(99);

    let alpn_2 = first_alpn_chars(&ch.alpn_protocols);

    let ja4_a = format!(
        "{}{}{}{:02}{:02}{}",
        proto.as_char(),
        version_str,
        sni_char,
        cipher_count,
        ext_count,
        alpn_2
    );

    // Section b: sorted lowercase 4-char hex non-GREASE cipher suites joined by ","
    ciphers.sort_unstable();
    let ja4_b_raw = ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = if ja4_b_raw.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_prefix_12(&ja4_b_raw)
    };

    // Section c: non-GREASE extension IDs excluding SNI (0x0000) & ALPN (0x0010), sorted ascending,
    // plus "_" + non-GREASE signature_algorithms in original wire order.
    let mut filtered_exts: Vec<u16> = non_grease_exts
        .into_iter()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    filtered_exts.sort_unstable();

    let (ja4_c_raw, ja4_c) = if filtered_exts.is_empty() {
        (String::new(), "000000000000".to_string())
    } else {
        let mut c_raw = filtered_exts
            .iter()
            .map(|e| format!("{e:04x}"))
            .collect::<Vec<_>>()
            .join(",");

        let sigalgs: Vec<String> = ch
            .signature_algorithms
            .iter()
            .copied()
            .filter(|v| !is_grease(*v))
            .map(|s| format!("{s:04x}"))
            .collect();
        if !sigalgs.is_empty() {
            c_raw.push('_');
            c_raw.push_str(&sigalgs.join(","));
        }

        let hash = sha256_prefix_12(&c_raw);
        (c_raw, hash)
    };

    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");
    let ja4_raw = format!("{ja4_a}_{ja4_b_raw}_{ja4_c_raw}");

    Ja4Fingerprint {
        ja4,
        ja4_raw,
        ja4_a,
        ja4_b_raw,
        ja4_b,
        ja4_c_raw,
        ja4_c,
    }
}
