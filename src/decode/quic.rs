use std::collections::{BTreeMap, HashMap, VecDeque};

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::{aead::Aead, aead::Payload, Aes128Gcm};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::decode::tcp_reassembly::FlowKey;
use crate::decode::tls::{
    parse_tls_bare_handshake_from_stream, ClientHelloInfo, TlsHandshake, TlsStreamParse,
};

pub const QUIC_VERSION_NEGOTIATION: u32 = 0x0000_0000;
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

pub const MAX_QUIC_FLOWS: usize = 2_000;
pub const MAX_CRYPTO_BYTES: usize = 16 * 1024;
const MAX_OOO_CRYPTO_CHUNKS: usize = 32;
const MAX_COALESCED_PACKETS: usize = 16;
const MAX_QUIC_FRAMES_PER_PACKET: usize = 128;
const MAX_CID_LEN: usize = 20;
const MAX_TOKEN_LEN: usize = 16 * 1024;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicInitialMeta {
    pub version: u32,
    pub dcid_hex: String,
    pub packet_number: u64,
    pub crypto_bytes_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicInitialKeys {
    pub client_initial_secret: [u8; 32],
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

struct VersionProfile {
    salt: &'static [u8; 20],
    initial_type_bits: u8,
    retry_type_bits: u8,
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
}

fn version_profile(version: u32) -> Option<VersionProfile> {
    match version {
        QUIC_VERSION_1 => Some(VersionProfile {
            salt: &QUIC_V1_INITIAL_SALT,
            initial_type_bits: 0b00, // RFC 9000 Sec 17.2.2
            retry_type_bits: 0b11,
            key_label: b"quic key",
            iv_label: b"quic iv",
            hp_label: b"quic hp",
        }),
        QUIC_VERSION_2 => Some(VersionProfile {
            salt: &QUIC_V2_INITIAL_SALT,
            initial_type_bits: 0b01, // RFC 9369 Sec 3.2 (0b00 is Retry in v2!)
            retry_type_bits: 0b00,
            key_label: b"quicv2 key",
            iv_label: b"quicv2 iv",
            hp_label: b"quicv2 hp",
        }),
        _ => None,
    }
}

/// TLS 1.3 `HKDF-Expand-Label` with empty context (RFC 8446 Sec 7.1, RFC 9001 Sec 5.1).
pub fn hkdf_expand_label(prk: &[u8; 32], label: &[u8], out: &mut [u8]) -> Option<()> {
    let hk = Hkdf::<Sha256>::from_prk(prk).ok()?;
    let out_len_u16 = u16::try_from(out.len()).ok()?;
    let tls_label_len = 6usize.checked_add(label.len())?;
    let tls_label_len_u8 = u8::try_from(tls_label_len).ok()?;

    let mut info = [0u8; 64];
    let total_info_len = 3usize.checked_add(tls_label_len)?.checked_add(1)?;
    if total_info_len > info.len() {
        return None;
    }
    let len_be = out_len_u16.to_be_bytes();
    *info.get_mut(0)? = len_be[0];
    *info.get_mut(1)? = len_be[1];
    *info.get_mut(2)? = tls_label_len_u8;
    info.get_mut(3..9)?.copy_from_slice(b"tls13 ");
    let label_end = 9usize.checked_add(label.len())?;
    info.get_mut(9..label_end)?.copy_from_slice(label);
    *info.get_mut(label_end)? = 0; // empty context length

    let info_slice = info.get(..total_info_len)?;
    hk.expand(info_slice, out).ok()
}

pub fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let profile = version_profile(version)?;
    let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(profile.salt), dcid);
    let initial_prk: [u8; 32] = initial_secret.into();

    let mut client_initial_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_initial_secret)?;

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_initial_secret, profile.key_label, &mut key)?;
    hkdf_expand_label(&client_initial_secret, profile.iv_label, &mut iv)?;
    hkdf_expand_label(&client_initial_secret, profile.hp_label, &mut hp)?;

    Some(QuicInitialKeys {
        client_initial_secret,
        key,
        iv,
        hp,
    })
}

/// Parses an RFC 9000 Section 16 variable-length integer starting at `offset`, returning `(value, next_offset)`.
pub fn parse_varint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *buf.get(offset)?;
    let len = 1usize << usize::from(first >> 6);
    let end = offset.checked_add(len)?;
    let slice = buf.get(offset..end)?;
    let mut val = u64::from(first & 0x3F);
    for &b in slice.get(1..)? {
        val = (val << 8) | u64::from(b);
    }
    Some((val, end))
}

/// Encodes an RFC 9000 variable-length integer into `out` if it fits within `2^62 - 1`.
pub fn encode_varint(val: u64, out: &mut Vec<u8>) -> Option<()> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let enc = (val as u16) | (0b01 << 14);
        out.extend_from_slice(&enc.to_be_bytes());
    } else if val < (1 << 30) {
        let enc = (val as u32) | (0b10 << 30);
        out.extend_from_slice(&enc.to_be_bytes());
    } else if val < (1 << 62) {
        let enc = val | (0b11 << 62);
        out.extend_from_slice(&enc.to_be_bytes());
    } else {
        return None;
    }
    Some(())
}

#[derive(Debug, Clone)]
pub struct DecryptedCryptoChunk {
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DecryptedInitialPacket {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub packet_number: u64,
    pub crypto_chunks: Vec<DecryptedCryptoChunk>,
}

fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_quic_frames(plaintext: &[u8]) -> Option<Vec<DecryptedCryptoChunk>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut total_crypto_bytes = 0usize;

    for _ in 0..MAX_QUIC_FRAMES_PER_PACKET {
        let Some(&frame_type) = plaintext.get(pos) else {
            break;
        };
        if frame_type == 0x00 {
            // PADDING run
            while plaintext.get(pos) == Some(&0x00) {
                pos = pos.saturating_add(1);
            }
            continue;
        }
        if frame_type == 0x01 {
            // PING
            pos = pos.saturating_add(1);
            continue;
        }
        if frame_type == 0x02 || frame_type == 0x03 {
            // ACK (0x02) or ACK+ECN (0x03): skip safely
            pos = pos.saturating_add(1);
            let (_, next) = parse_varint(plaintext, pos)?; // Largest Acknowledged
            let (_, next) = parse_varint(plaintext, next)?; // ACK Delay
            let (range_count, mut cur) = parse_varint(plaintext, next)?; // ACK Range Count
            let (_, next_after_first) = parse_varint(plaintext, cur)?; // First ACK Range
            cur = next_after_first;
            let ranges = usize::try_from(range_count).ok()?.min(64);
            for _ in 0..ranges {
                let (_, n1) = parse_varint(plaintext, cur)?; // Gap
                let (_, n2) = parse_varint(plaintext, n1)?; // ACK Range
                cur = n2;
            }
            if frame_type == 0x03 {
                let (_, n1) = parse_varint(plaintext, cur)?; // ECT(0)
                let (_, n2) = parse_varint(plaintext, n1)?; // ECT(1)
                let (_, n3) = parse_varint(plaintext, n2)?; // ECN-CE
                cur = n3;
            }
            pos = cur;
            continue;
        }
        if frame_type == 0x06 {
            // CRYPTO frame: Type (0x06) | Offset (varint) | Length (varint) | Crypto Data
            pos = pos.saturating_add(1);
            let (crypto_off, next1) = parse_varint(plaintext, pos)?;
            let (crypto_len_u64, next2) = parse_varint(plaintext, next1)?;
            let crypto_len = usize::try_from(crypto_len_u64).ok()?;
            if crypto_len > MAX_CRYPTO_BYTES {
                return None;
            }
            let data_end = next2.checked_add(crypto_len)?;
            let data = plaintext.get(next2..data_end)?;
            total_crypto_bytes = total_crypto_bytes.saturating_add(crypto_len);
            if total_crypto_bytes > MAX_CRYPTO_BYTES {
                return None;
            }
            out.push(DecryptedCryptoChunk {
                offset: crypto_off,
                data: data.to_vec(),
            });
            pos = data_end;
            continue;
        }
        if frame_type == 0x1c || frame_type == 0x1d {
            // CONNECTION_CLOSE: cannot usefully continue beyond it
            break;
        }
        // Unknown frame inside Client Initial: stop parsing remaining frames of this packet safely.
        break;
    }

    Some(out)
}

/// Inspects a UDP payload (potentially containing multiple coalesced QUIC packets)
/// and decrypts every QUIC v1 or v2 Client Initial packet cleanly without panicking.
pub fn dissect_quic_initial_datagram(datagram: &[u8]) -> Vec<DecryptedInitialPacket> {
    let mut results = Vec::new();
    let mut cursor = 0usize;

    for _ in 0..MAX_COALESCED_PACKETS {
        let Some(&first_byte) = datagram.get(cursor) else {
            break;
        };
        if (first_byte & 0x80) == 0 {
            // Short Header (1-RTT): stop walking coalesced packets.
            break;
        }
        let ver_start = cursor.saturating_add(1);
        let Some(ver_slice) = datagram.get(ver_start..ver_start.saturating_add(4)) else {
            break;
        };
        let Ok(ver_arr) = <[u8; 4]>::try_from(ver_slice) else {
            break;
        };
        let version = u32::from_be_bytes(ver_arr);
        if version == QUIC_VERSION_NEGOTIATION {
            // Version Negotiation packet must be ignored per spec.
            break;
        }
        let Some(profile) = version_profile(version) else {
            break;
        };
        if (first_byte & 0x40) == 0 {
            // Fixed bit must be set in QUIC v1/v2 Long Headers.
            break;
        }

        let mut p = cursor.saturating_add(5);
        let Some(&dcid_len_u8) = datagram.get(p) else {
            break;
        };
        let dcid_len = usize::from(dcid_len_u8);
        if dcid_len > MAX_CID_LEN {
            break;
        }
        p = p.saturating_add(1);
        let Some(dcid_end) = p.checked_add(dcid_len) else {
            break;
        };
        let Some(dcid) = datagram.get(p..dcid_end) else {
            break;
        };

        p = dcid_end;
        let Some(&scid_len_u8) = datagram.get(p) else {
            break;
        };
        let scid_len = usize::from(scid_len_u8);
        if scid_len > MAX_CID_LEN {
            break;
        }
        p = p.saturating_add(1);
        let Some(scid_end) = p.checked_add(scid_len) else {
            break;
        };
        if datagram.get(p..scid_end).is_none() {
            break;
        }
        p = scid_end;

        let pkt_type = (first_byte & 0x30) >> 4;
        if pkt_type == profile.retry_type_bits {
            // Retry packets carry no Length field and no CRYPTO payload; stop cleanly.
            break;
        }

        if pkt_type != profile.initial_type_bits {
            // Coalesced 0-RTT or Handshake Long Header packet: skip over its declared Length.
            let Some((payload_len_u64, len_end)) = parse_varint(datagram, p) else {
                break;
            };
            let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                break;
            };
            let Some(pkt_end) = len_end.checked_add(payload_len) else {
                break;
            };
            if pkt_end > datagram.len() {
                break;
            }
            cursor = pkt_end;
            continue;
        }

        // Initial packet: Token Length + Token + Length + protected Payload
        let Some((token_len_u64, tok_len_end)) = parse_varint(datagram, p) else {
            break;
        };
        let Ok(token_len) = usize::try_from(token_len_u64) else {
            break;
        };
        if token_len > MAX_TOKEN_LEN {
            break;
        }
        let Some(tok_end) = tok_len_end.checked_add(token_len) else {
            break;
        };
        if datagram.get(tok_len_end..tok_end).is_none() {
            break;
        }

        let Some((payload_len_u64, len_end)) = parse_varint(datagram, tok_end) else {
            break;
        };
        let Ok(payload_len) = usize::try_from(payload_len_u64) else {
            break;
        };
        let Some(pkt_end) = len_end.checked_add(payload_len) else {
            break;
        };
        let Some(pkt_slice) = datagram.get(cursor..pkt_end) else {
            break;
        };
        let pn_offset = len_end.saturating_sub(cursor);
        cursor = pkt_end;

        // Minimum encrypted Initial payload: 4 bytes PN/sample base + 16 bytes AEAD tag/sample
        if payload_len < 20 {
            continue;
        }
        let Some(decrypted) = decrypt_initial_packet(pkt_slice, version, dcid, pn_offset) else {
            continue;
        };
        results.push(decrypted);
    }

    results
}

fn decrypt_initial_packet(
    pkt_slice: &[u8],
    version: u32,
    dcid: &[u8],
    pn_offset: usize,
) -> Option<DecryptedInitialPacket> {
    let keys = derive_client_initial_keys(version, dcid)?;

    // Sample always starts 4 bytes after Packet Number offset (RFC 9001 Sec 5.4.2)
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let sample: [u8; 16] = pkt_slice.get(sample_start..sample_end)?.try_into().ok()?;

    let mut mask_block = GenericArray::clone_from_slice(&sample);
    let hp_cipher = Aes128::new_from_slice(&keys.hp).ok()?;
    hp_cipher.encrypt_block(&mut mask_block);
    let mask = mask_block.as_slice();

    // Unprotect first byte and up to 4 packet number bytes in a scratch buffer.
    let prefix_max = pn_offset.checked_add(4)?;
    let mut header = pkt_slice.get(..prefix_max)?.to_vec();
    let b0 = header.first_mut()?;
    *b0 ^= *mask.first()? & 0x0f;
    let pn_len = usize::from((*b0 & 0x03).saturating_add(1));

    for i in 0..pn_len {
        let mask_b = *mask.get(i.saturating_add(1))?;
        let hdr_b = header.get_mut(pn_offset.checked_add(i)?)?;
        *hdr_b ^= mask_b;
    }

    let payload_start = pn_offset.checked_add(pn_len)?;
    let aad = header.get(..payload_start)?;
    let ciphertext = pkt_slice.get(payload_start..)?;
    if ciphertext.len() < 16 {
        return None;
    }

    let pn_bytes = header.get(pn_offset..payload_start)?;
    let mut pn: u64 = 0;
    for &b in pn_bytes {
        pn = (pn << 8) | u64::from(b);
    }

    let mut nonce = keys.iv;
    let pn_be = pn.to_be_bytes();
    for (idx, &b) in pn_be.iter().enumerate() {
        let nonce_idx = 4usize.saturating_add(idx);
        if let Some(slot) = nonce.get_mut(nonce_idx) {
            *slot ^= b;
        }
    }

    let cipher = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    let plaintext = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()?;
    let crypto_chunks = parse_quic_frames(&plaintext)?;

    Some(DecryptedInitialPacket {
        version,
        dcid: dcid.to_vec(),
        packet_number: pn,
        crypto_chunks,
    })
}

#[derive(Debug, Default)]
struct QuicCryptoReassembler {
    next_offset: u64,
    contiguous: Vec<u8>,
    ooo: BTreeMap<u64, Vec<u8>>,
    ooo_bytes: usize,
    emitted_client_hello: bool,
    last_seen_ns: i64,
    gen: u64,
}

impl QuicCryptoReassembler {
    fn new(ts_ns: i64, gen: u64) -> Self {
        Self {
            last_seen_ns: ts_ns,
            gen,
            ..Self::default()
        }
    }

    fn ingest_chunk(&mut self, offset: u64, data: &[u8]) {
        if self.emitted_client_hello || data.is_empty() {
            return;
        }
        let max_end = u64::try_from(MAX_CRYPTO_BYTES).unwrap_or(16_384);
        if offset >= max_end {
            return;
        }

        if offset <= self.next_offset {
            let overlap =
                usize::try_from(self.next_offset.saturating_sub(offset)).unwrap_or(usize::MAX);
            if let Some(fresh) = data.get(overlap..) {
                let remaining = MAX_CRYPTO_BYTES.saturating_sub(self.contiguous.len());
                let take = fresh.len().min(remaining);
                if let Some(slice) = fresh.get(..take) {
                    self.contiguous.extend_from_slice(slice);
                    self.next_offset = self.next_offset.saturating_add(take as u64);
                }
            }
            self.drain_ooo();
        } else if self.ooo.len() < MAX_OOO_CRYPTO_CHUNKS {
            let cap = MAX_CRYPTO_BYTES.saturating_sub(self.ooo_bytes);
            let take = data.len().min(cap);
            if take > 0 {
                if let Some(slice) = data.get(..take) {
                    match self.ooo.entry(offset) {
                        std::collections::btree_map::Entry::Vacant(v) => {
                            self.ooo_bytes = self.ooo_bytes.saturating_add(slice.len());
                            v.insert(slice.to_vec());
                        }
                        std::collections::btree_map::Entry::Occupied(mut o) => {
                            if slice.len() > o.get().len() {
                                let delta = slice.len().saturating_sub(o.get().len());
                                self.ooo_bytes = self.ooo_bytes.saturating_add(delta);
                                o.insert(slice.to_vec());
                            }
                        }
                    }
                }
            }
        }
    }

    fn drain_ooo(&mut self) {
        while let Some((&seg_off, _)) = self.ooo.iter().next() {
            if seg_off > self.next_offset {
                break;
            }
            let Some(seg) = self.ooo.remove(&seg_off) else {
                break;
            };
            self.ooo_bytes = self.ooo_bytes.saturating_sub(seg.len());
            let overlap =
                usize::try_from(self.next_offset.saturating_sub(seg_off)).unwrap_or(usize::MAX);
            if let Some(fresh) = seg.get(overlap..) {
                let remaining = MAX_CRYPTO_BYTES.saturating_sub(self.contiguous.len());
                let take = fresh.len().min(remaining);
                if let Some(slice) = fresh.get(..take) {
                    self.contiguous.extend_from_slice(slice);
                    self.next_offset = self.next_offset.saturating_add(take as u64);
                }
            }
        }
    }
}

pub struct QuicInitialTracker {
    max_flows: usize,
    flows: HashMap<FlowKey, QuicCryptoReassembler>,
    lru: VecDeque<(FlowKey, u64)>,
    next_gen: u64,
}

impl Default for QuicInitialTracker {
    fn default() -> Self {
        Self::new(MAX_QUIC_FLOWS)
    }
}

impl QuicInitialTracker {
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows: max_flows.max(1),
            flows: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        g
    }

    fn get_or_insert(&mut self, flow: FlowKey, ts_ns: i64) -> &mut QuicCryptoReassembler {
        let gen = self.alloc_gen();
        if !self.flows.contains_key(&flow) {
            let target = self.max_flows.saturating_sub(1);
            while self.flows.len() > target {
                let Some((old_k, old_g)) = self.lru.pop_front() else {
                    break;
                };
                if let Some(st) = self.flows.get(&old_k) {
                    if st.gen == old_g {
                        self.flows.remove(&old_k);
                    }
                }
            }
            self.flows
                .insert(flow, QuicCryptoReassembler::new(ts_ns, gen));
        }
        self.lru.push_back((flow, gen));
        let st = self
            .flows
            .entry(flow)
            .or_insert_with(|| QuicCryptoReassembler::new(ts_ns, gen));
        st.gen = gen;
        st.last_seen_ns = ts_ns;
        st
    }

    /// Processes a UDP payload from `flow`. Returns QUIC Initial metadata (for the first decrypted
    /// Initial packet in the datagram) plus a decoded TLS `ClientHello` once `CRYPTO` reassembly completes.
    pub fn process_udp_payload(
        &mut self,
        flow: FlowKey,
        payload: &[u8],
        ts_ns: i64,
    ) -> (Option<QuicInitialMeta>, Option<ClientHelloInfo>) {
        // Fast pre-check: Long Header bit (0x80) & fixed bit (0x40) minimum 20 bytes
        let Some(&b0) = payload.first() else {
            return (None, None);
        };
        if (b0 & 0xc0) != 0xc0 || payload.len() < 20 {
            return (None, None);
        }

        let initial_packets = dissect_quic_initial_datagram(payload);
        if initial_packets.is_empty() {
            return (None, None);
        }

        let mut meta: Option<QuicInitialMeta> = None;
        let state = self.get_or_insert(flow, ts_ns);
        let mut total_crypto_in_pkt = 0usize;

        for pkt in &initial_packets {
            for chunk in &pkt.crypto_chunks {
                total_crypto_in_pkt = total_crypto_in_pkt.saturating_add(chunk.data.len());
                state.ingest_chunk(chunk.offset, &chunk.data);
            }
            if meta.is_none() {
                meta = Some(QuicInitialMeta {
                    version: pkt.version,
                    dcid_hex: format_hex(&pkt.dcid),
                    packet_number: pkt.packet_number,
                    crypto_bytes_len: 0,
                });
            }
        }
        if let Some(m) = &mut meta {
            m.crypto_bytes_len = total_crypto_in_pkt;
        }

        let mut client_hello = None;
        if !state.emitted_client_hello && !state.contiguous.is_empty() {
            if let Ok(TlsStreamParse::Complete { handshake, .. }) =
                parse_tls_bare_handshake_from_stream(&state.contiguous)
            {
                if let TlsHandshake::ClientHello(ch) = *handshake {
                    state.emitted_client_hello = true;
                    client_hello = Some(ch);
                }
            }
        }

        (meta, client_hello)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            let hi = (chunk[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (chunk[1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    pub(crate) fn build_test_initial_packet(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        pn: u32,
        pn_len: usize,
        frames: &[u8],
        pad_to: usize,
    ) -> Vec<u8> {
        let profile = version_profile(version).expect("version profile");
        let keys = derive_client_initial_keys(version, dcid).expect("keys");

        let mut out = Vec::new();
        let pn_len = pn_len.clamp(1, 4);
        let first_byte = 0xc0 | (profile.initial_type_bits << 4) | ((pn_len as u8) - 1);
        out.push(first_byte);
        out.extend_from_slice(&version.to_be_bytes());
        out.push(dcid.len() as u8);
        out.extend_from_slice(dcid);
        out.push(scid.len() as u8);
        out.extend_from_slice(scid);
        encode_varint(0, &mut out).expect("token len 0");

        let mut plaintext = frames.to_vec();
        let min_pt = 4usize.saturating_sub(pn_len);
        if plaintext.len() < min_pt {
            plaintext.resize(min_pt, 0x00);
        }

        // Compute provisional length + pad plaintext if needed to hit `pad_to`
        let mut len_field = Vec::new();
        let est_len = pn_len + plaintext.len() + 16;
        encode_varint(est_len as u64, &mut len_field).expect("len varint");
        let current_total = out.len() + len_field.len() + est_len;
        if pad_to > current_total {
            plaintext.resize(plaintext.len() + (pad_to - current_total), 0x00);
        }

        let payload_len = pn_len + plaintext.len() + 16;
        encode_varint(payload_len as u64, &mut out).expect("payload len");
        let pn_offset = out.len();

        let pn_be = pn.to_be_bytes();
        out.extend_from_slice(&pn_be[4 - pn_len..4]);
        let payload_start = out.len();
        let aad = out[..payload_start].to_vec();

        let mut nonce = keys.iv;
        let pn_u64_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_u64_be[i];
        }

        let cipher = Aes128Gcm::new_from_slice(&keys.key).expect("gcm");
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .expect("encrypt");
        out.extend_from_slice(&ct);

        let sample_start = pn_offset + 4;
        let mut mask_block = GenericArray::clone_from_slice(&out[sample_start..sample_start + 16]);
        Aes128::new_from_slice(&keys.hp)
            .expect("aes")
            .encrypt_block(&mut mask_block);
        let mask = mask_block.as_slice();
        out[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            out[pn_offset + i] ^= mask[1 + i];
        }
        out
    }

    #[test]
    fn verifies_rfc9001_v1_and_rfc9369_v2_initial_key_vectors() {
        let dcid = hex_decode("8394c8f03e515708");

        // RFC 9001 Appendix A.1 / A.2 Client Initial keys
        let v1 = derive_client_initial_keys(QUIC_VERSION_1, &dcid).expect("v1 keys");
        assert_eq!(
            format_hex(&v1.client_initial_secret),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        assert_eq!(format_hex(&v1.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(format_hex(&v1.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(format_hex(&v1.hp), "9f50449e04a0e810283a1e9933adedd2");

        // RFC 9369 Appendix A Client Initial keys (`0x6b3343cf`)
        let v2 = derive_client_initial_keys(QUIC_VERSION_2, &dcid).expect("v2 keys");
        assert_eq!(
            format_hex(&v2.client_initial_secret),
            "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"
        );
        assert_eq!(format_hex(&v2.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(format_hex(&v2.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(format_hex(&v2.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    }

    #[test]
    fn decrypts_quic_v1_and_v2_initial_and_distinguishes_v2_retry_from_initial() {
        let dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        let mut crypto_frame = vec![0x06];
        encode_varint(0, &mut crypto_frame).expect("off");
        encode_varint(5, &mut crypto_frame).expect("len");
        crypto_frame.extend_from_slice(b"HELLO");

        for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
            let pkt = build_test_initial_packet(version, dcid, b"", 2, 2, &crypto_frame, 1200);
            let parsed = dissect_quic_initial_datagram(&pkt);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].version, version);
            assert_eq!(parsed[0].packet_number, 2);
            assert_eq!(parsed[0].crypto_chunks.len(), 1);
            assert_eq!(parsed[0].crypto_chunks[0].offset, 0);
            assert_eq!(parsed[0].crypto_chunks[0].data, b"HELLO");
        }

        // In QUIC v2, packet type bits 0b00 mean Retry (NOT Initial!) -> MUST be ignored cleanly
        let mut v2_retry = vec![0xc0, 0x6b, 0x33, 0x43, 0xcf, 8];
        v2_retry.extend_from_slice(dcid);
        v2_retry.push(0);
        v2_retry.extend_from_slice(&[0xaa; 32]);
        assert!(dissect_quic_initial_datagram(&v2_retry).is_empty());

        // Version Negotiation (0x00000000) MUST be ignored cleanly
        let vn = [
            0x80, 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0, 0, 0, 1, 0, 0, 0, 2,
        ];
        assert!(dissect_quic_initial_datagram(&vn).is_empty());
    }

    #[test]
    fn malformed_truncated_quic_packets_never_panic() {
        for seed in [
            &[][..],
            &[0xc0, 0, 0, 0, 1],
            &[0xc0, 0, 0, 0, 1, 255, 0, 0], // DCID > 20
            &[0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 20], // short payload
            &[0xff; 64],
        ] {
            assert!(dissect_quic_initial_datagram(seed).is_empty());
        }
    }
}
