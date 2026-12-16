use crate::decode::{ByteSpan, DecodeError};

pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const MAX_TLS_RECORD_LEN: usize = 16 * 1024 + 2048;
const MAX_TLS_HANDSHAKE_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsFieldSpans {
    pub record_len: usize,
    pub body_offset: Option<usize>,
    pub version_span: Option<ByteSpan>,
    pub cipher_span: Option<ByteSpan>,
    pub sni_span: Option<ByteSpan>,
    pub groups_span: Option<ByteSpan>,
    pub alpn_span: Option<ByteSpan>,
    pub supported_versions_span: Option<ByteSpan>,
    pub key_share_span: Option<ByteSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub cipher_suites: Vec<u16>,
    pub extension_ids: Vec<u16>,
    pub sni: Option<String>,
    pub has_sni_ext: bool,
    pub supported_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub field_spans: TlsFieldSpans,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloInfo {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub is_hello_retry_request: bool,
    pub cipher_suite: u16,
    pub selected_version: Option<u16>,
    pub key_share_group: Option<u16>,
    pub extension_ids: Vec<u16>,
    pub field_spans: TlsFieldSpans,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsHandshake {
    ClientHello(ClientHelloInfo),
    ServerHello(ServerHelloInfo),
    OtherHandshake { msg_type: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsStreamParse {
    Complete {
        handshake: Box<TlsHandshake>,
        consumed_bytes: usize,
    },
    NeedMoreData,
    NotTls,
}

struct CursorReader<'a> {
    buf: &'a [u8],
    pos: usize,
    layer: &'static str,
}

impl<'a> CursorReader<'a> {
    fn new(buf: &'a [u8], layer: &'static str) -> Self {
        Self { buf, pos: 0, layer }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        let next = self.pos.checked_add(1).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: usize::MAX,
            actual: self.buf.len(),
        })?;
        let val = *self.buf.get(self.pos).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: next,
            actual: self.buf.len(),
        })?;
        self.pos = next;
        Ok(val)
    }

    fn read_u16(&mut self) -> Result<u16, DecodeError> {
        let slice = self.read_slice(2)?;
        let arr: [u8; 2] = slice.try_into().map_err(|_| DecodeError::Truncated {
            layer: self.layer,
            needed: self.pos,
            actual: self.buf.len(),
        })?;
        Ok(u16::from_be_bytes(arr))
    }

    fn read_u24(&mut self) -> Result<usize, DecodeError> {
        let slice = self.read_slice(3)?;
        let b0 = usize::from(*slice.first().ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: 3,
            actual: self.buf.len(),
        })?);
        let b1 = usize::from(*slice.get(1).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: 3,
            actual: self.buf.len(),
        })?);
        let b2 = usize::from(*slice.get(2).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: 3,
            actual: self.buf.len(),
        })?);
        Ok((b0 << 16) | (b1 << 8) | b2)
    }

    fn read_array_32(&mut self) -> Result<[u8; 32], DecodeError> {
        let slice = self.read_slice(32)?;
        slice.try_into().map_err(|_| DecodeError::Truncated {
            layer: self.layer,
            needed: self.pos,
            actual: self.buf.len(),
        })
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(len).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: usize::MAX,
            actual: self.buf.len(),
        })?;
        let slice = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated {
            layer: self.layer,
            needed: end,
            actual: self.buf.len(),
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, len: usize) -> Result<(), DecodeError> {
        let _ = self.read_slice(len)?;
        Ok(())
    }
}

pub fn looks_like_tls_handshake_record(buf: &[u8]) -> bool {
    let Some(&b0) = buf.first() else {
        return false;
    };
    if b0 != 0x16 {
        return false;
    }
    if let Some(&b1) = buf.get(1) {
        return b1 == 0x03;
    }
    true
}

pub fn parse_tls_handshake_from_stream(buf: &[u8]) -> Result<TlsStreamParse, DecodeError> {
    if buf.is_empty() {
        return Ok(TlsStreamParse::NeedMoreData);
    }
    if !looks_like_tls_handshake_record(buf) {
        return Ok(TlsStreamParse::NotTls);
    }
    if buf.len() < 5 {
        return Ok(TlsStreamParse::NeedMoreData);
    }

    let mut offset = 0usize;
    let mut record_count = 0usize;
    let mut handshake_bytes: Vec<u8> = Vec::new();
    let mut expected_total_hs_len: Option<usize> = None;

    // Assemble one handshake message across 1 or more contiguous TLS Handshake (0x16) records.
    for _ in 0..16 {
        if offset >= buf.len() {
            return Ok(TlsStreamParse::NeedMoreData);
        }
        let Some(rec_hdr) = buf.get(offset..offset.saturating_add(5)) else {
            return Ok(TlsStreamParse::NeedMoreData);
        };
        let content_type = *rec_hdr.first().unwrap_or(&0);
        if content_type != 0x16 {
            if handshake_bytes.is_empty() {
                return Ok(TlsStreamParse::NotTls);
            }
            return Err(DecodeError::MalformedHeader(
                "unexpected non-handshake TLS record mid-message".to_string(),
            ));
        }
        let ver_hi = *rec_hdr.get(1).unwrap_or(&0);
        if ver_hi != 0x03 {
            return Ok(TlsStreamParse::NotTls);
        }
        let len_hi = *rec_hdr.get(3).unwrap_or(&0);
        let len_lo = *rec_hdr.get(4).unwrap_or(&0);
        let rec_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if rec_len > MAX_TLS_RECORD_LEN {
            return Err(DecodeError::MalformedHeader(format!(
                "TLS record length {rec_len} exceeds limit"
            )));
        }

        let payload_start = offset.saturating_add(5);
        let Some(payload_end) = payload_start.checked_add(rec_len) else {
            return Err(DecodeError::MalformedHeader(
                "TLS record length overflow".to_string(),
            ));
        };
        let Some(rec_payload) = buf.get(payload_start..payload_end) else {
            return Ok(TlsStreamParse::NeedMoreData);
        };

        if handshake_bytes.len().saturating_add(rec_payload.len()) > MAX_TLS_HANDSHAKE_LEN {
            return Err(DecodeError::MalformedHeader(
                "TLS handshake exceeds maximum size".to_string(),
            ));
        }
        handshake_bytes.extend_from_slice(rec_payload);
        record_count = record_count.saturating_add(1);
        offset = payload_end;

        if expected_total_hs_len.is_none() && handshake_bytes.len() >= 4 {
            let mut hs_rdr = CursorReader::new(&handshake_bytes, "TLS Handshake Header");
            let _msg_type = hs_rdr.read_u8()?;
            let hs_len = hs_rdr.read_u24()?;
            if hs_len > MAX_TLS_HANDSHAKE_LEN {
                return Err(DecodeError::MalformedHeader(format!(
                    "TLS handshake body length {hs_len} exceeds limit"
                )));
            }
            expected_total_hs_len = Some(4usize.saturating_add(hs_len));
        }

        if let Some(target_len) = expected_total_hs_len {
            if handshake_bytes.len() >= target_len {
                let body_offset = if record_count == 1 { Some(9) } else { None };
                let (handshake, _) =
                    decode_handshake_message(&handshake_bytes, body_offset, offset)?;
                return Ok(TlsStreamParse::Complete {
                    handshake: Box::new(handshake),
                    consumed_bytes: offset,
                });
            }
        }
    }

    Err(DecodeError::MalformedHeader(
        "TLS handshake fragmented across too many records".to_string(),
    ))
}

/// Parses a bare TLS handshake message (`msg_type[1] | len[3] | body[len]`) without a 5-byte
/// TLS record header, as carried inside QUIC `CRYPTO` frames (RFC 9001 Section 4.1).
pub fn parse_tls_bare_handshake_from_stream(buf: &[u8]) -> Result<TlsStreamParse, DecodeError> {
    let Some(&msg_type) = buf.first() else {
        return Ok(TlsStreamParse::NeedMoreData);
    };
    if !matches!(
        msg_type,
        0x01 | 0x02
            | 0x04
            | 0x05
            | 0x08
            | 0x0b
            | 0x0c
            | 0x0d
            | 0x0e
            | 0x0f
            | 0x10
            | 0x14
            | 0x18
            | 0xfe
    ) {
        return Ok(TlsStreamParse::NotTls);
    }
    if buf.len() < 4 {
        return Ok(TlsStreamParse::NeedMoreData);
    }
    let mut hs_rdr = CursorReader::new(buf, "TLS Bare Handshake Header");
    let _ = hs_rdr.read_u8()?;
    let hs_len = hs_rdr.read_u24()?;
    if hs_len > MAX_TLS_HANDSHAKE_LEN {
        return Err(DecodeError::MalformedHeader(format!(
            "bare TLS handshake body length {hs_len} exceeds limit"
        )));
    }
    let Some(total_len) = 4usize.checked_add(hs_len) else {
        return Err(DecodeError::MalformedHeader(
            "bare TLS handshake length overflow".to_string(),
        ));
    };
    if buf.len() < total_len {
        return Ok(TlsStreamParse::NeedMoreData);
    }
    let (handshake, consumed) = decode_handshake_message(buf, None, 0)?;
    Ok(TlsStreamParse::Complete {
        handshake: Box::new(handshake),
        consumed_bytes: consumed,
    })
}

fn decode_handshake_message(
    handshake_bytes: &[u8],
    body_offset: Option<usize>,
    record_len: usize,
) -> Result<(TlsHandshake, usize), DecodeError> {
    let mut hs_rdr = CursorReader::new(handshake_bytes, "TLS Handshake");
    let msg_type = hs_rdr.read_u8()?;
    let hs_len = hs_rdr.read_u24()?;
    if hs_len > MAX_TLS_HANDSHAKE_LEN {
        return Err(DecodeError::MalformedHeader(format!(
            "TLS handshake body length {hs_len} exceeds limit"
        )));
    }
    let body = hs_rdr.read_slice(hs_len)?;
    let handshake = match msg_type {
        0x01 => {
            let mut ch = parse_client_hello(body)?;
            ch.field_spans.record_len = record_len;
            ch.field_spans.body_offset = body_offset;
            TlsHandshake::ClientHello(ch)
        }
        0x02 => {
            let mut sh = parse_server_hello(body)?;
            sh.field_spans.record_len = record_len;
            sh.field_spans.body_offset = body_offset;
            TlsHandshake::ServerHello(sh)
        }
        other => TlsHandshake::OtherHandshake { msg_type: other },
    };
    Ok((handshake, hs_rdr.pos))
}

fn parse_u16_len_prefixed_list(data: &[u8], layer: &'static str) -> Result<Vec<u16>, DecodeError> {
    let mut rdr = CursorReader::new(data, layer);
    let list_bytes = usize::from(rdr.read_u16()?);
    if list_bytes % 2 != 0 {
        return Err(DecodeError::MalformedHeader(format!(
            "{layer} odd byte length {list_bytes}"
        )));
    }
    let slice = rdr.read_slice(list_bytes)?;
    let mut items = Vec::with_capacity(list_bytes / 2);
    for chunk in slice.as_chunks::<2>().0 {
        items.push(u16::from_be_bytes(*chunk));
    }
    Ok(items)
}

fn parse_sni(data: &[u8]) -> Result<Option<String>, DecodeError> {
    let mut rdr = CursorReader::new(data, "TLS SNI");
    let list_len = usize::from(rdr.read_u16()?);
    let list_slice = rdr.read_slice(list_len)?;
    let mut list_rdr = CursorReader::new(list_slice, "TLS SNI Entry");
    while list_rdr.remaining() > 0 {
        let name_type = list_rdr.read_u8()?;
        let name_len = usize::from(list_rdr.read_u16()?);
        let name_bytes = list_rdr.read_slice(name_len)?;
        if name_type == 0 {
            return Ok(Some(String::from_utf8_lossy(name_bytes).into_owned()));
        }
    }
    Ok(None)
}

fn parse_alpn(data: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut rdr = CursorReader::new(data, "TLS ALPN");
    let list_len = usize::from(rdr.read_u16()?);
    let list_slice = rdr.read_slice(list_len)?;
    let mut list_rdr = CursorReader::new(list_slice, "TLS ALPN Entry");
    let mut protos = Vec::new();
    while list_rdr.remaining() > 0 {
        let proto_len = usize::from(list_rdr.read_u8()?);
        let proto = list_rdr.read_slice(proto_len)?;
        protos.push(proto.to_vec());
    }
    Ok(protos)
}

fn parse_supported_versions_ch(data: &[u8]) -> Result<Vec<u16>, DecodeError> {
    let mut rdr = CursorReader::new(data, "TLS supported_versions");
    let list_bytes = usize::from(rdr.read_u8()?);
    if list_bytes % 2 != 0 {
        return Err(DecodeError::MalformedHeader(
            "supported_versions odd length".to_string(),
        ));
    }
    let slice = rdr.read_slice(list_bytes)?;
    let mut out = Vec::with_capacity(list_bytes / 2);
    for chunk in slice.as_chunks::<2>().0 {
        out.push(u16::from_be_bytes(*chunk));
    }
    Ok(out)
}

fn parse_key_share_ch(data: &[u8]) -> Result<Vec<u16>, DecodeError> {
    let mut rdr = CursorReader::new(data, "TLS key_share");
    let shares_len = usize::from(rdr.read_u16()?);
    let shares_slice = rdr.read_slice(shares_len)?;
    let mut s_rdr = CursorReader::new(shares_slice, "TLS key_share entry");
    let mut groups = Vec::new();
    while s_rdr.remaining() > 0 {
        let group = s_rdr.read_u16()?;
        let key_len = usize::from(s_rdr.read_u16()?);
        s_rdr.skip(key_len)?;
        groups.push(group);
    }
    Ok(groups)
}

fn parse_client_hello(body: &[u8]) -> Result<ClientHelloInfo, DecodeError> {
    let mut rdr = CursorReader::new(body, "TLS ClientHello");
    let mut field_spans = TlsFieldSpans {
        version_span: Some(ByteSpan::new(0, 2)),
        ..TlsFieldSpans::default()
    };
    let legacy_version = rdr.read_u16()?;
    let random = rdr.read_array_32()?;
    let session_id_len = usize::from(rdr.read_u8()?);
    rdr.skip(session_id_len)?;

    let cipher_bytes_len = usize::from(rdr.read_u16()?);
    if cipher_bytes_len % 2 != 0 {
        return Err(DecodeError::MalformedHeader(
            "ClientHello cipher suites odd length".to_string(),
        ));
    }
    let cipher_start = rdr.pos;
    let cipher_slice = rdr.read_slice(cipher_bytes_len)?;
    field_spans.cipher_span =
        (cipher_bytes_len > 0).then_some(ByteSpan::new(cipher_start, cipher_bytes_len));
    let mut cipher_suites = Vec::with_capacity(cipher_bytes_len / 2);
    for chunk in cipher_slice.as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes(*chunk));
    }

    let comp_len = usize::from(rdr.read_u8()?);
    rdr.skip(comp_len)?;

    let mut extension_ids = Vec::new();
    let mut sni = None;
    let mut has_sni_ext = false;
    let mut supported_groups = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut alpn_protocols = Vec::new();
    let mut supported_versions = Vec::new();
    let mut key_share_groups = Vec::new();

    if rdr.remaining() >= 2 {
        let exts_len = usize::from(rdr.read_u16()?);
        let exts_base = rdr.pos;
        let exts_slice = rdr.read_slice(exts_len)?;
        let mut ext_rdr = CursorReader::new(exts_slice, "TLS ClientHello Extensions");
        while ext_rdr.remaining() > 0 {
            let ext_start = exts_base.saturating_add(ext_rdr.pos);
            let ext_type = ext_rdr.read_u16()?;
            let ext_len = usize::from(ext_rdr.read_u16()?);
            let ext_data = ext_rdr.read_slice(ext_len)?;
            let ext_total_len = 4usize.saturating_add(ext_len);
            extension_ids.push(ext_type);

            match ext_type {
                0x0000 => {
                    has_sni_ext = true;
                    field_spans.sni_span = Some(ByteSpan::new(ext_start, ext_total_len));
                    if let Ok(parsed_sni) = parse_sni(ext_data) {
                        sni = parsed_sni;
                    }
                }
                0x000a => {
                    field_spans.groups_span = Some(ByteSpan::new(ext_start, ext_total_len));
                    supported_groups =
                        parse_u16_len_prefixed_list(ext_data, "TLS supported_groups")?;
                }
                0x000d => {
                    signature_algorithms =
                        parse_u16_len_prefixed_list(ext_data, "TLS signature_algorithms")?;
                }
                0x0010 => {
                    field_spans.alpn_span = Some(ByteSpan::new(ext_start, ext_total_len));
                    alpn_protocols = parse_alpn(ext_data)?;
                }
                0x002b => {
                    field_spans.supported_versions_span =
                        Some(ByteSpan::new(ext_start, ext_total_len));
                    supported_versions = parse_supported_versions_ch(ext_data)?;
                }
                0x0033 => {
                    field_spans.key_share_span = Some(ByteSpan::new(ext_start, ext_total_len));
                    key_share_groups = parse_key_share_ch(ext_data)?;
                }
                _ => {}
            }
        }
    }

    Ok(ClientHelloInfo {
        legacy_version,
        random,
        cipher_suites,
        extension_ids,
        sni,
        has_sni_ext,
        supported_groups,
        signature_algorithms,
        alpn_protocols,
        supported_versions,
        key_share_groups,
        field_spans,
    })
}

fn parse_server_hello(body: &[u8]) -> Result<ServerHelloInfo, DecodeError> {
    let mut rdr = CursorReader::new(body, "TLS ServerHello");
    let mut field_spans = TlsFieldSpans {
        version_span: Some(ByteSpan::new(0, 2)),
        ..TlsFieldSpans::default()
    };
    let legacy_version = rdr.read_u16()?;
    let random = rdr.read_array_32()?;
    let is_hello_retry_request = random == HELLO_RETRY_REQUEST_RANDOM;

    let session_id_len = usize::from(rdr.read_u8()?);
    rdr.skip(session_id_len)?;

    let cipher_pos = rdr.pos;
    let cipher_suite = rdr.read_u16()?;
    field_spans.cipher_span = Some(ByteSpan::new(cipher_pos, 2));
    let _compression_method = rdr.read_u8()?;

    let mut extension_ids = Vec::new();
    let mut selected_version = None;
    let mut key_share_group = None;

    if rdr.remaining() >= 2 {
        let exts_len = usize::from(rdr.read_u16()?);
        let exts_base = rdr.pos;
        let exts_slice = rdr.read_slice(exts_len)?;
        let mut ext_rdr = CursorReader::new(exts_slice, "TLS ServerHello Extensions");
        while ext_rdr.remaining() > 0 {
            let ext_start = exts_base.saturating_add(ext_rdr.pos);
            let ext_type = ext_rdr.read_u16()?;
            let ext_len = usize::from(ext_rdr.read_u16()?);
            let ext_data = ext_rdr.read_slice(ext_len)?;
            let ext_total_len = 4usize.saturating_add(ext_len);
            extension_ids.push(ext_type);

            match ext_type {
                0x002b => {
                    field_spans.supported_versions_span =
                        Some(ByteSpan::new(ext_start, ext_total_len));
                    let mut v_rdr =
                        CursorReader::new(ext_data, "TLS ServerHello supported_versions");
                    selected_version = Some(v_rdr.read_u16()?);
                }
                0x0033 => {
                    field_spans.key_share_span = Some(ByteSpan::new(ext_start, ext_total_len));
                    let mut ks_rdr = CursorReader::new(ext_data, "TLS ServerHello key_share");
                    let group = ks_rdr.read_u16()?;
                    if ks_rdr.remaining() >= 2 {
                        // Standard ServerHello KeyShareEntry: group (2B) + key_exchange_len (2B) + bytes
                        let key_len = usize::from(ks_rdr.read_u16()?);
                        ks_rdr.skip(key_len)?;
                    }
                    // Otherwise HRR SelectedGroup: 2B only
                    key_share_group = Some(group);
                }
                _ => {}
            }
        }
    }

    Ok(ServerHelloInfo {
        legacy_version,
        random,
        is_hello_retry_request,
        cipher_suite,
        selected_version,
        key_share_group,
        extension_ids,
        field_spans,
    })
}
