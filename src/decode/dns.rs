use std::net::{Ipv4Addr, Ipv6Addr};

use crate::decode::{ByteSpan, DecodeError};

const MAX_DNS_POINTER_JUMPS: usize = 16;
const MAX_DNS_NAME_LEN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRecordType {
    A,
    Ns,
    Cname,
    Ptr,
    Txt,
    Aaaa,
    Other(u16),
}

impl DnsRecordType {
    pub fn from_u16(val: u16) -> Self {
        match val {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            12 => Self::Ptr,
            16 => Self::Txt,
            28 => Self::Aaaa,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: DnsRecordType,
    pub qclass: u16,
    pub span: Option<ByteSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Txt(Vec<String>),
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: DnsRecordType,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
    pub span: Option<ByteSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

fn read_u16(buf: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let end = offset.checked_add(2).ok_or(DecodeError::Truncated {
        layer: "DNS",
        needed: usize::MAX,
        actual: buf.len(),
    })?;
    let bytes = buf.get(offset..end).ok_or(DecodeError::Truncated {
        layer: "DNS",
        needed: end,
        actual: buf.len(),
    })?;
    let arr: [u8; 2] = bytes.try_into().map_err(|_| DecodeError::Truncated {
        layer: "DNS",
        needed: end,
        actual: buf.len(),
    })?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32(buf: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let end = offset.checked_add(4).ok_or(DecodeError::Truncated {
        layer: "DNS",
        needed: usize::MAX,
        actual: buf.len(),
    })?;
    let bytes = buf.get(offset..end).ok_or(DecodeError::Truncated {
        layer: "DNS",
        needed: end,
        actual: buf.len(),
    })?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| DecodeError::Truncated {
        layer: "DNS",
        needed: end,
        actual: buf.len(),
    })?;
    Ok(u32::from_be_bytes(arr))
}

fn parse_dns_name(msg: &[u8], start_offset: usize) -> Result<(String, usize), DecodeError> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = start_offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut total_len: usize = 0;

    loop {
        let len_byte = *msg.get(cursor).ok_or(DecodeError::Truncated {
            layer: "DNS name",
            needed: cursor.saturating_add(1),
            actual: msg.len(),
        })?;

        if len_byte == 0 {
            if end_offset.is_none() {
                end_offset = Some(cursor.saturating_add(1));
            }
            break;
        }

        let tag = len_byte & 0xC0;
        if tag == 0xC0 {
            let b2 = *msg
                .get(cursor.saturating_add(1))
                .ok_or(DecodeError::Truncated {
                    layer: "DNS pointer",
                    needed: cursor.saturating_add(2),
                    actual: msg.len(),
                })?;
            if end_offset.is_none() {
                end_offset = Some(cursor.saturating_add(2));
            }
            let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(b2);
            if ptr >= msg.len() {
                return Err(DecodeError::MalformedHeader(
                    "DNS compression pointer out of bounds".to_string(),
                ));
            }
            jumps = jumps.saturating_add(1);
            if jumps > MAX_DNS_POINTER_JUMPS {
                return Err(DecodeError::MalformedHeader(
                    "DNS compression pointer loop detected".to_string(),
                ));
            }
            cursor = ptr;
        } else if tag == 0x00 {
            let label_len = usize::from(len_byte);
            let label_start = cursor.checked_add(1).ok_or(DecodeError::MalformedHeader(
                "DNS label offset overflow".to_string(),
            ))?;
            let label_end =
                label_start
                    .checked_add(label_len)
                    .ok_or(DecodeError::MalformedHeader(
                        "DNS label length overflow".to_string(),
                    ))?;
            let label_bytes = msg
                .get(label_start..label_end)
                .ok_or(DecodeError::Truncated {
                    layer: "DNS label",
                    needed: label_end,
                    actual: msg.len(),
                })?;
            total_len = total_len.saturating_add(label_len).saturating_add(1);
            if total_len > MAX_DNS_NAME_LEN {
                return Err(DecodeError::MalformedHeader(
                    "DNS domain name exceeds 255 bytes".to_string(),
                ));
            }
            labels.push(String::from_utf8_lossy(label_bytes).into_owned());
            cursor = label_end;
        } else {
            return Err(DecodeError::MalformedHeader(format!(
                "invalid DNS label type byte {len_byte:#04x}"
            )));
        }
    }

    let next = end_offset.unwrap_or(cursor.saturating_add(1));
    Ok((labels.join("."), next))
}

pub fn parse_dns_message(data: &[u8]) -> Result<DnsMessage, DecodeError> {
    if data.len() < 12 {
        return Err(DecodeError::Truncated {
            layer: "DNS header",
            needed: 12,
            actual: data.len(),
        });
    }

    let id = read_u16(data, 0)?;
    let flags = read_u16(data, 2)?;
    let qdcount = usize::from(read_u16(data, 4)?);
    let ancount = usize::from(read_u16(data, 6)?);

    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rcode = (flags & 0x0F) as u8;

    let mut offset = 12usize;
    // Cap preallocation / iteration to remaining packet bytes
    let max_questions = qdcount.min(data.len() / 5);
    let mut questions = Vec::with_capacity(max_questions);

    for _ in 0..qdcount {
        let q_start = offset;
        let (name, next_off) = parse_dns_name(data, offset)?;
        let qtype_raw = read_u16(data, next_off)?;
        let qclass = read_u16(data, next_off.saturating_add(2))?;
        offset = next_off.saturating_add(4);
        questions.push(DnsQuestion {
            name,
            qtype: DnsRecordType::from_u16(qtype_raw),
            qclass,
            span: Some(ByteSpan::new(q_start, offset.saturating_sub(q_start))),
        });
    }

    let max_answers = ancount.min(data.len() / 12);
    let mut answers = Vec::with_capacity(max_answers);

    for _ in 0..ancount {
        if offset >= data.len() {
            break;
        }
        let a_start = offset;
        let (name, next_off) = parse_dns_name(data, offset)?;
        let rtype_raw = read_u16(data, next_off)?;
        let rclass = read_u16(data, next_off.saturating_add(2))?;
        let ttl = read_u32(data, next_off.saturating_add(4))?;
        let rdlength = usize::from(read_u16(data, next_off.saturating_add(8))?);
        let rdata_start = next_off.saturating_add(10);
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(DecodeError::MalformedHeader(
                "DNS rdlength overflow".to_string(),
            ))?;
        let rdata_slice = data
            .get(rdata_start..rdata_end)
            .ok_or(DecodeError::Truncated {
                layer: "DNS rdata",
                needed: rdata_end,
                actual: data.len(),
            })?;

        let rtype = DnsRecordType::from_u16(rtype_raw);
        let rdata = match rtype {
            DnsRecordType::A => {
                if let Ok(octets) = <[u8; 4]>::try_from(rdata_slice) {
                    DnsRdata::A(Ipv4Addr::from(octets))
                } else {
                    DnsRdata::Other(rdata_slice.to_vec())
                }
            }
            DnsRecordType::Aaaa => {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata_slice) {
                    DnsRdata::Aaaa(Ipv6Addr::from(octets))
                } else {
                    DnsRdata::Other(rdata_slice.to_vec())
                }
            }
            DnsRecordType::Cname | DnsRecordType::Ptr | DnsRecordType::Ns => {
                let (cname, _) = parse_dns_name(data, rdata_start)?;
                DnsRdata::Cname(cname)
            }
            DnsRecordType::Txt => {
                let mut strings = Vec::new();
                let mut pos = 0usize;
                while pos < rdata_slice.len() {
                    let slen =
                        usize::from(*rdata_slice.get(pos).ok_or(DecodeError::Truncated {
                            layer: "DNS TXT",
                            needed: pos.saturating_add(1),
                            actual: rdata_slice.len(),
                        })?);
                    let s_start = pos.saturating_add(1);
                    let s_end = s_start.saturating_add(slen);
                    let txt_bytes =
                        rdata_slice
                            .get(s_start..s_end)
                            .ok_or(DecodeError::Truncated {
                                layer: "DNS TXT text",
                                needed: s_end,
                                actual: rdata_slice.len(),
                            })?;
                    strings.push(String::from_utf8_lossy(txt_bytes).into_owned());
                    pos = s_end;
                }
                DnsRdata::Txt(strings)
            }
            DnsRecordType::Other(_) => DnsRdata::Other(rdata_slice.to_vec()),
        };

        offset = rdata_end;
        answers.push(DnsAnswer {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
            span: Some(ByteSpan::new(a_start, rdata_end.saturating_sub(a_start))),
        });
    }

    Ok(DnsMessage {
        id,
        is_response,
        opcode,
        rcode,
        questions,
        answers,
    })
}

pub fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
