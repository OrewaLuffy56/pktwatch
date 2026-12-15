const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthScheme {
    Basic,
    Bearer,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCredential {
    pub scheme: AuthScheme,
    pub preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpKind {
    Request {
        method: String,
        path: String,
        version: String,
    },
    Response {
        version: String,
        status_code: u16,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessage {
    pub kind: HttpKind,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub headers: Vec<(String, String)>,
    pub auth_credential: Option<AuthCredential>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParseResult {
    Complete {
        message: HttpMessage,
        consumed_bytes: usize,
    },
    NeedMoreData,
    NotHttp,
}

pub fn looks_like_http_prefix(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
        b"HTTP/1.",
    ];
    for p in PREFIXES {
        if buf.len() >= p.len() {
            if buf.starts_with(p) {
                return true;
            }
        } else if p.starts_with(buf) {
            return true;
        }
    }
    false
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    let limit = buf.len().min(MAX_HTTP_HEADER_BYTES);
    let window = buf.get(..limit)?;
    window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

fn parse_auth_header(val: &str) -> Option<AuthCredential> {
    let trimmed = val.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let scheme_str = parts.next()?.trim();
    let token = parts.next().unwrap_or("").trim();

    let scheme = if scheme_str.eq_ignore_ascii_case("basic") {
        AuthScheme::Basic
    } else if scheme_str.eq_ignore_ascii_case("bearer") {
        AuthScheme::Bearer
    } else {
        AuthScheme::Other(scheme_str.to_string())
    };

    // Mask actual credential material while preserving scheme + length for audit evidence
    let preview = format!("{scheme_str} [redacted len={}]", token.len());
    Some(AuthCredential { scheme, preview })
}

pub fn parse_http_stream(buf: &[u8]) -> HttpParseResult {
    if buf.is_empty() || !looks_like_http_prefix(buf) {
        return HttpParseResult::NotHttp;
    }

    let Some(header_end) = find_header_end(buf) else {
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return HttpParseResult::NotHttp;
        }
        return HttpParseResult::NeedMoreData;
    };

    let Some(header_bytes) = buf.get(..header_end) else {
        return HttpParseResult::NotHttp;
    };
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.split("\r\n");

    let Some(first_line) = lines.next() else {
        return HttpParseResult::NotHttp;
    };

    let kind = if first_line.starts_with("HTTP/1.") {
        let mut parts = first_line.splitn(3, ' ');
        let Some(version) = parts.next() else {
            return HttpParseResult::NotHttp;
        };
        let Some(code_str) = parts.next() else {
            return HttpParseResult::NotHttp;
        };
        let Ok(status_code) = code_str.parse::<u16>() else {
            return HttpParseResult::NotHttp;
        };
        let reason = parts.next().unwrap_or("").to_string();
        HttpKind::Response {
            version: version.to_string(),
            status_code,
            reason,
        }
    } else {
        let mut parts = first_line.split_whitespace();
        let Some(method) = parts.next() else {
            return HttpParseResult::NotHttp;
        };
        let Some(path) = parts.next() else {
            return HttpParseResult::NotHttp;
        };
        let version = parts.next().unwrap_or("HTTP/1.1");
        if !version.starts_with("HTTP/") {
            return HttpParseResult::NotHttp;
        }
        HttpKind::Request {
            method: method.to_string(),
            path: path.to_string(),
            version: version.to_string(),
        }
    };

    let mut headers = Vec::new();
    let mut host = None;
    let mut user_agent = None;
    let mut auth_credential = None;
    let mut content_length: usize = 0;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("host") {
                host = Some(val.clone());
            } else if key.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(val.clone());
            } else if key.eq_ignore_ascii_case("authorization") {
                auth_credential = parse_auth_header(&val);
            } else if key.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = len;
                }
            }
            headers.push((key, val));
        }
    }

    let consumed_bytes = header_end
        .saturating_add(content_length)
        .min(buf.len());

    HttpParseResult::Complete {
        message: HttpMessage {
            kind,
            host,
            user_agent,
            headers,
            auth_credential,
        },
        consumed_bytes,
    }
}

pub fn detect_ftp_cleartext_command(payload: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.len() >= 5 && trimmed.get(..5)?.eq_ignore_ascii_case("USER ") {
            return Some("FTP USER");
        }
        if trimmed.len() >= 5 && trimmed.get(..5)?.eq_ignore_ascii_case("PASS ") {
            return Some("FTP PASS");
        }
    }
    None
}
