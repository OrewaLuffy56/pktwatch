use std::collections::HashMap;
#[cfg(target_os = "windows")]
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "windows")]
use std::path::Path;
#[cfg(target_os = "windows")]
use std::sync::Mutex;
#[cfg(target_os = "windows")]
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use crate::attribution::{
    collect_concrete_bound_ips, is_verified_local_host_ip, ProcessAttributor,
};
use crate::attribution::{lookup_socket_wildcard, L4Proto, ProcessInfo};
#[cfg(target_os = "windows")]
use crate::incident::topology::detect_live_local_ips;

#[cfg(target_os = "windows")]
const DEFAULT_WINDOWS_TTL: Duration = Duration::from_secs(2);
const MAX_CACHED_SOCKETS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSocketEntry {
    pub proto: L4Proto,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub pid: u32,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_ipv4_ne(buf: &[u8], off: usize) -> Option<Ipv4Addr> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(Ipv4Addr::from(arr))
}

fn decode_mib_port(raw_dword: u32) -> u16 {
    u16::from_be((raw_dword & 0xFFFF) as u16)
}

/// Converts Win32 `u32`-aligned MIB table storage into exact byte slice up to `written_bytes`.
pub fn words_to_bounded_bytes(words: Vec<u32>, written_bytes: usize) -> Vec<u8> {
    let cap = words.len().saturating_mul(4);
    let take_len = written_bytes.min(cap);
    words
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .take(take_len)
        .collect()
}

/// Parses raw bytes returned by Windows `GetExtendedTcpTable(..., AF_INET, TCP_TABLE_OWNER_PID_ALL)`.
/// Row ABI layout (`MIB_TCPROW_OWNER_PID`, 24 bytes):
/// `dwState(4) | dwLocalAddr(4) | dwLocalPort(4) | dwRemoteAddr(4) | dwRemotePort(4) | dwOwningPid(4)`.
pub fn parse_mib_tcp4_bytes(buf: &[u8]) -> Vec<WindowsSocketEntry> {
    let Some(count) = read_u32_le(buf, 0) else {
        return Vec::new();
    };
    const ROW_SIZE: usize = 24;
    let mut out = Vec::new();
    let max_possible = buf.len().saturating_sub(4) / ROW_SIZE;
    let total = usize::try_from(count)
        .unwrap_or(max_possible)
        .min(max_possible)
        .min(MAX_CACHED_SOCKETS);

    for i in 0..total {
        let base = 4usize.saturating_add(i.saturating_mul(ROW_SIZE));
        let (Some(ip), Some(port_dw), Some(pid)) = (
            read_ipv4_ne(buf, base.saturating_add(4)),
            read_u32_le(buf, base.saturating_add(8)),
            read_u32_le(buf, base.saturating_add(20)),
        ) else {
            break;
        };
        if pid == 0 {
            continue;
        }
        out.push(WindowsSocketEntry {
            proto: L4Proto::Tcp,
            local_ip: IpAddr::V4(ip),
            local_port: decode_mib_port(port_dw),
            pid,
        });
    }
    out
}

/// Parses raw bytes returned by Windows `GetExtendedTcpTable(..., AF_INET6, TCP_TABLE_OWNER_PID_ALL)`.
/// Row ABI layout (`MIB_TCP6ROW_OWNER_PID`, 56 bytes):
/// `ucLocalAddr(16) | dwLocalScopeId(4) | dwLocalPort(4) | ucRemoteAddr(16) | dwRemoteScopeId(4) | dwRemotePort(4) | dwState(4) | dwOwningPid(4)`.
pub fn parse_mib_tcp6_bytes(buf: &[u8]) -> Vec<WindowsSocketEntry> {
    let Some(count) = read_u32_le(buf, 0) else {
        return Vec::new();
    };
    const ROW_SIZE: usize = 56;
    let mut out = Vec::new();
    let max_possible = buf.len().saturating_sub(4) / ROW_SIZE;
    let total = usize::try_from(count)
        .unwrap_or(max_possible)
        .min(max_possible)
        .min(MAX_CACHED_SOCKETS);

    for i in 0..total {
        let base = 4usize.saturating_add(i.saturating_mul(ROW_SIZE));
        let Some(addr_slice) = buf.get(base..base.saturating_add(16)) else {
            break;
        };
        let Ok(addr_arr) = <[u8; 16]>::try_from(addr_slice) else {
            break;
        };
        let (Some(port_dw), Some(pid)) = (
            read_u32_le(buf, base.saturating_add(20)),
            read_u32_le(buf, base.saturating_add(52)),
        ) else {
            break;
        };
        if pid == 0 {
            continue;
        }
        out.push(WindowsSocketEntry {
            proto: L4Proto::Tcp,
            local_ip: IpAddr::V6(Ipv6Addr::from(addr_arr)),
            local_port: decode_mib_port(port_dw),
            pid,
        });
    }
    out
}

/// Parses raw bytes returned by Windows `GetExtendedUdpTable(..., AF_INET, UDP_TABLE_OWNER_PID)`.
/// Row ABI layout (`MIB_UDPROW_OWNER_PID`, 12 bytes):
/// `dwLocalAddr(4) | dwLocalPort(4) | dwOwningPid(4)`.
pub fn parse_mib_udp4_bytes(buf: &[u8]) -> Vec<WindowsSocketEntry> {
    let Some(count) = read_u32_le(buf, 0) else {
        return Vec::new();
    };
    const ROW_SIZE: usize = 12;
    let mut out = Vec::new();
    let max_possible = buf.len().saturating_sub(4) / ROW_SIZE;
    let total = usize::try_from(count)
        .unwrap_or(max_possible)
        .min(max_possible)
        .min(MAX_CACHED_SOCKETS);

    for i in 0..total {
        let base = 4usize.saturating_add(i.saturating_mul(ROW_SIZE));
        let (Some(ip), Some(port_dw), Some(pid)) = (
            read_ipv4_ne(buf, base),
            read_u32_le(buf, base.saturating_add(4)),
            read_u32_le(buf, base.saturating_add(8)),
        ) else {
            break;
        };
        if pid == 0 {
            continue;
        }
        out.push(WindowsSocketEntry {
            proto: L4Proto::Udp,
            local_ip: IpAddr::V4(ip),
            local_port: decode_mib_port(port_dw),
            pid,
        });
    }
    out
}

/// Parses raw bytes returned by Windows `GetExtendedUdpTable(..., AF_INET6, UDP_TABLE_OWNER_PID)`.
/// Row ABI layout (`MIB_UDP6ROW_OWNER_PID`, 28 bytes):
/// `ucLocalAddr(16) | dwLocalScopeId(4) | dwLocalPort(4) | dwOwningPid(4)`.
pub fn parse_mib_udp6_bytes(buf: &[u8]) -> Vec<WindowsSocketEntry> {
    let Some(count) = read_u32_le(buf, 0) else {
        return Vec::new();
    };
    const ROW_SIZE: usize = 28;
    let mut out = Vec::new();
    let max_possible = buf.len().saturating_sub(4) / ROW_SIZE;
    let total = usize::try_from(count)
        .unwrap_or(max_possible)
        .min(max_possible)
        .min(MAX_CACHED_SOCKETS);

    for i in 0..total {
        let base = 4usize.saturating_add(i.saturating_mul(ROW_SIZE));
        let Some(addr_slice) = buf.get(base..base.saturating_add(16)) else {
            break;
        };
        let Ok(addr_arr) = <[u8; 16]>::try_from(addr_slice) else {
            break;
        };
        let (Some(port_dw), Some(pid)) = (
            read_u32_le(buf, base.saturating_add(20)),
            read_u32_le(buf, base.saturating_add(24)),
        ) else {
            break;
        };
        if pid == 0 {
            continue;
        }
        out.push(WindowsSocketEntry {
            proto: L4Proto::Udp,
            local_ip: IpAddr::V6(Ipv6Addr::from(addr_arr)),
            local_port: decode_mib_port(port_dw),
            pid,
        });
    }
    out
}

pub fn index_windows_entries(
    entries: Vec<WindowsSocketEntry>,
) -> HashMap<(L4Proto, IpAddr, u16), u32> {
    let mut map = HashMap::new();
    for entry in entries {
        if map.len() >= MAX_CACHED_SOCKETS {
            break;
        }
        map.insert((entry.proto, entry.local_ip, entry.local_port), entry.pid);
    }
    map
}

pub fn resolve_windows_socket_with_wildcard(
    sockets: &HashMap<(L4Proto, IpAddr, u16), u32>,
    procs: &HashMap<u32, ProcessInfo>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
    allow_wildcard: bool,
) -> Option<ProcessInfo> {
    let pid = lookup_socket_wildcard(sockets, proto, local_ip, local_port, allow_wildcard)?;
    Some(procs.get(&pid).cloned().unwrap_or_else(|| ProcessInfo {
        pid,
        uid: 0,
        comm: format!("pid_{pid}"),
        exe_path: None,
        cmdline: None,
    }))
}

pub fn resolve_windows_socket(
    sockets: &HashMap<(L4Proto, IpAddr, u16), u32>,
    procs: &HashMap<u32, ProcessInfo>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
) -> Option<ProcessInfo> {
    resolve_windows_socket_with_wildcard(sockets, procs, proto, local_ip, local_port, true)
}

#[cfg(target_os = "windows")]
#[derive(Debug, Default)]
struct WindowsCache {
    last_refresh: Option<Instant>,
    sockets: HashMap<(L4Proto, IpAddr, u16), u32>,
    procs: HashMap<u32, ProcessInfo>,
    bound_ips: HashSet<IpAddr>,
    iface_ips: HashSet<IpAddr>,
}

#[cfg(target_os = "windows")]
pub struct WindowsAttributor {
    ttl: Duration,
    cache: Mutex<WindowsCache>,
}

#[cfg(target_os = "windows")]
impl Default for WindowsAttributor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "windows")]
impl WindowsAttributor {
    pub fn new() -> Self {
        Self {
            ttl: DEFAULT_WINDOWS_TTL,
            cache: Mutex::new(WindowsCache::default()),
        }
    }

    fn query_mib_table_bytes<F>(mut query_fn: F) -> Vec<u8>
    where
        F: FnMut(*mut core::ffi::c_void, &mut u32) -> u32,
    {
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        const MAX_MIB_TABLE_BYTES: usize = 16 * 1024 * 1024;
        const MAX_ATTEMPTS: usize = 4;

        let mut size: u32 = 0;
        let res = query_fn(core::ptr::null_mut(), &mut size);
        if res != ERROR_INSUFFICIENT_BUFFER && res != 0 {
            return Vec::new();
        }
        let mut alloc_bytes = usize::try_from(size.max(4096))
            .unwrap_or(65536)
            .min(MAX_MIB_TABLE_BYTES);

        for _ in 0..MAX_ATTEMPTS {
            let word_len = alloc_bytes.div_ceil(4).max(1);
            let buf_bytes = word_len.saturating_mul(4);
            let mut words = vec![0u32; word_len];
            let mut out_size = u32::try_from(buf_bytes).unwrap_or(u32::MAX);
            let res2 = query_fn(
                words.as_mut_ptr().cast::<core::ffi::c_void>(),
                &mut out_size,
            );
            if res2 == 0 {
                let written = usize::try_from(out_size).unwrap_or(buf_bytes);
                return words_to_bounded_bytes(words, written);
            }
            if res2 == ERROR_INSUFFICIENT_BUFFER {
                let requested = usize::try_from(out_size).unwrap_or(0);
                let next = requested
                    .max(alloc_bytes.saturating_mul(2))
                    .min(MAX_MIB_TABLE_BYTES);
                if next <= alloc_bytes {
                    break;
                }
                alloc_bytes = next;
            } else {
                return Vec::new();
            }
        }
        Vec::new()
    }

    fn query_tcp_bytes(af: u32) -> Vec<u8> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
            TCP_TABLE_OWNER_PID_ALL,
        };
        const _: () = assert!(core::mem::size_of::<MIB_TCPROW_OWNER_PID>() == 24);
        const _: () = assert!(core::mem::size_of::<MIB_TCP6ROW_OWNER_PID>() == 56);

        Self::query_mib_table_bytes(|ptr, sz| {
            // SAFETY: `ptr` is either null (with `*sz == 0` size probe) or points to a DWORD-aligned buffer of `*sz` bytes.
            unsafe { GetExtendedTcpTable(ptr, sz, 0, af, TCP_TABLE_OWNER_PID_ALL, 0) }
        })
    }

    fn query_udp_bytes(af: u32) -> Vec<u8> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
        };
        const _: () = assert!(core::mem::size_of::<MIB_UDPROW_OWNER_PID>() == 12);
        const _: () = assert!(core::mem::size_of::<MIB_UDP6ROW_OWNER_PID>() == 28);

        Self::query_mib_table_bytes(|ptr, sz| {
            // SAFETY: `ptr` is either null (with `*sz == 0` size probe) or points to a DWORD-aligned buffer of `*sz` bytes.
            unsafe { GetExtendedUdpTable(ptr, sz, 0, af, UDP_TABLE_OWNER_PID, 0) }
        })
    }

    fn resolve_pid_info(pid: u32) -> ProcessInfo {
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const MAX_WIN_PATH_UTF16: usize = 32_768;

        let mut exe_path: Option<String> = None;
        let mut comm = format!("pid_{pid}");

        // SAFETY: OpenProcess returns null or INVALID_HANDLE_VALUE on denial/exit; both are checked before use.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            let mut cap = 1024usize;
            let mut resolved_path: Option<String> = None;
            loop {
                let mut wbuf = vec![0u16; cap];
                let mut wlen = u32::try_from(wbuf.len()).unwrap_or(u32::MAX);
                // SAFETY: `handle` is valid and `wbuf` has initialized `wlen` UTF-16 code units.
                let ok =
                    unsafe { QueryFullProcessImageNameW(handle, 0, wbuf.as_mut_ptr(), &mut wlen) };
                if ok != 0 && wlen > 0 {
                    let used = usize::try_from(wlen).unwrap_or(0).min(wbuf.len());
                    if let Some(slice) = wbuf.get(..used) {
                        let s = String::from_utf16_lossy(slice);
                        if !s.is_empty() {
                            resolved_path = Some(s);
                        }
                    }
                    break;
                }
                // SAFETY: querying thread-local Win32 error code immediately after failed call.
                let err = unsafe { GetLastError() };
                if err != ERROR_INSUFFICIENT_BUFFER || cap >= MAX_WIN_PATH_UTF16 {
                    break;
                }
                cap = cap.saturating_mul(2).min(MAX_WIN_PATH_UTF16);
            }
            // SAFETY: closing valid process handle obtained from OpenProcess above.
            unsafe {
                CloseHandle(handle);
            }
            if let Some(path_str) = resolved_path {
                if let Some(name) = Path::new(&path_str).file_name().and_then(|n| n.to_str()) {
                    comm = name.to_string();
                }
                exe_path = Some(path_str);
            }
        }

        ProcessInfo {
            pid,
            uid: 0,
            comm,
            exe_path,
            cmdline: None,
        }
    }

    fn refresh_cache(&self, cache: &mut WindowsCache) {
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

        let now = Instant::now();
        if let Some(last) = cache.last_refresh {
            if now.saturating_duration_since(last) < self.ttl {
                return;
            }
        }
        cache.last_refresh = Some(now);
        cache.sockets.clear();
        cache.procs.clear();
        cache.bound_ips.clear();
        cache.iface_ips = detect_live_local_ips();

        let mut all_entries = Vec::new();
        all_entries.extend(parse_mib_tcp4_bytes(&Self::query_tcp_bytes(u32::from(
            AF_INET,
        ))));
        all_entries.extend(parse_mib_tcp6_bytes(&Self::query_tcp_bytes(u32::from(
            AF_INET6,
        ))));
        all_entries.extend(parse_mib_udp4_bytes(&Self::query_udp_bytes(u32::from(
            AF_INET,
        ))));
        all_entries.extend(parse_mib_udp6_bytes(&Self::query_udp_bytes(u32::from(
            AF_INET6,
        ))));

        cache.sockets = index_windows_entries(all_entries);
        cache.bound_ips = collect_concrete_bound_ips(&cache.sockets);
        for &pid in cache.sockets.values() {
            if let std::collections::hash_map::Entry::Vacant(e) = cache.procs.entry(pid) {
                e.insert(Self::resolve_pid_info(pid));
            }
        }
    }
}

#[cfg(target_os = "windows")]
impl ProcessAttributor for WindowsAttributor {
    fn is_system_attributor(&self) -> bool {
        true
    }

    fn resolve(&self, proto: L4Proto, local_ip: IpAddr, local_port: u16) -> Option<ProcessInfo> {
        let mut cache = self.cache.lock().ok()?;
        self.refresh_cache(&mut cache);
        let allow_wildcard =
            is_verified_local_host_ip(local_ip, &cache.bound_ips, &cache.iface_ips);
        resolve_windows_socket_with_wildcard(
            &cache.sockets,
            &cache.procs,
            proto,
            local_ip,
            local_port,
            allow_wildcard,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_port_be_as_le_dword(out: &mut Vec<u8>, port: u16) {
        let be = port.to_be_bytes();
        let dword = u32::from_le_bytes([be[0], be[1], 0, 0]);
        out.extend_from_slice(&dword.to_le_bytes());
    }

    #[test]
    fn parses_windows_mib_tcp_and_udp_v4_v6_binary_tables() {
        // TCP v4 table (1 entry)
        let mut tcp4 = Vec::new();
        tcp4.extend_from_slice(&1u32.to_le_bytes());
        tcp4.extend_from_slice(&5u32.to_le_bytes()); // ESTAB
        tcp4.extend_from_slice(&[10, 0, 2, 15]); // dwLocalAddr
        push_port_be_as_le_dword(&mut tcp4, 51001);
        tcp4.extend_from_slice(&[93, 184, 216, 34]); // dwRemoteAddr
        push_port_be_as_le_dword(&mut tcp4, 443);
        tcp4.extend_from_slice(&4412u32.to_le_bytes()); // dwOwningPid

        // UDP v6 table (1 entry on :: port 5353)
        let mut udp6 = Vec::new();
        udp6.extend_from_slice(&1u32.to_le_bytes());
        udp6.extend_from_slice(&[0u8; 16]); // ::
        udp6.extend_from_slice(&0u32.to_le_bytes());
        push_port_be_as_le_dword(&mut udp6, 5353);
        udp6.extend_from_slice(&880u32.to_le_bytes());

        // TCP v6 table (1 entry)
        let v6_ip: Ipv6Addr = "2001:db8::10".parse().expect("v6");
        let mut tcp6 = Vec::new();
        tcp6.extend_from_slice(&1u32.to_le_bytes());
        tcp6.extend_from_slice(&v6_ip.octets());
        tcp6.extend_from_slice(&0u32.to_le_bytes());
        push_port_be_as_le_dword(&mut tcp6, 61000);
        tcp6.extend_from_slice(&[0u8; 16]);
        tcp6.extend_from_slice(&0u32.to_le_bytes());
        push_port_be_as_le_dword(&mut tcp6, 443);
        tcp6.extend_from_slice(&5u32.to_le_bytes());
        tcp6.extend_from_slice(&991u32.to_le_bytes());

        // UDP v4 table (1 entry)
        let mut udp4 = Vec::new();
        udp4.extend_from_slice(&1u32.to_le_bytes());
        udp4.extend_from_slice(&[0, 0, 0, 0]);
        push_port_be_as_le_dword(&mut udp4, 51820);
        udp4.extend_from_slice(&333u32.to_le_bytes());

        let mut entries = parse_mib_tcp4_bytes(&tcp4);
        entries.extend(parse_mib_tcp6_bytes(&tcp6));
        entries.extend(parse_mib_udp4_bytes(&udp4));
        entries.extend(parse_mib_udp6_bytes(&udp6));

        let sockets = index_windows_entries(entries);
        let mut procs = HashMap::new();
        procs.insert(
            4412,
            ProcessInfo {
                pid: 4412,
                uid: 0,
                comm: "curl.exe".to_string(),
                exe_path: Some("C:\\Windows\\System32\\curl.exe".to_string()),
                cmdline: None,
            },
        );

        let p1 = resolve_windows_socket(
            &sockets,
            &procs,
            L4Proto::Tcp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
            51001,
        )
        .expect("resolved Windows TCP v4");
        assert_eq!(p1.pid, 4412);
        assert_eq!(p1.comm, "curl.exe");

        let p2 = resolve_windows_socket(
            &sockets,
            &procs,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
            5353,
        )
        .expect("resolved Windows UDP :: wildcard");
        assert_eq!(p2.pid, 880);
        assert_eq!(p2.comm, "pid_880");
    }

    #[test]
    fn non_wildcard_windows_resolver_blocks_remote_and_multicast_peers() {
        let mut udp4 = Vec::new();
        udp4.extend_from_slice(&1u32.to_le_bytes());
        udp4.extend_from_slice(&[0, 0, 0, 0]);
        push_port_be_as_le_dword(&mut udp4, 5353);
        udp4.extend_from_slice(&777u32.to_le_bytes());

        let sockets = index_windows_entries(parse_mib_udp4_bytes(&udp4));
        let mut procs = HashMap::new();
        procs.insert(
            777,
            ProcessInfo {
                pid: 777,
                uid: 0,
                comm: "svchost.exe".to_string(),
                exe_path: None,
                cmdline: None,
            },
        );
        // Remote LAN peer with allow_wildcard=false MUST return None
        assert!(resolve_windows_socket_with_wildcard(
            &sockets,
            &procs,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 29, 86)),
            5353,
            false,
        )
        .is_none());
        // Multicast target never matches
        assert!(resolve_windows_socket_with_wildcard(
            &sockets,
            &procs,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            5353,
            true,
        )
        .is_none());
    }

    #[test]
    fn windows_table_parsers_never_panic_on_truncated_or_inflated_counts() {
        // Claims 0xFFFF_FFFF entries in a 10-byte slice
        let evil = [0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4, 5, 6];
        assert!(parse_mib_tcp4_bytes(&evil).is_empty());
        assert!(parse_mib_tcp6_bytes(&evil).is_empty());
        assert!(parse_mib_udp4_bytes(&evil).is_empty());
        assert!(parse_mib_udp6_bytes(&evil).is_empty());
        assert!(parse_mib_tcp4_bytes(&[]).is_empty());
        assert!(parse_mib_udp4_bytes(&[1, 0, 0]).is_empty());
    }

    #[test]
    fn words_to_bounded_bytes_handles_exact_odd_clamped_and_aligned_mib_rows() {
        // Exact, odd-byte length, and out_size > capacity clamping
        assert_eq!(words_to_bounded_bytes(vec![0x0403_0201], 4).len(), 4);
        assert_eq!(
            words_to_bounded_bytes(vec![0x0403_0201, 0x0807_0605], 5),
            [
                0x0403_0201u32.to_ne_bytes()[0],
                0x0403_0201u32.to_ne_bytes()[1],
                0x0403_0201u32.to_ne_bytes()[2],
                0x0403_0201u32.to_ne_bytes()[3],
                0x0807_0605u32.to_ne_bytes()[0],
            ]
        );
        assert_eq!(words_to_bounded_bytes(vec![1, 2], 999).len(), 8);
        assert!(words_to_bounded_bytes(vec![], 16).is_empty());

        // Round-trip DWORD-aligned MIB_TCPROW_OWNER_PID (count + 24-byte row = 7 u32s)
        let mut raw_le = Vec::new();
        raw_le.extend_from_slice(&1u32.to_le_bytes()); // dwNumEntries
        raw_le.extend_from_slice(&5u32.to_le_bytes()); // dwState
        raw_le.extend_from_slice(&[192, 168, 29, 123]); // dwLocalAddr
        push_port_be_as_le_dword(&mut raw_le, 51001);
        raw_le.extend_from_slice(&[140, 82, 114, 25]); // dwRemoteAddr
        push_port_be_as_le_dword(&mut raw_le, 443);
        raw_le.extend_from_slice(&4412u32.to_le_bytes()); // dwOwningPid

        let words: Vec<u32> = raw_le
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_ne_bytes)
            .collect();
        let bytes = words_to_bounded_bytes(words, 28);
        let parsed = parse_mib_tcp4_bytes(&bytes);
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].local_ip,
            IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123))
        );
        assert_eq!(parsed[0].local_port, 51001);
        assert_eq!(parsed[0].pid, 4412);
    }
}
