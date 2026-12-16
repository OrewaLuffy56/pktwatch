use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::attribution::{
    collect_concrete_bound_ips, is_verified_local_host_ip, lookup_socket_wildcard, L4Proto,
    ProcessAttributor, ProcessInfo,
};
use crate::incident::topology::{
    detect_live_local_ips, parse_proc_fib_trie_local_ips, parse_proc_if_inet6,
};

const DEFAULT_PROCFS_TTL: Duration = Duration::from_secs(2);
const MAX_CACHED_SOCKETS: usize = 100_000;
const MAX_CACHED_INODES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcSocketEntry {
    pub proto: L4Proto,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub uid: u32,
    pub inode: u64,
}

#[derive(Debug, Default)]
struct ProcfsCache {
    last_refresh: Option<Instant>,
    sockets: HashMap<(L4Proto, IpAddr, u16), ProcSocketEntry>,
    inodes: HashMap<u64, ProcessInfo>,
    bound_ips: HashSet<IpAddr>,
    iface_ips: HashSet<IpAddr>,
}

pub struct ProcfsAttributor {
    proc_root: PathBuf,
    ttl: Duration,
    cache: Mutex<ProcfsCache>,
}

impl Default for ProcfsAttributor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcfsAttributor {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn new() -> Self {
        Self::with_proc_root(PathBuf::from("/proc"), DEFAULT_PROCFS_TTL)
    }

    pub fn with_proc_root(proc_root: PathBuf, ttl: Duration) -> Self {
        Self {
            proc_root,
            ttl,
            cache: Mutex::new(ProcfsCache::default()),
        }
    }

    fn refresh_cache(&self, cache: &mut ProcfsCache) {
        let now = Instant::now();
        if let Some(last) = cache.last_refresh {
            if now.saturating_duration_since(last) < self.ttl {
                return;
            }
        }

        cache.sockets.clear();
        cache.inodes.clear();
        cache.bound_ips.clear();
        cache.iface_ips.clear();
        cache.last_refresh = Some(now);

        if let Ok(fib) = fs::read_to_string(self.proc_root.join("net/fib_trie")) {
            cache.iface_ips.extend(parse_proc_fib_trie_local_ips(&fib));
        }
        if let Ok(inet6) = fs::read_to_string(self.proc_root.join("net/if_inet6")) {
            cache.iface_ips.extend(parse_proc_if_inet6(&inet6));
        }
        if self.proc_root == Path::new("/proc") {
            cache.iface_ips.extend(detect_live_local_ips());
        }

        let tables = [
            ("net/tcp", L4Proto::Tcp, false),
            ("net/tcp6", L4Proto::Tcp, true),
            ("net/udp", L4Proto::Udp, false),
            ("net/udp6", L4Proto::Udp, true),
        ];

        let mut needed_inodes: HashSet<u64> = HashSet::new();
        for (rel_path, proto, is_v6) in tables {
            let full_path = self.proc_root.join(rel_path);
            let Ok(content) = fs::read_to_string(&full_path) else {
                continue;
            };
            for entry in parse_proc_net_table(&content, proto, is_v6) {
                if cache.sockets.len() >= MAX_CACHED_SOCKETS {
                    break;
                }
                if entry.inode != 0 {
                    needed_inodes.insert(entry.inode);
                }
                cache
                    .sockets
                    .insert((entry.proto, entry.local_ip, entry.local_port), entry);
            }
        }
        cache.bound_ips = collect_concrete_bound_ips(&cache.sockets);

        if needed_inodes.is_empty() {
            return;
        }

        let Ok(proc_entries) = fs::read_dir(&self.proc_root) else {
            return;
        };

        for entry_res in proc_entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };

            let pid_dir = entry.path();
            let fd_dir = pid_dir.join("fd");
            let Ok(fd_entries) = fs::read_dir(&fd_dir) else {
                continue; // Gracefully ignore EACCES / ENOENT
            };

            let mut matched_inodes: Vec<u64> = Vec::new();
            for fd_res in fd_entries {
                let Ok(fd_entry) = fd_res else {
                    continue;
                };
                let Ok(target) = fs::read_link(fd_entry.path()) else {
                    continue;
                };
                if let Some(inode) = parse_socket_inode_link(&target.to_string_lossy()) {
                    if needed_inodes.contains(&inode) {
                        matched_inodes.push(inode);
                    }
                }
            }

            if matched_inodes.is_empty() {
                continue;
            }

            let proc_info = read_process_info(&pid_dir, pid);
            for inode in matched_inodes {
                if cache.inodes.len() >= MAX_CACHED_INODES {
                    break;
                }
                cache.inodes.insert(inode, proc_info.clone());
            }
        }
    }

    fn lookup_socket(
        sockets: &HashMap<(L4Proto, IpAddr, u16), ProcSocketEntry>,
        proto: L4Proto,
        local_ip: IpAddr,
        local_port: u16,
        allow_wildcard: bool,
    ) -> Option<ProcSocketEntry> {
        lookup_socket_wildcard(sockets, proto, local_ip, local_port, allow_wildcard)
    }
}

impl ProcessAttributor for ProcfsAttributor {
    fn is_system_attributor(&self) -> bool {
        true
    }

    fn resolve(&self, proto: L4Proto, local_ip: IpAddr, local_port: u16) -> Option<ProcessInfo> {
        let mut cache = self.cache.lock().ok()?;
        self.refresh_cache(&mut cache);
        let allow_wildcard =
            is_verified_local_host_ip(local_ip, &cache.bound_ips, &cache.iface_ips);
        let sock =
            Self::lookup_socket(&cache.sockets, proto, local_ip, local_port, allow_wildcard)?;
        let mut info = cache.inodes.get(&sock.inode)?.clone();
        if info.uid == u32::MAX {
            info.uid = sock.uid;
        }
        Some(info)
    }
}

pub fn parse_proc_net_table(content: &str, proto: L4Proto, is_v6: bool) -> Vec<ProcSocketEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("sl") {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_addr_str) = cols.next() else {
            continue;
        };
        let Some(_rem_addr_str) = cols.next() else {
            continue;
        };
        let Some(_state_str) = cols.next() else {
            continue;
        };
        let Some(_queues) = cols.next() else {
            continue;
        };
        let Some(_tr_when) = cols.next() else {
            continue;
        };
        let Some(_retrnsmt) = cols.next() else {
            continue;
        };
        let Some(uid_str) = cols.next() else {
            continue;
        };
        let Some(_timeout) = cols.next() else {
            continue;
        };
        let Some(inode_str) = cols.next() else {
            continue;
        };

        let Some((local_ip, local_port)) = parse_hex_ip_port(local_addr_str, is_v6) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        let Ok(inode) = inode_str.parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }

        out.push(ProcSocketEntry {
            proto,
            local_ip,
            local_port,
            uid,
            inode,
        });
    }
    out
}

pub fn parse_hex_ip_port(addr: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if is_v6 {
        parse_proc_ipv6(ip_hex)?
    } else {
        parse_proc_ipv4(ip_hex)?
    };
    Some((ip, port))
}

fn parse_proc_ipv4(hex: &str) -> Option<IpAddr> {
    if hex.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    let octets = word.to_ne_bytes();
    Some(IpAddr::V4(Ipv4Addr::from(octets)))
}

fn parse_proc_ipv6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4usize {
        let start = i.saturating_mul(8);
        let end = start.saturating_add(8);
        let chunk = hex.get(start..end)?;
        let word = u32::from_str_radix(chunk, 16).ok()?;
        let word_bytes = word.to_ne_bytes();
        let dst_start = i.saturating_mul(4);
        let dst_end = dst_start.saturating_add(4);
        if let Some(dst) = octets.get_mut(dst_start..dst_end) {
            dst.copy_from_slice(&word_bytes);
        }
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

pub fn parse_socket_inode_link(target: &str) -> Option<u64> {
    let rest = target.strip_prefix("socket:[")?;
    let num_str = rest.strip_suffix(']')?;
    num_str.parse::<u64>().ok()
}

fn read_process_info(pid_dir: &Path, pid: u32) -> ProcessInfo {
    let comm = fs::read_to_string(pid_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pid-{pid}"));

    let exe_path = fs::read_link(pid_dir.join("exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let cmdline = fs::read(pid_dir.join("cmdline")).ok().and_then(|bytes| {
        let parts: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    });

    let uid = read_uid_from_status(&pid_dir.join("status")).unwrap_or(u32::MAX);

    ProcessInfo {
        pid,
        uid,
        comm,
        exe_path,
        cmdline,
    }
}

fn read_uid_from_status(status_path: &Path) -> Option<u32> {
    let content = fs::read_to_string(status_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let real_uid = rest.split_whitespace().next()?;
            return real_uid.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(unix)]
    use tempfile::TempDir;

    #[test]
    fn parses_proc_net_tcp_and_udp_ipv4_fixtures() {
        let tcp_fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C167 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2181412 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:A002 427100CB:01BB 01 00000000:00000000 00:00000000 00000000     0        0 998877 1 0000000000000000 20 4 30 10 -1
   2: 00000000:0050 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000
   3: MALFORMED_LINE
";
        let entries = parse_proc_net_table(tcp_fixture, L4Proto::Tcp, false);
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].proto, L4Proto::Tcp);
        assert_eq!(entries[0].local_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(entries[0].local_port, 49511);
        assert_eq!(entries[0].uid, 1000);
        assert_eq!(entries[0].inode, 2181412);

        assert_eq!(entries[1].local_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)));
        assert_eq!(entries[1].local_port, 40962);
        assert_eq!(entries[1].uid, 0);
        assert_eq!(entries[1].inode, 998877);

        let udp_fixture = "\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   14: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   102        0 445566 2 0000000000000000 0
";
        let udp_entries = parse_proc_net_table(udp_fixture, L4Proto::Udp, false);
        assert_eq!(udp_entries.len(), 1);
        assert_eq!(udp_entries[0].proto, L4Proto::Udp);
        assert_eq!(udp_entries[0].local_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(udp_entries[0].local_port, 5353);
        assert_eq!(udp_entries[0].inode, 445566);
    }

    #[test]
    fn parses_proc_net_tcp6_hex_ip_port_inode_fixtures() {
        let tcp6_fixture = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:9F87 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2181413 1 0000000000000000 100 0 0 10 0
   1: B80D0120000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 777111 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000F02000A:01BB 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000   500        0 888222 1 0000000000000000 100 0 0 10 0
";
        let entries = parse_proc_net_table(tcp6_fixture, L4Proto::Tcp, true);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].local_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(entries[0].local_port, 40839);
        assert_eq!(entries[0].inode, 2181413);

        assert_eq!(
            entries[1].local_ip,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(entries[1].local_port, 8080);
        assert_eq!(entries[1].uid, 1001);
        assert_eq!(entries[1].inode, 777111);

        assert_eq!(
            entries[2].local_ip,
            IpAddr::V6(Ipv4Addr::new(10, 0, 2, 15).to_ipv6_mapped())
        );
        assert_eq!(entries[2].local_port, 443);
        assert_eq!(entries[2].uid, 500);
        assert_eq!(entries[2].inode, 888222);
    }

    #[cfg(unix)]
    #[test]
    fn parses_socket_inode_links_and_end_to_end_procfs_cache() {
        assert_eq!(parse_socket_inode_link("socket:[2181412]"), Some(2181412));
        assert_eq!(parse_socket_inode_link("pipe:[123]"), None);

        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("net")).expect("net dir");
        fs::create_dir_all(root.join("4182/fd")).expect("pid fd dir");

        fs::write(
            root.join("net/tcp"),
            "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0F02000A:C738 427100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 555001 1 0000000000000000
",
        )
        .expect("write net/tcp");
        fs::write(
            root.join("net/tcp6"),
            "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555002 1 0000000000000000
",
        )
        .expect("write net/tcp6");

        fs::write(root.join("4182/comm"), "python3\n").expect("write comm");
        fs::write(root.join("4182/cmdline"), b"python3\0agent.py\0--beacon\0")
            .expect("write cmdline");
        fs::write(
            root.join("4182/status"),
            "Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("write status");
        symlink("/usr/bin/python3.12", root.join("4182/exe")).expect("symlink exe");
        symlink("socket:[555001]", root.join("4182/fd/3")).expect("symlink fd 3");
        symlink("socket:[555002]", root.join("4182/fd/4")).expect("symlink fd 4");

        let attr = ProcfsAttributor::with_proc_root(root.to_path_buf(), Duration::from_secs(2));
        let info = attr
            .resolve(L4Proto::Tcp, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 51000)
            .expect("resolve 10.0.2.15:51000");
        assert_eq!(info.pid, 4182);
        assert_eq!(info.uid, 1000);
        assert_eq!(info.comm, "python3");
        assert_eq!(info.exe_path.as_deref(), Some("/usr/bin/python3.12"));
        assert_eq!(info.cmdline.as_deref(), Some("python3 agent.py --beacon"));

        // Dual-stack IPv4 lookup matching ::ffff:127.0.0.1 in /proc/net/tcp6
        let dual_stack = attr
            .resolve(L4Proto::Tcp, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080)
            .expect("resolve dual-stack v4->v6");
        assert_eq!(dual_stack.pid, 4182);

        // Verify 2s TTL cache holds even if underlying file is removed within TTL
        fs::remove_file(root.join("net/tcp")).expect("remove net/tcp");
        assert!(attr
            .resolve(L4Proto::Tcp, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 51000)
            .is_some());

        // Unknown port gracefully returns None
        assert!(attr
            .resolve(L4Proto::Tcp, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 9999)
            .is_none());

        // NoopAttributor always returns None
        let noop = crate::attribution::NoopAttributor;
        assert!(noop
            .resolve(L4Proto::Tcp, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 51000)
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn wildcard_udp_never_attributes_remote_lan_or_multicast_peers() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join("net")).expect("net dir");
        fs::create_dir_all(root.join("9001/fd")).expect("pid fd dir");

        fs::write(
            root.join("net/udp"),
            "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   102        0 881001 2 0000000000000000 0
",
        )
        .expect("write net/udp");
        fs::write(
            root.join("net/fib_trie"),
            "\
Local:
  +-- 192.168.29.123/32
     |-- 192.168.29.123
        /32 host LOCAL
",
        )
        .expect("write net/fib_trie");
        fs::write(root.join("9001/comm"), "avahi-daemon\n").expect("write comm");
        fs::write(root.join("9001/cmdline"), b"avahi-daemon\0").expect("write cmdline");
        fs::write(
            root.join("9001/status"),
            "Name:\tavahi-daemon\nUid:\t102\t102\n",
        )
        .expect("write status");
        symlink("socket:[881001]", root.join("9001/fd/3")).expect("symlink fd 3");

        let attr = ProcfsAttributor::with_proc_root(root.to_path_buf(), Duration::from_secs(2));
        // Verified local interface IP resolves via 0.0.0.0:5353 wildcard socket
        let local_res = attr.resolve(
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123)),
            5353,
        );
        assert_eq!(local_res.as_ref().map(|p| p.pid), Some(9001));

        // Remote LAN peer (.86) and mDNS multicast MUST NOT inherit local avahi-daemon
        assert!(attr
            .resolve(
                L4Proto::Udp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 29, 86)),
                5353
            )
            .is_none());
        assert!(attr
            .resolve(
                L4Proto::Udp,
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                5353
            )
            .is_none());
    }
}
