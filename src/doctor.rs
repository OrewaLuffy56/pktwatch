use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Info,
    Fail,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Fail => "FAIL",
        };
        write!(f, "{tag}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub category: String,
    pub status: CheckStatus,
    pub detail: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn format_text(&self) -> String {
        let mut lines = Vec::with_capacity(self.checks.len() * 2 + 2);
        lines.push(format!(
            "=== pktwatch {} doctor ===",
            env!("CARGO_PKG_VERSION")
        ));
        for chk in &self.checks {
            lines.push(format!(
                "[{:<4}] {}: {}",
                chk.status, chk.category, chk.detail
            ));
            if let Some(hint) = &chk.hint {
                lines.push(format!("       hint: {hint}"));
            }
        }
        lines.join("\n")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinuxPrivilegeStatus {
    pub euid: Option<u32>,
    pub cap_eff: Option<u64>,
    pub has_cap_net_raw: bool,
    pub has_cap_net_admin: bool,
}

impl LinuxPrivilegeStatus {
    pub fn can_capture(&self) -> bool {
        self.euid == Some(0) || (self.has_cap_net_raw && self.has_cap_net_admin)
    }
}

/// Parses `/proc/self/status` for `Uid:` (euid) and `CapEff:` (`CAP_NET_ADMIN` bit 12, `CAP_NET_RAW` bit 13).
pub fn parse_linux_proc_status(content: &str) -> LinuxPrivilegeStatus {
    let mut status = LinuxPrivilegeStatus::default();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _ruid = cols.next();
            if let Some(euid_str) = cols.next() {
                status.euid = euid_str.parse::<u32>().ok();
            }
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if let Ok(val) = u128::from_str_radix(hex, 16) {
                let low = (val & u128::from(u64::MAX)) as u64;
                status.cap_eff = Some(low);
                status.has_cap_net_admin = (low & (1u64 << 12)) != 0;
                status.has_cap_net_raw = (low & (1u64 << 13)) != 0;
            }
        }
    }
    status
}

pub fn current_exe_display() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "pktwatch".to_string())
}

pub fn linux_setcap_command() -> String {
    format!(
        "sudo setcap cap_net_raw,cap_net_admin=eip {}",
        current_exe_display()
    )
}

pub fn check_linux_capture_readiness() -> DoctorCheck {
    let Ok(status_text) = fs::read_to_string("/proc/self/status") else {
        return DoctorCheck {
            category: "linux-privileges".to_string(),
            status: CheckStatus::Warn,
            detail: "unable to inspect /proc/self/status".to_string(),
            hint: Some(linux_setcap_command()),
        };
    };

    let parsed = parse_linux_proc_status(&status_text);
    if parsed.euid == Some(0) {
        return DoctorCheck {
            category: "linux-privileges".to_string(),
            status: CheckStatus::Ok,
            detail: "running as euid=0 (root) — live packet capture permitted".to_string(),
            hint: None,
        };
    }

    if parsed.can_capture() {
        return DoctorCheck {
            category: "linux-privileges".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "CapEff=0x{:016x} includes CAP_NET_RAW (bit 13) + CAP_NET_ADMIN (bit 12)",
                parsed.cap_eff.unwrap_or(0)
            ),
            hint: None,
        };
    }

    let cap_str = parsed
        .cap_eff
        .map(|c| format!("0x{c:016x}"))
        .unwrap_or_else(|| "unknown".to_string());
    let mut missing = Vec::new();
    if !parsed.has_cap_net_raw {
        missing.push("CAP_NET_RAW");
    }
    if !parsed.has_cap_net_admin {
        missing.push("CAP_NET_ADMIN");
    }
    DoctorCheck {
        category: "linux-privileges".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "euid={} CapEff={cap_str} missing {}",
            parsed
                .euid
                .map(|u| u.to_string())
                .unwrap_or_else(|| "?".to_string()),
            missing.join(", ")
        ),
        hint: Some(linux_setcap_command()),
    }
}

#[cfg(target_os = "macos")]
fn check_macos_bpf_readiness() -> DoctorCheck {
    let Ok(entries) = fs::read_dir("/dev") else {
        return DoctorCheck {
            category: "macos-bpf".to_string(),
            status: CheckStatus::Warn,
            detail: "unable to scan /dev for bpf devices".to_string(),
            hint: Some("Install Wireshark ChmodBPF or run with sudo for live capture".to_string()),
        };
    };

    let mut bpf_paths: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.starts_with("bpf")) {
            bpf_paths.push(entry.path());
        }
    }
    bpf_paths.sort();

    if bpf_paths.is_empty() {
        return DoctorCheck {
            category: "macos-bpf".to_string(),
            status: CheckStatus::Warn,
            detail: "no /dev/bpf* devices found".to_string(),
            hint: Some("Install ChmodBPF (or run with sudo) to allocate /dev/bpf*".to_string()),
        };
    }

    let mut any_readable = false;
    let mut any_busy = false;
    for path in &bpf_paths {
        match fs::OpenOptions::new().read(true).open(path) {
            Ok(_) => {
                any_readable = true;
                break;
            }
            Err(e) if e.raw_os_error() == Some(16) => {
                // EBUSY means permissions allowed opening/reaching the device slot, just occupied
                any_busy = true;
            }
            Err(_) => {}
        }
    }

    if any_readable || any_busy {
        DoctorCheck {
            category: "macos-bpf".to_string(),
            status: CheckStatus::Ok,
            detail: format!("{} /dev/bpf* devices present and readable", bpf_paths.len()),
            hint: None,
        }
    } else {
        DoctorCheck {
            category: "macos-bpf".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "{} /dev/bpf* devices found, but read permission was denied",
                bpf_paths.len()
            ),
            hint: Some(
                "Install ChmodBPF (brew install --cask wireshark-chmodbpf) or run `sudo chgrp access_bpf /dev/bpf* && sudo chmod g+r /dev/bpf*`"
                    .to_string(),
            ),
        }
    }
}

#[cfg(target_os = "windows")]
fn check_windows_npcap_readiness() -> (DoctorCheck, bool) {
    use std::path::Path;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{LoadLibraryW, SetDllDirectoryW};

    let system32_npcap = Path::new(r"C:\Windows\System32\Npcap");
    let wpcap_npcap_path = system32_npcap.join("wpcap.dll");
    let packet_npcap_path = system32_npcap.join("Packet.dll");

    if system32_npcap.is_dir() {
        let wide_dir: Vec<u16> = r"C:\Windows\System32\Npcap"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let _ = SetDllDirectoryW(wide_dir.as_ptr());
        }
    }

    let can_load_dll = |dll_name: &str| -> bool {
        let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !handle.is_null() {
            unsafe {
                let _ = FreeLibrary(handle);
            }
            true
        } else {
            false
        }
    };

    let wpcap_loaded = can_load_dll("wpcap.dll");
    let packet_loaded = can_load_dll("Packet.dll");
    let npcap_dir_has_wpcap = wpcap_npcap_path.is_file();
    let npcap_dir_has_packet = packet_npcap_path.is_file();

    if wpcap_loaded && packet_loaded {
        let check = DoctorCheck {
            category: "windows-npcap".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "wpcap.dll & Packet.dll loaded (System32\\Npcap present: wpcap={}, Packet={})",
                npcap_dir_has_wpcap, npcap_dir_has_packet
            ),
            hint: Some(
                r"Use interactive picker (`pktwatch`) or `\Device\NPF_{GUID}` (via `Get-NetAdapter | Select-Object Name, InterfaceGuid`)"
                    .to_string(),
            ),
        };
        (check, true)
    } else {
        let check = DoctorCheck {
            category: "windows-npcap".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Npcap runtime missing or incomplete (C:\\Windows\\System32\\Npcap\\wpcap.dll={}, load wpcap.dll={}, Packet.dll={})",
                npcap_dir_has_wpcap, wpcap_loaded, packet_loaded
            ),
            hint: Some(
                r"Install Npcap from https://npcap.com/ (WinPcap API-compatible mode), then pass `\Device\NPF_{GUID}` or run bare `pktwatch`"
                    .to_string(),
            ),
        };
        (check, false)
    }
}

pub fn check_dot_availability() -> DoctorCheck {
    match Command::new("dot").arg("-V").output() {
        Ok(out) if out.status.success() => {
            let ver_stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let ver_stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let ver = if !ver_stderr.is_empty() {
                ver_stderr
            } else if !ver_stdout.is_empty() {
                ver_stdout
            } else {
                "graphviz dot available".to_string()
            };
            DoctorCheck {
                category: "graphviz-dot".to_string(),
                status: CheckStatus::Ok,
                detail: ver,
                hint: None,
            }
        }
        Ok(out) => DoctorCheck {
            category: "graphviz-dot".to_string(),
            status: CheckStatus::Warn,
            detail: format!("`dot -V` exited with status {}", out.status),
            hint: Some(
                "Install Graphviz to enable SVG export (`g` in Inspector [3])".to_string(),
            ),
        },
        Err(err) => DoctorCheck {
            category: "graphviz-dot".to_string(),
            status: CheckStatus::Warn,
            detail: format!("`dot` not found ({err})"),
            hint: Some(
                "Install Graphviz (`apt install graphviz` / `brew install graphviz` / `choco install graphviz`) for SVG export"
                    .to_string(),
            ),
        },
    }
}

pub fn check_mmdb_paths(paths: &[PathBuf]) -> Vec<DoctorCheck> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for p in paths {
        if seen.insert(p.clone()) {
            unique.push(p.clone());
        }
    }

    if unique.is_empty() {
        return vec![DoctorCheck {
            category: "mmdb".to_string(),
            status: CheckStatus::Info,
            detail: "no .mmdb GeoIP/ASN paths configured (optional)".to_string(),
            hint: Some(
                "Pass `--mmdb GeoLite2-City.mmdb` or configure `[enrich].mmdb_paths`".to_string(),
            ),
        }];
    }

    unique
        .into_iter()
        .map(|p| match fs::metadata(&p) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => DoctorCheck {
                category: "mmdb".to_string(),
                status: CheckStatus::Ok,
                detail: format!("{} ({} bytes)", p.display(), meta.len()),
                hint: None,
            },
            Ok(meta) if !meta.is_file() => DoctorCheck {
                category: "mmdb".to_string(),
                status: CheckStatus::Fail,
                detail: format!("{} exists but is not a regular file", p.display()),
                hint: Some("Provide a valid .mmdb database file path".to_string()),
            },
            Ok(_) => DoctorCheck {
                category: "mmdb".to_string(),
                status: CheckStatus::Fail,
                detail: format!("{} is empty (0 bytes)", p.display()),
                hint: Some("Replace with a valid MaxMindDB (.mmdb) file".to_string()),
            },
            Err(err) => DoctorCheck {
                category: "mmdb".to_string(),
                status: CheckStatus::Fail,
                detail: format!("{} unreadable: {err}", p.display()),
                hint: Some("Verify file path and permissions".to_string()),
            },
        })
        .collect()
}

pub fn run_doctor(mmdb_paths: &[PathBuf]) -> DoctorReport {
    let mut checks = Vec::new();

    #[cfg(not(feature = "live-capture"))]
    {
        checks.push(DoctorCheck {
            category: "live-capture".to_string(),
            status: CheckStatus::Info,
            detail: "live-capture: compiled out (--no-default-features)".to_string(),
            hint: Some(
                "Offline replay, pqc-report, and TUI inspection are fully active".to_string(),
            ),
        });
    }

    #[cfg(feature = "live-capture")]
    {
        checks.push(DoctorCheck {
            category: "live-capture".to_string(),
            status: CheckStatus::Ok,
            detail: "compiled with live-capture feature enabled".to_string(),
            hint: None,
        });
    }

    #[cfg(target_os = "linux")]
    {
        checks.push(check_linux_capture_readiness());
        #[cfg(feature = "live-capture")]
        {
            match crate::capture::live::list_capture_devices() {
                Ok(devs) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!("{} interfaces visible via libpcap", devs.len()),
                    hint: None,
                }),
                Err(err) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("failed to enumerate interfaces: {err}"),
                    hint: None,
                }),
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        checks.push(check_macos_bpf_readiness());
        #[cfg(feature = "live-capture")]
        {
            match crate::capture::live::list_capture_devices() {
                Ok(devs) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!("{} interfaces visible via libpcap", devs.len()),
                    hint: None,
                }),
                Err(err) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("failed to enumerate interfaces: {err}"),
                    hint: None,
                }),
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let (npcap_chk, wpcap_ok) = check_windows_npcap_readiness();
        checks.push(npcap_chk);
        #[cfg(feature = "live-capture")]
        if wpcap_ok {
            match crate::capture::live::list_capture_devices() {
                Ok(devs) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!("{} NPF interfaces visible via wpcap.dll", devs.len()),
                    hint: None,
                }),
                Err(err) => checks.push(DoctorCheck {
                    category: "capture-devices".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("failed to enumerate NPF interfaces: {err}"),
                    hint: None,
                }),
            }
        }
        #[cfg(not(feature = "live-capture"))]
        {
            let _ = wpcap_ok;
        }
    }

    checks.push(check_dot_availability());
    checks.extend(check_mmdb_paths(mmdb_paths));

    DoctorReport { checks }
}

pub fn capture_remediation_hint() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let chk = check_linux_capture_readiness();
        if chk.status != CheckStatus::Ok {
            return chk.hint;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let chk = check_macos_bpf_readiness();
        if chk.status != CheckStatus::Ok {
            return chk.hint;
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (chk, ok) = check_windows_npcap_readiness();
        if !ok {
            return chk.hint;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_linux_proc_status_capabilities_and_euid() {
        let root_status = "Name:\tpktwatch\nUid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n";
        let root = parse_linux_proc_status(root_status);
        assert_eq!(root.euid, Some(0));
        assert!(root.can_capture());

        let caps_status =
            "Name:\tpktwatch\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000003000\n";
        let with_caps = parse_linux_proc_status(caps_status);
        assert_eq!(with_caps.euid, Some(1000));
        assert!(with_caps.has_cap_net_admin);
        assert!(with_caps.has_cap_net_raw);
        assert!(with_caps.can_capture());

        let only_raw = "Name:\tpktwatch\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000002000\n";
        let partial = parse_linux_proc_status(only_raw);
        assert!(partial.has_cap_net_raw);
        assert!(!partial.has_cap_net_admin);
        assert!(!partial.can_capture());

        let unpriv_status =
            "Name:\tpktwatch\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n";
        let unpriv = parse_linux_proc_status(unpriv_status);
        assert!(!unpriv.can_capture());
    }

    #[test]
    fn doctor_checks_mmdb_paths_and_formats_report() {
        let dir = TempDir::new().expect("tempdir");
        let valid_mmdb = dir.path().join("city.mmdb");
        std::fs::write(&valid_mmdb, b"mock-mmdb-header").expect("write mock mmdb");
        let missing_mmdb = dir.path().join("missing.mmdb");

        let report = run_doctor(&[valid_mmdb.clone(), missing_mmdb.clone()]);
        assert!(report.has_failures(), "missing mmdb should report Fail");
        let text = report.format_text();
        assert!(text.contains("doctor"));
        assert!(text.contains("city.mmdb"));
        assert!(text.contains("missing.mmdb"));

        #[cfg(not(feature = "live-capture"))]
        assert!(text.contains("live-capture: compiled out (--no-default-features)"));
    }
}
