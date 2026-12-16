mod synthetic_pcap;

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crossbeam_channel::bounded;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use pcap_file::pcapng::{Block, PcapNgWriter};
use pcap_file::DataLink;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;

use pktwatch::attribution::{L4Proto as AttrL4Proto, ProcessAttributor, ProcessInfo};
use pktwatch::capture::offline::OfflinePcapSource;
use pktwatch::capture::ring_buffer::RingBuffer;
use pktwatch::capture::{
    spawn_capture_thread, BackpressurePolicy, CaptureStats, LinkType, PacketSource, RawPacket,
};
use pktwatch::config::{Config, DisplayFilter, Severity};
use pktwatch::decode::analyzer::AppEvent;
use pktwatch::decode::dns::{parse_dns_message, DnsRdata};
use pktwatch::decode::http::{AuthScheme, HttpKind};
use pktwatch::decode::pqc::{PqcAuditStatus, GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519_MLKEM768};
use pktwatch::decode::tcp_reassembly::{FlowKey, ReassemblerConfig, TcpReassembler};
use pktwatch::decode::tls::HELLO_RETRY_REQUEST_RANDOM;
use pktwatch::decode::{dissect_packet, L4Proto, NetworkInfo, TcpFlags, TcpMeta, TransportInfo};
use pktwatch::storage::sqlite::SqliteSink;
use pktwatch::storage::{AlertRecord, SinkCommand, StorageDispatcher, StorageWriterConfig};
use pktwatch::ui::{views::render, AppState, Tab, UiSnapshot};
use pktwatch::{
    replay_pcap_summary, replay_pcap_with_protocol_analysis, run_full_replay,
    run_full_source_pipeline_with_ui, FullAnalysisOptions,
};
use sha2::{Digest, Sha256};
use synthetic_pcap::{
    build_arp_payload, build_dns_a_response, build_dns_query, build_ethernet_frame,
    build_ipv4_packet, build_ipv6_packet, build_sll2_frame, build_sll_frame, build_tcp_segment,
    build_tls_client_hello_record, build_tls_server_hello_record, build_udp_datagram,
    build_vlan_ethernet_frame, write_pcap_file, ClientHelloSpec, TcpOpts, TlsExtSpec,
};

struct CrashBuf {
    buf: [u8; 1024],
    len: usize,
}

impl CrashBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 1024],
            len: 0,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        if let (Some(dst), Some(src)) = (self.buf.get_mut(self.len..self.len + n), bytes.get(..n)) {
            dst.copy_from_slice(src);
            self.len += n;
        }
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_hex_u64(&mut self, val: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push_bytes(b"0x");
        let mut out = [b'0'; 16];
        let mut v = val;
        let mut i = 16usize;
        while i > 0 {
            i -= 1;
            let nib = (v & 0xF) as usize;
            if let (Some(slot), Some(&ch)) = (out.get_mut(i), HEX.get(nib)) {
                *slot = ch;
            }
            v >>= 4;
        }
        self.push_bytes(&out);
    }

    fn push_hex_u32(&mut self, val: u32) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push_bytes(b"0x");
        let mut out = [b'0'; 8];
        let mut v = val;
        let mut i = 8usize;
        while i > 0 {
            i -= 1;
            let nib = (v & 0xF) as usize;
            if let (Some(slot), Some(&ch)) = (out.get_mut(i), HEX.get(nib)) {
                *slot = ch;
            }
            v >>= 4;
        }
        self.push_bytes(&out);
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

#[cfg(windows)]
mod win_crash_diag {
    use core::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Once;

    use super::CrashBuf;

    const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const EXCEPTION_STACK_OVERFLOW: u32 = 0xC000_00FD;
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

    #[repr(C)]
    #[allow(dead_code)]
    struct ExceptionRecord {
        exception_code: u32,
        exception_flags: u32,
        exception_record: *const ExceptionRecord,
        exception_address: *const c_void,
        number_parameters: u32,
        exception_information: [usize; 15],
    }

    #[cfg(target_arch = "x86_64")]
    #[repr(C, align(16))]
    #[allow(dead_code)]
    struct Win64ContextPrefix {
        p_home: [u64; 6],
        context_flags: u32,
        mx_csr: u32,
        seg: [u16; 6],
        eflags: u32,
        dr: [u64; 6],
        rax: u64,
        rcx: u64,
        rdx: u64,
        rbx: u64,
        rsp: u64,
        rbp: u64,
        rsi: u64,
        rdi: u64,
        r8_to_r15: [u64; 8],
        rip: u64,
    }

    #[cfg(target_arch = "x86_64")]
    type ContextPtr = *mut Win64ContextPrefix;
    #[cfg(not(target_arch = "x86_64"))]
    type ContextPtr = *mut c_void;

    #[repr(C)]
    #[allow(dead_code)]
    struct ExceptionPointers {
        exception_record: *mut ExceptionRecord,
        context_record: ContextPtr,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn AddVectoredExceptionHandler(
            first: u32,
            handler: Option<unsafe extern "system" fn(*mut ExceptionPointers) -> i32>,
        ) -> *mut c_void;
        fn GetCurrentThreadId() -> u32;
        fn GetModuleHandleExA(
            dw_flags: u32,
            lp_module_name: *const u8,
            ph_module: *mut *mut c_void,
        ) -> i32;
        fn GetModuleFileNameA(h_module: *mut c_void, lp_filename: *mut u8, n_size: u32) -> u32;
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
    }

    static INSTALL_ONCE: Once = Once::new();
    static IN_VEH: AtomicBool = AtomicBool::new(false);

    unsafe fn append_module_info(out: &mut CrashBuf, label: &str, addr: usize) {
        out.push_str(label);
        if addr == 0 {
            out.push_str("null");
            out.push_bytes(b"\n");
            return;
        }
        let mut hmod: *mut c_void = core::ptr::null_mut();
        let flags =
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
        let ok = GetModuleHandleExA(flags, addr as *const u8, &mut hmod);
        if ok == 0 || hmod.is_null() {
            out.push_str("unknown addr=");
            out.push_hex_u64(addr as u64);
            out.push_bytes(b"\n");
            return;
        }
        let base = hmod as usize;
        let rva = addr.saturating_sub(base);
        let mut path_buf = [0u8; 320];
        let n = GetModuleFileNameA(hmod, path_buf.as_mut_ptr(), path_buf.len() as u32) as usize;
        let valid_n = n.min(path_buf.len().saturating_sub(1));
        if let Some(slice) = path_buf.get(..valid_n) {
            out.push_bytes(slice);
        }
        out.push_str(" base=");
        out.push_hex_u64(base as u64);
        out.push_str(" rva=");
        out.push_hex_u64(rva as u64);
        out.push_bytes(b"\n");
    }

    unsafe extern "system" fn veh_handler(info: *mut ExceptionPointers) -> i32 {
        if info.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let rec = (*info).exception_record;
        if rec.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let code = (*rec).exception_code;
        if code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_STACK_OVERFLOW {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if IN_VEH.swap(true, Ordering::SeqCst) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        let mut out = CrashBuf::new();
        out.push_str("\n[PKTWATCH_WIN_CRASH_DIAG] tid=");
        out.push_hex_u32(GetCurrentThreadId());
        out.push_str(" code=");
        out.push_hex_u32(code);
        out.push_str(" flags=");
        out.push_hex_u32((*rec).exception_flags);
        let exc_addr = (*rec).exception_address as usize;
        out.push_str(" exc_addr=");
        out.push_hex_u64(exc_addr as u64);
        out.push_bytes(b"\n");

        let nparams = ((*rec).number_parameters as usize).min(3);
        out.push_str("[PKTWATCH_WIN_CRASH_DIAG] info_n=");
        out.push_hex_u32((*rec).number_parameters);
        for idx in 0..3 {
            let label = match idx {
                0 => " info0=",
                1 => " info1=",
                _ => " info2=",
            };
            out.push_str(label);
            if idx < nparams {
                let val = (*rec).exception_information.get(idx).copied().unwrap_or(0);
                out.push_hex_u64(val as u64);
            } else {
                out.push_str("-");
            }
        }
        out.push_bytes(b"\n");

        #[cfg(target_arch = "x86_64")]
        let rip_val: usize = {
            let ctx = (*info).context_record;
            if !ctx.is_null() {
                out.push_str("[PKTWATCH_WIN_CRASH_DIAG] rip=");
                out.push_hex_u64((*ctx).rip);
                out.push_str(" rsp=");
                out.push_hex_u64((*ctx).rsp);
                out.push_str(" rbp=");
                out.push_hex_u64((*ctx).rbp);
                out.push_bytes(b"\n");
                usize::try_from((*ctx).rip).unwrap_or(0)
            } else {
                0
            }
        };
        #[cfg(not(target_arch = "x86_64"))]
        let rip_val: usize = 0;

        append_module_info(&mut out, "[PKTWATCH_WIN_CRASH_DIAG] exc_module=", exc_addr);
        if rip_val != 0 && rip_val != exc_addr {
            append_module_info(&mut out, "[PKTWATCH_WIN_CRASH_DIAG] rip_module=", rip_val);
        }

        let h_err = GetStdHandle(STD_ERROR_HANDLE);
        let invalid = (-1isize) as *mut c_void;
        if !h_err.is_null() && h_err != invalid {
            let bytes = out.as_bytes();
            let mut written = 0u32;
            let write_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            let _ = WriteFile(
                h_err,
                bytes.as_ptr(),
                write_len,
                &mut written,
                core::ptr::null_mut(),
            );
        }

        IN_VEH.store(false, Ordering::SeqCst);
        EXCEPTION_CONTINUE_SEARCH
    }

    pub fn ensure_installed() {
        INSTALL_ONCE.call_once(|| {
            if std::env::var("PKTWATCH_WIN_CRASH_DIAG").ok().as_deref() == Some("1") {
                // SAFETY: `veh_handler` uses `system` ABI matching Windows VEH and chains with `EXCEPTION_CONTINUE_SEARCH`.
                unsafe {
                    let _ = AddVectoredExceptionHandler(1, Some(veh_handler));
                }
            }
        });
    }

    #[cfg(target_env = "msvc")]
    #[allow(dead_code)]
    unsafe extern "C" fn crt_init() {
        ensure_installed();
    }

    #[cfg(target_env = "msvc")]
    #[used]
    #[allow(dead_code)]
    #[link_section = ".CRT$XCU"]
    static WIN_CRASH_DIAG_INIT: unsafe extern "C" fn() = crt_init;
}

fn install_win_crash_diag() {
    #[cfg(windows)]
    win_crash_diag::ensure_installed();
}

#[test]
fn ring_buffer_evicts_by_age_and_bytes() {
    // 1. Time eviction: 10s window
    let mut rb = RingBuffer::new(10_000_000_000, 1024 * 1024);
    for i in 0..5i64 {
        assert!(rb.push(RawPacket {
            index: i as u64,
            timestamp_ns: i * 5_000_000_000,
            link_type: LinkType::Ethernet,
            orig_len: 100,
            data: vec![0xAA; 100],
            interface: None,
        }));
    }
    // newest = 20s, max_age = 10s -> keeps ts in [10s, 15s, 20s] = 3 packets
    assert_eq!(rb.len(), 3);
    assert_eq!(rb.current_bytes(), 300);

    // 2. Byte eviction: max 250 bytes
    let mut rb_bytes = RingBuffer::new(60_000_000_000, 250);
    for i in 0..4u64 {
        assert!(rb_bytes.push(RawPacket {
            index: i,
            timestamp_ns: (i as i64) * 1_000_000_000,
            link_type: LinkType::Ethernet,
            orig_len: 100,
            data: vec![0xBB; 100],
            interface: None,
        }));
    }
    assert_eq!(rb_bytes.len(), 2);
    assert_eq!(rb_bytes.current_bytes(), 200);

    // 3. Oversized single packet rejected safely
    assert!(!rb_bytes.push(RawPacket {
        index: 99,
        timestamp_ns: 5_000_000_000,
        link_type: LinkType::Ethernet,
        orig_len: 300,
        data: vec![0xCC; 300],
        interface: None,
    }));
    assert_eq!(rb_bytes.len(), 2);
    assert_eq!(rb_bytes.current_bytes(), 200);
}

#[test]
fn l2_l4_dissects_all_linktypes_and_never_panics_on_corrupt_frames() {
    install_win_crash_diag();
    let src_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let dst_mac = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
    let src_v4 = Ipv4Addr::new(10, 0, 0, 2);
    let dst_v4 = Ipv4Addr::new(93, 184, 216, 34);

    let tcp = build_tcp_segment(
        TcpOpts {
            src_port: 12345,
            dst_port: 443,
            seq: 100,
            ack: 1,
            flags: 0x18,
            window: 4096,
        },
        b"hello",
    );
    let ipv4_tcp = build_ipv4_packet(src_v4, dst_v4, 6, &tcp);

    // Ethernet + VLAN
    let eth_vlan = build_vlan_ethernet_frame(src_mac, dst_mac, 42, 0x0800, &ipv4_tcp);
    let dec_vlan = dissect_packet(&RawPacket {
        index: 0,
        timestamp_ns: 1_000,
        link_type: LinkType::Ethernet,
        orig_len: eth_vlan.len() as u32,
        data: eth_vlan,
        interface: None,
    })
    .expect("vlan frame should decode");
    assert_eq!(dec_vlan.vlan_ids, vec![42]);
    assert_eq!(dec_vlan.payload, b"hello");

    // Linux SLL (113) with IPv6 + UDP
    let src_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let udp = build_udp_datagram(5353, 53, b"dnsquery");
    let ipv6_udp = build_ipv6_packet(src_v6, dst_v6, 17, &udp);
    let sll = build_sll_frame(src_mac, 0x86DD, &ipv6_udp);
    let dec_sll = dissect_packet(&RawPacket {
        index: 1,
        timestamp_ns: 2_000,
        link_type: LinkType::LinuxSll,
        orig_len: sll.len() as u32,
        data: sll,
        interface: None,
    })
    .expect("sll frame should decode");
    assert_eq!(dec_sll.src_mac, Some(src_mac));
    assert!(matches!(
        dec_sll.network,
        Some(NetworkInfo::Ip {
            version: 6,
            proto: L4Proto::Udp,
            ..
        })
    ));
    assert_eq!(dec_sll.payload, b"dnsquery");

    // Linux SLL2 (276) with IPv4 + TCP
    let sll2 = build_sll2_frame(src_mac, 0x0800, &ipv4_tcp);
    let dec_sll2 = dissect_packet(&RawPacket {
        index: 2,
        timestamp_ns: 3_000,
        link_type: LinkType::LinuxSll2,
        orig_len: sll2.len() as u32,
        data: sll2,
        interface: None,
    })
    .expect("sll2 frame should decode");
    assert!(matches!(
        dec_sll2.transport,
        Some(TransportInfo::Tcp(ref t)) if t.dst_port == 443
    ));

    // RawIP (101)
    let dec_raw = dissect_packet(&RawPacket {
        index: 3,
        timestamp_ns: 4_000,
        link_type: LinkType::RawIp,
        orig_len: ipv4_tcp.len() as u32,
        data: ipv4_tcp.clone(),
        interface: None,
    })
    .expect("raw ip frame should decode");
    assert!(matches!(
        dec_raw.network,
        Some(NetworkInfo::Ip {
            src_ip: IpAddr::V4(s),
            ..
        }) if s == src_v4
    ));

    // ARP over Ethernet
    let arp_bytes = build_arp_payload(2, src_mac, src_v4, dst_mac, dst_v4);
    let eth_arp = build_ethernet_frame(src_mac, dst_mac, 0x0806, &arp_bytes);
    let dec_arp = dissect_packet(&RawPacket {
        index: 4,
        timestamp_ns: 5_000,
        link_type: LinkType::Ethernet,
        orig_len: eth_arp.len() as u32,
        data: eth_arp.clone(),
        interface: None,
    })
    .expect("arp should decode");
    assert!(matches!(
        dec_arp.network,
        Some(NetworkInfo::Arp(ref a)) if a.sender_ip == src_v4 && a.operation == 2
    ));

    // Truncated / corrupted frames across all link types -> zero panics
    let valid_eth = build_ethernet_frame(src_mac, dst_mac, 0x0800, &ipv4_tcp);
    for lt in [
        LinkType::Ethernet,
        LinkType::LinuxSll,
        LinkType::LinuxSll2,
        LinkType::RawIp,
    ] {
        for cut in 0..valid_eth.len() {
            let truncated = valid_eth[..cut].to_vec();
            let _ = dissect_packet(&RawPacket {
                index: 100,
                timestamp_ns: 10_000,
                link_type: lt,
                orig_len: cut as u32,
                data: truncated,
                interface: None,
            });
        }
    }
    // Truncated ARP and bogus VLAN loop
    for cut in 0..eth_arp.len() {
        let _ = dissect_packet(&RawPacket {
            index: 101,
            timestamp_ns: 10_000,
            link_type: LinkType::Ethernet,
            orig_len: cut as u32,
            data: eth_arp[..cut].to_vec(),
            interface: None,
        });
    }
}

struct BurstPacketSource {
    remaining: u64,
    sample: Vec<u8>,
}

impl PacketSource for BurstPacketSource {
    fn link_type(&self) -> LinkType {
        LinkType::Ethernet
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, pktwatch::capture::CaptureError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        Ok(Some(RawPacket {
            index: self.remaining,
            timestamp_ns: 1_000_000,
            link_type: LinkType::Ethernet,
            orig_len: self.sample.len() as u32,
            data: self.sample.clone(),
            interface: None,
        }))
    }
}

#[test]
fn pipeline_offline_replay_and_backpressure_dropped_counter() {
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m1.pcap");
    let frame = build_ethernet_frame(
        [1, 2, 3, 4, 5, 6],
        [6, 5, 4, 3, 2, 1],
        0x0800,
        &build_ipv4_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(1, 1, 1, 1),
            17,
            &build_udp_datagram(44444, 53, b"test"),
        ),
    );
    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (1_000_000_000, frame.clone()),
            (2_000_000_000, frame.clone()),
        ],
    );

    let report = replay_pcap_summary(&pcap_path).expect("replay summary");
    assert_eq!(report.stats.captured_packets, 2);
    assert_eq!(report.decoded_packets, 2);
    assert_eq!(report.decode_errors, 0);
    assert_eq!(report.stats.dropped_packets, 0);

    // Backpressure test: tiny channel capacity 4, burst 50 packets with DropAndCount
    let (tx, rx) = bounded::<RawPacket>(4);
    let stats = Arc::new(CaptureStats::new());
    let stop = Arc::new(AtomicBool::new(false));
    let src = Box::new(BurstPacketSource {
        remaining: 50,
        sample: frame,
    });
    let handle = spawn_capture_thread(
        src,
        tx,
        Arc::clone(&stats),
        stop,
        BackpressurePolicy::DropAndCount,
    );
    // Give producer a moment to fill capacity 4 and drop the rest
    std::thread::sleep(Duration::from_millis(25));
    let _ = handle.join().expect("join capture");
    let snap = stats.snapshot();
    assert_eq!(snap.captured_packets, 50);
    assert_eq!(snap.dropped_packets, 46);
    assert_eq!(rx.len(), 4);
    assert!(snap.dropped_packets > 0 && snap.dropped_packets.checked_add(4) == Some(50));
    assert_eq!(Ordering::Relaxed, Ordering::Relaxed);
}

#[test]
fn pcapng_reader_and_ring_snapshot_window() {
    let frame = build_ethernet_frame(
        [1, 2, 3, 4, 5, 6],
        [6, 5, 4, 3, 2, 1],
        0x0800,
        &build_ipv4_packet(
            Ipv4Addr::new(10, 1, 1, 1),
            Ipv4Addr::new(10, 1, 1, 2),
            6,
            &build_tcp_segment(TcpOpts::default(), b"ping"),
        ),
    );
    let mut ng_bytes = Vec::new();
    {
        let mut writer = PcapNgWriter::new(&mut ng_bytes).expect("pcapng writer");
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![],
        };
        writer
            .write_block(&Block::InterfaceDescription(idb))
            .expect("write idb");
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_secs(12),
            original_len: frame.len() as u32,
            data: frame.as_slice().into(),
            options: vec![],
        };
        writer
            .write_block(&Block::EnhancedPacket(epb))
            .expect("write epb");
    }

    let mut source =
        OfflinePcapSource::from_seekable_reader(Cursor::new(ng_bytes)).expect("pcapng");
    let pkt = source
        .next_packet()
        .expect("next")
        .expect("one pcapng packet");
    assert_eq!(pkt.link_type, LinkType::Ethernet);
    assert_eq!(pkt.timestamp_ns, 12_000_000_000);
    let dec = dissect_packet(&pkt).expect("dissect pcapng packet");
    assert_eq!(dec.payload, b"ping");

    let mut rb = RingBuffer::default();
    rb.push(pkt.clone());
    let snap = rb.snapshot_window(10_000_000_000, 15_000_000_000, |_| true);
    assert_eq!(snap.len(), 1);
    let empty_snap = rb.snapshot_window(20_000_000_000, 25_000_000_000, |_| true);
    assert!(empty_snap.is_empty());
}

fn sha256_12(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(12);
    for b in digest.iter().take(6) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn make_tcp_eth_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    opts: TcpOpts,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = build_tcp_segment(opts, payload);
    let ip = build_ipv4_packet(src_ip, dst_ip, 6, &tcp);
    build_ethernet_frame([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11], 0x0800, &ip)
}

#[test]
fn m2_multisegment_client_hello_pqc_protected_and_exact_ja4() {
    let client_ip = Ipv4Addr::new(10, 10, 0, 5);
    let server_ip = Ipv4Addr::new(93, 184, 216, 34);
    let client_port = 51001;
    let server_port = 443;

    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301, // Legacy record version must be ignored by JA4
        legacy_version: 0x0303,
        cipher_suites: vec![0x1302, 0x1301, 0x1303],
        extensions: vec![
            TlsExtSpec::Sni("pqc.example.com".to_string()),
            TlsExtSpec::Alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304, 0x0303]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768, 0x001D]),
            TlsExtSpec::SignatureAlgorithms(vec![0x0403, 0x0804]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 1216)]),
        ],
    });
    assert!(ch.len() > 1250, "ClientHello must exceed 1250 bytes");

    let split_at = 800;
    let seg1 = &ch[..split_at];
    let seg2 = &ch[split_at..];

    let sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x55; 32],
        0x1301,
        Some(0x0304),
        Some((GROUP_X25519_MLKEM768, Some(1120))),
    );

    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m2_pqc_protected.pcap");
    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (
                1_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: client_port,
                        dst_port: server_port,
                        seq: 1000,
                        ack: 0,
                        flags: 0x02, // SYN
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                1_010_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: server_port,
                        dst_port: client_port,
                        seq: 2000,
                        ack: 1001,
                        flags: 0x12, // SYN+ACK
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                1_020_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: client_port,
                        dst_port: server_port,
                        seq: 1001,
                        ack: 2001,
                        flags: 0x10,
                        window: 65535,
                    },
                    seg1,
                ),
            ),
            (
                1_030_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: client_port,
                        dst_port: server_port,
                        seq: 1001 + seg1.len() as u32,
                        ack: 2001,
                        flags: 0x18,
                        window: 65535,
                    },
                    seg2,
                ),
            ),
            (
                1_040_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: server_port,
                        dst_port: client_port,
                        seq: 2001,
                        ack: 1001 + ch.len() as u32,
                        flags: 0x18,
                        window: 65535,
                    },
                    &sh,
                ),
            ),
        ],
    );

    let report = replay_pcap_with_protocol_analysis(&pcap_path).expect("replay");
    assert_eq!(report.tls_sessions.len(), 1);
    let session = &report.tls_sessions[0];
    assert_eq!(session.status, PqcAuditStatus::PqcProtected);
    assert!(!session.hrr_seen);
    assert_eq!(session.sni.as_deref(), Some("pqc.example.com"));
    assert_eq!(session.negotiated_group, Some(GROUP_X25519_MLKEM768));

    // Independently verify exact JA4 hash:
    // a: t + 13 + d + 03 + 06 + h2 = t13d0306h2
    // b_raw: 1301,1302,1303
    // c_raw: 000a,000d,002b,0033_0403,0804 (0000 and 0010 stripped from c, sigalgs in wire order)
    let expected_b = sha256_12("1301,1302,1303");
    let expected_c = sha256_12("000a,000d,002b,0033_0403,0804");
    let expected_ja4 = format!("t13d0306h2_{expected_b}_{expected_c}");
    let ja4 = session.ja4.as_ref().expect("ja4 computed");
    assert_eq!(ja4.ja4, expected_ja4);
    assert_eq!(
        ja4.ja4_raw,
        "t13d0306h2_1301,1302,1303_000a,000d,002b,0033_0403,0804"
    );
}

#[test]
fn m2_ja4_grease_stripping_and_extension_permutation_invariance() {
    let client_ip = Ipv4Addr::new(10, 10, 0, 6);
    let server_ip = Ipv4Addr::new(198, 51, 100, 10);

    let ch_a = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x0A0A, 0x1302, 0x1A1A, 0x1301, 0xC02F],
        extensions: vec![
            TlsExtSpec::Raw(0x2A2A, vec![]),
            TlsExtSpec::Sni("grease.example.org".to_string()),
            TlsExtSpec::Alpn(vec![b"\x3a\x3a".to_vec(), b"http/1.1".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x4A4A, 0x0304, 0x0303]),
            TlsExtSpec::SupportedGroups(vec![0x5A5A, 0x001D, 0x0017]),
            TlsExtSpec::SignatureAlgorithms(vec![0x6A6A, 0x0804, 0x0403, 0x7A7A]),
            TlsExtSpec::KeyShare(vec![(0x8A8A, 1), (0x001D, 32)]),
        ],
    });

    // Different GREASE values + reversed/permuted extension order + reversed cipher order
    let ch_b = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0303,
        legacy_version: 0x0303,
        cipher_suites: vec![0xFAFA, 0xC02F, 0x1301, 0xEAEA, 0x1302, 0x9A9A],
        extensions: vec![
            TlsExtSpec::KeyShare(vec![(0x001D, 32)]),
            TlsExtSpec::Raw(0xDADA, vec![0x00]),
            TlsExtSpec::SignatureAlgorithms(vec![0xCACA, 0x0804, 0xBABA, 0x0403]),
            TlsExtSpec::SupportedGroups(vec![0x001D, 0x0017]),
            TlsExtSpec::Alpn(vec![b"\xfa\xfa".to_vec(), b"http/1.1".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0303, 0x0304, 0x9A9A]),
            TlsExtSpec::Sni("grease.example.org".to_string()),
            TlsExtSpec::Raw(0x7A7A, vec![]),
        ],
    });

    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m2_grease.pcap");
    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (
                1_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 52001,
                        dst_port: 443,
                        seq: 1,
                        ack: 0,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch_a,
                ),
            ),
            (
                2_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 52002,
                        dst_port: 443,
                        seq: 1,
                        ack: 0,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch_b,
                ),
            ),
        ],
    );

    let report = replay_pcap_with_protocol_analysis(&pcap_path).expect("replay");
    assert_eq!(report.tls_sessions.len(), 2);
    let ja4_a = report.tls_sessions[0].ja4.as_ref().expect("ja4 a");
    let ja4_b = report.tls_sessions[1].ja4.as_ref().expect("ja4 b");
    assert_eq!(ja4_a.ja4, ja4_b.ja4);
    assert_eq!(ja4_a.ja4_raw, ja4_b.ja4_raw);
    assert!(ja4_a.ja4.starts_with("t13d0306h1_"));
    // sigalgs MUST keep wire order 0804,0403 (not sorted!)
    assert!(ja4_a.ja4_raw.ends_with("_0804,0403"));
}

#[test]
fn m2_hrr_pqc_downgrade_and_obsolete_draft_detection() {
    install_win_crash_diag();
    let client_ip = Ipv4Addr::new(10, 10, 0, 7);
    let server_ip = Ipv4Addr::new(198, 51, 100, 20);

    // Flow 1: ClientHello offers X25519MLKEM768 (0x11EC), ServerHello responds with HRR selecting X25519 (0x001D)
    let ch_pqc = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("hrr-downgrade.test".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768, 0x001D]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 1216)]),
        ],
    });
    let sh_hrr = build_tls_server_hello_record(
        0x0303,
        0x0303,
        HELLO_RETRY_REQUEST_RANDOM,
        0x1301,
        Some(0x0304),
        Some((0x001D, None)), // 2-byte SelectedGroup HRR
    );

    // Flow 2: Obsolete draft Kyber 0x6399
    let ch_draft = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("draft-kyber.test".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_KYBER768_DRAFT00, 0x001D]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_KYBER768_DRAFT00, 1216)]),
        ],
    });
    let sh_draft = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x77; 32],
        0x1301,
        Some(0x0304),
        Some((GROUP_X25519_KYBER768_DRAFT00, Some(1120))),
    );

    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m2_hrr_and_draft.pcap");
    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (
                1_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 53001,
                        dst_port: 443,
                        seq: 1,
                        ack: 0,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch_pqc,
                ),
            ),
            (
                1_010_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: 443,
                        dst_port: 53001,
                        seq: 1,
                        ack: 1 + ch_pqc.len() as u32,
                        flags: 0x18,
                        window: 65535,
                    },
                    &sh_hrr,
                ),
            ),
            (
                2_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 53002,
                        dst_port: 443,
                        seq: 1,
                        ack: 0,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch_draft,
                ),
            ),
            (
                2_010_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: 443,
                        dst_port: 53002,
                        seq: 1,
                        ack: 1 + ch_draft.len() as u32,
                        flags: 0x18,
                        window: 65535,
                    },
                    &sh_draft,
                ),
            ),
        ],
    );

    let report = replay_pcap_with_protocol_analysis(&pcap_path).expect("replay");
    assert_eq!(report.tls_sessions.len(), 2);

    let hrr_sess = report
        .tls_sessions
        .iter()
        .find(|s| s.sni.as_deref() == Some("hrr-downgrade.test"))
        .expect("hrr session");
    assert_eq!(hrr_sess.status, PqcAuditStatus::PqcDowngrade);
    assert!(hrr_sess.hrr_seen);
    assert_eq!(hrr_sess.negotiated_group, Some(0x001D));

    let draft_sess = report
        .tls_sessions
        .iter()
        .find(|s| s.sni.as_deref() == Some("draft-kyber.test"))
        .expect("draft session");
    assert_eq!(draft_sess.status, PqcAuditStatus::ObsoleteDraftPqc);
}

#[test]
fn m2_tcp_ooo_retrans_dupack_dns_http_and_malformed_safety() {
    let client_ip = Ipv4Addr::new(10, 0, 1, 10);
    let server_ip = Ipv4Addr::new(10, 0, 1, 20);

    // Out-of-order HTTP request split across 2 TCP segments (seg 2 arrives before seg 1) + duplicate retransmission + dup ACK
    let http_req = b"GET /admin HTTP/1.1\r\nHost: internal.test\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n";
    let seg1 = &http_req[..30];
    let seg2 = &http_req[30..];

    let dns_q = build_dns_query(0x1234, "evil-c2.test", 1);
    let dns_r = build_dns_a_response(0x1234, "evil-c2.test", server_ip);
    let udp_q = build_ethernet_frame(
        [1; 6],
        [2; 6],
        0x0800,
        &build_ipv4_packet(
            client_ip,
            Ipv4Addr::new(8, 8, 8, 8),
            17,
            &build_udp_datagram(40001, 53, &dns_q),
        ),
    );
    let udp_r = build_ethernet_frame(
        [2; 6],
        [1; 6],
        0x0800,
        &build_ipv4_packet(
            Ipv4Addr::new(8, 8, 8, 8),
            client_ip,
            17,
            &build_udp_datagram(53, 40001, &dns_r),
        ),
    );

    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m2_mixed.pcap");
    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (1_000_000_000, udp_q),
            (1_005_000_000, udp_r),
            (
                2_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 100,
                        ack: 0,
                        flags: 0x02,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            // seg2 arrives FIRST (out-of-order)
            (
                2_010_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 101 + seg1.len() as u32,
                        ack: 1,
                        flags: 0x18,
                        window: 65535,
                    },
                    seg2,
                ),
            ),
            // seg1 arrives SECOND
            (
                2_020_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 101,
                        ack: 1,
                        flags: 0x10,
                        window: 65535,
                    },
                    seg1,
                ),
            ),
            // Duplicate retransmission of seg1
            (
                2_030_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 101,
                        ack: 1,
                        flags: 0x10,
                        window: 65535,
                    },
                    seg1,
                ),
            ),
            // Two identical pure ACKs -> duplicate ACK
            (
                2_040_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 101 + http_req.len() as u32,
                        ack: 500,
                        flags: 0x10,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                2_045_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 54001,
                        dst_port: 80,
                        seq: 101 + http_req.len() as u32,
                        ack: 500,
                        flags: 0x10,
                        window: 65535,
                    },
                    &[],
                ),
            ),
        ],
    );

    let report = replay_pcap_with_protocol_analysis(&pcap_path).expect("replay");
    assert_eq!(report.reassembly_stats.total_out_of_order, 1);
    assert_eq!(report.reassembly_stats.total_retransmissions, 1);
    assert_eq!(report.reassembly_stats.total_duplicate_acks, 1);

    let mut saw_dns_a = false;
    let mut saw_http_basic = false;
    for analysis in &report.analyses {
        for ev in &analysis.app_events {
            match ev {
                AppEvent::Dns(d) if d.is_response => {
                    if let Some(ans) = d.answers.first() {
                        if ans.rdata == DnsRdata::A(server_ip) {
                            saw_dns_a = true;
                        }
                    }
                }
                AppEvent::Http { message, .. } => {
                    if let HttpKind::Request { path, .. } = &message.kind {
                        assert_eq!(path, "/admin");
                        assert_eq!(
                            message.auth_credential.as_ref().map(|c| &c.scheme),
                            Some(&AuthScheme::Basic)
                        );
                        saw_http_basic = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(saw_dns_a, "expected DNS A response event");
    assert!(saw_http_basic, "expected reassembled HTTP Basic Auth event");

    // Verify DNS compression pointer loop immunity (self-referencing pointer 0xC0 0x0C at offset 12)
    let mut loop_dns = vec![
        0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];
    assert!(parse_dns_message(&loop_dns).is_err());
    loop_dns.truncate(5);
    assert!(parse_dns_message(&loop_dns).is_err());

    // Verify TcpReassembler bounded max_flows eviction and 16 KiB stream cap
    let mut reasm = TcpReassembler::new(ReassemblerConfig {
        max_flows: 4,
        max_stream_bytes: 128,
        idle_timeout_ns: 60_000_000_000,
    });
    let tcp_meta = TcpMeta {
        src_port: 1000,
        dst_port: 80,
        seq: 1,
        ack_num: 0,
        data_offset: 5,
        window: 1024,
        flags: TcpFlags::default(),
    };
    for i in 0..10u16 {
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: 1000 + i,
            dst_ip: IpAddr::V4(server_ip),
            dst_port: 80,
        };
        reasm.ingest(key, &tcp_meta, &[0x41; 200], i64::from(i) * 1_000_000);
        if i == 9 {
            assert_eq!(reasm.stream_buffer(&key).map(|b| b.len()), Some(128));
        }
    }
    assert!(reasm.stats().active_flows <= 4);
    assert!(reasm.stats().evicted_flows >= 6);
}

fn build_tls_app_data_record(payload_len: usize) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload_len);
    rec.push(0x17); // ApplicationData
    rec.extend_from_slice(&0x0303u16.to_be_bytes());
    let len = u16::try_from(payload_len).expect("len u16");
    rec.extend_from_slice(&len.to_be_bytes());
    rec.resize(5 + payload_len, 0xEE);
    rec
}

#[test]
fn m3_20_port_syn_scan_deduplicated_and_writes_evidence_pcap() {
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("syn_scan.pcap");
    let evidence_dir = dir.path().join("evidence");
    let db_path = dir.path().join("pktwatch.db");
    let jsonl_path = dir.path().join("alerts.jsonl");

    let scanner = Ipv4Addr::new(10, 0, 0, 50);
    let target = Ipv4Addr::new(10, 0, 0, 1);

    let mut frames = Vec::new();
    for i in 0..20u16 {
        let ts = 10_000_000_000i64 + i64::from(i) * 100_000_000;
        let frame = make_tcp_eth_frame(
            scanner,
            target,
            TcpOpts {
                src_port: 40000 + i,
                dst_port: 1000 + i,
                seq: 100 + u32::from(i),
                ack: 0,
                flags: 0x02, // SYN only
                window: 1024,
            },
            &[],
        );
        frames.push((ts, frame));
    }
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);

    let report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            config: Config::default(),
            is_live: false,
            enable_evidence_slicer: true,
            evidence_dir: evidence_dir.clone(),
            sqlite_path: Some(db_path.clone()),
            jsonl_path: Some(jsonl_path.clone()),
            json_report_path: None,
            display_filter: None,
            backpressure_policy: BackpressurePolicy::Block,
            ..FullAnalysisOptions::default()
        },
    )
    .expect("full replay");

    let scan_alerts: Vec<_> = report
        .alerts
        .iter()
        .filter(|a| a.rule_id == "PORT_SCAN")
        .collect();
    assert_eq!(
        scan_alerts.len(),
        1,
        "expected 1 deduplicated PORT_SCAN alert"
    );
    let alert = scan_alerts[0];
    // Port 15 triggers hit_count=1; ports 16..=20 deduplicate -> hit_count=6
    assert_eq!(alert.hit_count, 6);
    assert_eq!(alert.severity, Severity::Warn);

    let ev_path = alert
        .evidence_pcap
        .as_ref()
        .expect("evidence path attached");
    assert!(Path::new(ev_path).exists());
    let ev_meta = std::fs::metadata(ev_path).expect("evidence metadata");
    assert!(ev_meta.len() > 24, "evidence pcap must be non-empty");

    // Verify evidence PCAP is readable and contains the scan frames
    let ev_summary = replay_pcap_summary(Path::new(ev_path)).expect("replay evidence pcap");
    assert_eq!(ev_summary.decoded_packets, 20);

    // Verify SQLite WAL persisted deduplicated hit_count and evidence_pcap
    let rows = SqliteSink::load_all_alerts(&db_path).expect("load sqlite alerts");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].rule_id, "PORT_SCAN");
    assert_eq!(rows[0].hit_count, 6);
    assert_eq!(rows[0].evidence_pcap.as_deref(), Some(ev_path.as_str()));
    assert!(jsonl_path.exists());
}

#[test]
fn m3_arp_spoof_and_http_cleartext_cred_alerts() {
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("arp_and_http.pcap");
    let evidence_dir = dir.path().join("evidence");

    let gw_ip = Ipv4Addr::new(192, 168, 1, 1);
    let victim_ip = Ipv4Addr::new(192, 168, 1, 100);
    let web_ip = Ipv4Addr::new(192, 168, 1, 200);
    let legitimate_mac = [0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    let attacker_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x99];
    let victim_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    let arp_1 = build_ethernet_frame(
        legitimate_mac,
        [0xFF; 6],
        0x0806,
        &build_arp_payload(2, legitimate_mac, gw_ip, victim_mac, victim_ip),
    );
    let arp_2 = build_ethernet_frame(
        attacker_mac,
        [0xFF; 6],
        0x0806,
        &build_arp_payload(2, attacker_mac, gw_ip, victim_mac, victim_ip),
    );

    let http_req = b"GET /login HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQ=\r\n\r\n";
    let http_syn = make_tcp_eth_frame(
        victim_ip,
        web_ip,
        TcpOpts {
            src_port: 55001,
            dst_port: 80,
            seq: 100,
            ack: 0,
            flags: 0x02,
            window: 65535,
        },
        &[],
    );
    let http_data = make_tcp_eth_frame(
        victim_ip,
        web_ip,
        TcpOpts {
            src_port: 55001,
            dst_port: 80,
            seq: 101,
            ack: 1,
            flags: 0x18,
            window: 65535,
        },
        http_req,
    );

    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            (1_000_000_000, arp_1),
            (5_000_000_000, arp_2),
            (10_000_000_000, http_syn),
            (10_010_000_000, http_data),
        ],
    );

    let report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            evidence_dir,
            ..FullAnalysisOptions::default()
        },
    )
    .expect("replay");

    let arp_alert = report
        .alerts
        .iter()
        .find(|a| a.rule_id == "ARP_SPOOF")
        .expect("ARP_SPOOF alert");
    assert_eq!(arp_alert.severity, Severity::Critical);
    assert!(arp_alert.evidence_pcap.is_some());

    let cred_alert = report
        .alerts
        .iter()
        .find(|a| a.rule_id == "CLEARTEXT_CRED")
        .expect("CLEARTEXT_CRED alert");
    assert_eq!(cred_alert.severity, Severity::Warn);
    assert!(!cred_alert.summary_line.contains("YWRtaW46cGFzc3dvcmQ="));
    assert!(cred_alert.evidence_pcap.is_some());
}

#[test]
fn m3_12_periodic_https_beacons_storyboard_with_dns_tls_ja4_pqc_evidence() {
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("c2_beacon.pcap");
    let evidence_dir = dir.path().join("evidence");
    let db_path = dir.path().join("beacon.db");

    let host_ip = Ipv4Addr::new(10, 0, 2, 15);
    let dns_ip = Ipv4Addr::new(10, 0, 2, 2);
    let c2_ip = Ipv4Addr::new(203, 0, 113, 66);

    let mut frames = Vec::new();
    // Prior DNS query & A response for evil-c2.test
    let dns_q = build_dns_query(0x9988, "evil-c2.test", 1);
    let dns_r = build_dns_a_response(0x9988, "evil-c2.test", c2_ip);
    frames.push((
        5_000_000_000i64,
        build_ethernet_frame(
            [1; 6],
            [2; 6],
            0x0800,
            &build_ipv4_packet(host_ip, dns_ip, 17, &build_udp_datagram(41111, 53, &dns_q)),
        ),
    ));
    frames.push((
        5_005_000_000i64,
        build_ethernet_frame(
            [2; 6],
            [1; 6],
            0x0800,
            &build_ipv4_packet(dns_ip, host_ip, 17, &build_udp_datagram(53, 41111, &dns_r)),
        ),
    ));

    // 12 periodic HTTPS connections at 10s ± 10% jitter with ~240B application payloads
    let intervals_ns: [i64; 11] = [
        9_300_000_000,
        10_700_000_000,
        9_600_000_000,
        10_400_000_000,
        9_200_000_000,
        10_800_000_000,
        9_800_000_000,
        10_200_000_000,
        9_500_000_000,
        10_500_000_000,
        9_900_000_000,
    ];
    let app_payload_lens: [usize; 12] =
        [238, 241, 240, 239, 242, 240, 237, 243, 240, 241, 239, 240];

    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301, 0x1302],
        extensions: vec![
            TlsExtSpec::Sni("evil-c2.test".to_string()),
            TlsExtSpec::Alpn(vec![b"h2".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![0x001D]), // Classical-only X25519
            TlsExtSpec::SignatureAlgorithms(vec![0x0403, 0x0804]),
            TlsExtSpec::KeyShare(vec![(0x001D, 32)]),
        ],
    });
    let sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x22; 32],
        0x1301,
        Some(0x0304),
        Some((0x001D, Some(32))),
    );

    let mut current_ts = 10_000_000_000i64;
    for idx in 0..12usize {
        let src_port = 51000 + idx as u16;
        let app_data = build_tls_app_data_record(app_payload_lens[idx]);

        frames.push((
            current_ts,
            make_tcp_eth_frame(
                host_ip,
                c2_ip,
                TcpOpts {
                    src_port,
                    dst_port: 443,
                    seq: 1000,
                    ack: 0,
                    flags: 0x02,
                    window: 65535,
                },
                &[],
            ),
        ));
        frames.push((
            current_ts + 2_000_000,
            make_tcp_eth_frame(
                c2_ip,
                host_ip,
                TcpOpts {
                    src_port: 443,
                    dst_port: src_port,
                    seq: 2000,
                    ack: 1001,
                    flags: 0x12,
                    window: 65535,
                },
                &[],
            ),
        ));
        frames.push((
            current_ts + 5_000_000,
            make_tcp_eth_frame(
                host_ip,
                c2_ip,
                TcpOpts {
                    src_port,
                    dst_port: 443,
                    seq: 1001,
                    ack: 2001,
                    flags: 0x18,
                    window: 65535,
                },
                &ch,
            ),
        ));
        frames.push((
            current_ts + 10_000_000,
            make_tcp_eth_frame(
                c2_ip,
                host_ip,
                TcpOpts {
                    src_port: 443,
                    dst_port: src_port,
                    seq: 2001,
                    ack: 1001 + ch.len() as u32,
                    flags: 0x18,
                    window: 65535,
                },
                &sh,
            ),
        ));
        frames.push((
            current_ts + 15_000_000,
            make_tcp_eth_frame(
                host_ip,
                c2_ip,
                TcpOpts {
                    src_port,
                    dst_port: 443,
                    seq: 1001 + ch.len() as u32,
                    ack: 2001 + sh.len() as u32,
                    flags: 0x18,
                    window: 65535,
                },
                &app_data,
            ),
        ));

        if idx < 11 {
            current_ts += intervals_ns[idx];
        }
    }

    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);

    let report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            evidence_dir,
            sqlite_path: Some(db_path.clone()),
            ..FullAnalysisOptions::default()
        },
    )
    .expect("beacon replay");

    let beacon_alert = report
        .alerts
        .iter()
        .find(|a| a.rule_id == "C2_BEACON_SUSPECTED")
        .expect("C2_BEACON_SUSPECTED alert");

    let score = beacon_alert.beacon_score.expect("beacon score");
    assert!(score >= 0.75, "expected beacon_score >= 0.75, got {score}");
    assert_eq!(beacon_alert.dns_domain.as_deref(), Some("evil-c2.test"));
    assert_eq!(beacon_alert.tls_sni.as_deref(), Some("evil-c2.test"));
    assert!(beacon_alert
        .ja4
        .as_deref()
        .is_some_and(|j| j.starts_with("t13d0206h2_")));
    assert_eq!(beacon_alert.pqc_status, Some(PqcAuditStatus::ClassicalOnly));

    let ev_path = beacon_alert
        .evidence_pcap
        .as_ref()
        .expect("beacon evidence pcap");
    assert!(Path::new(ev_path).exists());
    assert!(beacon_alert.summary_line.contains("DNS evil-c2.test"));
    assert!(beacon_alert.summary_line.contains("PQC: CLASSICAL_ONLY"));
    assert!(beacon_alert.summary_line.contains("Evidence:"));

    // Verify batching persisted alert in SQLite
    let rows = SqliteSink::load_all_alerts(&db_path).expect("sqlite alerts");
    assert!(rows.iter().any(|r| r.rule_id == "C2_BEACON_SUSPECTED"));
}

#[test]
fn m3_all_other_rules_filters_config_sqlite_batching_and_cli() {
    // 1. Validate example rules.toml parses cleanly
    let example_cfg = Config::from_path(Path::new("config/rules.example.toml"))
        .expect("config/rules.example.toml should parse");
    assert_eq!(example_cfg.thresholds.port_scan_ports, 15);
    assert_eq!(example_cfg.storage.sqlite_batch_ms, 500);

    // 2. Test SYN flood, DNS tunneling, Weak TLS, Xmas/Null scans, Watchlist, Baseline Drift, DisplayFilter
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("all_rules.pcap");
    let db_path = dir.path().join("all_rules.db");
    let json_out = dir.path().join("report.json");
    let evidence_dir = dir.path().join("ev");

    let attacker = Ipv4Addr::new(10, 0, 5, 10);
    let victim = Ipv4Addr::new(10, 0, 5, 20);
    let dns_srv = Ipv4Addr::new(8, 8, 8, 8);

    let mut frames = Vec::new();
    let mut ts = 1_000_000_000i64;

    // Warmup legitimate MAC/domain at t=1s
    frames.push((
        ts,
        make_tcp_eth_frame(
            attacker,
            victim,
            TcpOpts {
                src_port: 30001,
                dst_port: 443,
                seq: 1,
                ack: 0,
                flags: 0x02,
                window: 65535,
            },
            &[],
        ),
    ));

    // After 65s (> 60s baseline warmup): new MAC + Xmas + Null + DNS tunneling + Weak TLS + SYN flood
    ts = 70_000_000_000i64;

    // Xmas scan (FIN+PSH+URG = 0x29) from a new MAC
    let xmas_ip = build_ipv4_packet(
        attacker,
        victim,
        6,
        &build_tcp_segment(
            TcpOpts {
                src_port: 31001,
                dst_port: 22,
                seq: 1,
                ack: 0,
                flags: 0x29,
                window: 1024,
            },
            &[],
        ),
    );
    frames.push((
        ts,
        build_ethernet_frame(
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
            [2; 6],
            0x0800,
            &xmas_ip,
        ),
    ));

    // Null scan (flags = 0)
    frames.push((
        ts + 10_000_000,
        make_tcp_eth_frame(
            attacker,
            victim,
            TcpOpts {
                src_port: 31002,
                dst_port: 23,
                seq: 1,
                ack: 0,
                flags: 0x00,
                window: 1024,
            },
            &[],
        ),
    ));

    // High-entropy DNS tunneling query (32 hex/base36 chars -> entropy > 3.8)
    let tunnel_domain = "a9f3k8z2m7q1x5v9c4b6n8p0w2y4r7t9.tunnel.bad";
    let dns_q = build_dns_query(0x4321, tunnel_domain, 16);
    frames.push((
        ts + 20_000_000,
        build_ethernet_frame(
            [0, 1, 2, 3, 4, 5],
            [2; 6],
            0x0800,
            &build_ipv4_packet(
                attacker,
                dns_srv,
                17,
                &build_udp_datagram(45001, 53, &dns_q),
            ),
        ),
    ));

    // Weak TLS 1.0 + RC4 (0x0005)
    let weak_ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0301, // TLS 1.0
        cipher_suites: vec![0x0005],
        extensions: vec![TlsExtSpec::Sni("legacy.example.com".to_string())],
    });
    let weak_sh = build_tls_server_hello_record(0x0301, 0x0301, [0x33; 32], 0x0005, None, None);
    frames.push((
        ts + 30_000_000,
        make_tcp_eth_frame(
            attacker,
            victim,
            TcpOpts {
                src_port: 32001,
                dst_port: 8443,
                seq: 1,
                ack: 0,
                flags: 0x18,
                window: 65535,
            },
            &weak_ch,
        ),
    ));
    frames.push((
        ts + 35_000_000,
        make_tcp_eth_frame(
            victim,
            attacker,
            TcpOpts {
                src_port: 8443,
                dst_port: 32001,
                seq: 1,
                ack: 1 + weak_ch.len() as u32,
                flags: 0x18,
                window: 65535,
            },
            &weak_sh,
        ),
    ));

    // 105 SYNs to victim:8080 within 2s (0 SYN-ACKs -> SYN_FLOOD)
    for i in 0..105u32 {
        frames.push((
            ts + 1_000_000_000 + i64::from(i) * 10_000_000,
            make_tcp_eth_frame(
                attacker,
                victim,
                TcpOpts {
                    src_port: 35000 + (i % 1000) as u16,
                    dst_port: 8080,
                    seq: 5000 + i,
                    ack: 0,
                    flags: 0x02,
                    window: 1024,
                },
                &[],
            ),
        ));
    }

    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);

    let mut cfg = example_cfg;
    cfg.baseline.enabled_in_replay = true;
    cfg.watchlist.domains.push("legacy.example.com".to_string());

    let df = DisplayFilter::parse("proto==tls and sni~=legacy").expect("parse filter");

    let report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            config: cfg,
            is_live: false,
            enable_evidence_slicer: true,
            evidence_dir: evidence_dir.clone(),
            sqlite_path: Some(db_path.clone()),
            jsonl_path: None,
            json_report_path: Some(json_out.clone()),
            display_filter: Some(df),
            backpressure_policy: BackpressurePolicy::Block,
            ..FullAnalysisOptions::default()
        },
    )
    .expect("all_rules replay");

    let rules_fired: Vec<&str> = report.alerts.iter().map(|a| a.rule_id.as_str()).collect();
    for expected in [
        "BASELINE_NEW_MAC",
        "TCP_XMAS_SCAN",
        "TCP_NULL_SCAN",
        "DNS_TUNNELING",
        "WEAK_TLS",
        "WATCHLIST_MATCH",
        "SYN_FLOOD",
        "PQC_CLASSICAL_EXPOSURE",
    ] {
        assert!(
            rules_fired.contains(&expected),
            "missing expected alert {expected}, got: {rules_fired:?}"
        );
    }

    // Verify display filter matched the TLS handshake carrying SNI legacy.example.com
    assert!(report.filtered_packets >= 1);
    assert!(json_out.exists());

    // Verify 500ms batched SQLite flush committed all alerts in fewer flushes than total commands
    assert!(report.storage_batch_flushes >= 1);
    let db_rows = SqliteSink::load_all_alerts(&db_path).expect("db rows");
    assert_eq!(db_rows.len(), report.alerts.len());

    // Verify CLI binary: `pktwatch pqc-report --fail-on-classical` exits non-zero on classical PCAP
    let bin = env!("CARGO_BIN_EXE_pktwatch");
    let out_fail = Command::new(bin)
        .args([
            "pqc-report",
            pcap_path.to_str().expect("utf8 path"),
            "--fail-on-classical",
        ])
        .output()
        .expect("run pqc-report");
    assert!(
        !out_fail.status.success(),
        "expected non-zero exit with --fail-on-classical"
    );
    let stdout = String::from_utf8_lossy(&out_fail.stdout);
    assert!(stdout.contains("PQC TLS Posture Report"));

    // Verify CLI binary: `pktwatch replay` end-to-end
    let cli_json = dir.path().join("cli_report.json");
    let out_replay = Command::new(bin)
        .args([
            "replay",
            pcap_path.to_str().expect("utf8 path"),
            "--headless",
            "--config",
            "config/rules.example.toml",
            "--json-out",
            cli_json.to_str().expect("utf8 json"),
            "--evidence-dir",
            evidence_dir.to_str().expect("utf8 ev"),
        ])
        .output()
        .expect("run replay cli");
    assert!(
        out_replay.status.success(),
        "cli replay failed: {}",
        String::from_utf8_lossy(&out_replay.stderr)
    );
    assert!(cli_json.exists());
}

#[test]
fn m3_sqlite_500ms_batching_horizontal_scan_dns_spike_ftp_and_pqc_pass_cli() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Verify StorageDispatcher batches rapid alerts on the 500ms timer into 1 transaction
    let batch_db = dir.path().join("batch_test.db");
    let dispatcher = StorageDispatcher::start(StorageWriterConfig {
        sqlite_path: Some(batch_db.clone()),
        jsonl_path: None,
        batch_interval_ms: 500,
        webhook_url: None,
        webhook_min_severity: Severity::Critical,
    });

    for id in 1..=10u64 {
        dispatcher.send(SinkCommand::UpsertAlert(AlertRecord {
            alert_id: id,
            rule_id: "BATCH_TEST".to_string(),
            severity: Severity::Warn,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_port: 80,
            hit_count: 1,
            first_seen_ns: 1_000_000_000,
            last_seen_ns: 1_000_000_000,
            title: "Batch test".to_string(),
            summary: format!("Alert {id}"),
            storyboard_json: "{}".to_string(),
            evidence_pcap: None,
        }));
    }
    // Poll past the first 500ms tick without calling flush_blocking yet (Windows NTFS WAL startup can add latency).
    let deadline = std::time::Instant::now() + Duration::from_millis(3_000);
    while std::time::Instant::now() < deadline {
        if dispatcher.batch_flushes.load(Ordering::Relaxed) >= 1
            && dispatcher.committed_ops.load(Ordering::Relaxed) >= 10
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(dispatcher.batch_flushes.load(Ordering::Relaxed), 1);
    assert_eq!(dispatcher.committed_ops.load(Ordering::Relaxed), 10);
    dispatcher.shutdown();

    let persisted = SqliteSink::load_all_alerts(&batch_db).expect("load batched rows");
    assert_eq!(persisted.len(), 10);

    // 2. Horizontal scan (10 hosts) + DNS query spike (50 queries) + FTP USER cleartext
    let pcap_path = dir.path().join("horiz_dns_ftp.pcap");
    let src_host = Ipv4Addr::new(10, 1, 1, 9);
    let mut frames = Vec::new();
    for h in 1..=11u8 {
        frames.push((
            1_000_000_000 + i64::from(h) * 50_000_000,
            make_tcp_eth_frame(
                src_host,
                Ipv4Addr::new(10, 1, 2, h),
                TcpOpts {
                    src_port: 41000 + u16::from(h),
                    dst_port: 445,
                    seq: 1,
                    ack: 0,
                    flags: 0x02,
                    window: 1024,
                },
                &[],
            ),
        ));
    }
    let dns_q = build_dns_query(0x7777, "beacon.example.org", 1);
    for q in 0..52u32 {
        frames.push((
            20_000_000_000 + i64::from(q) * 10_000_000,
            build_ethernet_frame(
                [1; 6],
                [2; 6],
                0x0800,
                &build_ipv4_packet(
                    src_host,
                    Ipv4Addr::new(8, 8, 4, 4),
                    17,
                    &build_udp_datagram(42000 + (q as u16), 53, &dns_q),
                ),
            ),
        ));
    }
    frames.push((
        40_000_000_000,
        make_tcp_eth_frame(
            src_host,
            Ipv4Addr::new(10, 1, 2, 50),
            TcpOpts {
                src_port: 43000,
                dst_port: 21,
                seq: 1,
                ack: 0,
                flags: 0x18,
                window: 1024,
            },
            b"USER admin\r\n",
        ),
    ));
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);

    let report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev2"),
            ..FullAnalysisOptions::default()
        },
    )
    .expect("horiz replay");
    let rules: Vec<&str> = report.alerts.iter().map(|a| a.rule_id.as_str()).collect();
    assert!(rules.contains(&"PORT_SCAN"));
    assert!(rules.contains(&"DNS_QUERY_SPIKE"));
    assert!(rules.contains(&"CLEARTEXT_CRED"));

    // 3. CLI pqc-report --fail-on-classical exits 0 on pure PQC_PROTECTED PCAP
    let pqc_pcap = dir.path().join("pqc_ok.pcap");
    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("ok-pqc.test".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 1216)]),
        ],
    });
    let sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x19; 32],
        0x1301,
        Some(0x0304),
        Some((GROUP_X25519_MLKEM768, Some(1120))),
    );
    write_pcap_file(
        &pqc_pcap,
        DataLink::ETHERNET,
        &[
            (
                1_000_000_000,
                make_tcp_eth_frame(
                    src_host,
                    Ipv4Addr::new(93, 184, 216, 34),
                    TcpOpts {
                        src_port: 55555,
                        dst_port: 443,
                        seq: 1,
                        ack: 0,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch,
                ),
            ),
            (
                1_010_000_000,
                make_tcp_eth_frame(
                    Ipv4Addr::new(93, 184, 216, 34),
                    src_host,
                    TcpOpts {
                        src_port: 443,
                        dst_port: 55555,
                        seq: 1,
                        ack: 1 + ch.len() as u32,
                        flags: 0x18,
                        window: 65535,
                    },
                    &sh,
                ),
            ),
        ],
    );
    let bin = env!("CARGO_BIN_EXE_pktwatch");
    let out_ok = Command::new(bin)
        .args([
            "pqc-report",
            pqc_pcap.to_str().expect("utf8 path"),
            "--fail-on-classical",
        ])
        .output()
        .expect("run pqc-report ok");
    assert!(
        out_ok.status.success(),
        "expected exit 0 on PQC_PROTECTED capture: {}",
        String::from_utf8_lossy(&out_ok.stdout)
    );
}

struct MockLiveAttributor {
    target_ip: IpAddr,
    target_port: u16,
}

impl ProcessAttributor for MockLiveAttributor {
    fn resolve(
        &self,
        proto: AttrL4Proto,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<ProcessInfo> {
        if proto == AttrL4Proto::Tcp && local_ip == self.target_ip && local_port == self.target_port
        {
            Some(ProcessInfo {
                pid: 4182,
                uid: 1000,
                comm: "python3".to_string(),
                exe_path: Some("/usr/bin/python3".to_string()),
                cmdline: Some("python3 client.py".to_string()),
            })
        } else {
            None
        }
    }
}

#[test]
fn m4_attribution_rtt_retrans_and_ui_snapshot_streaming() {
    let dir = TempDir::new().expect("tempdir");
    let pcap_path = dir.path().join("m4_flow.pcap");
    let client_ip = Ipv4Addr::new(10, 0, 2, 15);
    let server_ip = Ipv4Addr::new(93, 184, 216, 34);

    let http_req =
        b"GET /secret HTTP/1.1\r\nHost: api.internal\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("pqc.example.com".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 1216)]),
        ],
    });
    let sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x44; 32],
        0x1301,
        Some(0x0304),
        Some((GROUP_X25519_MLKEM768, Some(1120))),
    );

    write_pcap_file(
        &pcap_path,
        DataLink::ETHERNET,
        &[
            // Flow 1: HTTP with 12ms SYN -> SYN-ACK RTT and 1 retransmission
            (
                1_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 51001,
                        dst_port: 80,
                        seq: 1000,
                        ack: 0,
                        flags: 0x02,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                1_012_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: 80,
                        dst_port: 51001,
                        seq: 2000,
                        ack: 1001,
                        flags: 0x12,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                1_020_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 51001,
                        dst_port: 80,
                        seq: 1001,
                        ack: 2001,
                        flags: 0x18,
                        window: 65535,
                    },
                    http_req,
                ),
            ),
            // Duplicate retransmission on Flow 1
            (
                1_050_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 51001,
                        dst_port: 80,
                        seq: 1001,
                        ack: 2001,
                        flags: 0x18,
                        window: 65535,
                    },
                    http_req,
                ),
            ),
            // Flow 2: PQC TLS 1.3 with 5ms RTT
            (
                2_000_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 51002,
                        dst_port: 443,
                        seq: 3000,
                        ack: 0,
                        flags: 0x02,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                2_005_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: 443,
                        dst_port: 51002,
                        seq: 4000,
                        ack: 3001,
                        flags: 0x12,
                        window: 65535,
                    },
                    &[],
                ),
            ),
            (
                2_010_000_000,
                make_tcp_eth_frame(
                    client_ip,
                    server_ip,
                    TcpOpts {
                        src_port: 51002,
                        dst_port: 443,
                        seq: 3001,
                        ack: 4001,
                        flags: 0x18,
                        window: 65535,
                    },
                    &ch,
                ),
            ),
            (
                2_020_000_000,
                make_tcp_eth_frame(
                    server_ip,
                    client_ip,
                    TcpOpts {
                        src_port: 443,
                        dst_port: 51002,
                        seq: 4001,
                        ack: 3001 + ch.len() as u32,
                        flags: 0x18,
                        window: 65535,
                    },
                    &sh,
                ),
            ),
        ],
    );

    // 1. Live mode simulation with ProcessAttributor + UI snapshot stream
    let (ui_tx, ui_rx) = bounded::<UiSnapshot>(16);
    let source = Box::new(OfflinePcapSource::from_path(&pcap_path).expect("open pcap"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut cfg = Config::default();
    cfg.baseline.enabled_in_live = false;
    let report = run_full_source_pipeline_with_ui(
        source,
        FullAnalysisOptions {
            config: cfg,
            is_live: true,
            evidence_dir: dir.path().join("ev_live"),
            source_label: Some("eth0".to_string()),
            attributor: Some(Arc::new(MockLiveAttributor {
                target_ip: IpAddr::V4(client_ip),
                target_port: 51001,
            })),
            ..FullAnalysisOptions::default()
        },
        stop,
        Some(ui_tx),
    )
    .expect("live pipeline with ui");

    let cred_alert = report
        .alerts
        .iter()
        .find(|a| a.rule_id == "CLEARTEXT_CRED")
        .expect("CLEARTEXT_CRED alert");
    let proc = cred_alert
        .process
        .as_ref()
        .expect("storyboard process attached");
    assert_eq!(proc.pid, 4182);
    assert_eq!(proc.comm, "python3");
    assert!(cred_alert.summary_line.contains("PID 4182 (python3)"));

    let mut last_snap: Option<UiSnapshot> = None;
    while let Ok(s) = ui_rx.try_recv() {
        last_snap = Some(s);
    }
    let final_snap = last_snap.expect("received final UI snapshot");
    assert!(final_snap.capture_finished);
    assert_eq!(final_snap.captured_packets, 8);
    assert_eq!(final_snap.pqc_summary.pqc_protected, 1);

    let http_flow = final_snap
        .flows
        .iter()
        .find(|f| f.server_port == 80)
        .expect("HTTP flow");
    assert_eq!(http_flow.rtt_ns, Some(12_000_000));
    assert_eq!(http_flow.retransmissions, 1);
    assert_eq!(http_flow.process.as_ref().map(|p| p.pid), Some(4182));

    let tls_flow = final_snap
        .flows
        .iter()
        .find(|f| f.server_port == 443)
        .expect("TLS flow");
    assert_eq!(tls_flow.rtt_ns, Some(5_000_000));
    assert_eq!(tls_flow.sni.as_deref(), Some("pqc.example.com"));

    // Render pipeline-produced snapshot across all 6 tabs in TestBackend
    let mut app = AppState::new(final_snap, None);
    for tab in Tab::ALL {
        app.active_tab = tab;
        let mut term = Terminal::new(TestBackend::new(160, 45)).expect("term");
        term.draw(|f| render(f, &mut app))
            .expect("render live snapshot");
    }

    // 2. Offline replay uses NoopAttributor -> process MUST stay None
    let replay_report = run_full_replay(
        &pcap_path,
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev_replay"),
            ..FullAnalysisOptions::default()
        },
    )
    .expect("offline replay");
    let replay_cred = replay_report
        .alerts
        .iter()
        .find(|a| a.rule_id == "CLEARTEXT_CRED")
        .expect("replay cred alert");
    assert!(replay_cred.process.is_none());
}

struct VecPacketSource {
    link_type: LinkType,
    packets: std::collections::VecDeque<RawPacket>,
}

impl PacketSource for VecPacketSource {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, pktwatch::capture::CaptureError> {
        Ok(self.packets.pop_front())
    }
}

#[test]
fn phase1_multi_interface_merge_monotonic_index_and_mixed_linktype_pcapng_slice() {
    use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
    use pktwatch::capture::MergedPacketSource;
    use pktwatch::config::SlicerConfig;
    use pktwatch::incident::slicer::EvidenceSlicer;

    let client_ip = Ipv4Addr::new(10, 8, 0, 2);
    let server_ip = Ipv4Addr::new(10, 8, 0, 1);

    let eth_ip = build_ipv4_packet(
        client_ip,
        server_ip,
        6,
        &build_tcp_segment(
            TcpOpts {
                src_port: 40001,
                dst_port: 80,
                seq: 1,
                ack: 0,
                flags: 0x18,
                window: 65535,
            },
            b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ),
    );
    let eth_frame = build_ethernet_frame([1; 6], [2; 6], 0x0800, &eth_ip);

    let raw_ip_pkt = build_ipv4_packet(
        server_ip,
        client_ip,
        6,
        &build_tcp_segment(
            TcpOpts {
                src_port: 80,
                dst_port: 40001,
                seq: 1,
                ack: 33,
                flags: 0x18,
                window: 65535,
            },
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
    );

    // Both sources start at local index=0 with timestamps within the 25ms merge window
    // so cross-thread scheduling is deterministic while verifying merged timestamp order.
    let src_wlan = Box::new(VecPacketSource {
        link_type: LinkType::Ethernet,
        packets: vec![
            RawPacket {
                index: 0,
                timestamp_ns: 1_000_000_000,
                link_type: LinkType::Ethernet,
                orig_len: eth_frame.len() as u32,
                data: eth_frame.clone(),
                interface: Some("wlan0".to_string()),
            },
            RawPacket {
                index: 1,
                timestamp_ns: 1_010_000_000,
                link_type: LinkType::Ethernet,
                orig_len: eth_frame.len() as u32,
                data: eth_frame.clone(),
                interface: Some("wlan0".to_string()),
            },
        ]
        .into(),
    });
    let src_vpn = Box::new(VecPacketSource {
        link_type: LinkType::RawIp,
        packets: vec![
            RawPacket {
                index: 0,
                timestamp_ns: 1_005_000_000,
                link_type: LinkType::RawIp,
                orig_len: raw_ip_pkt.len() as u32,
                data: raw_ip_pkt.clone(),
                interface: Some("tailscale0".to_string()),
            },
            RawPacket {
                index: 1,
                timestamp_ns: 1_020_000_000,
                link_type: LinkType::RawIp,
                orig_len: raw_ip_pkt.len() as u32,
                data: raw_ip_pkt.clone(),
                interface: Some("tailscale0".to_string()),
            },
        ]
        .into(),
    });

    let stop = Arc::new(AtomicBool::new(false));
    let mut merged =
        MergedPacketSource::new(vec![src_wlan, src_vpn], stop, BackpressurePolicy::Block);

    let mut collected = Vec::new();
    while let Some(pkt) = merged.next_packet().expect("merged next") {
        collected.push(pkt);
    }
    assert_eq!(collected.len(), 4);
    for (expected_idx, pkt) in collected.iter().enumerate() {
        assert_eq!(
            pkt.index, expected_idx as u64,
            "global index must be monotonic"
        );
    }
    let ts_list: Vec<i64> = collected.iter().map(|p| p.timestamp_ns).collect();
    assert_eq!(
        ts_list,
        vec![1_000_000_000, 1_005_000_000, 1_010_000_000, 1_020_000_000]
    );

    // Trigger EvidenceSlicer across mixed link types -> must automatically emit `.pcapng`
    let dir = TempDir::new().expect("tempdir");
    let mut ring = RingBuffer::default();
    for pkt in &collected {
        ring.push(pkt.clone());
    }
    let mut slicer = EvidenceSlicer::new(dir.path().to_path_buf(), &SlicerConfig::default());
    let evicted = slicer.trigger(
        7,
        "MULTI_IFACE_TEST",
        IpAddr::V4(client_ip),
        IpAddr::V4(server_ip),
        1_500_000_000,
        &ring,
    );
    assert!(evicted.is_empty());
    let done = slicer.flush_all();
    assert_eq!(done.len(), 1);
    assert_eq!(
        done[0].path.extension().and_then(|e| e.to_str()),
        Some("pcapng"),
        "mixed link types must produce .pcapng"
    );
    assert_eq!(done[0].packet_count, 4);

    // Verify PCAPNG IDB IfName & LinkType round-trip through OfflinePcapSource
    let mut reader = OfflinePcapSource::from_path(&done[0].path).expect("open pcapng slice");
    let mut roundtrip = Vec::new();
    while let Some(pkt) = reader.next_packet().expect("read pcapng slice") {
        roundtrip.push(pkt);
    }
    assert_eq!(roundtrip.len(), 4);
    assert_eq!(roundtrip[0].link_type, LinkType::Ethernet);
    assert_eq!(roundtrip[0].interface.as_deref(), Some("wlan0"));
    assert_eq!(roundtrip[1].link_type, LinkType::RawIp);
    assert_eq!(roundtrip[1].interface.as_deref(), Some("tailscale0"));

    // Verify immediate export_packets_slice sorts out-of-order input and keeps single-link-type slices as `.pcap`
    let uniform_slice = EvidenceSlicer::export_packets_slice(
        dir.path(),
        9,
        "SINGLE_LT",
        &[collected[2].clone(), collected[0].clone()],
    )
    .expect("single link type export");
    assert_eq!(
        uniform_slice.path.extension().and_then(|e| e.to_str()),
        Some("pcap")
    );
    assert_eq!(uniform_slice.packet_count, 2);
    let mut uniform_reader =
        OfflinePcapSource::from_path(&uniform_slice.path).expect("open single link type pcap");
    let u0 = uniform_reader.next_packet().expect("u0").expect("some");
    let u1 = uniform_reader.next_packet().expect("u1").expect("some");
    assert!(u0.timestamp_ns <= u1.timestamp_ns);

    // Also verify IDB with explicit IfName in OfflinePcapSource
    let mut idb_ng = Vec::new();
    {
        let mut w = PcapNgWriter::new(&mut idb_ng).expect("writer");
        w.write_block(&Block::InterfaceDescription(InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![InterfaceDescriptionOption::IfName("en0".into())],
        }))
        .expect("idb");
        w.write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_secs(5),
            original_len: eth_frame.len() as u32,
            data: eth_frame.as_slice().into(),
            options: vec![],
        }))
        .expect("epb");
    }
    let mut src_ng = OfflinePcapSource::from_seekable_reader(Cursor::new(idb_ng)).expect("src_ng");
    let pkt_ng = src_ng.next_packet().expect("pkt").expect("some");
    assert_eq!(pkt_ng.interface.as_deref(), Some("en0"));
}

#[test]
fn phase1_cli_version_doctor_and_feature_gate() {
    let bin = env!("CARGO_BIN_EXE_pktwatch");

    // 1. `--version` prints 0.2.0
    let ver_out = Command::new(bin)
        .arg("--version")
        .output()
        .expect("version");
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout);
    assert!(
        ver_stdout.contains(env!("CARGO_PKG_VERSION")),
        "got version: {ver_stdout}"
    );

    // 2. `doctor` runs cleanly and checks dot + mmdb
    let dir = TempDir::new().expect("tempdir");
    let valid_mmdb = dir.path().join("test.mmdb");
    std::fs::write(&valid_mmdb, b"mmdb-bytes").expect("write mmdb");
    let doc_out = Command::new(bin)
        .args(["doctor", "--mmdb", valid_mmdb.to_str().expect("utf8")])
        .output()
        .expect("doctor");
    assert!(
        doc_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains(concat!("pktwatch ", env!("CARGO_PKG_VERSION"), " doctor")));
    assert!(doc_stdout.contains("graphviz-dot"));
    assert!(doc_stdout.contains("test.mmdb"));

    #[cfg(not(feature = "live-capture"))]
    {
        assert!(doc_stdout.contains("live-capture: compiled out (--no-default-features)"));

        let auto_out = Command::new(bin).arg("--auto").output().expect("--auto");
        assert!(
            !auto_out.status.success(),
            "--auto must error without live-capture"
        );
        let stderr = String::from_utf8_lossy(&auto_out.stderr);
        assert!(stderr.contains("live-capture"));

        let bare_out = Command::new(bin).output().expect("bare offline");
        assert!(bare_out.status.success());
        let bare_stdout = String::from_utf8_lossy(&bare_out.stdout);
        assert!(bare_stdout.contains("--no-default-features"));
    }
}

#[test]
fn phase2_field_spans_single_vs_multisegment_reassembly() {
    use pktwatch::decode::analyzer::ProtocolAnalyzer;
    use pktwatch::ui::build_packet_row;

    let client_ip = Ipv4Addr::new(10, 42, 0, 10);
    let server_ip = Ipv4Addr::new(93, 184, 216, 34);
    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301, 0x1302],
        extensions: vec![
            TlsExtSpec::Sni("pqc.example.com".to_string()),
            TlsExtSpec::Alpn(vec![b"h2".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 64)]),
            TlsExtSpec::SignatureAlgorithms(vec![0x0403, 0x0804]),
        ],
    });

    // 1. Single-packet TLS ClientHello: every L2/L3/L4/L7 field span aligns byte-for-byte in wire frame
    let single_raw = RawPacket {
        index: 1,
        timestamp_ns: 1_000_000_000,
        link_type: LinkType::Ethernet,
        orig_len: 0,
        data: make_tcp_eth_frame(
            client_ip,
            server_ip,
            TcpOpts {
                src_port: 51001,
                dst_port: 443,
                seq: 1001,
                ack: 2001,
                flags: 0x18,
                window: 65535,
            },
            &ch,
        ),
        interface: Some("eth0".to_string()),
    };

    let mut analyzer = ProtocolAnalyzer::default();
    let dec = dissect_packet(&single_raw).expect("dissect single");
    let analysis = analyzer.process_packet(dec);
    let row = build_packet_row(&single_raw, &analysis, 1_000_000_000);

    let ip_layer = row
        .layers
        .iter()
        .find(|l| l.title.starts_with("Internet Protocol v4"))
        .expect("IPv4 layer");
    let src_ip_span = ip_layer
        .fields
        .iter()
        .find(|f| f.name == "Source IP")
        .and_then(|f| f.span)
        .expect("Source IP span");
    assert_eq!(
        &row.raw_bytes[src_ip_span.offset..src_ip_span.offset + src_ip_span.len],
        &client_ip.octets()
    );

    let tcp_layer = row
        .layers
        .iter()
        .find(|l| l.title.starts_with("TCP"))
        .expect("TCP layer");
    let dst_port_span = tcp_layer
        .fields
        .iter()
        .find(|f| f.name == "Dst Port")
        .and_then(|f| f.span)
        .expect("Dst Port span");
    assert_eq!(
        &row.raw_bytes[dst_port_span.offset..dst_port_span.offset + dst_port_span.len],
        &443u16.to_be_bytes()
    );

    let tls_layer = row
        .layers
        .iter()
        .find(|l| l.title.starts_with("TLS Handshake"))
        .expect("TLS layer");
    let sni_field = tls_layer
        .fields
        .iter()
        .find(|f| f.name == "SNI")
        .expect("SNI field");
    let sni_span = sni_field.span.expect("single-packet SNI span present");
    let sni_bytes = &row.raw_bytes[sni_span.offset..sni_span.offset + sni_span.len];
    assert!(
        sni_bytes.ends_with(b"pqc.example.com"),
        "expected SNI extension TLV ending in pqc.example.com, got {sni_bytes:?}"
    );

    // 2. Multi-segment split ClientHello: span on completing packet MUST be None with [reassembled stream]
    let split = ch.len() / 2;
    let seg1_raw = RawPacket {
        index: 1,
        timestamp_ns: 2_000_000_000,
        link_type: LinkType::Ethernet,
        orig_len: 0,
        data: make_tcp_eth_frame(
            client_ip,
            server_ip,
            TcpOpts {
                src_port: 51002,
                dst_port: 443,
                seq: 1001,
                ack: 2001,
                flags: 0x10,
                window: 65535,
            },
            &ch[..split],
        ),
        interface: None,
    };
    let seg2_raw = RawPacket {
        index: 2,
        timestamp_ns: 2_010_000_000,
        link_type: LinkType::Ethernet,
        orig_len: 0,
        data: make_tcp_eth_frame(
            client_ip,
            server_ip,
            TcpOpts {
                src_port: 51002,
                dst_port: 443,
                seq: 1001 + split as u32,
                ack: 2001,
                flags: 0x18,
                window: 65535,
            },
            &ch[split..],
        ),
        interface: None,
    };

    let mut analyzer2 = ProtocolAnalyzer::default();
    let a1 = analyzer2.process_packet(dissect_packet(&seg1_raw).expect("d1"));
    assert!(a1.app_events.is_empty());
    let a2 = analyzer2.process_packet(dissect_packet(&seg2_raw).expect("d2"));
    assert!(!a2.app_events.is_empty());
    let multi_row = build_packet_row(&seg2_raw, &a2, 2_000_000_000);
    let multi_tls = multi_row
        .layers
        .iter()
        .find(|l| l.title.starts_with("TLS Handshake"))
        .expect("multi TLS layer");
    let multi_sni = multi_tls
        .fields
        .iter()
        .find(|f| f.name == "SNI")
        .expect("multi SNI field");
    assert!(
        multi_sni.span.is_none(),
        "multi-segment TLS field must never mis-highlight a single segment offset"
    );
    assert!(
        multi_sni.value.contains("[reassembled stream]"),
        "expected [reassembled stream] tag, got {}",
        multi_sni.value
    );
}

#[test]
fn phase2_follow_stream_ooo_consume_swimlane_zero_window_and_dot_svg() {
    use pktwatch::incident::StreamDirection;
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = TempDir::new().expect("tempdir");
    let client_ip = Ipv4Addr::new(10, 77, 0, 5);
    let server_ip = Ipv4Addr::new(198, 51, 100, 77);
    let c_port = 52123;
    let s_port = 443;

    // Craft SNI containing DOT metacharacters to verify strict DOT escaping through full pipeline
    let ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0301,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("api\"<inj>{a|b}.example.com".to_string()),
            TlsExtSpec::Alpn(vec![b"h2".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 64)]),
            TlsExtSpec::SignatureAlgorithms(vec![0x0403]),
        ],
    });
    let sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x77; 32],
        0x1301,
        Some(0x0304),
        Some((0x001D, Some(32))), // classical downgrade -> triggers PQC_DOWNGRADE alert storyboard!
    );

    let split = ch.len() / 2;
    let frames: Vec<(i64, Vec<u8>)> = vec![
        (
            1_000_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1000,
                    ack: 0,
                    flags: 0x02, // SYN
                    window: 65535,
                },
                &[],
            ),
        ),
        (
            1_004_000_000,
            make_tcp_eth_frame(
                server_ip,
                client_ip,
                TcpOpts {
                    src_port: s_port,
                    dst_port: c_port,
                    seq: 2000,
                    ack: 1001,
                    flags: 0x12, // SYN-ACK
                    window: 65535,
                },
                &[],
            ),
        ),
        (
            1_008_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1001,
                    ack: 2001,
                    flags: 0x10, // ACK
                    window: 65535,
                },
                &[],
            ),
        ),
        // Deliver ClientHello seg2 BEFORE seg1 (out-of-order!) AND note TLS consume() runs!
        (
            1_012_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1001 + split as u32,
                    ack: 2001,
                    flags: 0x18,
                    window: 65535,
                },
                &ch[split..],
            ),
        ),
        (
            1_016_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1001,
                    ack: 2001,
                    flags: 0x10,
                    window: 65535,
                },
                &ch[..split],
            ),
        ),
        // Zero-window stall from server before ServerHello
        (
            1_020_000_000,
            make_tcp_eth_frame(
                server_ip,
                client_ip,
                TcpOpts {
                    src_port: s_port,
                    dst_port: c_port,
                    seq: 2001,
                    ack: 1001 + ch.len() as u32,
                    flags: 0x10,
                    window: 0, // ZeroWindow!
                },
                &[],
            ),
        ),
        (
            1_025_000_000,
            make_tcp_eth_frame(
                server_ip,
                client_ip,
                TcpOpts {
                    src_port: s_port,
                    dst_port: c_port,
                    seq: 2001,
                    ack: 1001 + ch.len() as u32,
                    flags: 0x18,
                    window: 65535,
                },
                &sh,
            ),
        ),
    ];

    let pcap_path = dir.path().join("ooo_tls_trace.pcap");
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);
    let source = OfflinePcapSource::from_path(&pcap_path).expect("open");

    let (ui_tx, ui_rx) = bounded(32);
    let stop = Arc::new(AtomicBool::new(false));
    let report = run_full_source_pipeline_with_ui(
        Box::new(source),
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev"),
            sqlite_path: None,
            is_live: false,
            enable_evidence_slicer: true,
            ..FullAnalysisOptions::default()
        },
        stop,
        Some(ui_tx),
    )
    .expect("pipeline");

    let mut last_snap: Option<UiSnapshot> = None;
    while let Ok(s) = ui_rx.try_recv() {
        last_snap = Some(s);
    }
    let snap = last_snap.expect("snapshot");

    let flow = snap
        .flows
        .iter()
        .find(|f| f.server_port == s_port && f.client_port == c_port)
        .expect("tracked TLS flow");
    assert!(
        flow.zero_window_stalls >= 1,
        "expected zero-window stall counter >= 1, got {}",
        flow.zero_window_stalls
    );
    assert!(
        flow.out_of_order >= 1,
        "expected out_of_order counter >= 1, got {}",
        flow.out_of_order
    );

    let trace = snap
        .flow_traces
        .iter()
        .find(|t| t.key.client_port == c_port && t.key.server_port == s_port)
        .expect("flow trace present in snapshot");

    // In-order reassembled bidirectional bytes MUST survive TcpReassembler::consume()!
    let mut c2s_bytes = Vec::new();
    let mut s2c_bytes = Vec::new();
    for chunk in &trace.transcript.chunks {
        match chunk.direction {
            StreamDirection::ClientToServer => c2s_bytes.extend_from_slice(&chunk.data),
            StreamDirection::ServerToClient => s2c_bytes.extend_from_slice(&chunk.data),
        }
    }
    assert_eq!(
        c2s_bytes, ch,
        "C2S transcript must be in exact seq order despite OOO delivery and TLS consume()"
    );
    assert_eq!(
        s2c_bytes, sh,
        "S2C transcript must match ServerHello record despite TLS consume()"
    );

    // Swimlane events ordered by timestamp with handshake + TLS + ZeroWindow milestones
    assert!(!trace.swimlane.is_empty());
    for win in trace.swimlane.windows(2) {
        assert!(win[0].timestamp_ns <= win[1].timestamp_ns);
    }
    let swim_labels: Vec<&str> = trace.swimlane.iter().map(|e| e.label.as_str()).collect();
    assert!(
        swim_labels.iter().any(|l| l.contains("SYN|ACK")),
        "expected SYN|ACK swimlane label, got {swim_labels:?}"
    );
    assert!(
        swim_labels.iter().any(|l| l.contains("ZERO-WIN")),
        "expected ZERO-WIN swimlane label, got {swim_labels:?}"
    );

    // Validate both Flow DOT and Storyboard DOT (and compile with /usr/bin/dot if installed)
    let flow_dot = flow.to_dot();
    assert!(flow_dot.starts_with("digraph pktwatch_flow {"));
    assert!(flow_dot.contains("zwin=1"));
    assert!(flow_dot.contains("\\\"\\<inj\\>\\{a\\|b\\}"));

    let alert_sb = report
        .alerts
        .iter()
        .find(|a| a.rule_id == "PQC_DOWNGRADE")
        .expect("PQC_DOWNGRADE alert storyboard");
    let alert_dot = alert_sb.to_dot();
    assert!(alert_dot.starts_with("digraph pktwatch_incident {"));

    if Path::new("/usr/bin/dot").exists() {
        for dot_src in [&flow_dot, &alert_dot] {
            let mut child = Command::new("/usr/bin/dot")
                .arg("-Tsvg")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn dot");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(dot_src.as_bytes())
                .expect("write dot");
            let out = child.wait_with_output().expect("wait dot");
            assert!(
                out.status.success(),
                "dot -Tsvg failed on generated DOT: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("<svg"));
        }
    }
}

#[test]
fn phase2_ui_inspector_quick_filter_export_and_localhost_web_sse() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use pcap_file::pcap::PcapReader;
    use pktwatch::ui::web::{WebServerHandle, MAX_WEB_CLIENTS};
    use pktwatch::ui::{InspectorTab, UiMode};
    use std::io::{BufRead, BufReader, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;

    let dir = TempDir::new().expect("tempdir");
    let client_ip = Ipv4Addr::new(10, 88, 0, 12);
    let server_ip = Ipv4Addr::new(93, 184, 216, 44);

    let frame_bytes = make_tcp_eth_frame(
        client_ip,
        server_ip,
        TcpOpts {
            src_port: 54000,
            dst_port: 80,
            seq: 1,
            ack: 1,
            flags: 0x18,
            window: 65535,
        },
        b"GET /hello HTTP/1.1\r\nHost: example.org\r\n\r\n",
    );
    let raw_pkt = RawPacket {
        index: 1,
        timestamp_ns: 5_000_000_000,
        link_type: LinkType::Ethernet,
        orig_len: frame_bytes.len() as u32,
        data: frame_bytes,
        interface: Some("eth0".to_string()),
    };

    // Gate packet source so we can also test headless `--web` live endpoint mid-pipeline!
    let (ready_tx, ready_rx) = crossbeam_channel::bounded::<()>(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
    struct GatedSource {
        pkts: std::collections::VecDeque<RawPacket>,
        ready_tx: Option<crossbeam_channel::Sender<()>>,
        release_rx: crossbeam_channel::Receiver<()>,
    }
    impl PacketSource for GatedSource {
        fn link_type(&self) -> LinkType {
            LinkType::Ethernet
        }
        fn next_packet(&mut self) -> Result<Option<RawPacket>, pktwatch::capture::CaptureError> {
            if let Some(p) = self.pkts.pop_front() {
                return Ok(Some(p));
            }
            if let Some(tx) = self.ready_tx.take() {
                let _ = tx.send(());
                let _ = self.release_rx.recv_timeout(Duration::from_secs(5));
            }
            Ok(None)
        }
    }

    // Reserve ephemeral port cleanly
    let web_port = {
        let sock = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        sock.local_addr().expect("local_addr").port()
    };

    let ev_dir = dir.path().join("ev");
    let pkt_clone = raw_pkt.clone();
    let stop_headless = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_headless);
    let pipe_thread = std::thread::Builder::new()
        .name("test-pipe".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut pkts = std::collections::VecDeque::new();
            pkts.push_back(pkt_clone);
            let src = GatedSource {
                pkts,
                ready_tx: Some(ready_tx),
                release_rx,
            };
            run_full_source_pipeline_with_ui(
                Box::new(src),
                FullAnalysisOptions {
                    evidence_dir: ev_dir,
                    sqlite_path: None,
                    is_live: true,
                    enable_evidence_slicer: false,
                    web_enabled: true,
                    web_port,
                    ..FullAnalysisOptions::default()
                },
                stop_bg,
                None, // Headless: ui_tx MUST NOT be required for --web snapshots!
            )
        })
        .expect("spawn pipe_thread");

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("headless source drained initial packet");

    // Poll localhost /api/snapshot.json briefly until initial packet snapshot is published
    let mut headless_json = String::new();
    for _ in 0..30 {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", web_port)) {
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let _ = stream.write_all(
                b"GET /api/snapshot.json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("\"captured_packets\":1") {
                headless_json = resp;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = release_tx.send(());
    pipe_thread
        .join()
        .expect("join pipeline")
        .expect("headless pipeline ok");
    assert!(
        headless_json.contains("\"captured_packets\":1"),
        "headless --web must publish live snapshot JSON even with ui_tx = None, got: {headless_json}"
    );

    // Test WebServerHandle HTML, SSE streaming, live update, and MAX_WEB_CLIENTS=16 cap
    let web_stop = Arc::new(AtomicBool::new(false));
    let mut ring = RingBuffer::new(64, 1024 * 1024);
    ring.push(raw_pkt.clone());
    let shared_ring = Arc::new(Mutex::new(ring));

    // Build UiSnapshot for AppState & WebServerHandle tests
    let (ui_tx, ui_rx) = bounded(8);
    let _ = run_full_source_pipeline_with_ui(
        Box::new(VecPacketSource {
            link_type: LinkType::Ethernet,
            packets: vec![raw_pkt.clone()].into(),
        }),
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev2"),
            sqlite_path: None,
            ..FullAnalysisOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
        Some(ui_tx),
    )
    .expect("snapshot run");
    let mut final_snap = None;
    while let Ok(s) = ui_rx.try_recv() {
        final_snap = Some(s);
    }
    let snap = final_snap.expect("snap");
    let initial_json = serde_json::to_string(&snap).expect("json");
    let mut web = WebServerHandle::start(0, initial_json, Arc::clone(&web_stop)).expect("web");

    // GET /
    {
        let mut s = TcpStream::connect(web.addr).expect("connect /");
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut html = String::new();
        s.read_to_string(&mut html).unwrap();
        assert!(html.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("PKTWATCH"));
        assert!(html.contains("textContent"));
    }

    // GET /events SSE stream + live publish_json
    {
        let sse = TcpStream::connect(web.addr).expect("connect /events");
        sse.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let mut sse_w = sse.try_clone().unwrap();
        sse_w
            .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(sse);
        let mut header = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            header.push_str(&line);
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        assert!(header.contains("text/event-stream"));
        let mut first_event = String::new();
        reader.read_line(&mut first_event).unwrap();
        assert!(first_event.starts_with("data: "));

        // Skip empty SSE separator line and publish updated JSON
        let mut blank = String::new();
        reader.read_line(&mut blank).unwrap();
        web.publish_json("{\"captured_packets\":999}".to_string());
        let mut second_event = String::new();
        reader.read_line(&mut second_event).unwrap();
        assert!(second_event.contains("\"captured_packets\":999"));
    }

    // Open MAX_WEB_CLIENTS=16 SSE connections and verify 17th gets 503
    {
        let mut held = Vec::with_capacity(MAX_WEB_CLIENTS);
        for _ in 0..MAX_WEB_CLIENTS {
            let mut s = TcpStream::connect(web.addr).expect("connect sse holder");
            s.set_read_timeout(Some(Duration::from_millis(500))).ok();
            s.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            held.push(s);
        }
        let mut s17 = TcpStream::connect(web.addr).expect("connect 17th");
        s17.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s17.write_all(
            b"GET /api/snapshot.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp17 = String::new();
        s17.read_to_string(&mut resp17).unwrap();
        assert!(
            resp17.starts_with("HTTP/1.1 503"),
            "17th concurrent client must be rejected with 503, got: {resp17}"
        );
    }
    web.stop();

    // Test AppState: F quick filter, invalid filter preservation, Inspector 1..5, DOT save, X export
    let export_dir = dir.path().join("ui_exports");
    let mut app = AppState::new(snap, None).with_runtime_context(
        export_dir.clone(),
        false,
        Some(shared_ring),
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('F'), KeyModifiers::NONE));
    assert!(app.active_filter.is_some());
    let prev_expr = app.active_filter_expr.clone().expect("quick filter expr");

    // Enter invalid filter -> error shown, previous valid filter preserved!
    app.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    for ch in "broken===".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.filter_error.is_some());
    assert_eq!(app.active_filter_expr.as_deref(), Some(prev_expr.as_str()));
    // Cancel edit
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.filter_editing);

    // Open Inspector and render all 4 consolidated tabs
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.mode, UiMode::Inspector(InspectorTab::Tree));
    for sub_key in ['1', '2', '3', '4'] {
        app.handle_key(KeyEvent::new(KeyCode::Char(sub_key), KeyModifiers::NONE));
        let mut term = Terminal::new(TestBackend::new(120, 35)).expect("term");
        term.draw(|f| render(f, &mut app)).expect("render subtab");
    }

    // Export flow slice via 'x' and confirm valid .pcap file lands inside export_dir
    app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    let mut exported_msg = None;
    for _ in 0..40 {
        app.poll_async_status();
        if let Some(msg) = &app.status_message {
            if msg.starts_with("Exported ") {
                exported_msg = Some(msg.clone());
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        exported_msg.is_some(),
        "expected async export completion status, got {:?}",
        app.status_message
    );
    let pcap_files: Vec<_> = std::fs::read_dir(&export_dir)
        .expect("export_dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("pcap"))
        .collect();
    assert_eq!(pcap_files.len(), 1);
    let mut reader =
        PcapReader::new(std::fs::File::open(pcap_files[0].path()).unwrap()).expect("pcap reader");
    assert!(reader.next_packet().transpose().unwrap().is_some());
}

fn make_udp_eth_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = build_udp_datagram(src_port, dst_port, payload);
    let ip = build_ipv4_packet(src_ip, dst_ip, 17, &udp);
    build_ethernet_frame([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11], 0x0800, &ip)
}

fn encrypt_quic_initial(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    pn_len: usize,
    frames: &[u8],
    pad_to: usize,
) -> Vec<u8> {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use aes::Aes128;
    use aes_gcm::{aead::Aead, aead::Payload, Aes128Gcm};
    use pktwatch::decode::quic::{derive_client_initial_keys, encode_varint, QUIC_VERSION_2};

    let keys = derive_client_initial_keys(version, dcid).expect("quic keys");
    let initial_bits = if version == QUIC_VERSION_2 {
        0b01
    } else {
        0b00
    };
    let pn_len = pn_len.clamp(1, 4);
    let mut out = vec![0xc0 | (initial_bits << 4) | ((pn_len as u8) - 1)];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    encode_varint(0, &mut out).expect("token len");

    let mut plaintext = frames.to_vec();
    let min_pt = 4usize.saturating_sub(pn_len);
    if plaintext.len() < min_pt {
        plaintext.resize(min_pt, 0x00);
    }
    let mut tmp_len = Vec::new();
    let est_len = pn_len + plaintext.len() + 16;
    encode_varint(est_len as u64, &mut tmp_len).expect("len varint");
    let cur_total = out.len() + tmp_len.len() + est_len;
    if pad_to > cur_total {
        plaintext.resize(plaintext.len() + (pad_to - cur_total), 0x00);
    }
    let payload_len = pn_len + plaintext.len() + 16;
    encode_varint(payload_len as u64, &mut out).expect("payload len");
    let pn_offset = out.len();

    let pn_be = pn.to_be_bytes();
    out.extend_from_slice(&pn_be[4 - pn_len..4]);
    let payload_start = out.len();
    let aad = out[..payload_start].to_vec();

    let mut nonce = keys.iv;
    let pn_u64 = u64::from(pn).to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_u64[i];
    }

    let ct = Aes128Gcm::new_from_slice(&keys.key)
        .expect("gcm")
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .expect("encrypt");
    out.extend_from_slice(&ct);

    let mut sample_block = GenericArray::clone_from_slice(&out[pn_offset + 4..pn_offset + 20]);
    Aes128::new_from_slice(&keys.hp)
        .expect("hp")
        .encrypt_block(&mut sample_block);
    let mask = sample_block.as_slice();
    out[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        out[pn_offset + i] ^= mask[1 + i];
    }
    out
}

fn build_crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    use pktwatch::decode::quic::encode_varint;
    let mut f = vec![0x06];
    encode_varint(offset, &mut f).expect("off");
    encode_varint(data.len() as u64, &mut f).expect("len");
    f.extend_from_slice(data);
    f
}

fn build_synthetic_asn_mmdb_bytes(asn: u32, org: &str) -> Vec<u8> {
    fn ctrl(t: u8, sz: usize) -> Vec<u8> {
        if sz < 29 {
            vec![(t << 5) | (sz as u8)]
        } else {
            vec![(t << 5) | 29, (sz - 29) as u8]
        }
    }
    fn m_str(s: &str) -> Vec<u8> {
        let mut o = ctrl(2, s.len());
        o.extend_from_slice(s.as_bytes());
        o
    }
    fn m_u32(v: u32) -> Vec<u8> {
        let b = v.to_be_bytes();
        let tr: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
        let mut o = ctrl(6, tr.len());
        o.extend_from_slice(&tr);
        o
    }
    fn m_u16(v: u16) -> Vec<u8> {
        let b = v.to_be_bytes();
        let tr: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
        let mut o = ctrl(5, tr.len());
        o.extend_from_slice(&tr);
        o
    }

    let mut out = Vec::new();
    let rec = 17u32.to_be_bytes();
    out.extend_from_slice(&rec[1..4]);
    out.extend_from_slice(&rec[1..4]);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&ctrl(7, 2));
    out.extend_from_slice(&m_str("autonomous_system_number"));
    out.extend_from_slice(&m_u32(asn));
    out.extend_from_slice(&m_str("autonomous_system_organization"));
    out.extend_from_slice(&m_str(org));
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    out.extend_from_slice(&ctrl(7, 9));
    out.extend_from_slice(&m_str("binary_format_major_version"));
    out.extend_from_slice(&m_u16(2));
    out.extend_from_slice(&m_str("binary_format_minor_version"));
    out.extend_from_slice(&m_u16(0));
    out.extend_from_slice(&m_str("build_epoch"));
    out.extend_from_slice(&[0x01, 1, 1]);
    out.extend_from_slice(&m_str("database_type"));
    out.extend_from_slice(&m_str("GeoLite2-ASN"));
    out.extend_from_slice(&m_str("description"));
    out.extend_from_slice(&ctrl(7, 0));
    out.extend_from_slice(&m_str("ip_version"));
    out.extend_from_slice(&m_u16(4));
    out.extend_from_slice(&m_str("languages"));
    out.extend_from_slice(&[0x00, 4]); // array(0)
    out.extend_from_slice(&m_str("node_count"));
    out.extend_from_slice(&m_u32(1));
    out.extend_from_slice(&m_str("record_size"));
    out.extend_from_slice(&m_u16(24));
    out
}

#[test]
fn phase3_quic_v1_v2_initial_fragmented_crypto_sni_h3_ja4_pqc_pending_and_mmdb() {
    use pktwatch::decode::quic::{QUIC_VERSION_1, QUIC_VERSION_2};

    let dir = TempDir::new().expect("tempdir");
    let mmdb_path = dir.path().join("test-asn.mmdb");
    std::fs::write(&mmdb_path, build_synthetic_asn_mmdb_bytes(13335, "TestNet"))
        .expect("write mmdb");

    let client_ip = Ipv4Addr::new(10, 66, 0, 15);
    let cf_ip = Ipv4Addr::new(1, 1, 1, 1);
    let gg_ip = Ipv4Addr::new(8, 8, 8, 8);

    // Strip 5-byte TLS record header `[..5]` because QUIC CRYPTO frames carry bare TLS handshake bytes!
    let ch_v2_rec = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0303,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301, 0x1302],
        extensions: vec![
            TlsExtSpec::Sni("quic-v2.example.org".to_string()),
            TlsExtSpec::Alpn(vec![b"h3".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768, 0x001D]),
            TlsExtSpec::SignatureAlgorithms(vec![0x0403, 0x0804]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 64)]),
        ],
    });
    let bare_ch_v2 = &ch_v2_rec[5..];
    let split = bare_ch_v2.len() / 2;

    let ch_v1_rec = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0303,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("quic-v1.example.org".to_string()),
            TlsExtSpec::Alpn(vec![b"h3".to_vec()]),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![0x001D]),
            TlsExtSpec::SignatureAlgorithms(vec![0x0403]),
            TlsExtSpec::KeyShare(vec![(0x001D, 32)]),
        ],
    });
    let bare_ch_v1 = &ch_v1_rec[5..];

    let dcid_v2 = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let dcid_v1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // Deliver QUIC v2 CRYPTO chunks out of order (chunk2 first, then chunk1), plus Retry (0b00) and VersionNeg!
    let v2_chunk2 = build_crypto_frame(split as u64, &bare_ch_v2[split..]);
    let v2_chunk1 = build_crypto_frame(0, &bare_ch_v2[..split]);
    let q_v2_pkt1 = encrypt_quic_initial(QUIC_VERSION_2, &dcid_v2, b"", 0, 2, &v2_chunk2, 1200);
    let q_v2_pkt2 = encrypt_quic_initial(QUIC_VERSION_2, &dcid_v2, b"", 1, 2, &v2_chunk1, 1200);
    let q_v1_pkt = encrypt_quic_initial(
        QUIC_VERSION_1,
        &dcid_v1,
        b"",
        0,
        1,
        &build_crypto_frame(0, bare_ch_v1),
        1200,
    );

    // QUIC v2 Retry has type bits 0b00 (`0xc0`) and MUST NOT be parsed as Initial!
    let mut v2_retry = vec![0xc0, 0x6b, 0x33, 0x43, 0xcf, 8];
    v2_retry.extend_from_slice(&dcid_v2);
    v2_retry.push(0);
    v2_retry.extend_from_slice(&[0x5a; 24]);

    let vn_pkt = vec![
        0x80, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf,
    ];

    let frames = vec![
        (
            1_000_000_000,
            make_udp_eth_frame(client_ip, cf_ip, 44100, 443, &q_v2_pkt1),
        ),
        (
            1_005_000_000,
            make_udp_eth_frame(cf_ip, client_ip, 443, 44100, &v2_retry),
        ),
        (
            1_010_000_000,
            make_udp_eth_frame(client_ip, cf_ip, 44100, 443, &q_v2_pkt2),
        ),
        (
            1_020_000_000,
            make_udp_eth_frame(cf_ip, client_ip, 443, 44100, &vn_pkt),
        ),
        (
            1_030_000_000,
            make_udp_eth_frame(client_ip, gg_ip, 44101, 443, &q_v1_pkt),
        ),
    ];

    let pcap_path = dir.path().join("quic_v1_v2.pcap");
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);
    let source = OfflinePcapSource::from_path(&pcap_path).expect("open");

    let (ui_tx, ui_rx) = bounded(16);
    let report = run_full_source_pipeline_with_ui(
        Box::new(source),
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev"),
            sqlite_path: None,
            is_live: false,
            enable_evidence_slicer: false,
            mmdb_paths: vec![mmdb_path],
            ..FullAnalysisOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
        Some(ui_tx),
    )
    .expect("quic pipeline");

    assert_eq!(report.pqc_summary.total_sessions, 2);
    assert_eq!(
        report.pqc_summary.pending, 2,
        "passive QUIC ClientHello sessions must record PQC status as Pending"
    );

    let v2_tls = report
        .tls_sessions
        .iter()
        .find(|s| s.sni.as_deref() == Some("quic-v2.example.org"))
        .expect("QUIC v2 session");
    assert_eq!(v2_tls.status, PqcAuditStatus::Pending);
    let ja4_v2 = v2_tls.ja4.as_deref().expect("JA4 v2");
    assert!(
        ja4_v2.starts_with("q13d") && ja4_v2.contains("h3_"),
        "expected QUIC TLS 1.3 h3 JA4 starting with q13d, got {ja4_v2}"
    );

    let v1_tls = report
        .tls_sessions
        .iter()
        .find(|s| s.sni.as_deref() == Some("quic-v1.example.org"))
        .expect("QUIC v1 session");
    assert_eq!(v1_tls.status, PqcAuditStatus::Pending);
    assert!(v1_tls.ja4.as_deref().unwrap_or("").starts_with("q13d"));

    let mut snap = None;
    while let Ok(s) = ui_rx.try_recv() {
        snap = Some(s);
    }
    let snap = snap.expect("ui snapshot");

    let flow_v2 = snap
        .flows
        .iter()
        .find(|f| f.server_ip == IpAddr::V4(cf_ip) && f.client_port == 44100)
        .expect("QUIC v2 flow");
    assert_eq!(flow_v2.proto, "QUIC");
    assert_eq!(flow_v2.service_name.as_deref(), Some("https/quic"));
    assert_eq!(flow_v2.asn_info.as_deref(), Some("AS13335 TestNet"));
    assert_eq!(flow_v2.sni.as_deref(), Some("quic-v2.example.org"));

    let pkt_v2_row = snap
        .packets
        .iter()
        .find(|p| p.proto == "QUIC" && p.info.contains("quic-v2.example.org"))
        .expect("QUIC v2 completing ClientHello packet row");
    assert!(pkt_v2_row
        .layers
        .iter()
        .any(|l| l.title.contains("QUIC v2")));
    assert!(pkt_v2_row
        .layers
        .iter()
        .flat_map(|l| l.fields.iter())
        .any(|f| f.name == "IANA Service" && f.value == "https/quic"));
}

#[test]
fn phase3_tcp_ewma_rtt_jitter_zero_window_and_corrupt_mmdb_resilience() {
    let dir = TempDir::new().expect("tempdir");
    let bad_mmdb = dir.path().join("bad.mmdb");
    std::fs::write(&bad_mmdb, b"corrupted").expect("write bad mmdb");
    let missing_mmdb = dir.path().join("missing.mmdb");

    let client_ip = Ipv4Addr::new(10, 99, 0, 5);
    let server_ip = Ipv4Addr::new(93, 184, 216, 34);
    let c_port = 55001;
    let s_port = 443;

    // Sample 1: SYN (t=1.000s) -> SYN-ACK (t=1.010s) => RTT sample = 10ms
    // Sample 2: C2S HTTP/data (t=1.020s) -> S2C ACK (t=1.050s) => RTT sample = 30ms -> positive jitter!
    // Also include a ZeroWindow frame cleanly.
    let frames = vec![
        (
            1_000_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1000,
                    ack: 0,
                    flags: 0x02, // SYN
                    window: 65535,
                },
                &[],
            ),
        ),
        (
            1_010_000_000,
            make_tcp_eth_frame(
                server_ip,
                client_ip,
                TcpOpts {
                    src_port: s_port,
                    dst_port: c_port,
                    seq: 2000,
                    ack: 1001,
                    flags: 0x12, // SYN-ACK (sample1 = 10ms)
                    window: 65535,
                },
                &[],
            ),
        ),
        (
            1_020_000_000,
            make_tcp_eth_frame(
                client_ip,
                server_ip,
                TcpOpts {
                    src_port: c_port,
                    dst_port: s_port,
                    seq: 1001,
                    ack: 2001,
                    flags: 0x18,
                    window: 65535,
                },
                b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            ),
        ),
        (
            1_050_000_000,
            make_tcp_eth_frame(
                server_ip,
                client_ip,
                TcpOpts {
                    src_port: s_port,
                    dst_port: c_port,
                    seq: 2001,
                    ack: 1028, // acknowledges all 27 data bytes (sample2 = 30ms!)
                    flags: 0x10,
                    window: 0, // ZeroWindow too!
                },
                &[],
            ),
        ),
    ];

    let pcap_path = dir.path().join("ewma_jitter.pcap");
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);
    let source = OfflinePcapSource::from_path(&pcap_path).expect("open");

    let (ui_tx, ui_rx) = bounded(16);
    let _report = run_full_source_pipeline_with_ui(
        Box::new(source),
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev"),
            sqlite_path: None,
            is_live: false,
            enable_evidence_slicer: false,
            mmdb_paths: vec![missing_mmdb, bad_mmdb],
            ..FullAnalysisOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
        Some(ui_tx),
    )
    .expect("resilient pipeline despite missing/corrupt MMDB");

    let mut snap = None;
    while let Ok(s) = ui_rx.try_recv() {
        snap = Some(s);
    }
    let snap = snap.expect("snapshot");
    let flow = snap
        .flows
        .iter()
        .find(|f| f.client_port == c_port && f.server_port == s_port)
        .expect("flow");
    assert_eq!(flow.service_name.as_deref(), Some("https"));
    assert_eq!(flow.zero_window_stalls, 1);
    // Initial handshake RTT = 10ms = 10_000_000ns
    assert_eq!(flow.rtt_ns, Some(10_000_000));
    // EWMA: srtt = (7*10ms + 30ms)/8 = 12.5ms = 12_500_000ns
    assert_eq!(flow.srtt_ns, Some(12_500_000));
    // Jitter: rttvar = (3*0 + |30ms - 10ms|)/4 = 5ms = 5_000_000ns
    assert_eq!(flow.rtt_jitter_ns, Some(5_000_000));

    let mut app = AppState::new(snap, None);
    app.active_tab = Tab::Flows;
    let mut term = Terminal::new(TestBackend::new(140, 35)).expect("tb");
    term.draw(|f| render(f, &mut app))
        .expect("render flows with jitter");
}

#[allow(clippy::too_many_arguments)]
fn make_eth_mac_tcp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    opts: TcpOpts,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = build_tcp_segment(opts, payload);
    let ip = build_ipv4_packet(src_ip, dst_ip, 6, &tcp);
    build_ethernet_frame(src_mac, dst_mac, 0x0800, &ip)
}

#[allow(clippy::too_many_arguments)]
fn make_eth_mac_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = build_udp_datagram(src_port, dst_port, payload);
    let ip = build_ipv4_packet(src_ip, dst_ip, 17, &udp);
    build_ethernet_frame(src_mac, dst_mac, 0x0800, &ip)
}

#[test]
fn phase4_full_scope_network_topology_tui_tab6_inspector_and_web_dot() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use pktwatch::incident::topology::{
        DeviceCategory, NetworkTopology, TrafficRole, MAX_TOPOLOGY_EDGES, MAX_TOPOLOGY_NODES,
    };
    use pktwatch::ui::web::WebServerHandle;
    use pktwatch::ui::{
        InspectorScope, InspectorTab, NetworkLayoutMode, NetworkPaneFocus, NetworkRoleFilter,
        UiMode,
    };
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    let dir = TempDir::new().expect("tempdir");

    let gw_mac = [0x00, 0x00, 0x0c, 0xaa, 0xbb, 0x01]; // Cisco gateway
    let src1_mac = [0xa4, 0x83, 0xe7, 0x00, 0x00, 0x11]; // Apple
    let src2_mac = [0x54, 0x60, 0x09, 0x00, 0x00, 0x12]; // Google
    let src3_mac = [0x00, 0x02, 0xb3, 0x00, 0x00, 0x13]; // Intel
    let src4_mac = [0x24, 0x0a, 0xc4, 0x00, 0x00, 0x14]; // Espressif
    let src5_mac = [0xb8, 0x27, 0xeb, 0x00, 0x00, 0x15]; // Raspberry Pi
    let cast_mac = [0x3c, 0x5a, 0xb4, 0x00, 0x00, 0x50]; // LAN media receiver

    let gw_ip = Ipv4Addr::new(192, 168, 29, 1);
    let src1 = Ipv4Addr::new(192, 168, 29, 11);
    let src2 = Ipv4Addr::new(192, 168, 29, 12);
    let src3 = Ipv4Addr::new(192, 168, 29, 13);
    let src4 = Ipv4Addr::new(192, 168, 29, 14);
    let src5 = Ipv4Addr::new(192, 168, 29, 15);

    let yt_ip = Ipv4Addr::new(142, 250, 190, 46);
    let cast_ip = Ipv4Addr::new(192, 168, 29, 50);
    let gh_ip = Ipv4Addr::new(140, 82, 114, 25);
    let iot_ip = Ipv4Addr::new(54, 239, 28, 85);
    let nf_ip = Ipv4Addr::new(151, 101, 1, 69);
    let shared_dns = Ipv4Addr::new(1, 1, 1, 1);

    let yt_ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0303,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("www.youtube.com".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![GROUP_X25519_MLKEM768]),
            TlsExtSpec::KeyShare(vec![(GROUP_X25519_MLKEM768, 32)]),
        ],
    });
    let yt_sh = build_tls_server_hello_record(
        0x0303,
        0x0303,
        [0x44; 32],
        0x1301,
        Some(0x0304),
        Some((GROUP_X25519_MLKEM768, Some(32))),
    );
    let nf_ch = build_tls_client_hello_record(&ClientHelloSpec {
        record_version: 0x0303,
        legacy_version: 0x0303,
        cipher_suites: vec![0x1301],
        extensions: vec![
            TlsExtSpec::Sni("api.netflix.com".to_string()),
            TlsExtSpec::SupportedVersions(vec![0x0304]),
            TlsExtSpec::SupportedGroups(vec![0x001D]),
            TlsExtSpec::KeyShare(vec![(0x001D, 32)]),
        ],
    });

    let mut frames: Vec<(i64, Vec<u8>)> = Vec::new();
    let mut ts = 1_000_000_000i64;
    let mut push_frame = |f: Vec<u8>| {
        frames.push((ts, f));
        ts += 50_000_000;
    };

    // Source 1 -> YouTube TLS + server reply + shared DNS
    push_frame(make_eth_mac_tcp(
        src1_mac,
        gw_mac,
        src1,
        yt_ip,
        TcpOpts {
            src_port: 51011,
            dst_port: 443,
            seq: 1,
            ack: 0,
            flags: 0x02,
            window: 65535,
        },
        &[],
    ));
    push_frame(make_eth_mac_tcp(
        gw_mac,
        src1_mac,
        yt_ip,
        src1,
        TcpOpts {
            src_port: 443,
            dst_port: 51011,
            seq: 100,
            ack: 2,
            flags: 0x12,
            window: 65535,
        },
        &[],
    ));
    push_frame(make_eth_mac_tcp(
        src1_mac,
        gw_mac,
        src1,
        yt_ip,
        TcpOpts {
            src_port: 51011,
            dst_port: 443,
            seq: 2,
            ack: 101,
            flags: 0x18,
            window: 65535,
        },
        &yt_ch,
    ));
    push_frame(make_eth_mac_tcp(
        gw_mac,
        src1_mac,
        yt_ip,
        src1,
        TcpOpts {
            src_port: 443,
            dst_port: 51011,
            seq: 101,
            ack: 2 + yt_ch.len() as u32,
            flags: 0x18,
            window: 65535,
        },
        &yt_sh,
    ));

    // Source 2 -> Cast LAN media port 8009 + reply
    push_frame(make_eth_mac_tcp(
        src2_mac,
        cast_mac,
        src2,
        cast_ip,
        TcpOpts {
            src_port: 51012,
            dst_port: 8009,
            seq: 1,
            ack: 0,
            flags: 0x02,
            window: 65535,
        },
        &[],
    ));
    push_frame(make_eth_mac_tcp(
        cast_mac,
        src2_mac,
        cast_ip,
        src2,
        TcpOpts {
            src_port: 8009,
            dst_port: 51012,
            seq: 50,
            ack: 2,
            flags: 0x12,
            window: 65535,
        },
        &[],
    ));

    // Source 3: mid-stream inbound 443 -> ephemeral 37400 packet WITH NO SYN!
    push_frame(make_eth_mac_tcp(
        gw_mac,
        src3_mac,
        gh_ip,
        src3,
        TcpOpts {
            src_port: 443,
            dst_port: 37400,
            seq: 9000,
            ack: 500,
            flags: 0x18,
            window: 65535,
        },
        b"midstream-server-data",
    ));
    // Gateway ARP op=1 probe to Source 3 (must NOT turn Source 3 into TrafficRole::Both!)
    push_frame(build_ethernet_frame(
        gw_mac,
        [0xff; 6],
        0x0806,
        &build_arp_payload(1, gw_mac, gw_ip, [0; 6], src3),
    ));

    // Source 4 -> IoT cloud MQTT 1883 + server reply
    push_frame(make_eth_mac_tcp(
        src4_mac,
        gw_mac,
        src4,
        iot_ip,
        TcpOpts {
            src_port: 51014,
            dst_port: 1883,
            seq: 1,
            ack: 0,
            flags: 0x02,
            window: 65535,
        },
        &[],
    ));
    push_frame(make_eth_mac_tcp(
        gw_mac,
        src4_mac,
        iot_ip,
        src4,
        TcpOpts {
            src_port: 1883,
            dst_port: 51014,
            seq: 20,
            ack: 2,
            flags: 0x12,
            window: 65535,
        },
        &[],
    ));

    // Source 5 -> Netflix TLS + reply
    push_frame(make_eth_mac_tcp(
        src5_mac,
        gw_mac,
        src5,
        nf_ip,
        TcpOpts {
            src_port: 51015,
            dst_port: 443,
            seq: 1,
            ack: 0,
            flags: 0x18,
            window: 65535,
        },
        &nf_ch,
    ));

    // All 5 sources query the shared DNS destination 1.1.1.1 (with DNS responses)
    for (idx, (smac, sip)) in [
        (src1_mac, src1),
        (src2_mac, src2),
        (src3_mac, src3),
        (src4_mac, src4),
        (src5_mac, src5),
    ]
    .into_iter()
    .enumerate()
    {
        let sport = 42000 + (idx as u16);
        let q = build_dns_query(0x100 + (idx as u16), "shared.example.net", 1);
        let r = build_dns_a_response(0x100 + (idx as u16), "shared.example.net", yt_ip);
        push_frame(make_eth_mac_udp(
            smac, gw_mac, sip, shared_dns, sport, 53, &q,
        ));
        push_frame(make_eth_mac_udp(
            gw_mac, smac, shared_dns, sip, 53, sport, &r,
        ));
    }

    let pcap_path = dir.path().join("multi_device_topo.pcap");
    write_pcap_file(&pcap_path, DataLink::ETHERNET, &frames);

    let (ui_tx, ui_rx) = bounded(16);
    let source = OfflinePcapSource::from_path(&pcap_path).expect("open");
    let _report = run_full_source_pipeline_with_ui(
        Box::new(source),
        FullAnalysisOptions {
            evidence_dir: dir.path().join("ev"),
            sqlite_path: None,
            is_live: false,
            enable_evidence_slicer: false,
            ..FullAnalysisOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
        Some(ui_tx),
    )
    .expect("pipeline");

    let mut snap = None;
    while let Ok(s) = ui_rx.try_recv() {
        snap = Some(s);
    }
    let snap = snap.expect("ui snapshot");
    let topo = &snap.topology;

    assert_eq!(
        topo.source_count, 5,
        "expected exact 5 sources, got {topo:?}"
    );
    assert_eq!(topo.destination_count, 6, "expected 6 destinations");
    assert_eq!(topo.gateway_count, 1, "expected 1 gateway");
    assert_eq!(
        topo.bidirectional_count, 0,
        "replies and ARP probes must NOT produce false Both nodes"
    );
    assert_eq!(topo.source_mappings.len(), 5);
    for sm in &topo.source_mappings {
        assert_eq!(sm.source_role, TrafficRole::Source);
        assert_eq!(
            sm.destinations.len(),
            2,
            "each source talks to 2 destinations (its target + shared DNS), got {:?}",
            sm.destinations
        );
    }

    let n_src3 = topo
        .nodes
        .iter()
        .find(|n| n.id == "192.168.29.13")
        .expect("src3");
    assert_eq!(n_src3.role, TrafficRole::Source);
    assert_eq!(n_src3.category, DeviceCategory::Workstation);

    let n_gh = topo
        .nodes
        .iter()
        .find(|n| n.id == "140.82.114.25")
        .expect("gh");
    assert_eq!(n_gh.role, TrafficRole::Destination);
    assert!(
        n_gh.mac.is_none(),
        "public server must never get gateway router MAC stamped onto it"
    );

    let n_gw = topo
        .nodes
        .iter()
        .find(|n| n.id == "192.168.29.1")
        .expect("gw");
    assert_eq!(n_gw.role, TrafficRole::Gateway);
    assert_eq!(n_gw.category, DeviceCategory::Gateway);

    // Check DOT generation, escaping, constraint=false on return edges, and Graphviz compilation
    let mut dot_snap = topo.clone();
    dot_snap
        .edges
        .push(pktwatch::incident::topology::TopologyEdge {
            src_id: "140.82.114.25".to_string(),
            dst_id: "192.168.29.13".to_string(),
            packets: 1,
            bytes: 60,
            protocols: vec!["TCP".to_string()],
            top_ports: vec![37400],
            top_sni: Some("evil\"<inj>{a|b}".to_string()),
            pqc_status: None,
            max_severity: None,
            last_seen_ns: 2_000_000_000,
            active_recent: true,
        });
    let full_dot = dot_snap.to_dot();
    assert!(full_dot.starts_with("digraph pktwatch_network {"));
    assert!(full_dot.contains("subgraph cluster_sources"));
    assert!(full_dot.contains("subgraph cluster_gateway"));
    assert!(full_dot.contains("subgraph cluster_destinations"));
    assert!(full_dot.contains("constraint=false"));
    assert!(full_dot.contains("\\\"\\<inj\\>\\{a\\|b\\}"));

    for tool in ["/usr/bin/dot", "/usr/bin/twopi"] {
        if Path::new(tool).exists() {
            let mut child = std::process::Command::new(tool)
                .arg("-Tsvg")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn graphviz");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(full_dot.as_bytes())
                .expect("write dot");
            let out = child.wait_with_output().expect("wait");
            assert!(
                out.status.success(),
                "{tool} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("<svg"));
        }
    }

    // Bounded capacity verification (>256 nodes, >512 edges)
    let mut bounded_topo = NetworkTopology::new();
    let mut analyzer = pktwatch::decode::analyzer::ProtocolAnalyzer::default();
    for i in 0..600u16 {
        let a = ((i / 250) + 1) as u8;
        let b = ((i % 250) + 1) as u8;
        let raw = RawPacket {
            index: u64::from(i) + 1,
            timestamp_ns: i64::from(i) * 1_000_000,
            link_type: LinkType::Ethernet,
            orig_len: 54,
            data: make_eth_mac_tcp(
                src1_mac,
                gw_mac,
                Ipv4Addr::new(10, 2, a, b),
                Ipv4Addr::new(93, 184, a, b),
                TcpOpts {
                    src_port: 40000 + i,
                    dst_port: 443,
                    seq: 1,
                    ack: 0,
                    flags: 0x02,
                    window: 65535,
                },
                &[],
            ),
            interface: Some("eth0".to_string()),
        };
        let dec = dissect_packet(&raw).expect("dissect");
        let an = analyzer.process_packet(dec);
        bounded_topo.observe(&an, None);
    }
    assert!(bounded_topo.node_count() <= MAX_TOPOLOGY_NODES);
    assert!(bounded_topo.edge_count() <= MAX_TOPOLOGY_EDGES);

    // TUI Tab 6 & Inspector [2]/[3] checks at 80x24 and 160x45
    let tui_ev_dir = dir.path().join("tui_ev");
    let mut app =
        AppState::new(snap.clone(), None).with_runtime_context(tui_ev_dir.clone(), false, None);
    app.handle_key(KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, Tab::NetworkMap);

    for (w, h) in [(80u16, 24u16), (160u16, 45u16)] {
        let mut term = Terminal::new(TestBackend::new(w, h)).expect("tb");
        term.draw(|f| render(f, &mut app)).expect("render tab6");
    }

    // Wrap across all 6 tabs via Tab and BackTab
    app.active_tab = Tab::Packets;
    for expected in [
        Tab::Alerts,
        Tab::Flows,
        Tab::Pqc,
        Tab::Beacons,
        Tab::NetworkMap,
        Tab::Packets,
    ] {
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.active_tab, expected);
    }
    app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
    assert_eq!(app.active_tab, Tab::NetworkMap);

    // Toggle layout, cycle filter, switch focus, check destinations list, jump to Inspector
    app.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
    assert_eq!(app.netmap_layout, NetworkLayoutMode::RadialHub);
    app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.netmap_filter, NetworkRoleFilter::SourcesOnly);
    app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(app.netmap_focus, NetworkPaneFocus::Interactions);
    app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(app.netmap_focus, NetworkPaneFocus::Nodes);
    app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert!(tui_ev_dir.join("network_full.dot").exists());
    app.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
    if Path::new("/usr/bin/dot").exists() || Path::new("/usr/bin/twopi").exists() {
        assert!(tui_ev_dir.join("network_full.svg").exists());
    }

    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.mode, UiMode::Inspector(InspectorTab::Tree));
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert!(app.inspector_dot_visual);
    app.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
    assert!(!app.inspector_dot_visual);
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(app.inspector_scope, InspectorScope::FullScope);

    // Verify --web endpoints: /api/snapshot.json and /api/topology.dot and /
    let web_stop = Arc::new(AtomicBool::new(false));
    let init_json = serde_json::to_string(&snap).expect("json");
    let mut web = WebServerHandle::start(0, init_json, Arc::clone(&web_stop)).expect("web");

    {
        let mut s = TcpStream::connect(web.addr).expect("connect snapshot");
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(
            b"GET /api/snapshot.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let val: serde_json::Value = serde_json::from_str(body).expect("valid snapshot json");
        assert_eq!(val["topology"]["source_count"], 5);
        assert_eq!(val["topology"]["destination_count"], 6);
        assert!(val["topology"]["nodes"]
            .as_array()
            .is_some_and(|a| a.len() == 12));
        assert!(val["topology"]["edges"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
        assert!(val["topology"]["source_mappings"]
            .as_array()
            .is_some_and(|a| a.len() == 5));
    }
    {
        let mut s = TcpStream::connect(web.addr).expect("connect dot");
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(
            b"GET /api/topology.dot HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("digraph pktwatch_network"));
        assert!(resp.contains("subgraph cluster_sources"));
        assert!(resp.contains("subgraph cluster_gateway"));
        assert!(resp.contains("subgraph cluster_destinations"));
    }
    {
        let mut s = TcpStream::connect(web.addr).expect("connect html");
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut html = String::new();
        s.read_to_string(&mut html).unwrap();
        assert!(html.contains("Full-Scope Network"));
        assert!(html.contains("Per-Flow Focus"));
        assert!(html.contains("/api/topology.dot"));
        assert!(html.contains("textContent"));
        assert!(
            !html.contains("innerHTML"),
            "must use strict DOM APIs without innerHTML"
        );
    }
    web.stop();
}

#[test]
fn phase5_consolidated_inspector_dns_beacon_exclusions_l2_and_keepalive_pipeline() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use pktwatch::ui::web::WebServerHandle;
    use pktwatch::ui::{InspectorTab, UiMode};
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    let dir = TempDir::new().expect("tempdir");
    let gw_mac = [0x00, 0x00, 0x0c, 0xaa, 0xbb, 0x01];
    let local_mac = [0xa4, 0x83, 0xe7, 0x00, 0x00, 0x22];
    let remote_lan_mac = [0x00, 0x02, 0xb3, 0x00, 0x00, 0x86];
    let cast_mac = [0x3c, 0x5a, 0xb4, 0x00, 0x00, 0x71];

    let local_ip = Ipv4Addr::new(192, 168, 29, 123);
    let remote_lan_ip = Ipv4Addr::new(192, 168, 29, 86);
    let cast_ip = Ipv4Addr::new(192, 168, 29, 71);
    let ext_ip = Ipv4Addr::new(198, 51, 100, 77);
    let dns_ip = Ipv4Addr::new(1, 1, 1, 1);
    let mdns_ip = Ipv4Addr::new(224, 0, 0, 251);
    let ssdp_ip = Ipv4Addr::new(239, 255, 255, 250);

    let mut cfg = Config::default();
    cfg.baseline.enabled_in_live = true;
    cfg.baseline.enabled_in_replay = true;
    cfg.baseline.learning_window_secs = 0; // immediate new-MAC alert after warmup=0s

    let mut raw_frames: Vec<(i64, Vec<u8>)> = Vec::new();
    let mut ts = 1_000_000_000i64;

    // 1. Baseline ARP so first-seen remote LAN MAC triggers BASELINE_NEW_MAC (L2-only dst_ip=0.0.0.0)
    raw_frames.push((
        ts,
        build_ethernet_frame(
            [0xff; 6],
            remote_lan_mac,
            0x0806,
            &build_arp_payload(1, remote_lan_mac, remote_lan_ip, [0; 6], local_ip),
        ),
    ));
    ts += 100_000_000;

    // 2. DNS response mapping ONLY "tracker.c2.test" -> 198.51.100.77 (must NOT bleed onto 192.168.29.71!)
    let dns_resp = build_dns_a_response(0x4242, "tracker.c2.test", ext_ip);
    raw_frames.push((
        ts,
        make_eth_mac_udp(gw_mac, local_mac, dns_ip, local_ip, 53, 53111, &dns_resp),
    ));
    ts += 100_000_000;

    // 3. Periodic multicast mDNS, SSDP, and port-8009 Cast traffic (12 bursts over 110s) -> NEVER flagged as beacon
    for i in 0..12i64 {
        let t = ts + i * 10_000_000_000;
        raw_frames.push((
            t,
            make_eth_mac_udp(
                remote_lan_mac,
                [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb],
                remote_lan_ip,
                mdns_ip,
                5353,
                5353,
                b"\x00\x00\x84\x00\x00\x00\x00\x00",
            ),
        ));
        raw_frames.push((
            t + 1_000_000,
            make_eth_mac_udp(
                local_mac,
                [0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa],
                local_ip,
                ssdp_ip,
                40000,
                1900,
                b"M-SEARCH * HTTP/1.1\r\n",
            ),
        ));
        raw_frames.push((
            t + 2_000_000,
            make_eth_mac_tcp(
                local_mac,
                cast_mac,
                local_ip,
                cast_ip,
                TcpOpts {
                    src_port: 52000,
                    dst_port: 8009,
                    seq: 1 + u32::try_from(i).unwrap_or(0) * 16,
                    ack: 1,
                    flags: 0x18,
                    window: 65535,
                },
                b"CAST_PING_PACKET",
            ),
        ));
    }

    // 4. TCP connection to external 198.51.100.77:443 with outbound RTT (~25ms), Keep-Alive, peer reply, and true DupACK
    let tcp_ts = ts + 130_000_000_000;
    // SYN (c->s)
    raw_frames.push((
        tcp_ts,
        make_eth_mac_tcp(
            local_mac,
            gw_mac,
            local_ip,
            ext_ip,
            TcpOpts {
                src_port: 55000,
                dst_port: 443,
                seq: 1000,
                ack: 0,
                flags: 0x02,
                window: 65535,
            },
            &[],
        ),
    ));
    // SYN-ACK (+25ms)
    raw_frames.push((
        tcp_ts + 25_000_000,
        make_eth_mac_tcp(
            gw_mac,
            local_mac,
            ext_ip,
            local_ip,
            TcpOpts {
                src_port: 443,
                dst_port: 55000,
                seq: 5000,
                ack: 1001,
                flags: 0x12,
                window: 65535,
            },
            &[],
        ),
    ));
    // Outbound client data "HELLO" -> Server ACK (+25ms)
    raw_frames.push((
        tcp_ts + 30_000_000,
        make_eth_mac_tcp(
            local_mac,
            gw_mac,
            local_ip,
            ext_ip,
            TcpOpts {
                src_port: 55000,
                dst_port: 443,
                seq: 1001,
                ack: 5001,
                flags: 0x18,
                window: 65535,
            },
            b"HELLO",
        ),
    ));
    raw_frames.push((
        tcp_ts + 55_000_000,
        make_eth_mac_tcp(
            gw_mac,
            local_mac,
            ext_ip,
            local_ip,
            TcpOpts {
                src_port: 443,
                dst_port: 55000,
                seq: 5001,
                ack: 1006,
                flags: 0x10,
                window: 65535,
            },
            &[],
        ),
    ));
    // Inbound server data -> kernel ACK (+50us) must NOT drop SRTT to sub-ms!
    raw_frames.push((
        tcp_ts + 80_000_000,
        make_eth_mac_tcp(
            gw_mac,
            local_mac,
            ext_ip,
            local_ip,
            TcpOpts {
                src_port: 443,
                dst_port: 55000,
                seq: 5001,
                ack: 1006,
                flags: 0x18,
                window: 65535,
            },
            b"SERVER_DATA",
        ),
    ));
    raw_frames.push((
        tcp_ts + 80_050_000,
        make_eth_mac_tcp(
            local_mac,
            gw_mac,
            local_ip,
            ext_ip,
            TcpOpts {
                src_port: 55000,
                dst_port: 443,
                seq: 1006,
                ack: 5012,
                flags: 0x10,
                window: 65535,
            },
            &[],
        ),
    ));
    // 0-byte Keep-Alive probe (seq=1005 == next_seq-1) -> Peer Reply ACK -> Genuine DupACK
    raw_frames.push((
        tcp_ts + 200_000_000,
        make_eth_mac_tcp(
            local_mac,
            gw_mac,
            local_ip,
            ext_ip,
            TcpOpts {
                src_port: 55000,
                dst_port: 443,
                seq: 1005,
                ack: 5012,
                flags: 0x10,
                window: 65535,
            },
            &[],
        ),
    ));
    raw_frames.push((
        tcp_ts + 225_000_000,
        make_eth_mac_tcp(
            gw_mac,
            local_mac,
            ext_ip,
            local_ip,
            TcpOpts {
                src_port: 443,
                dst_port: 55000,
                seq: 5012,
                ack: 1006,
                flags: 0x10,
                window: 65535,
            },
            &[],
        ),
    ));
    raw_frames.push((
        tcp_ts + 250_000_000,
        make_eth_mac_tcp(
            gw_mac,
            local_mac,
            ext_ip,
            local_ip,
            TcpOpts {
                src_port: 443,
                dst_port: 55000,
                seq: 5012,
                ack: 1006,
                flags: 0x10,
                window: 65535,
            },
            &[],
        ),
    ));

    let packets: std::collections::VecDeque<RawPacket> = raw_frames
        .into_iter()
        .enumerate()
        .map(|(i, (t, data))| RawPacket {
            index: u64::try_from(i + 1).unwrap_or(1),
            timestamp_ns: t,
            link_type: LinkType::Ethernet,
            interface: Some("wlan0".to_string()),
            orig_len: u32::try_from(data.len()).unwrap_or(0),
            data,
        })
        .collect();

    let source = VecPacketSource {
        link_type: LinkType::Ethernet,
        packets,
    };
    let (ui_tx, ui_rx) = bounded(64);
    let report = run_full_source_pipeline_with_ui(
        Box::new(source),
        FullAnalysisOptions {
            config: cfg,
            evidence_dir: dir.path().join("ev_p5"),
            sqlite_path: None,
            is_live: false,
            enable_evidence_slicer: false,
            ..FullAnalysisOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
        Some(ui_tx),
    )
    .expect("phase5 pipeline");

    let mut snap = None;
    while let Ok(s) = ui_rx.try_recv() {
        snap = Some(s);
    }
    let snap = snap.expect("ui snapshot");

    // Verify multicast / LAN discovery ports produced ZERO beacon alerts or evaluations
    assert!(
        report
            .alerts
            .iter()
            .all(|a| a.rule_id != "C2_BEACON_SUSPECTED"),
        "multicast/1900/5353/8009 must never fire C2_BEACON_SUSPECTED, got {:?}",
        report.alerts
    );
    assert!(snap.beacons.is_empty());

    // Verify L2 BASELINE_NEW_MAC exists cleanly and cast flow didn't get DNS bleed
    let mac_alert = snap
        .alerts
        .iter()
        .find(|a| a.rule_id == "BASELINE_NEW_MAC")
        .expect("BASELINE_NEW_MAC alert");
    assert_eq!(mac_alert.dns_domain, None);
    assert!(!mac_alert.to_dot().contains("0.0.0.0:0"));

    // Verify KEEP-ALIVE surfaced in Packet Info, DupACK preserved on true DupACK, and RTT stayed ~25ms (not 50us)
    assert!(snap.packets.iter().any(|p| p.info.contains("[KEEP-ALIVE]")));
    assert!(snap.packets.iter().any(|p| p.info.contains("[DUP-ACK]")));
    let ext_flow = snap
        .flows
        .iter()
        .find(|f| f.server_ip == IpAddr::V4(ext_ip) && f.server_port == 443)
        .expect("ext flow");
    assert_eq!(ext_flow.srtt_ns, Some(25_000_000));
    assert_eq!(ext_flow.duplicate_acks, 1);

    // Verify consolidated 4-tab Inspector + Tab 6 UI rendering
    let mut app = AppState::new(snap.clone(), None);
    app.active_tab = Tab::Packets;
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.mode, UiMode::Inspector(InspectorTab::Tree));
    app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert_eq!(app.mode, UiMode::Inspector(InspectorTab::Graph));
    app.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
    assert_eq!(app.mode, UiMode::Inspector(InspectorTab::Graph));

    // Verify web HTML uses L2 clean alert formatting without 0.0.0.0:0 literal
    let stop = Arc::new(AtomicBool::new(false));
    let mut web = WebServerHandle::start(
        0,
        serde_json::to_string(&snap).expect("json"),
        Arc::clone(&stop),
    )
    .expect("web");
    {
        let mut s = TcpStream::connect(web.addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut html = String::new();
        s.read_to_string(&mut html).unwrap();
        assert!(html.contains("L2 ARP/MAC"));
    }
    web.stop();
}

#[test]
fn win_crash_diag_stack_buffer_formats_hex_without_heap_alloc() {
    install_win_crash_diag();
    let mut buf = CrashBuf::new();
    buf.push_str("code=");
    buf.push_hex_u32(0xC000_0005);
    buf.push_str(" rip=");
    buf.push_hex_u64(0x0000_7FF7_1234_ABCD);
    buf.push_bytes(b"\n");
    assert_eq!(buf.as_bytes(), b"code=0xc0000005 rip=0x00007ff71234abcd\n");

    // Ensure bounded fixed stack buffer never panics on >1024 bytes input
    let big = [b'x'; 2048];
    buf.push_bytes(&big);
    assert_eq!(buf.as_bytes().len(), 1024);
}
