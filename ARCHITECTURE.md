# `pktwatch` Architecture Specification

## 1. Verified Toolchain & Build Modes
- **Rust Compiler:** `rustc 1.99.0-beta.4 (948ec4e1e 2026-09-04)` (Edition 2021)
- **Cargo:** `cargo 1.99.0-beta.4 (5f94df478 2026-08-27)`
- **System `libpcap`:** Headers present at `/usr/include/pcap.h` and `/usr/include/pcap/` (`pkg-config --libs --cflags libpcap` -> `-I/usr/include/libnl3 -I/usr/include/dbus-1.0 -I/usr/lib/dbus-1.0/include -lpcap`).
- **Feature Flags:**
  - `default = ["live-capture"]`: enables `LivePcapSource` backed by `pcap` + `libpcap`.
  - `--no-default-features`: disables `pcap` FFI so all offline PCAP/PCAPNG replay, dissection, detection, PQC auditing, slicing, storage, and integration test suites build and run without `libpcap` headers or root privileges.

---

## 2. Threads, Channels & Data Flow

```text
+-----------------------------------------------------------------------+
| Capture OS Thread ("pktwatch-capture")                                |
|   PacketSource: LivePcapSource (single or multi -i MergedPacketSource) |
|                OfflinePcapSource (PCAP / PCAPNG IDB tracking)          |
|     - Produces RawPacket { index, timestamp_ns, link_type, interface }|
+----------------------------------+------------------------------------+
                                   |
     crossbeam_channel::bounded::<RawPacket>(8192)
     Live mode: try_send() -> increments AtomicU64 dropped_packets on full
     Offline replay: deterministic send() (optional DropAndCount test mode)
                                   |
                                   v
+-----------------------------------------------------------------------+
| Analyzer Thread ("pktwatch-analyzer")                                 |
|   1. RingBuffer (max 60s retention OR 50 MiB, whichever hits first)   |
|   2. EvidenceSlicer post-trigger feed (10s forward packet collection) |
|   3. L2-L4 Dissector (etherparse: Eth=1, SLL=113, SLL2=276, Raw=101)  |
|      + bounded ARP parser (EtherType 0x0806)                          |
|   4. TcpReassembler (per-4-tuple, 10k flows, Outbound RTT/Jitter, Keep-Alive) |
|   5. L7 & QUIC Decoders:                                              |
|      - DNS (UDP/TCP 53, loop-safe RFC 1035 decompression + spans)      |
|      - HTTP/1.x (request/response + Authorization Basic/Bearer + FTP) |
|      - TLS 1.2/1.3 (record + bare handshake, field spans, Client/Srv) |
|      - QUIC v1 (0x00000001) & v2 (0x6b3343cf) Initial AEAD + CRYPTO    |
|      - JA4 Fingerprinter (TCP TLS t13d... & QUIC q13d...)              |
|      - RFC 10024 PQC Auditor (X25519MLKEM768 / draft / HRR / QUIC)    |
|      - IpEnricher (offline MaxMind .mmdb 10k LRU + IANA port service) |
|   6. AlertEngine:                                                     |
|      - Threshold/Rate (PORT_SCAN, SYN_FLOOD, DNS_TUNNELING/SPIKE)     |
|      - Signature/Payload (CLEARTEXT_CRED, WEAK_TLS, WATCHLIST, PQC)   |
|      - Protocol Violation (TCP_XMAS_SCAN, TCP_NULL_SCAN, ARP_SPOOF)   |
|      - Baseline Drift (first-seen MAC, domain, host-JA4 after warmup) |
|      - BeaconTracker (3-tuple C2 timing/size jitter scorer)           |
|      - Deduplication & Cooldown (key=(rule_id, src_ip, dst_ip), 30s)  |
|   7. CorrelationHub:                                                  |
|      - CorrelationHub: Bounded DNS/TLS/Flow caches, NetworkTopology, Storyboard|
|      - New alert >= WARN -> EvidenceSlicer pre(30s)+post(10s) PCAP    |
+----------------------------------+------------------------------------+
                                   |
     crossbeam_channel::bounded::<SinkCommand>(4096)
                                   |
                                   v
+-----------------------------------------------------------------------+
| Storage / Sink Thread ("pktwatch-storage")                            |
|   - SqliteSink (WAL mode): buffers Alert/Storyboard updates & flushes |
|     in a single transaction every 500ms (plus final flush on close)   |
|   - JsonlSink: appends structured JSON alert/storyboard lines         |
|   - WebhookSink (optional): tokio async HTTP POST on severity >= min  |
+-----------------------------------------------------------------------+
```

### Timekeeping Semantics
- All protocol, windowing, ring-buffer, reassembly, beacon, and post-trigger slicer timers use **packet `timestamp_ns`** (monotonic/simulated capture time) rather than wall-clock `Instant::now()`. This ensures deterministic offline PCAP replay and accurate live capture.
- Only storage batch flushing (`500ms` commit ticker) and future live `/proc` cache TTL (`2s`) use wall-clock time.

---

## 3. Core Data Structures & Traits

### 3.1 Capture (`src/capture/`)
- `LinkType`: `Ethernet(1)`, `LinuxSll(113)`, `LinuxSll2(276)`, `RawIp(101)`, `Other(u32)`.
- `RawPacket`: `{ index: u64, timestamp_ns: i64, link_type: LinkType, orig_len: u32, data: Vec<u8>, interface: Option<String> }`.
- `PacketSource` trait: `fn link_type(&self) -> LinkType; fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;`.
  - `OfflinePcapSource`: reads both `.pcap` (`PcapReader`) and `.pcapng` (`PcapNgReader`, tracking per-interface `LinkType`, `IfName` from IDB, and timestamp resolution).
  - `LivePcapSource` (`#[cfg(feature = "live-capture")]`): wraps `pcap::Capture<pcap::Active>`, applies optional BPF filter, polls cleanly, and guards Windows Npcap (`SetDllDirectoryW("C:\\Windows\\System32\\Npcap")` + delay-loaded `wpcap.dll` presence check).
  - `MergedPacketSource`: spawns one `LivePcapSource` reader per deduplicated `-i` interface, merges via a bounded 25ms / 512-packet timestamp-order buffer, and assigns globally monotonic `RawPacket.index` values.
- `RingBuffer`: bounded `VecDeque<RawPacket>` enforcing `current_bytes <= max_bytes` (default `50 MiB`) and `newest_ts - oldest_ts <= max_age_ns` (default `60s`). Provides `snapshot(from_ns, to_ns, predicate)` for `EvidenceSlicer`.
- `CaptureStats`: shared `dropped_packets: Arc<AtomicU64>`, `captured_packets: Arc<AtomicU64>`, `processed_packets: Arc<AtomicU64>`.

### 3.2 Dissection & Protocol Decoders (`src/decode/`)
- `DecodedPacket`:
  - `packet_index`, `timestamp_ns`, `raw_len`
  - `src_mac: Option<[u8; 6]>`, `dst_mac: Option<[u8; 6]>`
  - `network: Option<NetworkInfo>` (`Ip { src_ip, dst_ip, version, ttl, proto }` or `Arp(ArpInfo)`)
  - `transport: Option<TransportInfo>` (`Tcp(TcpMeta)`, `Udp(UdpMeta)`, `Icmp`, `Other(u8)`)
  - `payload: Vec<u8>` (L4 payload slice copied/borrowed cleanly)
  - `health: PacketHealth` (`truncated: bool`, `l2_link_type: LinkType`)
- `FlowKey`: `{ src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16 }` (directed 4-tuple) and `FlowKey::reverse()`.
- `TcpReassembler`:
  - Bounded map (`max_flows = 10_000`, `idle_timeout_ns = 60s`) with generation-stamped `VecDeque<(FlowKey, u64)>` LRU queue.
  - Per-flow `StreamState`: `next_seq: Option<u32>`, `buffer: Vec<u8>` (capped at `max_stream_bytes = 16_384`), `ooo_segments: BTreeMap<u32, Vec<u8>>` (capped to total buffer budget + max 32 segments), `last_ack: Option<u32>`, `dup_ack_streak: u32`, `retransmissions: u64`, `duplicate_acks: u64`, `out_of_order: u64`.
  - Emits `ReassemblyOutput { contiguous_data, health_events, retransmissions, duplicate_acks, out_of_order }` and supports `consume(n)` so multi-record TLS handshakes and HTTP streams advance cleanly within the 16 KiB budget.
- `DnsMessage` (`src/decode/dns.rs`):
  - Parses DNS header, questions (`A`, `AAAA`, `CNAME`, `TXT`, etc.), and answers with bounded compression pointer jump limit (`<= 16` jumps, `<= 255` name bytes) to prevent pointer-loop DoS.
- `HttpMessage` (`src/decode/http.rs`):
  - Incremental parser returning `ParseStatus::NeedMoreData` until `\r\n\r\n` arrives (within 16 KiB cap), extracting method/URI or status code, headers, `Host`, and `Authorization` scheme (`Basic` / `Bearer`) plus FTP `USER`/`PASS` line inspection helper.
- `TlsHandshake` (`src/decode/tls.rs`):
  - Handles multi-record and multi-segment TLS `0x16` Handshake reassembly.
  - Parses `ClientHello` (legacy version, random, cipher suites, extensions: SNI `0x0000`, `supported_groups` `0x000a`, `signature_algorithms` `0x000d`, ALPN `0x0010`, `supported_versions` `0x002b`, `key_share` `0x0033`).
  - Parses `ServerHello` (checks RFC 8446 HelloRetryRequest `random` magic constant, `supported_versions` single `u16`, `key_share` selected group / HRR 2-byte selected group).
- `Ja4Fingerprint` (`src/decode/ja4.rs`):
  - Exact FoxIO JA4 specification: `is_grease(v)` strips GREASE from `supported_versions`, `cipher_suites`, `extensions`, `alpn`, and `signature_algorithms`. Computes `{a}_{b}_{c}` and exposes `ja4_raw` (`{a}_{b_raw}_{c_raw}`).
- `ProtocolAnalyzer` (`src/decode/analyzer.rs`), `QuicInitialTracker` (`src/decode/quic.rs`), & `IpEnricher` (`src/decode/enrich.rs`):
  - `QuicInitialTracker`: handles RFC 9000 varints & coalesced datagrams, ignores Version Negotiation (`0x00000000`), distinguishes QUIC v1 (`0x00000001`, Initial `0b00`) from QUIC v2 (`0x6b3343cf`, Initial `0b01` vs Retry `0b00`), derives `"client in"` keys with RFC 9001/9369 salts and `"tls13 "` labels, removes 5-byte AES-128-ECB header protection, decrypts via AES-128-GCM using header-unprotected AAD, reassembles OOO `CRYPTO` chunks (`<= 2,000` flows, `16 KiB` cap), and dispatches `parse_tls_bare_handshake_from_stream` -> `PqcAuditor::on_quic_client_hello` (`Pending` passive posture + `Ja4Protocol::Quic`).
  - `IpEnricher`: zero-network embedded IANA TCP/UDP service name lookup plus optional local `maxminddb::Reader` `.mmdb` lookup with bounded `10,000`-IP cache.
  - `TcpReassembler` records outbound-only RFC 6298 EWMA RTT (`srtt_ns`), sample variance (`rtt_jitter_ns`) authenticated from client `SYN`, verified `local_ips`, or port heuristics, non-anomalous 0-byte/1-byte TCP Keep-Alive probes + one-shot peer ACK replies (`[KEEP-ALIVE]`), zero-window stalls, and contiguous in-order payload bytes captured prior to `consume()` for bidirectional `Follow Stream`.

### 3.3 Detection, Deduplication & Beaconing (`src/detect/`)
- `Config` / `RulesConfig` (`src/config.rs`): deserialized from `rules.toml` (thresholds, cooldown `30s`, `beacon.confidence_divisor = 12.0` default so 12 connections at `10s ± 10%` jitter clear `>= 0.75` and match Milestone 3 Test 4 while remaining configurable to `16.0`, watchlists, sensitive PQC domains, baseline learning window, webhook URL/min severity).
- `RuleEngine` (`src/detect/rules.rs`):
  - **Threshold/Rate:** `PORT_SCAN` (vertical >= 15 dst ports OR horizontal >= 10 dst hosts in 10s), `SYN_FLOOD` (>= 100 SYNs to `(dst_ip, dst_port)` in 5s with SYN/ACK ratio < 0.1), `DNS_TUNNELING` (Shannon entropy > 3.8 on labels >= 24 chars), `DNS_QUERY_SPIKE`.
  - **Signature/Payload:** `CLEARTEXT_CRED` (HTTP Basic/Bearer, FTP USER/PASS), `WEAK_TLS` (TLS < 1.2 or weak cipher suites), `WATCHLIST_MATCH` (JA4, domain/SNI, IP), PQC findings (`PQC_DOWNGRADE`, `OBSOLETE_DRAFT_PQC`, `PQC_CLASSICAL_EXPOSURE`).
  - **Protocol Violation:** `TCP_XMAS_SCAN`, `TCP_NULL_SCAN`, `ARP_SPOOF` (IPv4-to-MAC change within 300s).
  - **Baseline Drift:** `BASELINE_NEW_MAC`, `BASELINE_NEW_DOMAIN`, `BASELINE_NEW_JA4` (active after warmup; disabled by default in offline replay unless configured).
- `BeaconTracker` (`src/detect/beacon.rs`):
  - Tracks outbound payload bursts per `(src_ip, dst_ip, dst_port)` (rolling window of `32` events, max `5,000` tuples with LRU eviction).
  - Groups sub-second handshake+request bursts per 4-tuple so single HTTPS connections yield 1 timing sample per connection while persistent keep-alive requests >= 1.5s apart yield distinct samples.
  - Evaluates when `samples >= 8` and elapsed span `>= 30s` (ignoring `mu_t < 2.0s`, allowlisted targets, multicast, broadcast, unspecified IPs, and LAN discovery/media ports `1900`, `5353`, `8008`, `8009`):
    - `timing_score = clamp(1.0 - (cv_t / 0.35), 0.0, 1.0)`
    - `size_score = clamp(1.0 - (cv_s / 0.30), 0.0, 1.0)`
    - `count_confidence = clamp((samples as f64) / confidence_divisor, 0.0, 1.0)` (default `12.0`, configurable)
    - `beacon_score = (0.65 * timing_score + 0.35 * size_score) * count_confidence`
    - Emits `C2_BEACON_SUSPECTED`: `WARN` (`>= 0.70`), `CRITICAL` (`>= 0.85`).
- `AlertEngine` (`src/detect/mod.rs`):
  - Deduplication key: `(rule_id, src_ip, dst_ip)`.
  - Within `cooldown_secs` (`30s` in packet time), increments `hit_count` and updates `last_seen` on the active alert without emitting a duplicate alert or duplicate evidence slice.

### 3.4 Incident Correlation, Black Box Slicer & Storyboard (`src/incident/`)
- `CorrelationHub` (`src/incident/mod.rs`) & `NetworkTopology` (`src/incident/topology.rs`):
  - Bounded IP-exact `dns_cache` (`10,000` IP -> recent domain resolutions with CNAME chaining, no cross-flow `last_dns` bleed), `tls_cache` (`10,000` 4-tuple/endpoint -> SNI, JA4, PQC status, HRR flag), `flow_stats` (`10,000` bidirectional/directed flow byte & packet counters), and process attribution strictly checked against verified local host IPs.
  - `NetworkTopology` aggregates all L2/L3/L4/L7 traffic into bounded graphs (`MAX_TOPOLOGY_NODES = 256`, `MAX_TOPOLOGY_EDGES = 512` with idle eviction), explicit `TrafficRole` (`Source`, `Destination`, `Both`, `Gateway`), passive `DeviceCategory` (`OUI`, local NIC, streaming SNI/ports isolated off `SRC`), directed interaction edges, and clustered Graphviz DOT output (`cluster_sources`, `cluster_gateway`, `cluster_destinations`).
- `StoryboardBuilder` (`src/incident/storyboard.rs`):
  - Joins `process` (optional; `None` in Milestones 1-3 / replay) -> `dns_query` -> `tls_session` -> `flow_stats` -> `beacon_score` -> `alert` -> `evidence_pcap` into `IncidentStoryboard` + deterministic 1-line summary.
- `EvidenceSlicer` (`src/incident/slicer.rs`):
  - Triggered on **new** (non-deduplicated) alerts with `severity >= WARN`.
  - Snapshots `RingBuffer` packets over `[trigger_ts - pre_trigger_ns, trigger_ts]` (`30s`) matching `(src_ip, dst_ip)` or ARP/DNS involving `src_ip`.
  - Opens a pending slice collecting post-trigger matching packets for `post_trigger_ns` (`10s` of packet timestamps), then writes `evidence/alert_<id>_<rule_id>.pcap` (or `PcapNgWriter` `.pcapng` with per-`LinkType` IDBs when mixed interfaces are present) and emits a `SinkCommand::UpdateEvidencePath` so SQLite and Storyboard persist the finalized evidence path. Remaining open slices flush cleanly at end of capture/replay; `export_packets_slice(...)` handles immediate on-demand UI exports.
- `StreamTranscript`, `SwimlaneEvent`, & DOT Export (`src/incident/mod.rs`, `src/incident/storyboard.rs`):
  - Captures bounded bidirectional payloads (`MAX_TRANSCRIPT_SESSIONS = 2,000`, `64 KiB` per session) and ordered `SwimlaneEvent`s (`128` per session), and renders strictly escaped Graphviz `digraph` definitions (`to_dot()`).

### 3.5 Storage Sinks (`src/storage/`)
- `AlertSink` / `SinkCommand` (`src/storage/mod.rs`)
- `SqliteSink` (`src/storage/sqlite.rs`):
  - Opens SQLite in `WAL` journal mode with `alerts` table (`id`, `rule_id`, `severity`, `src_ip`, `dst_ip`, `dst_port`, `hit_count`, `first_seen_ns`, `last_seen_ns`, `summary`, `storyboard_json`, `evidence_pcap`).
  - Buffers inserts/updates on the storage thread and flushes in a single `BEGIN IMMEDIATE ... COMMIT` transaction every `500ms` (and on shutdown).
- `JsonlSink` (`src/storage/jsonl.rs`): appends newline-delimited JSON incident records.
- `WebhookSink` (`src/storage/mod.rs`): optional non-blocking async `tokio` HTTP `POST` for alerts with `severity >= configured_min`.

---

## 4. Hard Memory & Capacity Bounds

| Component | Hard Cap | Eviction / Backpressure Policy |
|---|---|---|
| Capture -> Analyzer Channel | `8,192` packets | Live: `try_send` drops + increments atomic `dropped_packets`; Replay: deterministic `send` |
| `RingBuffer` | `60s` age OR `50 MiB` | Oldest-first `VecDeque::pop_front()` on every push; single packets > 50 MiB rejected |
| `TcpReassembler` Flow Table | `10,000` flows, `60s` idle | Generation-stamped LRU + idle timeout eviction |
| `TcpReassembler` Per-Direction | `16 KiB` (`16,384 B`), `32` OOO segs | Cap buffered inspection window; ignore bulk bytes once header/handshake parsed or cap reached |
| `BeaconTracker` | `5,000` 3-tuples, `32` events/tuple | Rolling `VecDeque(32)` per tuple; LRU eviction at 5,000 tuples |
| `RuleEngine` Scan / Flood / ARP Maps | `10,000` tracked sources/IPs | Time-window expiry + bounded LRU eviction at cap |
| `AlertEngine` Dedup Table | `10,000` active keys | Expiry after `cooldown_secs` + oldest eviction at cap |
| `CorrelationHub` DNS / TLS / Flow Caches | `10,000` entries each | FIFO/LRU bounded eviction |
| `NetworkTopology` Full-Scope Graph | `256` nodes, `512` edges | Deterministic oldest-idle eviction across L2/L3/L4 traffic |
| `CorrelationHub` Stream Transcripts & Swimlanes | `2,000` sessions, `64 KiB` / `128` events | Bounded LRU eviction + per-session hard caps |
| `QuicInitialTracker` CRYPTO State | `2,000` flows, `16 KiB` / flow | LRU eviction + per-flow `CRYPTO` ceiling |
| `IpEnricher` GeoIP/ASN Cache | `10,000` IPs | Bounded FIFO eviction (`O(1)` lookup on steady traffic) |
| Localhost `--web` HTTP/SSE Clients | `16` concurrent connections | `tokio::sync::Semaphore(16)` returning HTTP `503` on excess |
| `EvidenceSlicer` Pending Slices | `64` concurrent open slices | Bounded queue; finalizes expired or oldest slice if saturated |
| Analyzer -> Storage Channel | `4,096` commands | Bounded channel; drops non-critical metrics on extreme overload, flushes every `500ms` |

---

## 5. Zero-Panic Parsing Contract
All modules under `src/capture/` and `src/decode/` strictly enforce:
1. **Zero `.unwrap()` and zero `.expect()`** on untrusted packet data or parser paths.
2. **Zero unchecked slice indexing (`buf[i..j]`)**; all reads use `.get(i..j)` / `.get(i)` helpers returning typed `DecodeError` (`thiserror`).
3. **Checked arithmetic** (`checked_add`, `checked_mul`, `saturating_sub`) for all header lengths, TLS record lengths, TCP sequence offsets, and DNS label jumps.
4. **Loop bounds** on DNS name decompression (`max_jumps = 16`) and TLS/HTTP extension loops (offset strictly advances on every iteration).

---

## 6. Cross-Platform Process Attribution, Interactive TUI & Diagnostics (`v0.2.0`)
- **`ProcessAttributor` (`src/attribution/`):**
  - `ProcfsAttributor` (`#[cfg(target_os = "linux")]`): parses `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd/*` with a `2s` TTL cache.
  - `MacosAttributor` (`#[cfg(target_os = "macos")]`): parses `lsof -nP -iTCP -iUDP -F pcuTPn` + `libc::proc_pidpath` with a `2s` TTL cache.
  - `WindowsAttributor` (`#[cfg(target_os = "windows")]`): parses `GetExtendedTcpTable` / `GetExtendedUdpTable` binary tables + `QueryFullProcessImageNameW` with a `2s` TTL cache.
  - Shared pure-Rust table/endpoint parsers compile and run unit tests across all host targets; `NoopAttributor` is strictly used for offline replay and permission-denied fallbacks.
- **Interactive UI (`src/ui/`) & Diagnostics (`src/doctor.rs`):**
  - `InterfacePicker` (`src/ui/picker.rs`): zero-arg TUI adapter chooser with passive `/sys/class/net` RX sparklines (plus `--no-default-features` offline help screen).
  - `AppState` & `views.rs`: modal `UiMode` (`InterfacePicker`, `Dashboard` with 6 tabs including `6 Network Map`, `Inspector(Tree | Graph | Travel | Stream)`) with panic-safe `TerminalGuard` (raw mode + alternate screen + mouse capture + panic hook), Unicode-connector field tree with expandable TCP bit flags, wire-accurate `ByteSpan` highlighting, auto-clearing status banners, input-focus hotkey isolation, and localhost embedded HTTP + SSE `WebServerHandle` (`127.0.0.1:7878`, serving `/`, `/api/snapshot.json`, `/api/topology.dot`, and `/events` in both TUI and `--headless`).
  - `pktwatch doctor`: checks OS capture permissions (`CapEff` bitmask on Linux without spawning `getcap`, `/dev/bpf*` on macOS, Npcap DLL guard on Windows), `dot -V`, and configured `.mmdb` paths.
