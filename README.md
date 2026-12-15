<div align="center">

<img src="docs/hero-packets.svg" alt="pktwatch animated packet pipeline" width="100%" />

<h3>A 24/7 network security radar, Post-Quantum TLS auditor, and network dashcam — written in zero-panic Rust.</h3>

<p>
  <img src="https://img.shields.io/badge/Rust-Edition_2021-orange?style=flat-square&logo=rust" alt="Rust Edition 2021" />
  <img src="https://img.shields.io/badge/PQC-RFC_10024_(ML--KEM)-a6e3a1?style=flat-square&labelColor=181825" alt="RFC 10024 PQC" />
  <img src="https://img.shields.io/badge/TLS-FoxIO_JA4-89b4fa?style=flat-square&labelColor=181825" alt="JA4 Fingerprinting" />
  <img src="https://img.shields.io/badge/TUI-Catppuccin_Mocha-cba6f7?style=flat-square&labelColor=181825" alt="Catppuccin Mocha TUI" />
  <img src="https://img.shields.io/badge/OS-Linux_%7C_macOS_%7C_Windows-74c7ec?style=flat-square&labelColor=181825" alt="Linux macOS Windows" />
  <img src="https://img.shields.io/badge/Capture-Live_%26_Offline_PCAP-f9e2af?style=flat-square&labelColor=181825" alt="Live and Offline Capture" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-a6e3a1?style=flat-square&labelColor=181825" alt="License: MIT" /></a>
</p>

<p>
  <a href="#what-is-pktwatch-explained-simply">Why pktwatch?</a> ·
  <a href="#pktwatch-vs-wireshark--when-to-use-which">pktwatch vs Wireshark</a> ·
  <a href="#core-concepts-made-simple">Core Concepts</a> ·
  <a href="#cross-platform-installation">Install</a> ·
  <a href="#your-first-5-minutes-with-pktwatch">5-Min Quick Start</a> ·
  <a href="#full-5-tab-tui-guide">TUI Guide</a> ·
  <a href="#configuration-cookbook-rulestoml">Config</a> ·
  <a href="#troubleshooting--faq">FAQ</a> ·
  <a href="#license">License</a>
</p>

</div>

---

## What is `pktwatch`? (Explained Simply)

**Wireshark is a forensic microscope** for zooming into individual packets by hand after something already went wrong. **`pktwatch` is a 24/7 security radar and network dashcam**: it watches live traffic (or replays `.pcap` / `.pcapng` files) inside hard memory caps, automatically flags scans, cleartext passwords, C2 beacons, and weak/non-quantum encryption, links alerts to the local Linux process, and saves a clean 40-second `.pcap` clip (`30s` before + `10s` after each incident) so you never lose the evidence.

Built from the ground up with **zero-panic parsing** (no `.unwrap()`, `.expect()`, or unchecked slice indexing on packet bytes), `pktwatch` runs comfortably over SSH, inside headless pipelines, or as a `btop`-style 5-tab terminal dashboard.

---

## `pktwatch` vs. Wireshark — When to Use Which

| Capability | `pktwatch` | Wireshark |
|---|---|---|
| **Always-On Memory Safety** | Hard-capped ring buffer (`50 MiB` / `60s`), `10k` flow LRU, `16 KiB` stream reassembly | Buffers grow until capture/file size exhausts RAM |
| **Automatic Threat Alerts & Dedup** | Port/SYN/Xmas/Null scans, ARP spoof, DNS tunneling, cleartext auth, beacons (`30s` cooldown) | Manual display filters & Expert Info (no automated incident engine) |
| **Post-Quantum TLS Auditing** | Native RFC 10024 (`X25519MLKEM768`, HRR fallback, downgrade, draft `0x6399`) + CLI gate | Raw TLS extension inspection per packet (no posture ratio or CI gate) |
| **Incident Storyboard Correlation** | Auto-links `PID -> DNS -> TLS/JA4/PQC -> Metrics -> Evidence PCAP` in one line | Manual cross-referencing across Follow Stream / Conversations |
| **Black Box Evidence Slicer** | Auto-carves `evidence/alert_*.pcap` (`30s` pre + `10s` post) per alert `>= WARN` | Manual ring-buffer save or export |
| **SSH / Headless Usability** | Native Ratatui TUI + `--headless` JSON/SQLite WAL/JSONL/Webhook mode | Desktop GUI (Qt); `tshark` has no interactive dashboard |
| **Protocol Breadth** | Focused security stack (Ethernet/SLL/RawIP, ARP, TCP/UDP/ICMP, DNS, HTTP/1.x, FTP, TLS) | `3,000+` dissectors for every legacy & niche protocol |
| **Manual Decryption / Deep Forensics** | Passive metadata + Hex/ASCII payload inspector | Full `SSLKEYLOGFILE` decryption, TCP graphs, deep field editing |

- **Use `pktwatch` when** you want continuous monitoring over SSH, automated alerting without alert storms, CI/CD Post-Quantum TLS audits (`--fail-on-classical`), or self-contained incident evidence clips.
- **Use Wireshark when** you need to decrypt TLS payloads with `SSLKEYLOGFILE` or dissect esoteric industrial, VoIP, or proprietary protocols.
- **Best Together:** Let `pktwatch` watch 24/7 and carve a 40-second `evidence/alert_*.pcap` when trouble strikes, then open that tiny PCAP in Wireshark whenever you need deep manual forensics.

---

## Core Concepts Made Simple

- **Post-Quantum TLS (`ML-KEM` / RFC 10024) & "Harvest Now, Decrypt Later":** Attackers can record encrypted traffic today and crack it later once large quantum computers exist. Hybrid PQC (`X25519MLKEM768`, code `0x11EC`) protects connections against both classical and quantum attacks; `pktwatch` catches servers that downgrade PQC clients back to classical curves or still use obsolete draft Kyber (`0x6399`).
- **JA4 TLS Fingerprinting:** Unlike older MD5-based JA3 hashes (which broke whenever browsers randomized TLS extensions or GREASE bytes), FoxIO's **JA4** sorts extensions, ignores RFC 8701 GREASE noise, and builds a readable `t13d..._cipherhash_exthash` fingerprint that identifies malware and client libraries reliably.
- **C2 Beaconing & Jitter Scoring:** Malware implants often "phone home" on a steady timer (e.g., every `10s ± 10%` with fixed-size packets). `pktwatch` measures timing regularity (`CV_t`) and payload-size consistency (`CV_s`) across outbound bursts (`>= 8` samples over `>= 30s`) to produce a `0.00–1.00` beacon confidence score.
- **"Black Box" Auto-Trigger Evidence Slicer:** Just like a car dashcam overwrites old footage until a crash happens, `pktwatch` keeps the last `60s` (or `50 MiB`) of raw frames in RAM and automatically writes a valid `.pcap` (`30s` before + `10s` after) whenever a `WARN` or `CRIT` alert fires.
- **Incident Storyboards & Linux `/proc` Process Attribution:** Instead of showing isolated alerts, `pktwatch` weaves what happened into a single timeline—linking the live Linux PID/binary (via `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd`, returning `-` gracefully on non-Linux OSes or offline PCAPs), prior DNS query, TLS SNI/JA4/PQC status, and the saved `.pcap` file.

---

## Architecture & TUI Showcase

```mermaid
flowchart LR
    CAP["Capture Thread (pktwatch-capture)<br/>LivePcapSource (libpcap+BPF) / OfflinePcapSource"]
    CH1(["bounded(8192) crossbeam-channel<br/>+ AtomicU64 dropped_packets"])
    subgraph AN["Analyzer Thread (pktwatch-analyzer)"]
        direction TB
        RB["RingBuffer (60s / 50 MiB) + EvidenceSlicer"]
        DEC["L2-L4 Dissector + TcpReassembler (16 KiB/dir, SYN RTT)<br/>DNS · HTTP/1.x · FTP · TLS 1.2/1.3 · JA4 · RFC 10024 PQC"]
        DET["RuleEngine + BeaconTracker + AlertEngine (30s cooldown)"]
        COR["ProcessAttributor (/proc or Noop) + CorrelationHub -> Storyboards"]
        RB --> DEC --> DET --> COR
    end
    CH2(["bounded(4096) SinkCommand"])
    ST["Storage Thread (pktwatch-storage)<br/>500ms Batched SQLite WAL · JSONL · Async Webhook"]
    CH3(["bounded(4) UiSnapshot"])
    TUI["Ratatui 5-Tab TUI (Main Thread)<br/>Packets · Alerts · Flows · PQC · Beacons"]

    CAP --> CH1 --> AN
    AN --> CH2 --> ST
    AN --> CH3 --> TUI
```

### TUI Screenshots

<!-- To add screenshots to the repository, place PNG captures at:
     docs/tui-packets.png and docs/tui-alerts.png, then uncomment below:
<p align="center">
  <img src="docs/tui-packets.png" alt="pktwatch Tab 1 Packets, Protocol Tree, and Hex Viewer" width="49%" />
  <img src="docs/tui-alerts.png" alt="pktwatch Tab 2 Alerts and Incident Storyboards" width="49%" />
</p>
-->

> **Screenshot slots ready:** Capture live TUI screenshots into `docs/tui-packets.png` and `docs/tui-alerts.png` and uncomment the `<p align="center">` block above to display them side-by-side on GitHub.

---

## Cross-Platform Installation

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| **Offline Replay, `pqc-report`, Storyboards & 5-Tab TUI** | Full (`--no-default-features` or default) | Full (`--no-default-features` or default) | Full (`--no-default-features` or default) |
| **Live Packet Capture (`pktwatch live`)** | Full (`libpcap` + optional `setcap` non-root) | Full (built-in `libpcap` or Homebrew; root/BPF perms) | Full (via Npcap + Npcap SDK `wpcap.lib`) |
| **Local Process Attribution (`PID / Exe`)** | Live mode via `/proc` (`Noop` on replay) | Gracefully displays `-` (`NoopAttributor`) | Gracefully displays `-` (`NoopAttributor`) |

Clone the repository first on any platform:

```bash
git clone https://github.com/OrewaLuffy56/pktwatch.git && cd pktwatch
```

### Linux (Full Support)

Install build tools and `libpcap` development headers:

- **Arch / CachyOS:**
  ```bash
  sudo pacman -S base-devel libpcap pkgconf rust
  ```
- **Ubuntu / Debian:**
  ```bash
  sudo apt update && sudo apt install -y build-essential libpcap-dev pkg-config
  ```
- **Fedora / RHEL:**
  ```bash
  sudo dnf install -y gcc libpcap-devel pkgconf-pkg-config
  ```

Build `pktwatch`:

```bash
# Default build (Live capture + Offline replay + TUI)
cargo build --release

# Offline-only build (no libpcap headers required)
cargo build --release --no-default-features
```

**Non-Root Capture Setup (Recommended):**

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/pktwatch
getcap ./target/release/pktwatch
```

Giving the binary only `cap_net_raw,cap_net_admin=eip` lets `pktwatch` open packet sockets without running the TUI, SQLite writer, or config parser as full `root` (note: reading other users' `/proc/<pid>/fd` sockets still requires matching UID or elevated `/proc` read access, otherwise `PID/Exe` safely shows `-`).

### macOS

macOS ships with system `libpcap` (or you can install Homebrew `libpcap` if needed):

```bash
# Default build (live capture + offline replay + TUI)
cargo build --release

# Offline-only build (zero native capture dependencies)
cargo build --release --no-default-features
```

> Note: Linux `/proc` process attribution is not available on macOS; `pktwatch` cleanly falls back to `NoopAttributor` and displays `-` in the `PID / Exe` column without errors.

### Windows (Native Offline + Npcap Live Capture)

- **Option A — Easiest (Offline Replay, `pqc-report` & TUI):**

  Runs natively in Windows Terminal or PowerShell with zero external drivers:
  ```powershell
  cargo build --release --no-default-features
  ```

- **Option B — Full Live Capture with Npcap:**
  1. Download and install **Npcap** from [npcap.com](https://npcap.com/) with **"Install Npcap in WinPcap API-compatible mode"** checked (leave **"Restrict Npcap driver's access to Administrators only"** unchecked if you want non-admin capture).
  2. Download the **Npcap SDK ZIP** from [npcap.com](https://npcap.com/), extract it (for example to `C:\npcap-sdk`), and point `LIB` to `Lib\x64` in PowerShell so Rust links `wpcap.lib`:
     ```powershell
     $env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
     ```
  3. Build the release binary:
     ```powershell
     cargo build --release
     ```
  4. List your Windows adapter GUIDs in PowerShell:
     ```powershell
     Get-NetAdapter | Select-Object Name, InterfaceGuid
     # Or via cmd/getmac (replace \Device\Tcpip_ with \Device\NPF_):
     getmac /fo csv /v
     ```
  5. Capture using `\Device\NPF_{GUID}`:
     ```powershell
     .\target\release\pktwatch.exe live -i '\Device\NPF_{YOUR-ADAPTER-GUID}' --config config\rules.example.toml
     ```

> Note: Linux `/proc` process attribution is unavailable on Windows and gracefully falls back to `-` without errors.

---

## Your First 5 Minutes with `pktwatch`

### 1. Find Your Network Interface

- **Linux:**
  ```bash
  ip -br link show up
  ```
- **Windows (PowerShell):**
  ```powershell
  Get-NetAdapter | Select-Object Name, InterfaceGuid
  ```

### 2. Start Live Capture

Replace `<iface>` with your active interface (on Linux, use `-i any` or `-i lo` if you want to include loopback tests):

```bash
./target/release/pktwatch live -i <iface> --config config/rules.example.toml
```

### 3. Generate 3 Safe Test Signals in a Second Terminal

```bash
# 1) Modern hybrid PQC TLS 1.3 -> Watch Tab 1, Tab 3 (Flows), and Tab 4 (PQC_PROTECTED)
curl -sI --http1.1 https://cloudflare.com

# 2) Classical TLS 1.2 -> Watch Tab 4 (CLASSICAL_ONLY) and Tab 2 (INFO PQC_CLASSICAL_EXPOSURE)
curl -sI --tlsv1.2 --tls-max 1.2 https://example.com

# 3) Dummy cleartext HTTP Basic Auth (NEVER use real passwords!) -> Triggers WARN CLEARTEXT_CRED in Tab 2 + carves ./evidence/alert_*.pcap
curl -s -u demo:secret123 http://example.com
```

> **Tip on Tab 5 (Beacon Monitor):** C2 beacon scoring activates once a destination accumulates `>= 8` periodic outbound events spanning `>= 30s` (with mean interval `>= 2.0s`). You can preview Tab 5 right away by replaying a periodic PCAP or running the synthetic integration suite!

### 4. Inspect the Auto-Carved Evidence

Press `q` to quit cleanly, then inspect the clipped `.pcap` in `pktwatch` itself (or open it in Wireshark):

```bash
./target/release/pktwatch replay ./evidence/alert_0001_CLEARTEXT_CRED.pcap
```

---

## CLI Reference

<details>
<summary><strong>Complete Subcommand & Flag Tables (click to expand)</strong></summary>

### `pktwatch live`

Capture live traffic from a network interface (launches the 5-tab TUI unless `--headless` is set).

| Flag | Default | Description |
|---|---|---|
| `-i, --interface <INTERFACE>` | *(required)* | Network interface name (e.g., `eth0`, `any`, `\Device\NPF_{GUID}`) |
| `--bpf <BPF>` | *(none)* | Kernel-level BPF pre-filter (e.g., `"tcp or udp or arp"`) |
| `--config <CONFIG>` | built-in defaults | Path to TOML rule/threshold configuration file |
| `--headless` | `false` | Run without TUI and print alert summary on stop |
| `--db <DB>` | `pktwatch.db` | SQLite WAL database path (`500ms` batched commits) |
| `--jsonl <JSONL>` | *(none)* | Optional structured JSONL alert/event output path |
| `--evidence-dir <EVIDENCE_DIR>` | `./evidence` | Directory for auto-sliced `alert_*.pcap` evidence clips |
| `--filter <FILTER>` | *(none)* | Initial display filter expression |

### `pktwatch replay`

Replay an offline `.pcap` or `.pcapng` file (in TUI mode, stays open after PCAP EOF until `q` or `Ctrl+C`).

| Flag | Default | Description |
|---|---|---|
| `<FILE>` | *(required)* | Input `.pcap` or `.pcapng` path |
| `--config <CONFIG>` | built-in defaults | Path to TOML rule/threshold configuration file |
| `--headless` | `false` | Run without TUI, print summary, and exit on EOF |
| `--json-out <JSON_OUT>` | *(none)* | Write full JSON `FullPipelineReport` to file |
| `--db <DB>` | *(none)* | Optional SQLite WAL database path |
| `--jsonl <JSONL>` | *(none)* | Optional structured JSONL output path |
| `--evidence-dir <EVIDENCE_DIR>` | `./evidence` | Directory for auto-sliced `alert_*.pcap` evidence clips |
| `--filter <FILTER>` | *(none)* | Initial display filter expression |

### `pktwatch pqc-report`

Audit a capture file's Post-Quantum TLS posture and print a per-session table.

| Flag | Default | Description |
|---|---|---|
| `<FILE>` | *(required)* | Input `.pcap` or `.pcapng` path |
| `--config <CONFIG>` | built-in defaults | Path to TOML rule/threshold configuration file |
| `--fail-on-classical` | `false` | Exit non-zero if any session has `PQC_DOWNGRADE`, `CLASSICAL_ONLY`, or `OBSOLETE_DRAFT_PQC` |

</details>

### Sample `pqc-report` Output

```text
$ cargo run -- pqc-report demo.pcap
=== PQC TLS Posture Report (demo.pcap) ===
Sessions: 4 | PQC_PROTECTED: 1 | PQC_DOWNGRADE: 1 | CLASSICAL_ONLY: 1 | OBSOLETE_DRAFT_PQC: 1 | PENDING: 0 | HRR: 1
SNI                          Server                 Status               Group                  HRR   JA4
cloudflare.com               104.16.132.229:443     PQC_PROTECTED        X25519MLKEM768 (0x11ec) no    t13d0206h2_62ed6f6ca7ad_e12c865f31a5
legacy-gw.internal           198.51.100.20:443      PQC_DOWNGRADE        X25519 (0x001d)        yes   t13d0206h2_62ed6f6ca7ad_e12c865f31a5
draft-kyber.test             198.51.100.21:443      OBSOLETE_DRAFT_PQC   X25519Kyber768Draft00 (0x6399) no    t13d0206h2_62ed6f6ca7ad_e12c865f31a5
example.com                  93.184.216.34:443      CLASSICAL_ONLY       X25519 (0x001d)        no    t13d0206h2_62ed6f6ca7ad_e12c865f31a5
```

---

## Full 5-Tab TUI Guide

The Ratatui TUI uses a Catppuccin Mocha dark RGB theme with a persistent header (`PKTWATCH`, `LIVE` / `REPLAY` / `REPLAY EOF` / `PAUSED` badges, capture source, live packets/sec sparkline, total packets/flows/alerts, and atomic `Dropped` counter).

### The 5 Tabs

1. **`1 Packets`:** Live/replay scrollable packet table (`#`, `Time`, `Src`, `Dst`, `Proto`, `Len`, `Info`) with a split bottom pane containing an expandable **Protocol Dissection Tree** (L2 -> L3 -> L4 -> L7 DNS/HTTP/TLS/JA4/PQC) and a synchronized **Hex / ASCII Payload Viewer** that highlights the byte range of whichever protocol layer you select.
2. **`2 Alerts & Storyboards`:** Rounded severity-coded incident cards showing rule ID, hit count, full correlated chain (`PID -> DNS -> TLS/JA4/PQC -> Metrics`), and `Evidence: evidence/alert_*.pcap`. Press `Enter` to inspect full process `exe`/`cmdline` and summary details.
3. **`3 Flows & Top Talkers`:** Bidirectional flows ranked by bytes or packets (`s` toggles sort), showing `PID / Exe`, SNI, inline throughput share bars, `SYN -> SYN-ACK` RTT, and per-flow retransmissions. Press `Enter` for full TCP health (`DupACKs`, `OutOfOrder`) and JA4/PQC details.
4. **`4 PQC TLS Posture`:** Prominent `Gauge` + stacked proportion bar comparing `PQC_PROTECTED` vs. `PQC_DOWNGRADE` vs. `CLASSICAL_ONLY` vs. `OBSOLETE_DRAFT_PQC`, HelloRetryRequest (`HRR`) fallback counters, and a per-SNI breakdown table.
5. **`5 Beacon Monitor`:** Ranked periodic outbound targets with `Samples`, `Mean Int`, `CV_t`, `CV_s`, normalized `0.00–1.00` score, and visual confidence meters.

### Catppuccin Mocha Status & Severity Badges

| Badge / Status | Color | Meaning |
|---|---|---|
| `PQC_PROTECTED` | **Emerald** (`#a6e3a1`) | Server negotiated RFC 10024 hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) |
| `PQC_DOWNGRADE` | **Peach** (`#fab387`) | Client offered hybrid PQC, but server/middlebox fell back to classical key exchange |
| `CLASSICAL_ONLY` / `WARN` | **Amber** (`#f9e2af`) | Classical-only cryptography (HNDL exposure) or `WARN`-level detection |
| `OBSOLETE_DRAFT_PQC` / `CRIT` | **Crimson** (`#f38ba8`) | Deprecated draft Kyber (`0x6399`) or `CRITICAL`-level threat (ARP spoof, watchlist, high beacon score) |
| `INFO` | **Cyan** (`#89dceb`) | Informational findings (e.g., classical TLS 1.2 or baseline drift) |
| `PENDING` | **Dim** (`#6c7086`) | `ClientHello` observed without `ServerHello` completion yet |

### Complete Keyboard Shortcuts

| Key | Action |
|---|---|
| `1` – `5` | Jump directly to Tab 1–5 |
| `Tab` / `Shift+Tab` | Cycle forward / backward through tabs |
| `j` / `Down`, `k` / `Up` | Move selection down / up |
| `PageDown` / `PageUp` | Jump 10 rows down / up |
| `g` / `Home`, `G` / `End` | Jump to first / last row |
| `h` / `Left`, `l` / `Right` | Select protocol layer in Tab 1 tree (highlights matching bytes in Hex/ASCII pane) |
| `/` | Edit live display filter (`Enter` apply, `Esc` cancel, `Backspace` delete, empty clears) |
| `Enter` | Toggle/expand detail inspection on the active tab (layer expand in Tab 1; inspector panel in Tabs 2–5) |
| `e` | Show / hide Tab 1 bottom dissection split pane |
| `s` | Toggle Tab 3 flow sort between `Bytes` and `Packets` |
| `Space` | Pause / resume live packet scroll (header counters & rate sparkline continue updating) |
| `q` or `Ctrl+C` | Set stop flag, flush storage & open evidence slices, restore terminal, and exit |

### Live Display Filter Operators (`/` or `--filter`)

Combine one or more clauses using spaces, `and`, or `&&`:

| Operator | Example | Matches |
|---|---|---|
| `ip==<addr>` | `ip==10.0.2.15` | IPv4/IPv6 source or destination (or ARP sender/target IP) |
| `port==<u16>` | `port==443` | TCP or UDP source or destination port |
| `proto==<name>` | `proto==tls` | `arp`, `tcp`, `udp`, `dns`, `http`, or `tls` |
| `sni~=<substr>` | `sni~=cloudflare` | Case-insensitive substring inside TLS SNI |
| `ja4==<hash>` | `ja4==t13d0206h2_62ed6f6ca7ad_e12c865f31a5` | Exact JA4 fingerprint match |

```text
# Copy-paste filter examples:
proto==tls and sni~=example
ip==10.0.2.15 && port==443
proto==dns
```

---

## Configuration Cookbook (`rules.toml`)

Pass a custom configuration file via `--config path/to/rules.toml` (start from [config/rules.example.toml](config/rules.example.toml)).

### Tune Port-Scan & Cooldown Thresholds

```toml
[thresholds]
port_scan_ports = 15
port_scan_hosts = 10
port_scan_window_secs = 10
alert_cooldown_secs = 30
```

### Allowlist Noisy Hosts for Beacon Scoring

```toml
[beacon]
min_samples = 8
min_span_secs = 30.0
min_mean_interval_secs = 2.0
confidence_divisor = 12.0
warn_threshold = 0.70
critical_threshold = 0.85
allowlist_ips = ["127.0.0.1"]
allowlist_domains = ["pool.ntp.org", "time.cloudflare.com"]
```

### Enable Discord / Slack Webhooks & Adjust Evidence Slicer Windows

```toml
[slicer]
pre_trigger_secs = 30
post_trigger_secs = 10
ring_max_age_secs = 60
ring_max_bytes = 52428800
max_pending_slices = 64

[storage]
sqlite_batch_ms = 500
webhook_url = "https://hooks.example.com/pktwatch"
webhook_min_severity = "CRITICAL"
```

<details>
<summary><strong>Full <code>config/rules.example.toml</code> Reference (click to expand)</strong></summary>

```toml
[thresholds]
port_scan_ports = 15
port_scan_hosts = 10
port_scan_window_secs = 10
syn_flood_count = 100
syn_flood_window_secs = 5
syn_ack_ratio_max = 0.1
dns_entropy_threshold = 3.8
dns_min_label_len = 24
dns_spike_count = 50
dns_spike_window_secs = 10
arp_spoof_window_secs = 300
alert_cooldown_secs = 30

[beacon]
min_samples = 8
min_span_secs = 30.0
min_mean_interval_secs = 2.0
window_size = 32
max_tuples = 5000
confidence_divisor = 12.0
warn_threshold = 0.70
critical_threshold = 0.85
allowlist_ips = ["127.0.0.1"]
allowlist_domains = ["pool.ntp.org"]

[slicer]
pre_trigger_secs = 30
post_trigger_secs = 10
ring_max_age_secs = 60
ring_max_bytes = 52428800
max_pending_slices = 64

[baseline]
learning_window_secs = 60
enabled_in_live = true
enabled_in_replay = false
max_entries = 10000

[watchlist]
ja4 = []
domains = ["evil-c2.test"]
ips = []

[pqc]
sensitive_domains = ["vault.internal", "auth.example.com"]
alert_on_classical_tls12 = true

[storage]
sqlite_batch_ms = 500
# webhook_url = "https://hooks.example.com/pktwatch"
webhook_min_severity = "CRITICAL"
```

</details>

---

## Troubleshooting & FAQ

- **Linux `Permission denied` when opening an interface:**
  Run `sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/pktwatch` once after building, or test offline PCAPs with `replay`.

- **Missing `libpcap` headers on Linux/macOS:**
  Build everything except live capture with `cargo build --release --no-default-features`—offline PCAP/PCAPNG replay, `pqc-report`, SQLite/JSONL sinks, and the full TUI work out of the box.

<details>
<summary><strong>Windows Build & Adapter Troubleshooting (Npcap / <code>wpcap.lib</code>)</strong></summary>

- **Error `LNK1181: cannot open input file 'wpcap.lib'`:**
  Ensure you downloaded the **Npcap SDK** (separate from the Npcap runtime installer) and exported the x64 library folder in the same PowerShell session before running `cargo build --release`:
  ```powershell
  $env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
  ```
- **Error opening interface by friendly name (e.g., `"Wi-Fi"` or `"Ethernet"`):**
  `libpcap`/Npcap expects the NPF device path. Run `Get-NetAdapter | Select-Object Name, InterfaceGuid` (or `getmac /fo csv /v`) and pass `'\Device\NPF_{GUID}'` to `-i`.

</details>

- **Why does `PID / Exe` show `-` on fast `curl` commands or on macOS/Windows?**
  1. On **macOS and Windows**, `/proc` socket-to-PID attribution is Linux-only (`NoopAttributor` returns `None` cleanly).
  2. On **Linux**, very short-lived commands like `curl` may close their ephemeral socket before `/proc/net/tcp` + `/proc/<pid>/fd` is scanned (cached with a `2s` TTL), or the socket may belong to another UID whose `/proc/<pid>/fd` directory is permission-restricted. Offline `replay` intentionally uses `NoopAttributor` so old PCAP ports are never misattributed to unrelated live host processes.

- **Why is Tab 4 (`PQC TLS Posture`) empty when monitoring an already-open connection?**
  TLS key-exchange groups and JA4 fingerprints are negotiated during the initial `ClientHello` / `ServerHello` handshake. Start a fresh HTTPS connection (`curl -sI --http1.1 https://cloudflare.com`) or bypass HTTP/2 connection reuse to observe the handshake.

---

## Testing & Verification

Run the full unit, Ratatui `TestBackend`, and synthetic-PCAP integration test suites under both feature matrices:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo test --no-default-features
cargo clippy --no-default-features --all-targets -- -D warnings
```

---

## Responsible Use

`pktwatch` is designed for authorized network visibility, defensive incident response, and Post-Quantum cryptography readiness auditing. Capture and inspect traffic only on networks and systems you own or have explicit authorization to monitor.

---

## License

`pktwatch` is open-source software licensed under the MIT License — see [LICENSE](LICENSE) for full details.
