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

Built from the ground up with **zero-panic parsing** (no `.unwrap()`, `.expect()`, or unchecked slice indexing on packet bytes), `pktwatch` runs comfortably over SSH, inside headless pipelines (`--headless` + optional `--web`), or as an interactive `btop`-style 6-tab Dashboard + 4-mode Packet Inspector across **Linux, macOS, and Windows**.

---

## What's New in `v0.2.0`

- **Zero-Friction Startup & Shorthand:** Run bare `pktwatch` for a live interactive **Interface Picker** (with packet-rate sparklines), `pktwatch dump.pcap` for instant offline replay, `pktwatch --auto` to jump straight to the primary active interface, `-i wlan0 -i tailscale0` for timestamp-merged **multi-interface live capture** (with automatic mixed-LinkType `.pcapng` evidence slicing), and `pktwatch doctor` for per-OS capability / Npcap / Graphviz / MMDB diagnostics.
- **4-Mode Packet & Flow Inspector (`Enter` or click):**
  - **`[1] Packet Tree`:** Collapsible Unicode connector protocol tree (`├─`, `└─`, `│`) down to **individual fields** and expandable bit sub-fields (such as TCP `Flags` bits at `l4 + 13`), synchronized with exact wire offsets in the Hex/ASCII pane (or safely tagged `[reassembled stream]` when L7 spans multiple TCP segments).
  - **`[2] Flow Graph`:** Braille `Canvas` topology (`Per-Flow` `PID -> NIC -> Gateway -> Remote/ASN` or `m`-toggled `Full-Scope`), live `Sparkline`, descending top-6 protocol `BarChart` (with `Other` overflow), plus integrated Graphviz DOT/SVG inspection (`v` toggles Visual Graph vs. line-numbered DOT Source, `y` OSC 52 / clipboard copy, `s` save `.dot`, `g` render `.svg` via `dot`/`twopi`).
  - **`[3] Packet Travel`:** Spatial hop path (`PID -> NIC -> Gateway -> Passive TTL Hops -> Remote/ASN/Geo` + opt-in `--enable-active-probes` traceroute in live mode) + temporal swimlane ladder (`SYN`, `SYN|ACK`, `TLS`, `KEEP-ALIVE`, `RETRANS`, `ZERO-WIN`, outbound RTT/jitter).
  - **`[4] Follow Stream`:** Reassembled bidirectional in-order TCP/UDP transcript (`C2S` vs `S2C`, `m` UTF-8/ASCII/Hex toggle, `/` stream search, `s` save to file).
- **Tab `6 Network Map` (Full-Scope Network Topology):** Dedicated host-role map separating `Sources`, `Gateway / Both`, and `Destinations` (`Src->Dst Split` 3-column and `Radial Hub` layouts, `l` layout switch, `f` role filter, Left/Right pane navigation, per-node `Interacting with Destinations` / `Contacted by Sources` drawer, `Enter` flow jump, and clustered `network_full.dot`/`.svg` export) completely distinct from per-flow Inspector views.
- **Localhost `--web` / `--web-port` Live Dashboard:** Self-contained embedded HTML/SVG/SSE UI served on `127.0.0.1:7878` (works in both TUI and `--headless` mode), exposing `/api/snapshot.json`, `/api/topology.dot`, and `/events` SSE with **`Full-Scope Network`** (`Src -> Dst Split`, `Radial Hub`, `Force Graph`) and **`Per-Flow Focus`** views.
- **QUIC v1 & v2 Initial PQC/JA4 Dissection:** Pure-Rust RFC 9001 (`0x00000001`) & RFC 9369 (`0x6b3343cf`) Initial decryption, AES-128-ECB header-protection removal, out-of-order `CRYPTO` reassembly, bare-handshake TLS `ClientHello` SNI/`h3`/offered-groups/`q13d...` JA4 extraction (`PENDING` passive PQC posture).
- **Cross-Platform Process Attribution, GeoIP/ASN, IANA Services, Outbound RTT & Keep-Alives:** Native live socket attribution on Linux (`/proc`), macOS (`lsof` + `proc_pidpath`), and Windows (`iphlpapi` `GetExtendedTcpTable` + `QueryFullProcessImageNameW`) gated strictly to verified local host IPs, offline IANA service mapping + bounded `--mmdb` `.mmdb` lookup cache (`10k` IPs), outbound-only RFC 6298 EWMA RTT + sample variance (`rtt_jitter_ns`), non-anomalous 0B/1B TCP `[KEEP-ALIVE]` detection, and `ZeroWindow` stall tracking.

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
| **Protocol Breadth** | Focused security stack (Ethernet/SLL/RawIP, ARP, TCP/UDP/ICMP, DNS, HTTP/1.x, FTP, TLS 1.2/1.3, QUIC v1/v2 Initial) | `3,000+` dissectors for every legacy & niche protocol |
| **Manual Decryption / Deep Forensics** | Passive metadata, QUIC Initial decryption, Field-level Hex/ASCII, Spatial/Temporal Travel & Follow Stream | Full `SSLKEYLOGFILE` decryption, TCP graphs, deep field editing |

- **Use `pktwatch` when** you want continuous monitoring over SSH, automated alerting without alert storms, CI/CD Post-Quantum TLS audits (`--fail-on-classical`), or self-contained incident evidence clips.
- **Use Wireshark when** you need to decrypt TLS payloads with `SSLKEYLOGFILE` or dissect esoteric industrial, VoIP, or proprietary protocols.
- **Best Together:** Let `pktwatch` watch 24/7 and carve a 40-second `evidence/alert_*.pcap` when trouble strikes, then open that tiny PCAP in Wireshark whenever you need deep manual forensics.

---

## Core Concepts Made Simple

- **Post-Quantum TLS (`ML-KEM` / RFC 10024) & "Harvest Now, Decrypt Later":** Attackers can record encrypted traffic today and crack it later once large quantum computers exist. Hybrid PQC (`X25519MLKEM768`, code `0x11EC`) protects connections against both classical and quantum attacks; `pktwatch` catches servers that downgrade PQC clients back to classical curves or still use obsolete draft Kyber (`0x6399`).
- **JA4 TLS Fingerprinting:** Unlike older MD5-based JA3 hashes (which broke whenever browsers randomized TLS extensions or GREASE bytes), FoxIO's **JA4** sorts extensions, ignores RFC 8701 GREASE noise, and builds a readable `t13d..._cipherhash_exthash` fingerprint that identifies malware and client libraries reliably.
- **C2 Beaconing & Jitter Scoring:** Malware implants often "phone home" on a steady timer (e.g., every `10s ± 10%` with fixed-size packets). `pktwatch` measures timing regularity (`CV_t`) and payload-size consistency (`CV_s`) across outbound bursts (`>= 8` samples over `>= 30s`) to produce a `0.00–1.00` beacon confidence score.
- **"Black Box" Auto-Trigger Evidence Slicer:** Just like a car dashcam overwrites old footage until a crash happens, `pktwatch` keeps the last `60s` (or `50 MiB`) of raw frames in RAM and automatically writes a valid `.pcap` (`30s` before + `10s` after) whenever a `WARN` or `CRIT` alert fires.
- **Incident Storyboards & Cross-Platform Process Attribution:** Instead of showing isolated alerts, `pktwatch` weaves what happened into a single timeline—linking the live PID/binary (Linux `/proc`, macOS `lsof`/`proc_pidpath`, Windows `iphlpapi` IP Helper, gracefully showing `-` on insufficient permissions or offline PCAPs), prior DNS query, TLS/QUIC SNI/JA4/PQC status, ASN/GeoIP enrichment, and the saved `.pcap`/`.pcapng` evidence clip.

---

## Architecture & TUI Showcase

```mermaid
flowchart LR
    CAP["Capture Thread(s)<br/>LivePcapSource (multi -i merge) / OfflinePcapSource (PCAP/PCAPNG)"]
    CH1(["bounded(8192) crossbeam-channel<br/>+ AtomicU64 dropped_packets"])
    subgraph AN["Analyzer Thread (pktwatch-analyzer)"]
        direction TB
        RB["RingBuffer (60s / 50 MiB) + EvidenceSlicer (PCAP & mixed-LinkType PCAPNG)"]
        DEC["L2-L4 Dissector + TcpReassembler (Outbound RTT, Jitter, Keep-Alive, ZeroWin)<br/>DNS · HTTP/1.x · FTP · TLS 1.2/1.3 · QUIC v1/v2 Initial · JA4 · RFC 10024 PQC · IANA/MMDB"]
        DET["RuleEngine + BeaconTracker + AlertEngine (30s cooldown)"]
        COR["ProcessAttributor (Linux/macOS/Windows or Noop) + CorrelationHub (NetworkTopology/Streams/DOT)"]
        RB --> DEC --> DET --> COR
    end
    CH2(["bounded(4096) SinkCommand"])
    ST["Storage Thread (pktwatch-storage)<br/>500ms Batched SQLite WAL · JSONL · Async Webhook"]
    CH3(["bounded UiSnapshot + 127.0.0.1 --web SSE"])
    TUI["Ratatui TUI (Picker · 6-Tab Dashboard · 4-Mode Inspector) + Localhost Web UI (/api/topology.dot)"]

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
| **Offline Replay, `pqc-report`, Inspector, Web UI & Storyboards** | Full (`--no-default-features` or default) | Full (`--no-default-features` or default) | Full (`--no-default-features` or default; delay-loaded Npcap) |
| **Live Packet Capture (`pktwatch`, `pktwatch live`, `--auto`)** | Full (`libpcap` + `setcap` non-root) | Full (system `libpcap` + ChmodBPF / root) | Full (Npcap runtime + `/DELAYLOAD:wpcap.dll`) |
| **Live Local Process Attribution (`PID / Exe`)** | `/proc` (`Noop` on replay) | `lsof` + `proc_pidpath` (`Noop` on replay) | `iphlpapi` TCP/UDP PID tables + `QueryFullProcessImageNameW` (`Noop` on replay) |

### Quick Install Prebuilt Binaries (SHA256 Verified)

- **Linux (`x86_64` / `aarch64`) & macOS (`arm64` / `x86_64`):**
  ```sh
  curl -fsSL https://github.com/OrewaLuffy56/pktwatch/releases/latest/download/install.sh | sh
  ```
- **Windows (`x86_64` PowerShell):**
  ```powershell
  irm https://github.com/OrewaLuffy56/pktwatch/releases/latest/download/install.ps1 | iex
  ```
  Both installers automatically detect your OS/architecture, verify the release `SHA256SUMS.txt` digest before extracting, install `pktwatch`, and print platform-specific capture setup steps (`setcap` on Linux, Npcap on Windows). Verify readiness anytime with:
  ```bash
  pktwatch doctor
  ```

### Build from Source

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

> Live attribution uses `lsof` and `libproc` (`proc_pidpath`) with a 2s TTL cache and gracefully displays `-` on permission-restricted PIDs or offline PCAPs.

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

> Release Windows builds link with `/DELAYLOAD:wpcap.dll -C link-arg=delayimp.lib`, and `pktwatch` safely checks `C:\Windows\System32\Npcap\wpcap.dll` via `SetDllDirectoryW` before invoking `pcap` APIs so `pktwatch doctor` and offline `.pcap` replay work smoothly even when Npcap is not yet installed. Live process attribution uses Windows IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and gracefully falls back to `-` when permissions or offline replay forbid resolution.

---

## Your First 5 Minutes with `pktwatch`

### 1. Run Diagnostics & Start Zero-Config Live Capture

```bash
# Check OS capabilities / Npcap / /dev/bpf / Graphviz dot / MMDB paths
pktwatch doctor

# Open interactive Interface Picker with live packet-rate sparklines
pktwatch

# Jump directly to your primary active interface
pktwatch --auto

# Capture across multiple interfaces simultaneously (timestamp-merged)
pktwatch live -i wlan0 -i tailscale0 --config config/rules.example.toml

# Offline replay shorthand + localhost Web UI + offline GeoIP/ASN enrichment
pktwatch dump.pcap --web --web-port 7878 --mmdb GeoLite2-ASN.mmdb --mmdb GeoLite2-City.mmdb
```

### 2. Inspect Live Traffic & Generate 3 Safe Test Signals in a Second Terminal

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
<summary><strong>Complete Global Flags, Shorthands &amp; Subcommand Tables (click to expand)</strong></summary>

### Shorthand &amp; Global Flags (`v0.2.0`)

| Usage / Global Flag | Default | Description |
|---|---|---|
| `pktwatch` (no args) | Interactive Picker | Launches live Interface Picker (or offline help screen with `--no-default-features`) |
| `pktwatch <FILE>` | Positional Replay | Opens offline `.pcap`/`.pcapng` replay TUI directly |
| `pktwatch --auto` | Primary Active NIC | Skips picker and captures on the default-route active interface |
| `--config <CONFIG>` | built-in defaults | Global TOML rule/threshold/`[enrich]` configuration path |
| `--filter <FILTER>` | *(none)* | Global initial display filter expression (`ip==...`, `proto==...`, etc.) |
| `--mmdb <MMDB>` | *(none, repeatable)* | Path to local MaxMind `.mmdb` database (ASN / City / Country), bounded `10k`-IP cache |
| `--web` | `false` | Start embedded localhost HTTP + SSE dashboard |
| `--web-port <PORT>` | `7878` | Port on `127.0.0.1` for `--web` (works in both TUI and `--headless` mode) |
| `--enable-active-probes` | `false` | Opt-in bounded non-blocking traceroute/tracert inside Inspector `[3]` during live mode |
| `pktwatch --version` | `0.2.0` | Print binary version (`0.2.0`) |

### `pktwatch doctor`

Runs OS-specific readiness diagnostics without crashing when capture drivers/permissions are missing: Linux `CapEff` (`CAP_NET_RAW`/`CAP_NET_ADMIN` + exact `setcap` fix command), macOS `/dev/bpf*`, Windows `Npcap\wpcap.dll` guard hints, `--no-default-features` build note, `dot -V` Graphviz SVG export readiness, and `--mmdb` / `[enrich].mmdb_paths` checks.

### `pktwatch live`

Capture live traffic from one or more network interfaces (`-i wlan0 -i tailscale0`), merging frames monotonically across interfaces.

| Flag | Default | Description |
|---|---|---|
| `-i, --interface <INTERFACE>` | `(repeatable)` | Network interface name (e.g., `eth0`, `wlan0`, `\Device\NPF_{GUID}`); repeat for multi-interface capture |
| `--bpf <BPF>` | *(none)* | Kernel-level BPF pre-filter (e.g., `"tcp or udp or arp"`) |
| `--headless` | `false` | Run without TUI and print alert summary on stop (compatible with `--web`) |
| `--db <DB>` | `pktwatch.db` | SQLite WAL database path (`500ms` batched commits) |
| `--jsonl <JSONL>` | *(none)* | Optional structured JSONL alert/event output path |
| `--evidence-dir <EVIDENCE_DIR>` | `./evidence` | Directory for auto-sliced `alert_*.pcap` / mixed-LinkType `.pcapng` clips |

### `pktwatch replay`

Replay an offline `.pcap` or `.pcapng` file (also available directly via `pktwatch <FILE>`).

| Flag | Default | Description |
|---|---|---|
| `<FILE>` | *(required)* | Input `.pcap` or `.pcapng` path |
| `--headless` | `false` | Run without TUI, print summary, and exit on EOF |
| `--json-out <JSON_OUT>` | *(none)* | Write full JSON `FullPipelineReport` to file |
| `--db <DB>` | *(none)* | Optional SQLite WAL database path |
| `--jsonl <JSONL>` | *(none)* | Optional structured JSONL output path |
| `--evidence-dir <EVIDENCE_DIR>` | `./evidence` | Directory for auto-sliced evidence clips |

### `pktwatch pqc-report`

Audit a capture file's Post-Quantum TLS &amp; QUIC posture (`t13d...` TLS and `q13d...` QUIC `PENDING` sessions) and print a per-session table.

| Flag | Default | Description |
|---|---|---|
| `<FILE>` | *(required)* | Input `.pcap` or `.pcapng` path |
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

## Full 6-Tab TUI Guide

The Ratatui TUI uses a Catppuccin Mocha dark RGB theme with a persistent header (`PKTWATCH`, `LIVE` / `REPLAY` / `REPLAY EOF` / `PAUSED` badges, capture source, live packets/sec sparkline, total packets/flows/alerts, and atomic `Dropped` counter).

### The 6 Tabs

1. **`1 Packets`:** Live/replay scrollable packet table (`#`, `Time`, `Src`, `Dst`, `Proto`, `Len`, `Info`) with a split bottom pane containing an expandable **Protocol Dissection Tree** (L2 -> L3 -> L4 -> L7 DNS/HTTP/TLS/JA4/PQC with Unicode tree connectors) and a synchronized **Hex / ASCII Payload Viewer** that highlights the byte range of whichever protocol layer you select.
2. **`2 Alerts & Storyboards`:** Rounded severity-coded incident cards showing rule ID, hit count, full correlated chain (`PID -> IP-exact DNS -> TLS/JA4/PQC -> Metrics`), clean L2 ARP/MAC formatting, and `Evidence: evidence/alert_*.pcap`. Press `Enter` to inspect full process `exe`/`cmdline` and summary details.
3. **`3 Flows & Top Talkers`:** Bidirectional flows ranked by bytes or packets (`s` toggles sort), showing `PID / Exe`, SNI, inline throughput share bars, outbound `SYN -> SYN-ACK` RTT, and per-flow retransmissions. Press `Enter` for full TCP health (`DupACKs`, `OutOfOrder`, `Keep-Alive`) and JA4/PQC details.
4. **`4 PQC TLS Posture`:** Prominent `Gauge` + stacked proportion bar comparing `PQC_PROTECTED` vs. `PQC_DOWNGRADE` vs. `CLASSICAL_ONLY` vs. `OBSOLETE_DRAFT_PQC`, HelloRetryRequest (`HRR`) fallback counters, and a per-SNI breakdown table.
5. **`5 Beacon Monitor`:** Ranked periodic outbound targets with `Samples`, `Mean Int`, `CV_t`, `CV_s`, normalized `0.00–1.00` score, and visual `Confidence Meter` (automatically excluding multicast, broadcast, unspecified, and LAN discovery ports `1900`/`5353`/`8008`/`8009`).
6. **`6 Network Map`:** Full-scope multi-device network topology separating `Sources`, `Gateway / Both`, and `Destinations` across `Src->Dst Split` and `Radial Hub` layouts (`l` toggles layout, `f` cycles `All`/`Sources Only`/`Destinations Only`), paired with a per-node interaction drawer (`Interacting with Destinations` / `Contacted by Sources`), `Enter` jump to flow inspection, and full-network `.dot`/`.svg` export (`y`/`s`/`g`).

### Catppuccin Mocha Status & Severity Badges

| Badge / Status | Color | Meaning |
|---|---|---|
| `PQC_PROTECTED` | **Emerald** (`#a6e3a1`) | Server negotiated RFC 10024 hybrid PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) |
| `PQC_DOWNGRADE` | **Peach** (`#fab387`) | Client offered hybrid PQC, but server/middlebox fell back to classical key exchange |
| `CLASSICAL_ONLY` / `WARN` | **Amber** (`#f9e2af`) | Classical-only cryptography (HNDL exposure) or `WARN`-level detection |
| `OBSOLETE_DRAFT_PQC` / `CRIT` | **Crimson** (`#f38ba8`) | Deprecated draft Kyber (`0x6399`) or `CRITICAL`-level threat (ARP spoof, watchlist, high beacon score) |
| `INFO` | **Cyan** (`#89dceb`) | Informational findings (e.g., classical TLS 1.2 or baseline drift) |
| `PENDING` | **Dim** (`#6c7086`) | `ClientHello` observed without `ServerHello` completion yet |

### Complete Keyboard & Mouse Shortcuts

| Input | Action |
|---|---|
| `1` – `6` / mouse click | Switch main tabs (`1` Packets .. `6` Network Map in Dashboard) or `1` – `4` sub-tabs (`[1]` Tree .. `[4]` Stream inside Inspector) |
| `Tab` / `Shift+Tab` | Cycle forward / backward through tabs |
| `j` / `Down`, `k` / `Up` / scroll wheel | Move row selection, tree cursor, node/interaction selection (`6 Network Map`), or scroll position |
| `PageDown` / `PageUp` | Jump 10 rows down / up |
| `g` / `Home`, `G` / `End` | Jump to first / last row |
| `h` / `Left`, `l` / `Right` | Collapse/expand layers & bit fields (`[1] Tree`), switch Left/Right focus (`6 Network Map`), or toggle `l` layout (`6 Network Map`) |
| `f` | Cycle role filter (`All` / `Sources Only` / `Destinations Only`) on `6 Network Map` |
| `Enter` / row click | Open the 4-mode **Packet &amp; Flow Inspector** (`Esc` returns to Dashboard), or inspect interaction target on `6 Network Map` |
| `/` | Focus live display filter (`Enter` apply keeping previous valid filter on syntax error, `Esc` cancel) or search stream in `[4]` |
| `F` / right-click | Quick-filter packets/flows by the selected IP/port (`No-op` on non-IP rows) |
| `x` / `E` | Non-blocking export of the selected flow/incident capture via `EvidenceSlicer` (`.pcap` or mixed-LinkType `.pcapng`) |
| `m` / `v` / `y` / `s` / `g` (in `[2] Flow Graph` or `6 Network Map`) | Toggle `Per-Flow`/`Full-Scope` (`m` in `[2]`), toggle `Visual Graph`/`DOT Source` (`v` in `[2]`), copy DOT (`y`), save `.dot` (`s`), or render `.svg` (`g`) |
| `m` / `s` (in `[4] Stream`) | Cycle `UTF-8` / `ASCII` / `Hex` stream transcript (`m`) or save stream file (`s`) |
| `p` / `e` | Toggle Tab 1 inline detail split preview (Dashboard) or trigger gated active probe in `[3] Travel` (with `--enable-active-probes`) |
| `s` | Toggle Tab 3 flow sort between `Bytes` and `Packets` |
| `Space` | Pause / resume live scroll (Dashboard), fold/unfold (`[1] Tree`), or multi-select NIC (Picker) |
| `q` or `Ctrl+C` | Cleanly shut down capture, `--web` server, storage sinks, and restore terminal (also panic-safe via `TerminalGuard`) |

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

### Configure Offline GeoIP/ASN `.mmdb` Enrichment

```toml
[enrich]
mmdb_paths = ["/usr/share/GeoIP/GeoLite2-ASN.mmdb", "/usr/share/GeoIP/GeoLite2-City.mmdb"]
```

Or pass repeatable `--mmdb` flags on the CLI (zero network lookups; bounded `10,000`-IP cache).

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

- **Why does `PID / Exe` show `-` on fast processes or unprivileged sockets?**
  1. On **Linux (`/proc`)**, **macOS (`lsof` + `proc_pidpath`)**, and **Windows (`iphlpapi` + `QueryFullProcessImageNameW`)**, short-lived ephemeral sockets may exit before the `2s` TTL cache refreshes, or sockets owned by another UID / `SYSTEM` account may deny inspection (`None` fallback without errors).
  2. Offline `replay` intentionally uses `NoopAttributor` so old PCAP ports are never misattributed to unrelated live host processes.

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
