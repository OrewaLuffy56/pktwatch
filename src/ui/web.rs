use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};

use crate::incident::topology::NetworkTopologySnapshot;

pub const MAX_WEB_CLIENTS: usize = 16;
const MAX_HTTP_REQ_BYTES: usize = 8192;

#[derive(Debug, Deserialize)]
struct SnapshotTopologyOnly {
    topology: Option<NetworkTopologySnapshot>,
}

fn extract_dot_from_json(json: &str) -> Option<String> {
    let parsed: SnapshotTopologyOnly = serde_json::from_str(json).ok()?;
    parsed.topology.map(|t| t.to_dot())
}

pub struct WebServerHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    tx: watch::Sender<Arc<String>>,
    dot_tx: watch::Sender<Arc<String>>,
    handle: Option<JoinHandle<()>>,
}

impl WebServerHandle {
    pub fn start(port: u16, initial_json: String, shutdown: Arc<AtomicBool>) -> io::Result<Self> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let std_listener = StdTcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let actual_addr = std_listener.local_addr()?;

        let initial_dot = extract_dot_from_json(&initial_json)
            .unwrap_or_else(|| NetworkTopologySnapshot::default().to_dot());
        let (tx, rx) = watch::channel(Arc::new(initial_json));
        let (dot_tx, dot_rx) = watch::channel(Arc::new(initial_dot));
        let stop_notify = Arc::new(Notify::new());
        let stop_flag = Arc::clone(&shutdown);
        let notify_clone = Arc::clone(&stop_notify);

        let handle = thread::Builder::new()
            .name("pktwatch-web".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let Ok(listener) = TcpListener::from_std(std_listener) else {
                        return;
                    };
                    let sem = Arc::new(Semaphore::new(MAX_WEB_CLIENTS));
                    loop {
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        tokio::select! {
                            _ = notify_clone.notified() => break,
                            _ = tokio::time::sleep(Duration::from_millis(150)) => {
                                if stop_flag.load(Ordering::Relaxed) {
                                    break;
                                }
                            }
                            accept_res = listener.accept() => {
                                let Ok((stream, _peer)) = accept_res else {
                                    break;
                                };
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    tokio::spawn(async move {
                                        let mut s = stream;
                                        let mut sink = vec![0u8; 1024];
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(50),
                                            s.read(&mut sink),
                                        )
                                        .await;
                                        let _ = s
                                            .write_all(
                                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\nConnection: close\r\n\r\nToo many clients\n",
                                            )
                                            .await;
                                        let _ = s.shutdown().await;
                                    });
                                    continue;
                                };
                                let rx_client = rx.clone();
                                let dot_rx_client = dot_rx.clone();
                                let stop_client = Arc::clone(&stop_flag);
                                let notify_client = Arc::clone(&notify_clone);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_client(stream, rx_client, dot_rx_client, stop_client, notify_client).await;
                                });
                            }
                        }
                    }
                });
            })?;

        Ok(Self {
            addr: actual_addr,
            shutdown,
            stop_notify,
            tx,
            dot_tx,
            handle: Some(handle),
        })
    }

    pub fn publish_json(&self, json: String) {
        if let Some(dot) = extract_dot_from_json(&json) {
            let _ = self.dot_tx.send(Arc::new(dot));
        }
        let _ = self.tx.send(Arc::new(json));
    }

    pub fn publish_snapshot(&self, json: String, dot: String) {
        let _ = self.dot_tx.send(Arc::new(dot));
        let _ = self.tx.send(Arc::new(json));
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.stop_notify.notify_waiters();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WebServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn read_request_line(stream: &mut TcpStream) -> io::Result<Option<(String, String)>> {
    let mut buf = vec![0u8; MAX_HTTP_REQ_BYTES];
    let mut filled = 0usize;
    loop {
        let Some(dst) = buf.get_mut(filled..) else {
            return Ok(None);
        };
        if dst.is_empty() {
            return Ok(None);
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(dst))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http read timeout"))??;
        if n == 0 {
            break;
        }
        filled = filled.saturating_add(n);
        if let Some(window) = buf.get(..filled) {
            if window.windows(4).any(|w| w == b"\r\n\r\n")
                || window.windows(2).any(|w| w == b"\n\n")
            {
                break;
            }
        }
    }
    let req_bytes = buf.get(..filled).unwrap_or(&[]);
    let text = String::from_utf8_lossy(req_bytes);
    let Some(first_line) = text.lines().next() else {
        return Ok(None);
    };
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(None);
    };
    let Some(path) = parts.next() else {
        return Ok(None);
    };
    Ok(Some((method.to_string(), path.to_string())))
}

async fn handle_client(
    mut stream: TcpStream,
    mut rx: watch::Receiver<Arc<String>>,
    dot_rx: watch::Receiver<Arc<String>>,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
) -> io::Result<()> {
    let Some((method, raw_path)) = read_request_line(&mut stream).await? else {
        return Ok(());
    };
    if method != "GET" {
        stream
            .write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    let path = raw_path.split('?').next().unwrap_or(raw_path.as_str());
    match path {
        "/" | "/index.html" => {
            let body = INDEX_HTML.as_bytes();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
        }
        "/api/snapshot.json" => {
            let payload = rx.borrow().clone();
            let body = payload.as_bytes();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
        }
        "/api/topology.dot" => {
            let payload = dot_rx.borrow().clone();
            let body = payload.as_bytes();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
        }
        "/events" => {
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Content-Type-Options: nosniff\r\n\r\n";
            stream.write_all(hdr.as_bytes()).await?;
            let initial = Arc::clone(&rx.borrow_and_update());
            let mut msg = format!("data: {initial}\n\n");
            stream.write_all(msg.as_bytes()).await?;

            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                tokio::select! {
                    _ = notify.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        if stream.write_all(b": ping\n\n").await.is_err() {
                            break;
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let snap = Arc::clone(&rx.borrow_and_update());
                        msg.clear();
                        msg.push_str("data: ");
                        msg.push_str(&snap);
                        msg.push_str("\n\n");
                        if stream.write_all(msg.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        _ => {
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found",
                )
                .await?;
        }
    }
    Ok(())
}

const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>pktwatch — Network Topology &amp; PQC Radar</title>
<style>
  :root {
    --navy: #0b1020; --base: #11172a; --mantle: #161d34; --surface0: #1e2846; --surface1: #2b385f;
    --text: #e2e8f0; --sub: #94a3b8; --dim: #64748b; --blue: #60a5fa;
    --green: #4ade80; --amber: #fbbf24; --peach: #fb923c; --red: #f87171; --cyan: #22d3ee; --mauve: #c084fc;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--navy); color: var(--text); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; padding: 12px 18px; background: var(--base); border-bottom: 1px solid var(--surface1); }
  .brand { display: flex; align-items: center; gap: 10px; }
  .badge { padding: 4px 10px; border-radius: 6px; font-weight: 800; font-size: 12px; letter-spacing: 0.05em; background: linear-gradient(135deg, var(--cyan), var(--blue)); color: var(--navy); }
  .status-pill { font-size: 11px; padding: 4px 8px; border-radius: 999px; background: var(--surface0); border: 1px solid var(--surface1); color: var(--sub); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; padding: 12px 18px; }
  .card { background: var(--mantle); border: 1px solid var(--surface0); border-radius: 10px; padding: 10px 12px; }
  .card .k { font-size: 10px; color: var(--sub); text-transform: uppercase; letter-spacing: 0.06em; }
  .card .v { font-size: 20px; font-weight: 700; margin-top: 3px; color: var(--cyan); font-family: ui-monospace, monospace; }
  .section { margin: 0 18px 14px; background: var(--mantle); border: 1px solid var(--surface0); border-radius: 10px; padding: 12px; }
  h2 { margin: 0 0 8px; font-size: 12px; color: var(--blue); text-transform: uppercase; letter-spacing: 0.06em; }
  .controls-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 10px; }
  .btn-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .btn { background: var(--surface0); color: var(--sub); border: 1px solid var(--surface1); padding: 6px 11px; border-radius: 7px; cursor: pointer; font: inherit; font-size: 12px; transition: background 0.15s, border-color 0.15s; text-decoration: none; display: inline-flex; align-items: center; gap: 5px; }
  .btn:hover { border-color: var(--blue); color: var(--text); }
  .btn.active { background: var(--blue); color: var(--navy); font-weight: 700; border-color: var(--blue); }
  .btn.warn { border-color: var(--amber); color: var(--amber); }
  .role-badge { cursor: pointer; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; border: 1px solid var(--surface1); background: var(--base); color: var(--text); font-family: ui-monospace, monospace; }
  .role-badge.active { box-shadow: 0 0 0 2px currentColor; }
  .cat-bar { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .cat-pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px; border-radius: 999px; border: 1px solid var(--surface1); background: var(--base); color: var(--sub); font-size: 11px; cursor: pointer; }
  .cat-pill.active { border-color: var(--cyan); color: var(--text); background: var(--surface0); font-weight: 700; }
  .cat-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .search-input { background: var(--base); color: var(--text); border: 1px solid var(--surface1); border-radius: 7px; padding: 6px 10px; font-size: 12px; min-width: 220px; outline: none; }
  .search-input:focus { border-color: var(--cyan); }
  .map-workspace { display: grid; grid-template-columns: 1fr; gap: 12px; }
  .map-workspace.with-drawer { grid-template-columns: minmax(0, 1fr) 360px; }
  @media (max-width: 980px) { .map-workspace.with-drawer { grid-template-columns: 1fr; } }
  .svg-stage { position: relative; background: #0b1020; border: 1px solid var(--surface1); border-radius: 10px; overflow: hidden; min-height: 460px; }
  #topo-svg { width: 100%; height: 480px; display: block; cursor: grab; user-select: none; }
  #topo-svg:active { cursor: grabbing; }
  #flow-svg { width: 100%; height: 240px; display: block; background: #0b1020; border: 1px solid var(--surface1); border-radius: 10px; }
  .drawer { background: var(--base); border: 1px solid var(--surface1); border-radius: 10px; padding: 12px; max-height: 480px; overflow-y: auto; display: none; }
  .drawer.open { display: block; }
  .drawer-hdr { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; border-bottom: 1px solid var(--surface0); padding-bottom: 8px; }
  .peer-row { border: 1px solid var(--surface0); background: var(--mantle); border-radius: 8px; padding: 8px; margin-bottom: 7px; font-size: 12px; }
  .peer-row-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 4px; }
  .pqc-bar { display: flex; height: 12px; border-radius: 6px; overflow: hidden; background: var(--surface0); margin-bottom: 8px; }
  .pqc-prot { background: var(--green); } .pqc-down { background: var(--peach); } .pqc-clas { background: var(--amber); } .pqc-obs { background: var(--red); }
  .tabs { display: flex; gap: 6px; padding: 0 18px 10px; flex-wrap: wrap; }
  .tab { background: var(--surface0); color: var(--sub); border: 1px solid var(--surface1); padding: 6px 12px; border-radius: 6px; cursor: pointer; font: inherit; font-size: 12px; }
  .tab.active { background: var(--blue); color: var(--navy); font-weight: 700; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; font-family: ui-monospace, monospace; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--surface0); white-space: nowrap; max-width: 340px; overflow: hidden; text-overflow: ellipsis; }
  th { color: var(--blue); }
  .edge-pulse { stroke-dasharray: 7 5; animation: flowDash 1.4s linear infinite; }
  @keyframes flowDash { to { stroke-dashoffset: -24; } }
  .flow-select { background: var(--base); color: var(--text); border: 1px solid var(--surface1); border-radius: 7px; padding: 6px 10px; font-size: 12px; max-width: 480px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="badge">PKTWATCH</span>
    <span id="src-label" class="mono" style="font-size:12px;color:var(--sub)">connecting...</span>
  </div>
  <div style="display:flex;gap:8px;align-items:center">
    <span id="pause-indicator" class="status-pill" style="display:none;color:var(--amber)">PAUSED</span>
    <span id="conn-state" class="status-pill">SSE connecting</span>
  </div>
</header>

<div class="grid">
  <div class="card"><div class="k">Captured</div><div class="v" id="k-cap">0</div></div>
  <div class="card"><div class="k">Decoded</div><div class="v" id="k-dec">0</div></div>
  <div class="card"><div class="k">Flows</div><div class="v" id="k-flows">0</div></div>
  <div class="card"><div class="k">Alerts</div><div class="v" id="k-alerts">0</div></div>
  <div class="card"><div class="k">Dropped</div><div class="v" id="k-drop">0</div></div>
  <div class="card"><div class="k">Rate</div><div class="v" id="k-pps">0 pps</div></div>
</div>

<div class="section">
  <h2>Post-Quantum TLS Posture (RFC 10024)</h2>
  <div class="pqc-bar">
    <div class="pqc-prot" id="b-prot" style="width:0%"></div>
    <div class="pqc-down" id="b-down" style="width:0%"></div>
    <div class="pqc-clas" id="b-clas" style="width:0%"></div>
    <div class="pqc-obs" id="b-obs" style="width:0%"></div>
  </div>
  <div id="pqc-stats" class="mono" style="font-size:12px;color:var(--sub)">Waiting for TLS sessions...</div>
</div>

<div class="section">
  <div class="controls-bar">
    <div class="btn-group">
      <button class="btn active" id="scope-full">Full-Scope Network</button>
      <button class="btn" id="scope-flow">Per-Flow Focus</button>
      <span class="role-badge" id="badge-src" style="color:var(--cyan)">Sources: 0</span>
      <span class="role-badge" id="badge-dst" style="color:var(--blue)">Destinations: 0</span>
      <span class="role-badge" id="badge-both" style="color:var(--mauve)">Both: 0</span>
      <span class="role-badge" id="badge-links" style="color:var(--green);cursor:default">Links: 0</span>
    </div>
    <div class="btn-group" id="full-toolbar">
      <button class="btn active" data-layout="split">Src &rarr; Dst Split</button>
      <button class="btn" data-layout="radial">Radial Hub</button>
      <button class="btn" data-layout="force">Force Graph</button>
      <input class="search-input mono" id="topo-search" placeholder="Search IP / SNI / port / proc..." />
      <button class="btn" id="btn-zoom-in" title="Zoom in">+</button>
      <button class="btn" id="btn-zoom-out" title="Zoom out">-</button>
      <button class="btn" id="btn-zoom-reset" title="Reset view">Reset</button>
      <button class="btn" id="btn-pause">Pause SSE</button>
      <a class="btn" id="btn-dl-dot" href="/api/topology.dot" download="network_full.dot">Download Full .dot</a>
      <button class="btn" id="btn-dl-svg">Download Full .svg</button>
    </div>
  </div>

  <div class="cat-bar" id="cat-pills"></div>

  <div id="full-scope-view" class="map-workspace">
    <div class="svg-stage">
      <svg id="topo-svg" viewBox="0 0 1100 480"></svg>
    </div>
    <aside id="node-drawer" class="drawer">
      <div class="drawer-hdr">
        <strong id="drawer-title" class="mono">Endpoint</strong>
        <button class="btn" id="drawer-close" style="padding:3px 8px">Close</button>
      </div>
      <div id="drawer-meta" class="mono" style="font-size:12px;color:var(--sub);margin-bottom:10px"></div>
      <div id="drawer-edge-detail" style="display:none;margin-bottom:10px"></div>
      <div id="drawer-peers-title" style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:6px"></div>
      <div id="drawer-peers"></div>
    </aside>
  </div>

  <div id="per-flow-view" style="display:none">
    <div class="controls-bar">
      <div class="btn-group">
        <label for="flow-picker" style="font-size:12px;color:var(--sub)">Selected Flow:</label>
        <select id="flow-picker" class="flow-select mono"></select>
      </div>
      <div class="btn-group">
        <button class="btn" id="btn-dl-flow-dot">Download Flow .dot</button>
        <button class="btn" id="btn-dl-flow-svg">Download Flow .svg</button>
      </div>
    </div>
    <svg id="flow-svg" viewBox="0 0 1000 240"></svg>
    <div id="flow-meta-grid" class="mono" style="margin-top:10px;font-size:12px;color:var(--sub)"></div>
    <div style="margin-top:10px;max-height:220px;overflow-y:auto">
      <table id="flow-swimlane"><thead></thead><tbody></tbody></table>
    </div>
  </div>
</div>

<div class="tabs">
  <button class="tab active" data-tab="packets">Packets</button>
  <button class="tab" data-tab="alerts">Alerts</button>
  <button class="tab" data-tab="flows">Flows</button>
  <button class="tab" data-tab="pqc">PQC TLS</button>
  <button class="tab" data-tab="beacons">Beacons</button>
</div>
<div class="section" style="overflow-x:auto">
  <table id="data-table"><thead></thead><tbody></tbody></table>
</div>

<script>
(function(){
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const CAT_DEFS = [
    { key: 'Gateway', label: 'Gateway', color: '#fbbf24' },
    { key: 'LocalHost', label: 'Local Host', color: '#4ade80' },
    { key: 'MediaStreaming', label: 'Media / Streaming', color: '#22d3ee' },
    { key: 'Workstation', label: 'Workstation', color: '#60a5fa' },
    { key: 'ServerCloud', label: 'Server / Cloud', color: '#818cf8' },
    { key: 'IoT', label: 'IoT', color: '#fb923c' },
    { key: 'Apple', label: 'Apple', color: '#e2e8f0' },
    { key: 'Unknown', label: 'Unknown', color: '#64748b' }
  ];

  const uiState = {
    scope: 'full',
    layout: 'split',
    roleFilter: null,
    categoryFilter: null,
    searchQuery: '',
    paused: false,
    pendingSnap: null,
    selectedNodeId: null,
    selectedFlowKey: null,
    activeTab: 'packets',
    viewTransform: { x: 0, y: 0, k: 1 },
    nodePositions: new Map(),
    edgeDetail: null,
    draggingNode: null,
    panning: null,
    forceRaf: null
  };

  let latest = null;
  const topoSvg = document.getElementById('topo-svg');

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    }
    return node;
  }

  function fmtBytes(b) {
    if (!b || b < 1024) return (b || 0) + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
    return (b / 1073741824).toFixed(2) + ' GB';
  }

  function roleColor(role) {
    if (role === 'Gateway') return '#fbbf24';
    if (role === 'Source') return '#22d3ee';
    if (role === 'Both') return '#c084fc';
    return '#60a5fa';
  }

  function catColor(cat) {
    const found = CAT_DEFS.find(c => c.key === cat);
    return found ? found.color : '#64748b';
  }

  function roleBadge(role) {
    if (role === 'Gateway') return '[GW]';
    if (role === 'Source') return '[SRC]';
    if (role === 'Both') return '[BOTH]';
    return '[DST]';
  }

  function edgeColor(e) {
    if (e.max_severity === 'CRIT' || e.max_severity === 'Critical' || e.max_severity === 'CRITICAL') return '#f87171';
    if (e.max_severity === 'WARN' || e.max_severity === 'Warn') return '#fbbf24';
    if (e.pqc_status === 'PqcProtected') return '#4ade80';
    if (e.pqc_status === 'PqcDowngrade') return '#fb923c';
    if (e.pqc_status === 'ObsoleteDraftPqc') return '#f87171';
    return e.active_recent ? '#22d3ee' : '#475569';
  }

  function escapeDot(s) {
    return String(s || '')
      .replace(/\\/g, '\\\\')
      .replace(/"/g, '\\"')
      .replace(/</g, '\\<')
      .replace(/>/g, '\\>')
      .replace(/\{/g, '\\{')
      .replace(/\}/g, '\\}')
      .replace(/\|/g, '\\|')
      .replace(/[\r\n]+/g, ' ');
  }

  function flowKeyOf(f) {
    return f.client_ip + ':' + f.client_port + '->' + f.server_ip + ':' + f.server_port + '/' + f.proto;
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function cell(txt, color) {
    const td = document.createElement('td');
    td.textContent = txt == null ? '-' : String(txt);
    if (color) td.style.color = color;
    return td;
  }

  function updateScopeUI() {
    const isFull = uiState.scope === 'full';
    document.getElementById('scope-full').classList.toggle('active', isFull);
    document.getElementById('scope-flow').classList.toggle('active', !isFull);
    document.getElementById('full-toolbar').style.display = isFull ? 'flex' : 'none';
    document.getElementById('cat-pills').style.display = isFull ? 'flex' : 'none';
    document.getElementById('full-scope-view').style.display = isFull ? 'grid' : 'none';
    document.getElementById('per-flow-view').style.display = isFull ? 'none' : 'block';
  }

  function renderCategoryPills(snap) {
    const bar = document.getElementById('cat-pills');
    while (bar.firstChild) bar.removeChild(bar.firstChild);
    const nodes = (snap.topology && snap.topology.nodes) || [];
    const counts = new Map();
    nodes.forEach(n => counts.set(n.category, (counts.get(n.category) || 0) + 1));
    CAT_DEFS.forEach(def => {
      const btn = el('button', 'cat-pill' + (uiState.categoryFilter === def.key ? ' active' : ''));
      const dot = el('span', 'cat-dot');
      dot.style.background = def.color;
      btn.appendChild(dot);
      btn.appendChild(el('span', null, def.label + ' (' + (counts.get(def.key) || 0) + ')'));
      btn.addEventListener('click', () => {
        uiState.categoryFilter = uiState.categoryFilter === def.key ? null : def.key;
        if (latest) { renderCategoryPills(latest); renderTopology(latest); }
      });
      bar.appendChild(btn);
    });
  }

  function nodeMatchesFilter(n, edges, matchingIdsSet) {
    if (uiState.roleFilter && n.role !== uiState.roleFilter) {
      return false;
    }
    if (uiState.categoryFilter && n.category !== uiState.categoryFilter) {
      return false;
    }
    const q = uiState.searchQuery.trim().toLowerCase();
    if (!q) return true;
    const hay = [
      n.id, n.label, n.vendor, n.primary_sni, n.asn_info,
      n.process ? (n.process.pid + ' ' + n.process.comm) : ''
    ].join(' ').toLowerCase();
    if (hay.includes(q)) return true;
    return edges.some(e => (e.src_id === n.id || e.dst_id === n.id) &&
      ((e.top_sni && e.top_sni.toLowerCase().includes(q)) ||
       (e.top_ports && e.top_ports.join(',').includes(q)) ||
       (e.protocols && e.protocols.join(',').toLowerCase().includes(q))));
  }

  function computeLayoutPositions(nodes, edges) {
    const W = 1100;
    const H = 480;
    const layout = uiState.layout;

    if (layout === 'split') {
      const cols = {
        left: nodes.filter(n => n.role === 'Source'),
        mid: nodes.filter(n => n.role === 'Gateway' || n.role === 'Both'),
        right: nodes.filter(n => n.role === 'Destination')
      };
      const placeCol = (list, x) => {
        const count = list.length || 1;
        const padTop = 58;
        const span = H - padTop - 28;
        list.forEach((n, idx) => {
          const prev = uiState.nodePositions.get(n.id);
          if (prev && prev.pinned && prev.layout === 'split') return;
          const y = padTop + ((idx + 0.5) * span) / count;
          uiState.nodePositions.set(n.id, { x, y, vx: 0, vy: 0, pinned: false, layout: 'split' });
        });
      };
      placeCol(cols.left, 165);
      placeCol(cols.mid, 550);
      placeCol(cols.right, 935);
    } else if (layout === 'radial') {
      const cx = 550;
      const cy = 244;
      const gws = nodes.filter(n => n.role === 'Gateway');
      const inner = nodes.filter(n => n.role === 'Source' || n.role === 'Both');
      const outer = nodes.filter(n => n.role === 'Destination');
      gws.forEach((n, idx) => {
        const prev = uiState.nodePositions.get(n.id);
        if (prev && prev.pinned && prev.layout === 'radial') return;
        const x = gws.length > 1 ? cx + (idx - (gws.length - 1) / 2) * 70 : cx;
        uiState.nodePositions.set(n.id, { x, y: cy, vx: 0, vy: 0, pinned: false, layout: 'radial' });
      });
      inner.forEach((n, idx) => {
        const prev = uiState.nodePositions.get(n.id);
        if (prev && prev.pinned && prev.layout === 'radial') return;
        const a = (idx / Math.max(inner.length, 1)) * Math.PI * 2 - Math.PI / 2;
        uiState.nodePositions.set(n.id, {
          x: cx + 175 * Math.cos(a),
          y: cy + 125 * Math.sin(a),
          vx: 0, vy: 0, pinned: false, layout: 'radial'
        });
      });
      outer.forEach((n, idx) => {
        const prev = uiState.nodePositions.get(n.id);
        if (prev && prev.pinned && prev.layout === 'radial') return;
        const a = (idx / Math.max(outer.length, 1)) * Math.PI * 2 - Math.PI / 2;
        uiState.nodePositions.set(n.id, {
          x: cx + 360 * Math.cos(a),
          y: cy + 195 * Math.sin(a),
          vx: 0, vy: 0, pinned: false, layout: 'radial'
        });
      });
    } else {
      // Force layout: preserve existing coordinates, seed only newly seen nodes
      nodes.forEach((n, idx) => {
        const prev = uiState.nodePositions.get(n.id);
        if (prev && prev.layout === 'force') return;
        const targetX = n.role === 'Source' ? 230 : (n.role === 'Destination' ? 870 : 550);
        const angle = (idx * 2.39996);
        const r = 40 + (idx % 6) * 28;
        uiState.nodePositions.set(n.id, {
          x: Math.max(80, Math.min(W - 80, targetX + Math.cos(angle) * r)),
          y: Math.max(60, Math.min(H - 60, 240 + Math.sin(angle) * r)),
          vx: 0, vy: 0, pinned: false, layout: 'force'
        });
      });
      stepForceSimulation(nodes, edges, 24);
    }
  }

  function stepForceSimulation(nodes, edges, iters) {
    const W = 1100;
    const H = 480;
    for (let it = 0; it < iters; it++) {
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const pa = uiState.nodePositions.get(a.id);
        if (!pa || pa.pinned) continue;
        // Soft role column gravity keeps Sources vs Destinations distinct
        const gx = a.role === 'Source' ? 220 : (a.role === 'Destination' ? 880 : 550);
        pa.vx += (gx - pa.x) * 0.025;
        pa.vy += (240 - pa.y) * 0.02;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const pb = uiState.nodePositions.get(b.id);
          if (!pb) continue;
          const dx = pa.x - pb.x;
          const dy = pa.y - pb.y;
          const d2 = dx * dx + dy * dy + 16;
          const rep = 4200 / d2;
          const d = Math.sqrt(d2);
          const fx = (dx / d) * rep;
          const fy = (dy / d) * rep;
          if (!pa.pinned) { pa.vx += fx; pa.vy += fy; }
          if (!pb.pinned) { pb.vx -= fx; pb.vy -= fy; }
        }
      }
      edges.forEach(e => {
        const ps = uiState.nodePositions.get(e.src_id);
        const pd = uiState.nodePositions.get(e.dst_id);
        if (!ps || !pd) return;
        const dx = pd.x - ps.x;
        const dy = pd.y - ps.y;
        const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const ideal = 260;
        const k = (d - ideal) * 0.012;
        const fx = (dx / d) * k;
        const fy = (dy / d) * k;
        if (!ps.pinned) { ps.vx += fx; ps.vy += fy; }
        if (!pd.pinned) { pd.vx -= fx; pd.vy -= fy; }
      });
      nodes.forEach(n => {
        const p = uiState.nodePositions.get(n.id);
        if (!p || p.pinned) return;
        p.vx *= 0.72;
        p.vy *= 0.72;
        p.x = Math.max(70, Math.min(W - 70, p.x + p.vx));
        p.y = Math.max(50, Math.min(H - 50, p.y + p.vy));
      });
    }
  }

  function appendCategoryIcon(parent, cat, cx, cy, col) {
    if (cat === 'Gateway') {
      parent.appendChild(svgEl('rect', { x: cx - 6, y: cy - 4, width: 12, height: 8, rx: 2, fill: 'none', stroke: col, 'stroke-width': 1.5 }));
      parent.appendChild(svgEl('line', { x1: cx - 3, y1: cy - 7, x2: cx - 3, y2: cy - 4, stroke: col, 'stroke-width': 1.5 }));
      parent.appendChild(svgEl('line', { x1: cx + 3, y1: cy - 7, x2: cx + 3, y2: cy - 4, stroke: col, 'stroke-width': 1.5 }));
    } else if (cat === 'MediaStreaming') {
      parent.appendChild(svgEl('rect', { x: cx - 6, y: cy - 5, width: 12, height: 9, rx: 1.5, fill: 'none', stroke: col, 'stroke-width': 1.4 }));
      parent.appendChild(svgEl('path', { d: 'M ' + (cx - 2) + ' ' + (cy - 2.5) + ' L ' + (cx + 3) + ' ' + cy + ' L ' + (cx - 2) + ' ' + (cy + 2.5) + ' Z', fill: col }));
    } else if (cat === 'IoT') {
      parent.appendChild(svgEl('rect', { x: cx - 4, y: cy - 4, width: 8, height: 8, rx: 1, fill: 'none', stroke: col, 'stroke-width': 1.4 }));
      parent.appendChild(svgEl('circle', { cx, cy, r: 1.5, fill: col }));
    } else if (cat === 'ServerCloud') {
      parent.appendChild(svgEl('rect', { x: cx - 6, y: cy - 5, width: 12, height: 4, rx: 1, fill: 'none', stroke: col, 'stroke-width': 1.3 }));
      parent.appendChild(svgEl('rect', { x: cx - 6, y: cy + 1, width: 12, height: 4, rx: 1, fill: 'none', stroke: col, 'stroke-width': 1.3 }));
    } else {
      parent.appendChild(svgEl('circle', { cx, cy, r: 4, fill: 'none', stroke: col, 'stroke-width': 1.5 }));
    }
  }

  function renderTopology(snap) {
    const topo = snap.topology || {};
    const nodes = topo.nodes || [];
    const edges = topo.edges || [];

    document.getElementById('badge-src').textContent = 'Sources: ' + (topo.source_count || 0);
    document.getElementById('badge-dst').textContent = 'Destinations: ' + (topo.destination_count || 0);
    document.getElementById('badge-both').textContent = 'Both: ' + (topo.bidirectional_count || 0);
    document.getElementById('badge-links').textContent = 'Links: ' + (topo.edge_count || 0);

    document.getElementById('badge-src').classList.toggle('active', uiState.roleFilter === 'Source');
    document.getElementById('badge-dst').classList.toggle('active', uiState.roleFilter === 'Destination');
    document.getElementById('badge-both').classList.toggle('active', uiState.roleFilter === 'Both');

    while (topoSvg.firstChild) topoSvg.removeChild(topoSvg.firstChild);

    const defs = svgEl('defs');
    const marker = svgEl('marker', { id: 'arrow-head', viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
    marker.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: '#94a3b8' }));
    defs.appendChild(marker);
    topoSvg.appendChild(defs);

    const vt = uiState.viewTransform;
    const rootG = svgEl('g', { id: 'topo-viewport', transform: 'translate(' + vt.x + ',' + vt.y + ') scale(' + vt.k + ')' });
    topoSvg.appendChild(rootG);

    if (nodes.length === 0) {
      const msg = svgEl('text', { x: 550, y: 240, fill: '#94a3b8', 'font-size': 14, 'text-anchor': 'middle' });
      msg.textContent = 'Waiting for packets to build full-scope network map...';
      rootG.appendChild(msg);
      return;
    }

    computeLayoutPositions(nodes, edges);

    // Background zone guides
    if (uiState.layout === 'split') {
      const zones = [
        { x: 24, w: 280, title: 'SOURCES (' + (topo.source_count || 0) + ')', col: '#22d3ee' },
        { x: 410, w: 280, title: 'GATEWAY / BOTH (' + ((topo.gateway_count || 0) + (topo.bidirectional_count || 0)) + ')', col: '#fbbf24' },
        { x: 796, w: 280, title: 'DESTINATIONS (' + (topo.destination_count || 0) + ')', col: '#60a5fa' }
      ];
      zones.forEach(z => {
        rootG.appendChild(svgEl('rect', { x: z.x, y: 14, width: z.w, height: 452, rx: 12, fill: 'rgba(22,29,52,0.55)', stroke: z.col, 'stroke-opacity': 0.35, 'stroke-dasharray': '6 4' }));
        const t = svgEl('text', { x: z.x + z.w / 2, y: 34, fill: z.col, 'font-size': 12, 'font-weight': 700, 'text-anchor': 'middle' });
        t.textContent = z.title;
        rootG.appendChild(t);
      });
    } else if (uiState.layout === 'radial') {
      rootG.appendChild(svgEl('ellipse', { cx: 550, cy: 244, rx: 175, ry: 125, fill: 'none', stroke: '#22d3ee', 'stroke-opacity': 0.25, 'stroke-dasharray': '5 5' }));
      rootG.appendChild(svgEl('ellipse', { cx: 550, cy: 244, rx: 360, ry: 195, fill: 'none', stroke: '#60a5fa', 'stroke-opacity': 0.25, 'stroke-dasharray': '5 5' }));
    }

    const matchingSet = new Set();
    nodes.forEach(n => {
      if (nodeMatchesFilter(n, edges, matchingSet)) matchingSet.add(n.id);
    });

    const selId = uiState.selectedNodeId;
    const incidentPeers = new Set();
    if (selId) {
      incidentPeers.add(selId);
      edges.forEach(e => {
        if (e.src_id === selId) incidentPeers.add(e.dst_id);
        if (e.dst_id === selId) incidentPeers.add(e.src_id);
      });
    }

    // Draw edges
    const edgeLayer = svgEl('g');
    edges.forEach(e => {
      const ps = uiState.nodePositions.get(e.src_id);
      const pd = uiState.nodePositions.get(e.dst_id);
      if (!ps || !pd) return;
      const isMatch = matchingSet.has(e.src_id) || matchingSet.has(e.dst_id);
      const isIncident = !selId || e.src_id === selId || e.dst_id === selId;
      const opacity = (!isMatch || !isIncident) ? 0.14 : 0.88;
      const col = edgeColor(e);
      const sw = Math.max(1.3, Math.min(5.2, Math.log2((e.bytes || 1) + 2) * 0.35));

      let x1 = ps.x;
      let y1 = ps.y;
      let x2 = pd.x;
      let y2 = pd.y;
      let d;
      if (uiState.layout === 'split') {
        const sx = x1 < x2 - 205 ? x1 + 102 : (x1 > x2 + 205 ? x1 - 102 : x1);
        const ex = x1 < x2 - 205 ? x2 - 104 : (x1 > x2 + 205 ? x2 + 104 : x2);
        const dx = (ex - sx) * 0.45;
        d = 'M ' + sx + ' ' + y1 + ' C ' + (sx + dx) + ' ' + y1 + ', ' + (ex - dx) + ' ' + y2 + ', ' + ex + ' ' + y2;
      } else {
        const vx = x2 - x1;
        const vy = y2 - y1;
        const dist = Math.sqrt(vx * vx + vy * vy) || 1;
        const pad = 20;
        const sx = dist > pad * 2 ? x1 + (vx / dist) * 16 : x1;
        const sy = dist > pad * 2 ? y1 + (vy / dist) * 16 : y1;
        const ex = dist > pad * 2 ? x2 - (vx / dist) * pad : x2;
        const ey = dist > pad * 2 ? y2 - (vy / dist) * pad : y2;
        const mx = (sx + ex) / 2 - (vy / dist) * 14;
        const my = (sy + ey) / 2 + (vx / dist) * 14;
        d = 'M ' + sx + ' ' + sy + ' Q ' + mx + ' ' + my + ' ' + ex + ' ' + ey;
      }
      const pathAttrs = {
        d,
        fill: 'none',
        stroke: col,
        'stroke-width': sw.toFixed(2),
        'stroke-opacity': opacity,
        'marker-end': 'url(#arrow-head)'
      };
      if (e.active_recent && isIncident && isMatch) pathAttrs.class = 'edge-pulse';
      const path = svgEl('path', pathAttrs);
      const tip = svgEl('title');
      tip.textContent = e.src_id + ' -> ' + e.dst_id + ' | ' + (e.protocols || []).join('/') + ' | ' + e.packets + ' pkts / ' + fmtBytes(e.bytes);
      path.appendChild(tip);
      edgeLayer.appendChild(path);
    });
    rootG.appendChild(edgeLayer);

    // Draw nodes
    const nodeLayer = svgEl('g');
    nodes.forEach(n => {
      const pos = uiState.nodePositions.get(n.id);
      if (!pos) return;
      const isMatch = matchingSet.has(n.id);
      const isIncident = !selId || incidentPeers.has(n.id);
      const isSel = selId === n.id;
      const col = isSel ? '#fbbf24' : roleColor(n.role);
      const cCol = catColor(n.category);
      const opacity = (!isMatch || !isIncident) ? 0.25 : 1.0;

      const g = svgEl('g', { transform: 'translate(' + pos.x + ',' + pos.y + ')', style: 'cursor:pointer', opacity });
      if (uiState.layout === 'split') {
        g.appendChild(svgEl('rect', { x: -102, y: -22, width: 204, height: 44, rx: 9, fill: '#161d34', stroke: col, 'stroke-width': isSel ? 2.6 : 1.6 }));
        appendCategoryIcon(g, n.category, -84, -4, cCol);
        const t1 = svgEl('text', { x: -68, y: -3, fill: col, 'font-size': 11, 'font-weight': 700, class: 'mono' });
        t1.textContent = roleBadge(n.role) + ' ' + n.id;
        const sub = n.process ? ('PID ' + n.process.pid + ' ' + n.process.comm) : (n.primary_sni || n.vendor || n.category);
        const t2 = svgEl('text', { x: -68, y: 13, fill: '#94a3b8', 'font-size': 10, class: 'mono' });
        t2.textContent = String(sub).slice(0, 24) + ' · ' + fmtBytes((n.tx_bytes || 0) + (n.rx_bytes || 0));
        g.appendChild(t1); g.appendChild(t2);
      } else {
        const r = n.role === 'Gateway' ? 22 : (n.role === 'Source' ? 18 : 16);
        g.appendChild(svgEl('circle', { cx: 0, cy: 0, r, fill: '#161d34', stroke: col, 'stroke-width': isSel ? 3 : 2 }));
        appendCategoryIcon(g, n.category, 0, 0, cCol);
        const t1 = svgEl('text', { x: 0, y: r + 13, fill: col, 'font-size': 10, 'font-weight': 700, 'text-anchor': 'middle', class: 'mono' });
        t1.textContent = roleBadge(n.role) + ' ' + n.id;
        g.appendChild(t1);
      }

      g.addEventListener('pointerdown', ev => {
        ev.stopPropagation();
        const pt = clientToSvg(ev.clientX, ev.clientY);
        uiState.draggingNode = { id: n.id, startX: pt.x, startY: pt.y, origX: pos.x, origY: pos.y, moved: false };
      });
      g.addEventListener('click', ev => {
        ev.stopPropagation();
        if (uiState.draggingNode && uiState.draggingNode.moved) return;
        uiState.selectedNodeId = n.id;
        uiState.edgeDetail = null;
        renderTopology(latest);
        renderDrawer(latest);
      });
      nodeLayer.appendChild(g);
    });
    rootG.appendChild(nodeLayer);
  }

  function clientToSvg(cx, cy) {
    const rect = topoSvg.getBoundingClientRect();
    const sx = ((cx - rect.left) / Math.max(rect.width, 1)) * 1100;
    const sy = ((cy - rect.top) / Math.max(rect.height, 1)) * 480;
    const vt = uiState.viewTransform;
    return { x: (sx - vt.x) / vt.k, y: (sy - vt.y) / vt.k };
  }

  function findFlowForEdge(snap, srcId, dstId, topPorts) {
    const flows = snap.flows || [];
    const matches = flows.filter(f => (f.client_ip === srcId && f.server_ip === dstId) || (f.client_ip === dstId && f.server_ip === srcId));
    if (matches.length === 0) return null;
    if (topPorts && topPorts.length > 0) {
      const exact = matches.find(f => topPorts.includes(f.server_port) || topPorts.includes(f.client_port));
      if (exact) return exact;
    }
    return matches[0];
  }

  function renderDrawer(snap) {
    const drawer = document.getElementById('node-drawer');
    const ws = document.getElementById('full-scope-view');
    const topo = snap.topology || {};
    const nodes = topo.nodes || [];
    const edges = topo.edges || [];
    const node = nodes.find(n => n.id === uiState.selectedNodeId);

    if (!node) {
      drawer.classList.remove('open');
      ws.classList.remove('with-drawer');
      return;
    }
    drawer.classList.add('open');
    ws.classList.add('with-drawer');

    document.getElementById('drawer-title').textContent = roleBadge(node.role) + ' ' + node.id;
    const metaBox = document.getElementById('drawer-meta');
    while (metaBox.firstChild) metaBox.removeChild(metaBox.firstChild);
    const metaRows = [
      'Category: ' + node.category,
      'MAC/Vendor: ' + (node.mac || '-') + (node.vendor ? (' (' + node.vendor + ')') : ''),
      'TX: ' + fmtBytes(node.tx_bytes) + ' | RX: ' + fmtBytes(node.rx_bytes),
      'Peers: Out ' + node.outgoing_dst_count + ' | In ' + node.incoming_src_count + ' | Flows ' + node.flow_count + ' | Alerts ' + node.alert_count,
      'Identity: ' + (node.process ? ('PID ' + node.process.pid + ' (' + node.process.comm + ')') : (node.primary_sni || node.asn_info || '-'))
    ];
    metaRows.forEach(line => metaBox.appendChild(el('div', null, line)));

    const edgeDetailBox = document.getElementById('drawer-edge-detail');
    while (edgeDetailBox.firstChild) edgeDetailBox.removeChild(edgeDetailBox.firstChild);
    if (uiState.edgeDetail) {
      edgeDetailBox.style.display = 'block';
      const card = el('div', 'peer-row');
      card.style.borderColor = '#fbbf24';
      card.appendChild(el('div', null, 'Edge Summary (No L4 TrackedFlow yet)'));
      card.appendChild(el('div', null, uiState.edgeDetail.src_id + ' -> ' + uiState.edgeDetail.dst_id));
      card.appendChild(el('div', null, 'Proto: ' + (uiState.edgeDetail.protocols || []).join('/') + ' | ' + uiState.edgeDetail.packets + ' pkts / ' + fmtBytes(uiState.edgeDetail.bytes)));
      edgeDetailBox.appendChild(card);
    } else {
      edgeDetailBox.style.display = 'none';
    }

    let peers = [];
    let title = '';
    if (node.role === 'Source' || node.role === 'Both') {
      peers = edges.filter(e => e.src_id === node.id).map(e => ({ e, out: true }));
      title = 'Interacting with ' + peers.length + ' Destinations:';
    } else if (node.role === 'Destination') {
      peers = edges.filter(e => e.dst_id === node.id).map(e => ({ e, out: false }));
      title = 'Contacted by ' + peers.length + ' Sources:';
    } else {
      peers = edges.filter(e => e.src_id === node.id || e.dst_id === node.id).map(e => ({ e, out: e.src_id === node.id }));
      title = 'Transit / Connected Peers (' + peers.length + '):';
    }
    document.getElementById('drawer-peers-title').textContent = title;

    const list = document.getElementById('drawer-peers');
    while (list.firstChild) list.removeChild(list.firstChild);
    peers.forEach(({ e, out }) => {
      const row = el('div', 'peer-row');
      const top = el('div', 'peer-row-top');
      const peerId = out ? e.dst_id : e.src_id;
      const port = (e.top_ports && e.top_ports.length > 0) ? (':' + e.top_ports[0]) : '';
      const headerTxt = (out ? '-> ' : '<- ') + peerId + port;
      const lbl = el('span', 'mono', headerTxt);
      lbl.style.color = edgeColor(e);
      lbl.style.fontWeight = '700';
      const btn = el('button', 'btn', 'Inspect Flow');
      btn.style.padding = '3px 8px';
      btn.style.fontSize = '11px';
      btn.addEventListener('click', () => {
        const flow = findFlowForEdge(latest, e.src_id, e.dst_id, e.top_ports);
        if (flow) {
          uiState.selectedFlowKey = flowKeyOf(flow);
          uiState.scope = 'flow';
          uiState.edgeDetail = null;
          updateScopeUI();
          renderPerFlow(latest);
        } else {
          uiState.edgeDetail = e;
          renderDrawer(latest);
        }
      });
      top.appendChild(lbl);
      top.appendChild(btn);
      row.appendChild(top);
      const protoSni = '[' + (e.protocols || ['IP']).join('/') + (e.top_sni ? (' / ' + e.top_sni) : '') + ']';
      row.appendChild(el('div', 'mono', protoSni + ' ' + e.packets + ' pkts / ' + fmtBytes(e.bytes)));
      list.appendChild(row);
    });
  }

  function dotLines(lines) {
    return lines.map(l => escapeDot(l)).join('\\n');
  }

  function flowToDot(flow) {
    const procLines = flow.process
      ? ['Process', 'PID ' + flow.process.pid + ' (' + flow.process.comm + ')']
      : ['Process', 'unknown / offline'];
    const srcLines = ['Client', flow.client_ip + ':' + flow.client_port, 'NIC: ' + (flow.interface || '-')];
    const tlsLines = [flow.proto + ' Session', 'SNI: ' + (flow.sni || '-'), 'JA4: ' + (flow.ja4 || '-'), 'PQC: ' + (flow.pqc_status || '-')];
    const dstLines = ['Remote', flow.server_ip + ':' + flow.server_port + ' (' + (flow.service_name || '-') + ')', 'ASN: ' + (flow.asn_info || '-') + ' | Geo: ' + (flow.country || '-')];
    const summary = flow.proto + ' | ' + flow.packets + ' pkts / ' + flow.bytes + ' B | retx=' + flow.retransmissions;
    return [
      'digraph pktwatch_flow {',
      '  rankdir=LR;',
      '  bgcolor="#1e1e2e";',
      '  node [shape=box, style="rounded,filled", fontname="monospace", fillcolor="#313244", color="#89b4fa", fontcolor="#cdd6f4"];',
      '  edge [color="#6c7086", fontcolor="#a6adc8", fontname="monospace"];',
      '  proc [label="' + dotLines(procLines) + '", color="#a6e3a1"];',
      '  src [label="' + dotLines(srcLines) + '"];',
      '  tls [label="' + dotLines(tlsLines) + '", color="#22d3ee"];',
      '  dst [label="' + dotLines(dstLines) + '"];',
      '  proc -> src [label="socket"];',
      '  src -> tls [label="' + escapeDot(summary) + '"];',
      '  tls -> dst [label="transport"];',
      '}'
    ].join('\n') + '\n';
  }

  function renderPerFlow(snap) {
    const picker = document.getElementById('flow-picker');
    const flows = snap.flows || [];
    while (picker.firstChild) picker.removeChild(picker.firstChild);
    flows.forEach(f => {
      const k = flowKeyOf(f);
      const opt = el('option', null, f.client_ip + ':' + f.client_port + ' -> ' + f.server_ip + ':' + f.server_port + ' (' + f.proto + (f.sni ? (' · ' + f.sni) : '') + ')');
      opt.value = k;
      picker.appendChild(opt);
    });
    if (flows.length > 0) {
      if (!uiState.selectedFlowKey || !flows.some(f => flowKeyOf(f) === uiState.selectedFlowKey)) {
        uiState.selectedFlowKey = flowKeyOf(flows[0]);
      }
      picker.value = uiState.selectedFlowKey;
    }

    const flow = flows.find(f => flowKeyOf(f) === uiState.selectedFlowKey) || flows[0] || null;
    const fsvg = document.getElementById('flow-svg');
    while (fsvg.firstChild) fsvg.removeChild(fsvg.firstChild);

    if (!flow) {
      const t = svgEl('text', { x: 500, y: 120, fill: '#94a3b8', 'font-size': 13, 'text-anchor': 'middle' });
      t.textContent = 'No active L3/L4 flow selected.';
      fsvg.appendChild(t);
      document.getElementById('flow-meta-grid').textContent = '';
      return;
    }

    const trace = (snap.flow_traces || []).find(tr =>
      tr.key.client_ip === flow.client_ip && tr.key.client_port === flow.client_port &&
      tr.key.server_ip === flow.server_ip && tr.key.server_port === flow.server_port &&
      tr.key.proto === flow.proto
    );

    const nodes = [
      { x: 25, w: 200, col: '#4ade80', l1: '[SRC] ' + (flow.process ? ('PID ' + flow.process.pid) : 'Process'), l2: flow.process ? flow.process.comm : 'unknown/offline' },
      { x: 265, w: 210, col: '#60a5fa', l1: '[NIC] ' + (flow.interface || 'nic'), l2: flow.client_ip + ':' + flow.client_port },
      { x: 515, w: 200, col: '#fbbf24', l1: '[GW] Gateway', l2: (trace && trace.observed_gateway_mac) ? trace.observed_gateway_mac : 'direct/local' },
      { x: 755, w: 220, col: '#22d3ee', l1: '[DST] ' + flow.server_ip + ':' + flow.server_port, l2: flow.sni || flow.service_name || flow.asn_info || flow.proto }
    ];
    for (let i = 0; i < nodes.length - 1; i++) {
      fsvg.appendChild(svgEl('line', { x1: nodes[i].x + nodes[i].w, y1: 110, x2: nodes[i + 1].x, y2: 110, stroke: '#22d3ee', 'stroke-width': 2.2 }));
    }
    nodes.forEach(nd => {
      fsvg.appendChild(svgEl('rect', { x: nd.x, y: 66, width: nd.w, height: 88, rx: 10, fill: '#161d34', stroke: nd.col, 'stroke-width': 2 }));
      const t1 = svgEl('text', { x: nd.x + 12, y: 100, fill: nd.col, 'font-size': 12, 'font-weight': 700, class: 'mono' });
      t1.textContent = nd.l1;
      const t2 = svgEl('text', { x: nd.x + 12, y: 126, fill: '#e2e8f0', 'font-size': 11, class: 'mono' });
      t2.textContent = String(nd.l2).slice(0, 26);
      fsvg.appendChild(t1); fsvg.appendChild(t2);
    });
    const statTxt = svgEl('text', { x: 500, y: 198, fill: '#fbbf24', 'font-size': 12, 'text-anchor': 'middle', class: 'mono' });
    statTxt.textContent = flow.proto + ' | ' + flow.packets + ' pkts / ' + fmtBytes(flow.bytes) + ' | PQC: ' + (flow.pqc_status || '-');
    fsvg.appendChild(statTxt);

    const rttMs = (flow.srtt_ns || flow.rtt_ns) ? (((flow.srtt_ns || flow.rtt_ns) / 1e6).toFixed(2) + 'ms') : '-';
    document.getElementById('flow-meta-grid').textContent =
      'Proto: ' + flow.proto + ' | SNI: ' + (flow.sni || '-') + ' | JA4: ' + (flow.ja4 || '-') +
      ' | PQC: ' + (flow.pqc_status || '-') + ' | RTT: ' + rttMs +
      ' | Retx: ' + flow.retransmissions + ' | ASN: ' + (flow.asn_info || '-');

    const st = document.getElementById('flow-swimlane');
    const thead = st.querySelector('thead');
    const tbody = st.querySelector('tbody');
    while (thead.firstChild) thead.removeChild(thead.firstChild);
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    const hr = document.createElement('tr');
    ['#', 'Dir', 'Event', 'Detail'].forEach(c => hr.appendChild(el('th', null, c)));
    thead.appendChild(hr);
    ((trace && trace.swimlane) || []).forEach(ev => {
      const tr = document.createElement('tr');
      tr.appendChild(cell(ev.packet_index, '#64748b'));
      tr.appendChild(cell(ev.direction === 'ClientToServer' ? 'C2S ->' : '<- S2C', ev.direction === 'ClientToServer' ? '#22d3ee' : '#4ade80'));
      tr.appendChild(cell(ev.label, ev.is_anomaly ? '#f87171' : '#e2e8f0'));
      tr.appendChild(cell(ev.detail, '#94a3b8'));
      tbody.appendChild(tr);
    });
  }

  function renderTable(snap) {
    const thead = document.querySelector('#data-table thead');
    const tbody = document.querySelector('#data-table tbody');
    while (thead.firstChild) thead.removeChild(thead.firstChild);
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    const hr = document.createElement('tr');
    let cols = [];
    if (uiState.activeTab === 'packets') cols = ['#', 'Time', 'Src', 'Dst', 'Proto', 'Len', 'Info'];
    else if (uiState.activeTab === 'alerts') cols = ['Severity', 'Rule', 'Hits', 'Src -> Dst', 'Summary'];
    else if (uiState.activeTab === 'flows') cols = ['Client -> Server', 'Proto', 'Process', 'SNI', 'Pkts', 'Bytes', 'Retx'];
    else if (uiState.activeTab === 'pqc') cols = ['SNI', 'Server', 'Status', 'Group', 'HRR', 'JA4'];
    else cols = ['Src -> Dst:Port', 'Domain', 'Samples', 'Mean Int', 'Score'];
    cols.forEach(c => hr.appendChild(el('th', null, c)));
    thead.appendChild(hr);

    if (uiState.activeTab === 'packets') {
      (snap.packets || []).slice(-100).reverse().forEach(p => {
        const tr = document.createElement('tr');
        tr.appendChild(cell(p.index, '#64748b'));
        tr.appendChild(cell(p.time_display));
        tr.appendChild(cell(p.src));
        tr.appendChild(cell(p.dst));
        tr.appendChild(cell(p.proto, '#22d3ee'));
        tr.appendChild(cell(p.len));
        tr.appendChild(cell(p.info));
        tbody.appendChild(tr);
      });
    } else if (uiState.activeTab === 'alerts') {
      (snap.alerts || []).forEach(a => {
        const tr = document.createElement('tr');
        const col = a.severity === 'CRITICAL' ? '#f87171' : a.severity === 'WARN' ? '#fbbf24' : '#22d3ee';
        tr.appendChild(cell(a.severity, col));
        tr.appendChild(cell(a.rule_id, col));
        tr.appendChild(cell(a.hit_count));
        const endpoint = ((a.dst_ip === '0.0.0.0' || a.dst_ip === '::') && !a.dst_port)
          ? (a.src_ip + ' (L2 ARP/MAC)')
          : (a.src_ip + ' -> ' + a.dst_ip + ':' + a.dst_port);
        tr.appendChild(cell(endpoint));
        tr.appendChild(cell(a.summary_line));
        tbody.appendChild(tr);
      });
    } else if (uiState.activeTab === 'flows') {
      (snap.flows || []).forEach(f => {
        const tr = document.createElement('tr');
        tr.style.cursor = 'pointer';
        tr.addEventListener('click', () => {
          uiState.selectedFlowKey = flowKeyOf(f);
          uiState.scope = 'flow';
          updateScopeUI();
          renderPerFlow(latest);
        });
        const svc = f.service_name ? (f.proto + '/' + f.service_name) : f.proto;
        tr.appendChild(cell(f.client_ip + ':' + f.client_port + ' -> ' + f.server_ip + ':' + f.server_port));
        tr.appendChild(cell(svc, '#22d3ee'));
        tr.appendChild(cell(f.process ? (f.process.pid + '/' + f.process.comm) : '-', '#4ade80'));
        tr.appendChild(cell(f.sni || f.asn_info || '-', '#c084fc'));
        tr.appendChild(cell(f.packets));
        tr.appendChild(cell(f.bytes));
        tr.appendChild(cell(f.retransmissions, f.retransmissions > 0 ? '#fbbf24' : '#64748b'));
        tbody.appendChild(tr);
      });
    } else if (uiState.activeTab === 'pqc') {
      (snap.tls_sessions || []).forEach(s => {
        const tr = document.createElement('tr');
        const sm = s.summary || {};
        tr.appendChild(cell(sm.sni || '-', '#c084fc'));
        tr.appendChild(cell((sm.dst_ip || '-') + ':' + (sm.dst_port || 0)));
        tr.appendChild(cell(sm.status || '-', '#4ade80'));
        tr.appendChild(cell(sm.negotiated_group || '-'));
        tr.appendChild(cell(sm.hrr_seen ? 'yes' : 'no'));
        tr.appendChild(cell(sm.ja4 || '-', '#22d3ee'));
        tbody.appendChild(tr);
      });
    } else {
      (snap.beacons || []).forEach(b => {
        const tr = document.createElement('tr');
        const e = b.eval || {};
        const t = e.tuple || {};
        tr.appendChild(cell((t.src_ip || '-') + ' -> ' + (t.dst_ip || '-') + ':' + (t.dst_port || 0)));
        tr.appendChild(cell(b.domain || '-', '#c084fc'));
        tr.appendChild(cell(e.sample_count));
        tr.appendChild(cell(e.mean_interval_secs != null ? e.mean_interval_secs.toFixed(2) + 's' : '-'));
        tr.appendChild(cell(e.beacon_score != null ? e.beacon_score.toFixed(2) : '-', '#f87171'));
        tbody.appendChild(tr);
      });
    }
  }

  function applySnapshot(snap) {
    if (uiState.paused) {
      uiState.pendingSnap = snap;
      document.getElementById('pause-indicator').style.display = 'inline-block';
      document.getElementById('pause-indicator').textContent = 'PAUSED (buffered)';
      return;
    }
    latest = snap;
    document.getElementById('src-label').textContent = (snap.is_live ? '[LIVE] ' : '[REPLAY] ') + (snap.source_label || '');
    document.getElementById('k-cap').textContent = snap.captured_packets || 0;
    document.getElementById('k-dec').textContent = snap.decoded_packets || 0;
    document.getElementById('k-flows').textContent = snap.total_flows || 0;
    document.getElementById('k-alerts').textContent = snap.active_alerts || 0;
    document.getElementById('k-drop').textContent = snap.dropped_packets || 0;
    document.getElementById('k-pps').textContent = (snap.current_pps || 0) + ' pps';

    const p = snap.pqc_summary || {};
    const tot = (p.pqc_protected || 0) + (p.pqc_downgrade || 0) + (p.classical_only || 0) + (p.obsolete_draft_pqc || 0);
    const pct = n => tot > 0 ? ((n * 100) / tot).toFixed(1) + '%' : '0%';
    document.getElementById('b-prot').style.width = pct(p.pqc_protected || 0);
    document.getElementById('b-down').style.width = pct(p.pqc_downgrade || 0);
    document.getElementById('b-clas').style.width = pct(p.classical_only || 0);
    document.getElementById('b-obs').style.width = pct(p.obsolete_draft_pqc || 0);
    document.getElementById('pqc-stats').textContent =
      'PQC_PROTECTED: ' + (p.pqc_protected || 0) + ' | PQC_DOWNGRADE: ' + (p.pqc_downgrade || 0) +
      ' | CLASSICAL_ONLY: ' + (p.classical_only || 0) + ' | OBSOLETE_DRAFT_PQC: ' + (p.obsolete_draft_pqc || 0) +
      ' | PENDING: ' + (p.pending || 0);

    renderCategoryPills(snap);
    if (uiState.scope === 'full') {
      renderTopology(snap);
      renderDrawer(snap);
    } else {
      renderPerFlow(snap);
    }
    renderTable(snap);
  }

  // Controls
  document.getElementById('scope-full').addEventListener('click', () => {
    uiState.scope = 'full';
    updateScopeUI();
    if (latest) { renderTopology(latest); renderDrawer(latest); }
  });
  document.getElementById('scope-flow').addEventListener('click', () => {
    uiState.scope = 'flow';
    updateScopeUI();
    if (latest) renderPerFlow(latest);
  });

  document.querySelectorAll('[data-layout]').forEach(btn => btn.addEventListener('click', () => {
    document.querySelectorAll('[data-layout]').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    uiState.layout = btn.getAttribute('data-layout');
    if (latest) renderTopology(latest);
  }));

  document.getElementById('badge-src').addEventListener('click', () => {
    uiState.roleFilter = uiState.roleFilter === 'Source' ? null : 'Source';
    if (latest) renderTopology(latest);
  });
  document.getElementById('badge-dst').addEventListener('click', () => {
    uiState.roleFilter = uiState.roleFilter === 'Destination' ? null : 'Destination';
    if (latest) renderTopology(latest);
  });
  document.getElementById('badge-both').addEventListener('click', () => {
    uiState.roleFilter = uiState.roleFilter === 'Both' ? null : 'Both';
    if (latest) renderTopology(latest);
  });

  document.getElementById('topo-search').addEventListener('input', ev => {
    uiState.searchQuery = ev.target.value || '';
    if (latest) renderTopology(latest);
  });

  document.getElementById('btn-zoom-in').addEventListener('click', () => {
    uiState.viewTransform.k = Math.min(4, uiState.viewTransform.k * 1.2);
    if (latest) renderTopology(latest);
  });
  document.getElementById('btn-zoom-out').addEventListener('click', () => {
    uiState.viewTransform.k = Math.max(0.35, uiState.viewTransform.k / 1.2);
    if (latest) renderTopology(latest);
  });
  document.getElementById('btn-zoom-reset').addEventListener('click', () => {
    uiState.viewTransform = { x: 0, y: 0, k: 1 };
    if (latest) renderTopology(latest);
  });
  document.getElementById('btn-pause').addEventListener('click', () => {
    uiState.paused = !uiState.paused;
    const btn = document.getElementById('btn-pause');
    btn.textContent = uiState.paused ? 'Resume SSE' : 'Pause SSE';
    btn.classList.toggle('warn', uiState.paused);
    const pill = document.getElementById('pause-indicator');
    pill.style.display = uiState.paused ? 'inline-block' : 'none';
    pill.textContent = 'PAUSED';
    if (!uiState.paused && uiState.pendingSnap) {
      const buffered = uiState.pendingSnap;
      uiState.pendingSnap = null;
      applySnapshot(buffered);
    }
  });

  document.getElementById('btn-dl-svg').addEventListener('click', () => {
    const ser = new XMLSerializer().serializeToString(topoSvg);
    downloadBlob('network_full.svg', ser, 'image/svg+xml;charset=utf-8');
  });
  document.getElementById('btn-dl-flow-dot').addEventListener('click', () => {
    const flows = (latest && latest.flows) || [];
    const flow = flows.find(f => flowKeyOf(f) === uiState.selectedFlowKey) || flows[0];
    if (flow) downloadBlob('flow.dot', flowToDot(flow), 'text/plain;charset=utf-8');
  });
  document.getElementById('btn-dl-flow-svg').addEventListener('click', () => {
    const ser = new XMLSerializer().serializeToString(document.getElementById('flow-svg'));
    downloadBlob('flow.svg', ser, 'image/svg+xml;charset=utf-8');
  });

  document.getElementById('drawer-close').addEventListener('click', () => {
    uiState.selectedNodeId = null;
    uiState.edgeDetail = null;
    if (latest) { renderTopology(latest); renderDrawer(latest); }
  });

  document.getElementById('flow-picker').addEventListener('change', ev => {
    uiState.selectedFlowKey = ev.target.value;
    if (latest) renderPerFlow(latest);
  });

  topoSvg.addEventListener('wheel', ev => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    uiState.viewTransform.k = Math.max(0.35, Math.min(4, uiState.viewTransform.k * factor));
    if (latest) renderTopology(latest);
  }, { passive: false });

  topoSvg.addEventListener('pointerdown', ev => {
    uiState.panning = { startX: ev.clientX, startY: ev.clientY, origX: uiState.viewTransform.x, origY: uiState.viewTransform.y };
  });
  window.addEventListener('pointermove', ev => {
    if (uiState.draggingNode) {
      const pt = clientToSvg(ev.clientX, ev.clientY);
      const dx = pt.x - uiState.draggingNode.startX;
      const dy = pt.y - uiState.draggingNode.startY;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) uiState.draggingNode.moved = true;
      const entry = uiState.nodePositions.get(uiState.draggingNode.id);
      if (entry) {
        entry.x = uiState.draggingNode.origX + dx;
        entry.y = uiState.draggingNode.origY + dy;
        entry.pinned = true;
        entry.layout = uiState.layout;
        if (latest) renderTopology(latest);
      }
    } else if (uiState.panning) {
      const rect = topoSvg.getBoundingClientRect();
      const scaleX = 1100 / Math.max(rect.width, 1);
      const scaleY = 480 / Math.max(rect.height, 1);
      uiState.viewTransform.x = uiState.panning.origX + (ev.clientX - uiState.panning.startX) * scaleX;
      uiState.viewTransform.y = uiState.panning.origY + (ev.clientY - uiState.panning.startY) * scaleY;
      if (latest) renderTopology(latest);
    }
  });
  window.addEventListener('pointerup', () => {
    uiState.draggingNode = null;
    uiState.panning = null;
  });

  const tabBtns = document.querySelectorAll('.tab');
  tabBtns.forEach(btn => btn.addEventListener('click', () => {
    tabBtns.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    uiState.activeTab = btn.getAttribute('data-tab');
    if (latest) renderTable(latest);
  }));

  updateScopeUI();
  fetch('/api/snapshot.json').then(r => r.json()).then(applySnapshot).catch(() => {});
  const es = new EventSource('/events');
  es.onopen = () => { document.getElementById('conn-state').textContent = 'SSE live (127.0.0.1)'; };
  es.onmessage = ev => { try { applySnapshot(JSON.parse(ev.data)); } catch (_) {} };
  es.onerror = () => { document.getElementById('conn-state').textContent = 'SSE reconnecting...'; };
})();
</script>
</body>
</html>
"##;
