use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};

pub const MAX_WEB_CLIENTS: usize = 16;
const MAX_HTTP_REQ_BYTES: usize = 8192;

pub struct WebServerHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    tx: watch::Sender<Arc<String>>,
    handle: Option<JoinHandle<()>>,
}

impl WebServerHandle {
    pub fn start(port: u16, initial_json: String, shutdown: Arc<AtomicBool>) -> io::Result<Self> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let std_listener = StdTcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let actual_addr = std_listener.local_addr()?;

        let (tx, rx) = watch::channel(Arc::new(initial_json));
        let stop_notify = Arc::new(Notify::new());
        let stop_flag = Arc::clone(&shutdown);
        let notify_clone = Arc::clone(&stop_notify);

        let handle = thread::Builder::new()
            .name("pktwatch-web".to_string())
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
                                        let mut sink = [0u8; 1024];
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
                                let stop_client = Arc::clone(&stop_flag);
                                let notify_client = Arc::clone(&notify_clone);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_client(stream, rx_client, stop_client, notify_client).await;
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
            handle: Some(handle),
        })
    }

    pub fn publish_json(&self, json: String) {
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
    let mut buf = [0u8; MAX_HTTP_REQ_BYTES];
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
<title>pktwatch — Live Radar &amp; PQC Dashboard</title>
<style>
  :root {
    --base: #1e1e2e; --mantle: #181825; --surface0: #313244; --surface1: #45475a;
    --text: #cdd6f4; --sub: #a6adc8; --dim: #6c7086; --blue: #89b4fa;
    --green: #a6e3a1; --amber: #f9e2af; --peach: #fab387; --red: #f38ba8; --cyan: #89dceb; --mauve: #cba6f7;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--base); color: var(--text); }
  header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; padding: 12px 18px; background: var(--mantle); border-bottom: 1px solid var(--surface1); }
  .badge { padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 12px; background: var(--blue); color: var(--mantle); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; padding: 14px 18px; }
  .card { background: var(--mantle); border: 1px solid var(--surface0); border-radius: 8px; padding: 10px 12px; }
  .card .k { font-size: 11px; color: var(--sub); text-transform: uppercase; }
  .card .v { font-size: 20px; font-weight: 700; margin-top: 4px; color: var(--cyan); }
  .section { margin: 0 18px 16px; background: var(--mantle); border: 1px solid var(--surface0); border-radius: 8px; padding: 12px; }
  h2 { margin: 0 0 10px; font-size: 13px; color: var(--blue); text-transform: uppercase; letter-spacing: 0.04em; }
  .tabs { display: flex; gap: 6px; padding: 0 18px 10px; flex-wrap: wrap; }
  .tab { background: var(--surface0); color: var(--sub); border: 1px solid var(--surface1); padding: 6px 12px; border-radius: 6px; cursor: pointer; font: inherit; font-size: 12px; }
  .tab.active { background: var(--blue); color: var(--mantle); font-weight: 700; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--surface0); white-space: nowrap; max-width: 340px; overflow: hidden; text-overflow: ellipsis; }
  th { color: var(--blue); }
  .pqc-bar { display: flex; height: 14px; border-radius: 6px; overflow: hidden; background: var(--surface0); margin-bottom: 8px; }
  .pqc-prot { background: var(--green); } .pqc-down { background: var(--peach); } .pqc-clas { background: var(--amber); } .pqc-obs { background: var(--red); }
  svg { width: 100%; height: 220px; background: var(--base); border-radius: 6px; border: 1px solid var(--surface0); }
  .status-pill { font-size: 11px; padding: 2px 6px; border-radius: 4px; background: var(--surface0); }
</style>
</head>
<body>
<header>
  <div><span class="badge">PKTWATCH</span> <span id="src-label">connecting...</span></div>
  <div id="conn-state" class="status-pill">SSE connecting</div>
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
  <div id="pqc-stats" style="font-size:12px;color:var(--sub)">Waiting for TLS sessions...</div>
</div>
<div class="section">
  <h2>Live Flow Topology Graph</h2>
  <svg id="topo" viewBox="0 0 920 220"></svg>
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
  let currentTab = 'packets';
  let latest = null;
  const tabBtns = document.querySelectorAll('.tab');
  tabBtns.forEach(btn => btn.addEventListener('click', () => {
    tabBtns.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    currentTab = btn.getAttribute('data-tab');
    if (latest) renderTable(latest);
  }));

  function cell(txt, color) {
    const td = document.createElement('td');
    td.textContent = txt == null ? '-' : String(txt);
    if (color) td.style.color = color;
    return td;
  }

  function renderTopology(snap) {
    const svg = document.getElementById('topo');
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const flows = (snap.flows || []).slice(0, 6);
    const ns = 'http://www.w3.org/2000/svg';
    const mk = (tag, attrs) => {
      const el = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
      return el;
    };
    const hostBox = mk('rect', { x: 24, y: 80, width: 150, height: 54, rx: 8, fill: '#313244', stroke: '#89b4fa', 'stroke-width': 2 });
    const hostTxt = mk('text', { x: 99, y: 112, fill: '#cdd6f4', 'font-size': 12, 'text-anchor': 'middle' });
    hostTxt.textContent = snap.source_label ? snap.source_label.slice(0, 18) : 'local-host';
    svg.appendChild(hostBox); svg.appendChild(hostTxt);

    flows.forEach((f, idx) => {
      const y = 20 + idx * 33;
      const stroke = f.pqc_status === 'PqcProtected' ? '#a6e3a1' :
                     f.pqc_status === 'PqcDowngrade' ? '#fab387' :
                     f.pqc_status === 'ObsoleteDraftPqc' ? '#f38ba8' : '#89dceb';
      svg.appendChild(mk('line', { x1: 174, y1: 107, x2: 520, y2: y + 12, stroke, 'stroke-width': 1.8 }));
      svg.appendChild(mk('rect', { x: 520, y: y, width: 376, height: 24, rx: 5, fill: '#313244', stroke }));
      const label = mk('text', { x: 530, y: y + 16, fill: '#cdd6f4', 'font-size': 11 });
      const proc = f.process ? ('PID ' + f.process.pid + ' ' + f.process.comm + ' -> ') : '';
      const sni = f.sni ? (' (' + f.sni + ')') : '';
      label.textContent = proc + f.server_ip + ':' + f.server_port + sni + ' [' + f.bytes + 'B]';
      svg.appendChild(label);
    });
  }

  function renderTable(snap) {
    const thead = document.querySelector('#data-table thead');
    const tbody = document.querySelector('#data-table tbody');
    while (thead.firstChild) thead.removeChild(thead.firstChild);
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    const hr = document.createElement('tr');
    let cols = [];
    if (currentTab === 'packets') cols = ['#', 'Time', 'Src', 'Dst', 'Proto', 'Len', 'Info'];
    else if (currentTab === 'alerts') cols = ['Severity', 'Rule', 'Hits', 'Src -> Dst', 'Summary'];
    else if (currentTab === 'flows') cols = ['Client -> Server', 'Proto', 'Process', 'SNI', 'Pkts', 'Bytes', 'Retx'];
    else if (currentTab === 'pqc') cols = ['SNI', 'Server', 'Status', 'Group', 'HRR', 'JA4'];
    else cols = ['Src -> Dst:Port', 'Domain', 'Samples', 'Mean Int', 'Score'];
    cols.forEach(c => { const th = document.createElement('th'); th.textContent = c; hr.appendChild(th); });
    thead.appendChild(hr);

    if (currentTab === 'packets') {
      (snap.packets || []).slice(-100).reverse().forEach(p => {
        const tr = document.createElement('tr');
        tr.appendChild(cell(p.index, '#6c7086'));
        tr.appendChild(cell(p.time_display));
        tr.appendChild(cell(p.src));
        tr.appendChild(cell(p.dst));
        tr.appendChild(cell(p.proto, '#89dceb'));
        tr.appendChild(cell(p.len));
        tr.appendChild(cell(p.info));
        tbody.appendChild(tr);
      });
    } else if (currentTab === 'alerts') {
      (snap.alerts || []).forEach(a => {
        const tr = document.createElement('tr');
        const col = a.severity === 'CRITICAL' ? '#f38ba8' : a.severity === 'WARN' ? '#f9e2af' : '#89dceb';
        tr.appendChild(cell(a.severity, col));
        tr.appendChild(cell(a.rule_id, col));
        tr.appendChild(cell(a.hit_count));
        tr.appendChild(cell(a.src_ip + ' -> ' + a.dst_ip + ':' + a.dst_port));
        tr.appendChild(cell(a.summary_line));
        tbody.appendChild(tr);
      });
    } else if (currentTab === 'flows') {
      (snap.flows || []).forEach(f => {
        const tr = document.createElement('tr');
        const svc = f.service_name ? (f.proto + '/' + f.service_name) : f.proto;
        tr.appendChild(cell(f.client_ip + ':' + f.client_port + ' -> ' + f.server_ip + ':' + f.server_port));
        tr.appendChild(cell(svc, '#89dceb'));
        tr.appendChild(cell(f.process ? (f.process.pid + '/' + f.process.comm) : '-', '#a6e3a1'));
        tr.appendChild(cell(f.sni || f.asn_info || '-', '#cba6f7'));
        tr.appendChild(cell(f.packets));
        tr.appendChild(cell(f.bytes));
        tr.appendChild(cell(f.retransmissions, f.retransmissions > 0 ? '#f9e2af' : '#6c7086'));
        tbody.appendChild(tr);
      });
    } else if (currentTab === 'pqc') {
      (snap.tls_sessions || []).forEach(s => {
        const tr = document.createElement('tr');
        const sm = s.summary || {};
        tr.appendChild(cell(sm.sni || '-', '#cba6f7'));
        tr.appendChild(cell((sm.dst_ip || '-') + ':' + (sm.dst_port || 0)));
        tr.appendChild(cell(sm.status || '-', '#a6e3a1'));
        tr.appendChild(cell(sm.negotiated_group || '-'));
        tr.appendChild(cell(sm.hrr_seen ? 'yes' : 'no'));
        tr.appendChild(cell(sm.ja4 || '-', '#89dceb'));
        tbody.appendChild(tr);
      });
    } else {
      (snap.beacons || []).forEach(b => {
        const tr = document.createElement('tr');
        const e = b.eval || {};
        const t = e.tuple || {};
        tr.appendChild(cell((t.src_ip || '-') + ' -> ' + (t.dst_ip || '-') + ':' + (t.dst_port || 0)));
        tr.appendChild(cell(b.domain || '-', '#cba6f7'));
        tr.appendChild(cell(e.sample_count));
        tr.appendChild(cell(e.mean_interval_secs != null ? e.mean_interval_secs.toFixed(2) + 's' : '-'));
        tr.appendChild(cell(e.beacon_score != null ? e.beacon_score.toFixed(2) : '-', '#f38ba8'));
        tbody.appendChild(tr);
      });
    }
  }

  function applySnapshot(snap) {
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

    renderTopology(snap);
    renderTable(snap);
  }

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
