use std::collections::{HashSet, VecDeque};
use std::io;
#[cfg(not(feature = "live-capture"))]
use std::io::IsTerminal;
use std::time::Duration;

use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::ui::TerminalGuard;

const BG_MANTLE: Color = Color::Rgb(24, 24, 37);
const BG_BASE: Color = Color::Rgb(30, 30, 46);
const BG_SURFACE0: Color = Color::Rgb(49, 50, 68);
const TEXT_PRIMARY: Color = Color::Rgb(205, 214, 244);
const TEXT_SUBTLE: Color = Color::Rgb(166, 173, 200);
const TEXT_DIM: Color = Color::Rgb(108, 112, 134);
const BORDER_MUTED: Color = Color::Rgb(88, 91, 112);
const BORDER_ACTIVE: Color = Color::Rgb(137, 180, 250);
const EMERALD: Color = Color::Rgb(166, 227, 161);
const AMBER: Color = Color::Rgb(249, 226, 175);
const CRIMSON: Color = Color::Rgb(243, 139, 168);
const CYAN: Color = Color::Rgb(137, 220, 235);
const BLUE: Color = Color::Rgb(137, 180, 250);

const RX_HISTORY_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerOutcome {
    Selected(Vec<String>),
    Quit,
}

#[derive(Debug, Clone)]
pub struct PickerAdapterRow {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<String>,
    pub is_up: bool,
    pub is_running: bool,
    pub is_loopback: bool,
    pub is_default_route: bool,
    pub rx_last: Option<u64>,
    pub rx_history: VecDeque<u64>,
    pub rx_pps: u64,
}

#[derive(Debug, Clone)]
pub struct PickerState {
    pub adapters: Vec<PickerAdapterRow>,
    pub selected: usize,
    pub checked: HashSet<String>,
    pub show_offline_hint: bool,
    pub remediation_banner: Option<String>,
    pub error_banner: Option<String>,
    pub table_body_area: Rect,
    pub table_offset: usize,
    pub outcome: Option<PickerOutcome>,
}

impl PickerState {
    pub fn new(
        adapters: Vec<PickerAdapterRow>,
        remediation_banner: Option<String>,
        error_banner: Option<String>,
    ) -> Self {
        Self {
            adapters,
            selected: 0,
            checked: HashSet::new(),
            show_offline_hint: false,
            remediation_banner,
            error_banner,
            table_body_area: Rect::default(),
            table_offset: 0,
            outcome: None,
        }
    }

    pub fn sample_rx_rates(&mut self, elapsed_ms: u64) {
        let elapsed_ms = elapsed_ms.max(1);
        for adapter in &mut self.adapters {
            if let Some(cur) = read_rx_packets(&adapter.name) {
                let delta = adapter
                    .rx_last
                    .map(|prev| cur.saturating_sub(prev))
                    .unwrap_or(0);
                let rate = delta.saturating_mul(1000) / elapsed_ms;
                adapter.rx_last = Some(cur);
                adapter.rx_pps = rate;
                if adapter.rx_history.len() >= RX_HISTORY_LEN {
                    adapter.rx_history.pop_front();
                }
                adapter.rx_history.push_back(rate);
            } else {
                if adapter.rx_history.len() >= RX_HISTORY_LEN {
                    adapter.rx_history.pop_front();
                }
                adapter.rx_history.push_back(0);
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.outcome = Some(PickerOutcome::Quit);
            return;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.outcome = Some(PickerOutcome::Quit);
            }
            KeyCode::Char('o') | KeyCode::Char('O') => {
                self.show_offline_hint = !self.show_offline_hint;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if !self.adapters.is_empty() {
                    self.selected = (self.selected.saturating_add(1))
                        .min(self.adapters.len().saturating_sub(1));
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected = self.selected.saturating_sub(1);
            }
            KeyCode::Char(' ') => {
                if let Some(row) = self.adapters.get(self.selected) {
                    if self.checked.contains(&row.name) {
                        self.checked.remove(&row.name);
                    } else {
                        self.checked.insert(row.name.clone());
                    }
                }
            }
            KeyCode::Enter => {
                self.confirm_selection();
            }
            _ => {}
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let area = self.table_body_area;
                if area.width == 0 || area.height == 0 {
                    return;
                }
                if mouse.column >= area.x
                    && mouse.column < area.x.saturating_add(area.width)
                    && mouse.row >= area.y
                    && mouse.row < area.y.saturating_add(area.height)
                {
                    let rel_row = usize::from(mouse.row.saturating_sub(area.y));
                    let idx = self.table_offset.saturating_add(rel_row);
                    if let Some(row) = self.adapters.get(idx) {
                        self.selected = idx;
                        if self.checked.is_empty() {
                            self.outcome = Some(PickerOutcome::Selected(vec![row.name.clone()]));
                        } else {
                            self.confirm_selection();
                        }
                    }
                }
            }
            MouseEventKind::ScrollDown => {
                if !self.adapters.is_empty() {
                    self.selected = (self.selected.saturating_add(1))
                        .min(self.adapters.len().saturating_sub(1));
                }
            }
            MouseEventKind::ScrollUp => {
                self.selected = self.selected.saturating_sub(1);
            }
            _ => {}
        }
    }

    fn confirm_selection(&mut self) {
        if self.adapters.is_empty() {
            return;
        }
        if !self.checked.is_empty() {
            let chosen: Vec<String> = self
                .adapters
                .iter()
                .filter(|a| self.checked.contains(&a.name))
                .map(|a| a.name.clone())
                .collect();
            if !chosen.is_empty() {
                self.outcome = Some(PickerOutcome::Selected(chosen));
                return;
            }
        }
        if let Some(row) = self.adapters.get(self.selected) {
            self.outcome = Some(PickerOutcome::Selected(vec![row.name.clone()]));
        }
    }
}

fn read_rx_packets(iface: &str) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if iface.contains('/') || iface == "any" {
            return None;
        }
        let path = format!("/sys/class/net/{iface}/statistics/rx_packets");
        let raw = std::fs::read_to_string(path).ok()?;
        raw.trim().parse::<u64>().ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        None
    }
}

pub fn sparkline_glyphs(history: &VecDeque<u64>) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if history.is_empty() {
        return "▁▁▁▁▁▁▁▁".to_string();
    }
    let max_val = history.iter().copied().max().unwrap_or(0).max(1);
    history
        .iter()
        .map(|&v| {
            if v == 0 {
                BARS[0]
            } else {
                let idx = ((v.saturating_mul(7)) / max_val).min(7) as usize;
                BARS.get(idx).copied().unwrap_or('▁')
            }
        })
        .collect()
}

pub fn render_picker(frame: &mut Frame<'_>, state: &mut PickerState) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG_BASE)), area);

    let has_remediation = state.remediation_banner.is_some() || state.error_banner.is_some();
    let banner_height = if has_remediation { 3 } else { 0 };
    let hint_height = if state.show_offline_hint { 4 } else { 0 };

    let [header_area, banner_area, body_area, hint_area, footer_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(banner_height),
        Constraint::Min(6),
        Constraint::Length(hint_height),
        Constraint::Length(3),
    ])
    .areas(area);

    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                " PKTWATCH ",
                Style::default()
                    .bg(BLUE)
                    .fg(BG_MANTLE)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                format!("v{} — Interactive Interface Picker", env!("CARGO_PKG_VERSION")),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(
            "Select one or more adapters to begin live monitoring (or pass a .pcap/.pcapng file directly)",
            Style::default().fg(TEXT_SUBTLE),
        )),
    ])
    .block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(BORDER_MUTED))
            .style(Style::default().bg(BG_MANTLE)),
    );
    frame.render_widget(header, header_area);

    if has_remediation {
        let mut msg_lines = Vec::new();
        if let Some(err) = &state.error_banner {
            msg_lines.push(Line::from(Span::styled(
                format!("Capture Error: {err}"),
                Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
            )));
        }
        if let Some(rem) = &state.remediation_banner {
            msg_lines.push(Line::from(Span::styled(
                format!("Remediation: {rem}"),
                Style::default().fg(AMBER),
            )));
        }
        let banner = Paragraph::new(msg_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(AMBER))
                    .style(Style::default().bg(BG_MANTLE)),
            )
            .wrap(Wrap { trim: true });
        frame.render_widget(banner, banner_area);
    }

    let table_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER_ACTIVE))
        .style(Style::default().bg(BG_BASE).fg(TEXT_PRIMARY))
        .title(Span::styled(
            format!(" Available Interfaces ({}) ", state.adapters.len()),
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));

    let inner = table_block.inner(body_area);
    if inner.height > 1 {
        state.table_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height - 1,
        );
    } else {
        state.table_body_area = Rect::default();
    }

    if state.adapters.is_empty() {
        let empty = Paragraph::new(
            "No capture interfaces found. Run `pktwatch doctor` to check permissions/Npcap, or press `o` for offline PCAP usage.",
        )
        .block(table_block)
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, body_area);
    } else {
        let header_row = Row::new([
            "Sel",
            "Interface",
            "State",
            "Addresses",
            "RX Rate",
            "Activity",
            "Info",
        ])
        .style(
            Style::default()
                .fg(BLUE)
                .bg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

        let rows: Vec<Row<'_>> = state
            .adapters
            .iter()
            .map(|a| {
                let mark = if state.checked.contains(&a.name) {
                    "[x]"
                } else if a.is_default_route {
                    "[*]"
                } else {
                    "[ ]"
                };
                let (state_str, state_col) = if a.is_loopback {
                    ("LOOPBACK", TEXT_DIM)
                } else if a.is_up && a.is_running {
                    ("UP/RUN", EMERALD)
                } else if a.is_up {
                    ("UP", AMBER)
                } else {
                    ("DOWN", TEXT_DIM)
                };
                let addrs = if a.addresses.is_empty() {
                    "-".to_string()
                } else {
                    a.addresses.join(", ")
                };
                let desc = if a.is_default_route {
                    format!("[default route] {}", a.description.as_deref().unwrap_or(""))
                } else {
                    a.description.clone().unwrap_or_else(|| "-".to_string())
                };
                let spark = sparkline_glyphs(&a.rx_history);
                Row::new(vec![
                    Cell::from(mark).style(Style::default().fg(CYAN)),
                    Cell::from(a.name.as_str()).style(
                        Style::default()
                            .fg(TEXT_PRIMARY)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(state_str).style(Style::default().fg(state_col)),
                    Cell::from(addrs).style(Style::default().fg(TEXT_SUBTLE)),
                    Cell::from(format!("{} pps", a.rx_pps)).style(Style::default().fg(EMERALD)),
                    Cell::from(spark).style(Style::default().fg(EMERALD)),
                    Cell::from(desc).style(Style::default().fg(TEXT_DIM)),
                ])
            })
            .collect();

        let widths = [
            Constraint::Length(4),
            Constraint::Length(18),
            Constraint::Length(9),
            Constraint::Length(24),
            Constraint::Length(10),
            Constraint::Length(17),
            Constraint::Min(14),
        ];

        let table = Table::new(rows, widths)
            .header(header_row)
            .block(table_block)
            .row_highlight_style(
                Style::default()
                    .bg(BG_SURFACE0)
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");

        let mut tbl_state = TableState::default();
        let sel = state.selected.min(state.adapters.len().saturating_sub(1));
        tbl_state.select(Some(sel));
        frame.render_stateful_widget(table, body_area, &mut tbl_state);
        state.table_offset = tbl_state.offset();
    }

    if state.show_offline_hint {
        let hint_lines = vec![
            Line::from(vec![
                Span::styled(
                    "Offline Replay: ",
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "pktwatch <file.pcap|file.pcapng>   or   pktwatch replay <file.pcap>",
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "PQC Audit / Doctor: ",
                    Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "pktwatch pqc-report <file.pcap>   |   pktwatch doctor   |   pktwatch --auto",
                    Style::default().fg(TEXT_SUBTLE),
                ),
            ]),
        ];
        let hint_box = Paragraph::new(hint_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(CYAN))
                    .style(Style::default().bg(BG_MANTLE))
                    .title(Span::styled(
                        " Offline & CLI Hints ",
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    )),
            )
            .wrap(Wrap { trim: true });
        frame.render_widget(hint_box, hint_area);
    }

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(
            " Enter/Click",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(":Start  ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            "Space",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(":Multi-Select  ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            "j/k",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(":Move  ", Style::default().fg(TEXT_DIM)),
        Span::styled("o", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
        Span::styled(":Offline Usage  ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            "q/Esc",
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ),
        Span::styled(":Quit", Style::default().fg(TEXT_DIM)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(BORDER_MUTED))
            .style(Style::default().bg(BG_MANTLE)),
    );
    frame.render_widget(footer, footer_area);
}

#[cfg(feature = "live-capture")]
pub fn run_interface_picker() -> io::Result<PickerOutcome> {
    use crate::capture::live::{ensure_npcap_ready, list_capture_devices};
    use std::time::Instant;

    let mut error_banner = None;
    let adapters = match ensure_npcap_ready().and_then(|()| list_capture_devices()) {
        Ok(devs) => devs
            .into_iter()
            .map(|d| {
                let initial_rx = read_rx_packets(&d.name);
                let mut rx_history = VecDeque::with_capacity(RX_HISTORY_LEN);
                rx_history.push_back(0);
                PickerAdapterRow {
                    name: d.name,
                    description: d.description,
                    addresses: d.addresses,
                    is_up: d.is_up,
                    is_running: d.is_running,
                    is_loopback: d.is_loopback,
                    is_default_route: d.is_default_route,
                    rx_last: initial_rx,
                    rx_history,
                    rx_pps: 0,
                }
            })
            .collect(),
        Err(err) => {
            error_banner = Some(err.to_string());
            Vec::new()
        }
    };

    let remediation_banner = crate::doctor::capture_remediation_hint();
    let (_guard, mut terminal) = TerminalGuard::enter()?;
    let mut state = PickerState::new(adapters, remediation_banner, error_banner);
    let mut last_sample = Instant::now();

    while state.outcome.is_none() {
        if last_sample.elapsed() >= Duration::from_millis(250) {
            let ms = u64::try_from(last_sample.elapsed().as_millis()).unwrap_or(250);
            state.sample_rx_rates(ms);
            last_sample = Instant::now();
        }

        terminal.draw(|frame| render_picker(frame, &mut state))?;

        if event::poll(Duration::from_millis(80))? {
            match event::read()? {
                Event::Key(key) => state.handle_key(key),
                Event::Mouse(mouse) => state.handle_mouse(mouse),
                _ => {}
            }
        }
    }

    Ok(state.outcome.unwrap_or(PickerOutcome::Quit))
}

#[derive(Debug, Clone, Default)]
pub struct OfflineHelpState {
    pub show_details: bool,
    pub should_quit: bool,
}

pub fn render_offline_picker(frame: &mut Frame<'_>, state: &OfflineHelpState) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG_BASE)), area);

    let [header_area, body_area, footer_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(3),
    ])
    .areas(area);

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " PKTWATCH ",
            Style::default()
                .bg(BLUE)
                .fg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(
                "v{} — Offline Analysis Build (--no-default-features)",
                env!("CARGO_PKG_VERSION")
            ),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(BORDER_MUTED))
            .style(Style::default().bg(BG_MANTLE)),
    );
    frame.render_widget(header, header_area);

    let mut lines = vec![
        Line::from(Span::styled(
            "Live capture was compiled out (`--no-default-features`). Offline replay, PQC auditing, and TUI inspection are ready:",
            Style::default().fg(TEXT_PRIMARY),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  • Open capture in TUI:      ", Style::default().fg(CYAN)),
            Span::styled("pktwatch dump.pcap", Style::default().fg(EMERALD).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("  • Replay with reports:      ", Style::default().fg(CYAN)),
            Span::styled("pktwatch replay dump.pcap --json-out report.json", Style::default().fg(TEXT_PRIMARY)),
        ]),
        Line::from(vec![
            Span::styled("  • PQC TLS compliance gate:  ", Style::default().fg(CYAN)),
            Span::styled("pktwatch pqc-report dump.pcap --fail-on-classical", Style::default().fg(TEXT_PRIMARY)),
        ]),
        Line::from(vec![
            Span::styled("  • Environment self-check:   ", Style::default().fg(CYAN)),
            Span::styled("pktwatch doctor", Style::default().fg(TEXT_PRIMARY)),
        ]),
    ];

    if state.show_details {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "To enable live packet capture, rebuild with default features (`cargo build --release`) with libpcap / Npcap installed.",
            Style::default().fg(AMBER),
        )));
    }

    let body = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(BORDER_ACTIVE))
                .style(Style::default().bg(BG_BASE))
                .title(Span::styled(
                    " Offline Mode Quick Start ",
                    Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(body, body_area);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" o", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
        Span::styled(":Toggle Rebuild Hint  ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            "Enter/q/Esc",
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ),
        Span::styled(":Exit", Style::default().fg(TEXT_DIM)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(BORDER_MUTED))
            .style(Style::default().bg(BG_MANTLE)),
    );
    frame.render_widget(footer, footer_area);
}

#[cfg(not(feature = "live-capture"))]
pub fn run_offline_picker_screen() -> io::Result<()> {
    if !io::stdout().is_terminal() {
        println!(
            "pktwatch v{} (offline build: live-capture compiled out via --no-default-features)\n\
             Usage:\n  pktwatch <file.pcap|file.pcapng>\n  pktwatch replay <file.pcap>\n  pktwatch pqc-report <file.pcap>\n  pktwatch doctor",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    let (_guard, mut terminal) = TerminalGuard::enter()?;
    let mut state = OfflineHelpState::default();
    while !state.should_quit {
        terminal.draw(|frame| render_offline_picker(frame, &state))?;
        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc | KeyCode::Enter => state.should_quit = true,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        state.should_quit = true
                    }
                    KeyCode::Char('o') | KeyCode::Char('O') => {
                        state.show_details = !state.show_details;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn sample_adapters() -> Vec<PickerAdapterRow> {
        vec![
            PickerAdapterRow {
                name: "wlan0".to_string(),
                description: Some("Wi-Fi Adapter".to_string()),
                addresses: vec!["192.168.1.42".to_string()],
                is_up: true,
                is_running: true,
                is_loopback: false,
                is_default_route: true,
                rx_last: Some(100),
                rx_history: VecDeque::from(vec![1, 5, 12, 8]),
                rx_pps: 24,
            },
            PickerAdapterRow {
                name: "lo".to_string(),
                description: Some("Loopback".to_string()),
                addresses: vec!["127.0.0.1".to_string()],
                is_up: true,
                is_running: true,
                is_loopback: true,
                is_default_route: false,
                rx_last: Some(10),
                rx_history: VecDeque::from(vec![0, 0, 2]),
                rx_pps: 2,
            },
        ]
    }

    #[test]
    fn picker_renders_and_handles_keyboard_mouse_and_offline_hint() {
        let mut state = PickerState::new(
            sample_adapters(),
            Some("sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/pktwatch".to_string()),
            None,
        );
        let mut term = Terminal::new(TestBackend::new(100, 30)).expect("test backend");
        term.draw(|f| render_picker(f, &mut state))
            .expect("render picker");

        // Toggle offline usage hint with `o`
        state.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE));
        assert!(state.show_offline_hint);
        term.draw(|f| render_picker(f, &mut state))
            .expect("render picker with hint");

        // Mouse click on second row selects and starts capture on "lo"
        let click_row = state.table_body_area.y.saturating_add(1);
        let click_col = state.table_body_area.x.saturating_add(2);
        state.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: click_col,
            row: click_row,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(
            state.outcome,
            Some(PickerOutcome::Selected(vec!["lo".to_string()]))
        );

        // Multi-select via Space + Enter
        let mut state2 = PickerState::new(sample_adapters(), None, None);
        state2.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        state2.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        state2.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        state2.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(
            state2.outcome,
            Some(PickerOutcome::Selected(vec![
                "wlan0".to_string(),
                "lo".to_string()
            ]))
        );
    }

    #[test]
    fn offline_picker_renders_cleanly() {
        let mut term = Terminal::new(TestBackend::new(90, 24)).expect("test backend");
        let state = OfflineHelpState {
            show_details: true,
            should_quit: false,
        };
        term.draw(|f| render_offline_picker(f, &state))
            .expect("render offline picker");
    }
}
