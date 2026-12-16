use std::cmp::min;
use std::collections::{BTreeMap, HashMap};
use std::f64::consts::{FRAC_PI_2, TAU};

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Circle, Line as CanvasLine, Rectangle};
use ratatui::widgets::{
    BarChart, Block, BorderType, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row,
    Sparkline, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::config::Severity;
use crate::decode::pqc::PqcAuditStatus;
use crate::decode::ByteSpan;
use crate::incident::storyboard::IncidentStoryboard;
use crate::incident::topology::{NetworkTopologySnapshot, TopologyEdge, TopologyNode, TrafficRole};
use crate::incident::StreamDirection;
use crate::ui::{
    format_bytes, format_rtt, group_pqc_sessions, read_default_gateway_linux, AppState,
    InspectorScope, InspectorTab, NetworkLayoutMode, NetworkPaneFocus, NetworkRoleFilter,
    PacketRowSnapshot, StreamDisplayMode, Tab, TreeCursorItem, UiMode,
};

// Catppuccin Mocha Dark RGB Palette
const BG_MANTLE: Color = Color::Rgb(24, 24, 37);
const BG_BASE: Color = Color::Rgb(30, 30, 46);
const BG_SURFACE0: Color = Color::Rgb(49, 50, 68);
const BG_SURFACE1: Color = Color::Rgb(69, 71, 90);

const TEXT_PRIMARY: Color = Color::Rgb(205, 214, 244);
const TEXT_SUBTLE: Color = Color::Rgb(166, 173, 200);
const TEXT_DIM: Color = Color::Rgb(108, 112, 134);

const BORDER_MUTED: Color = Color::Rgb(88, 91, 112);
const BORDER_ACTIVE: Color = Color::Rgb(137, 180, 250);

const EMERALD: Color = Color::Rgb(166, 227, 161);
const AMBER: Color = Color::Rgb(249, 226, 175);
const PEACH: Color = Color::Rgb(250, 179, 135);
const CRIMSON: Color = Color::Rgb(243, 139, 168);
const CYAN: Color = Color::Rgb(137, 220, 235);
const MAUVE: Color = Color::Rgb(203, 166, 247);
const BLUE: Color = Color::Rgb(137, 180, 250);

fn panel_block(title: impl Into<String>, active: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if active { BORDER_ACTIVE } else { BORDER_MUTED }))
        .style(Style::default().bg(BG_BASE).fg(TEXT_PRIMARY))
        .title(Span::styled(
            format!(" {} ", title.into()),
            Style::default()
                .fg(if active { BLUE } else { TEXT_SUBTLE })
                .add_modifier(Modifier::BOLD),
        ))
}

fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => CRIMSON,
        Severity::Warn => AMBER,
        Severity::Info => CYAN,
    }
}

fn pqc_color(status: PqcAuditStatus) -> Color {
    match status {
        PqcAuditStatus::PqcProtected => EMERALD,
        PqcAuditStatus::PqcDowngrade => PEACH,
        PqcAuditStatus::ClassicalOnly => AMBER,
        PqcAuditStatus::ObsoleteDraftPqc => CRIMSON,
        PqcAuditStatus::Pending => TEXT_DIM,
    }
}

fn bar_string(ratio: f64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = ((clamped * (width as f64)).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    let mut s = String::with_capacity(width * 3);
    for _ in 0..filled {
        s.push('█');
    }
    for _ in 0..empty {
        s.push('░');
    }
    s
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn render(frame: &mut Frame<'_>, state: &mut AppState) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG_BASE)), area);

    match state.mode {
        UiMode::InterfacePicker | UiMode::Dashboard => render_dashboard(frame, area, state),
        UiMode::Inspector(sub) => render_inspector(frame, area, state, sub),
    }
}

fn render_dashboard(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let compact = area.height < 28;
    let [header_area, tabs_area, body_area, footer_area] = Layout::vertical([
        Constraint::Length(if compact { 3 } else { 4 }),
        Constraint::Length(if compact { 1 } else { 3 }),
        Constraint::Min(8),
        Constraint::Length(if compact { 1 } else { 3 }),
    ])
    .areas(area);

    render_header(frame, header_area, state, compact);
    render_tabs(frame, tabs_area, state, compact);

    match state.active_tab {
        Tab::Packets => render_packets_tab(frame, body_area, state),
        Tab::Alerts => render_alerts_tab(frame, body_area, state),
        Tab::Flows => render_flows_tab(frame, body_area, state),
        Tab::Pqc => render_pqc_tab(frame, body_area, state),
        Tab::Beacons => render_beacons_tab(frame, body_area, state),
        Tab::NetworkMap => render_network_map_tab(frame, body_area, state),
    }

    render_footer(frame, footer_area, state, compact);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &AppState, compact: bool) {
    let snap = &state.snapshot;
    let header_block = Block::default()
        .borders(if compact {
            Borders::BOTTOM
        } else {
            Borders::ALL
        })
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER_MUTED))
        .style(Style::default().bg(BG_MANTLE).fg(TEXT_PRIMARY));

    let inner = header_block.inner(area);
    frame.render_widget(header_block, area);

    let [left_area, spark_area] =
        Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)]).areas(inner);

    let (mode_label, mode_color) = if snap.is_live {
        ("LIVE", EMERALD)
    } else if snap.capture_finished {
        ("REPLAY EOF", MAUVE)
    } else {
        ("REPLAY", CYAN)
    };

    let mut line1_spans = vec![
        Span::styled(
            " PKTWATCH ",
            Style::default()
                .bg(BLUE)
                .fg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!("[{mode_label}]"),
            Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
        ),
    ];

    if state.paused {
        line1_spans.push(Span::raw(" "));
        line1_spans.push(Span::styled(
            "[PAUSED]",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    }

    if let Some(url) = &snap.web_url {
        line1_spans.push(Span::raw(" "));
        line1_spans.push(Span::styled(
            format!("[WEB {url}]"),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ));
    }

    let max_src = usize::from(left_area.width).saturating_sub(28).max(8);
    line1_spans.push(Span::styled(" src: ", Style::default().fg(TEXT_DIM)));
    line1_spans.push(Span::styled(
        truncate_str(&snap.source_label, max_src),
        Style::default().fg(TEXT_PRIMARY),
    ));

    let alert_color = if snap.alerts.iter().any(|a| a.severity == Severity::Critical) {
        CRIMSON
    } else if snap.active_alerts > 0 {
        AMBER
    } else {
        EMERALD
    };
    let dropped_color = if snap.dropped_packets > 0 {
        CRIMSON
    } else {
        EMERALD
    };

    let line2 = Line::from(vec![
        Span::styled("Pkts:", Style::default().fg(TEXT_DIM)),
        Span::styled(
            format!("{} ", snap.captured_packets),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("({} dec) ", snap.decoded_packets),
            Style::default().fg(TEXT_SUBTLE),
        ),
        Span::styled("Flows:", Style::default().fg(TEXT_DIM)),
        Span::styled(
            format!("{} ", snap.total_flows),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled("Alerts:", Style::default().fg(TEXT_DIM)),
        Span::styled(
            format!("{} ", snap.active_alerts),
            Style::default()
                .fg(alert_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("Dropped:", Style::default().fg(TEXT_DIM)),
        Span::styled(
            format!("{}", snap.dropped_packets),
            Style::default()
                .fg(dropped_color)
                .add_modifier(Modifier::BOLD),
        ),
    ]);

    let info_para =
        Paragraph::new(vec![Line::from(line1_spans), line2]).style(Style::default().bg(BG_MANTLE));
    frame.render_widget(info_para, left_area);

    let spark_title = format!("Rate {} pkt/s", snap.current_pps);
    let spark_data: Vec<u64> = if snap.pps_history.is_empty() {
        vec![0]
    } else {
        snap.pps_history.clone()
    };

    if compact {
        let [lbl_area, bar_area] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(spark_area);
        frame.render_widget(
            Paragraph::new(Span::styled(
                spark_title,
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ))
            .style(Style::default().bg(BG_MANTLE)),
            lbl_area,
        );
        frame.render_widget(
            Sparkline::default()
                .data(&spark_data)
                .style(Style::default().fg(EMERALD).bg(BG_MANTLE)),
            bar_area,
        );
    } else {
        let spark = Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::LEFT)
                    .border_style(Style::default().fg(BORDER_MUTED))
                    .style(Style::default().bg(BG_MANTLE))
                    .title(Span::styled(
                        format!(" {spark_title} "),
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    )),
            )
            .data(&spark_data)
            .style(Style::default().fg(EMERALD).bg(BG_MANTLE));
        frame.render_widget(spark, spark_area);
    }
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, state: &mut AppState, compact: bool) {
    let narrow = area.width < 120;
    let labels: Vec<String> = Tab::ALL
        .iter()
        .map(|&t| {
            let base = if narrow { t.short_title() } else { t.title() };
            match t {
                Tab::Alerts if !state.snapshot.alerts.is_empty() => {
                    format!("{base} ({})", state.snapshot.alerts.len())
                }
                Tab::Beacons if !state.snapshot.beacons.is_empty() => {
                    format!("{base} ({})", state.snapshot.beacons.len())
                }
                _ => base.to_string(),
            }
        })
        .collect();

    let inner_rect = if compact {
        area
    } else {
        Rect::new(
            area.x.saturating_add(1),
            area.y.saturating_add(1),
            area.width.saturating_sub(2),
            area.height.saturating_sub(2),
        )
    };
    state.hitboxes.dashboard_tabs.clear();
    let mut cursor_x = inner_rect.x;
    for (idx, lbl) in labels.iter().enumerate() {
        let tab = Tab::ALL.get(idx).copied().unwrap_or(Tab::Packets);
        let w = u16::try_from(lbl.chars().count())
            .unwrap_or(10)
            .saturating_add(1);
        state.hitboxes.dashboard_tabs.push((
            tab,
            Rect::new(cursor_x, inner_rect.y, w, inner_rect.height.max(1)),
        ));
        cursor_x = cursor_x.saturating_add(w).saturating_add(3);
    }

    let titles: Vec<Line<'_>> = labels
        .into_iter()
        .map(|label| Line::from(Span::styled(label, Style::default().fg(TEXT_SUBTLE))))
        .collect();

    let mut tabs = Tabs::new(titles)
        .select(state.active_tab as usize)
        .style(Style::default().bg(BG_BASE).fg(TEXT_SUBTLE))
        .highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(BLUE)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(BORDER_MUTED)));

    if !compact {
        tabs = tabs.block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(BORDER_MUTED))
                .style(Style::default().bg(BG_BASE)),
        );
    }
    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState, compact: bool) {
    let content = if state.filter_editing {
        let mut spans = vec![
            Span::styled(
                " Filter (/): ",
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}_", state.filter_input),
                Style::default().fg(TEXT_PRIMARY).bg(BG_SURFACE0),
            ),
            Span::styled("  [Enter:apply  Esc:cancel]", Style::default().fg(TEXT_DIM)),
        ];
        if let Some(err) = &state.filter_error {
            spans.push(Span::styled(
                format!("  SYNTAX ERR: {err}"),
                Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
            ));
        }
        Line::from(spans)
    } else {
        let mut spans = Vec::new();
        if let Some(msg) = &state.status_message {
            spans.push(Span::styled(
                format!(" [{msg}] "),
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            ));
        }
        if let Some(expr) = &state.active_filter_expr {
            spans.push(Span::styled(
                format!(" [Filter: {expr}] "),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ));
        }
        spans.push(Span::styled(
            " 1-6/Tab",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Tabs ", Style::default().fg(TEXT_DIM)));
        if state.active_tab == Tab::NetworkMap {
            spans.push(Span::styled(
                "l",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Layout ", Style::default().fg(TEXT_DIM)));
            spans.push(Span::styled(
                "f",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Filter ", Style::default().fg(TEXT_DIM)));
            spans.push(Span::styled(
                "←/→",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Pane ", Style::default().fg(TEXT_DIM)));
            spans.push(Span::styled(
                "y/s/g",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":DOT/SVG ", Style::default().fg(TEXT_DIM)));
        } else {
            spans.push(Span::styled(
                "/",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Filter ", Style::default().fg(TEXT_DIM)));
            spans.push(Span::styled(
                "F",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Quick ", Style::default().fg(TEXT_DIM)));
            spans.push(Span::styled(
                "x",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Export ", Style::default().fg(TEXT_DIM)));
        }
        spans.push(Span::styled(
            "Enter",
            Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Inspect ", Style::default().fg(TEXT_DIM)));
        if state.active_tab != Tab::NetworkMap {
            spans.push(Span::styled(
                "p",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(":Preview ", Style::default().fg(TEXT_DIM)));
        }
        spans.push(Span::styled(
            "q",
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Quit", Style::default().fg(TEXT_DIM)));
        Line::from(spans)
    };

    let border_col = if state.filter_editing {
        if state.filter_error.is_some() {
            CRIMSON
        } else {
            CYAN
        }
    } else {
        BORDER_MUTED
    };

    let mut para = Paragraph::new(content).style(Style::default().bg(BG_MANTLE).fg(TEXT_PRIMARY));
    if !compact {
        para = para.block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(border_col))
                .style(Style::default().bg(BG_MANTLE)),
        );
    }
    frame.render_widget(para, area);
}

fn record_table_hitbox(state: &mut AppState, table_area: Rect, offset: usize) {
    let inner_y = table_area.y.saturating_add(2); // top border + header row
    let inner_h = table_area.height.saturating_sub(3);
    state.hitboxes.dashboard_body = Rect::new(
        table_area.x.saturating_add(1),
        inner_y,
        table_area.width.saturating_sub(2),
        inner_h,
    );
    state.hitboxes.dashboard_scroll_offset = offset;
}

fn render_packets_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let filtered = state.filtered_packet_indices();
    let (table_area, detail_area) = if state.packet_detail_visible && area.height >= 12 {
        let [top, bot] =
            Layout::vertical([Constraint::Percentage(52), Constraint::Percentage(48)]).areas(area);
        (top, Some(bot))
    } else {
        (area, None)
    };

    let header = Row::new(["#", "Time", "Src", "Dst", "Proto", "Len", "Info"])
        .style(
            Style::default()
                .fg(BLUE)
                .bg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        )
        .height(1);

    let rows: Vec<Row<'_>> = filtered
        .iter()
        .filter_map(|&idx| state.snapshot.packets.get(idx))
        .map(|pkt| {
            let proto_color = if pkt.has_alert_signal {
                CRIMSON
            } else if let Some(status) = pkt.pqc_status {
                pqc_color(status)
            } else {
                match pkt.proto.as_str() {
                    "DNS" => CYAN,
                    "HTTP" | "FTP" => AMBER,
                    "TLS" | "QUIC" => MAUVE,
                    "ARP" => PEACH,
                    _ => TEXT_PRIMARY,
                }
            };
            Row::new(vec![
                Cell::from(pkt.index.to_string()).style(Style::default().fg(TEXT_DIM)),
                Cell::from(pkt.time_display.as_str()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(pkt.src.as_str()).style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(pkt.dst.as_str()).style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(pkt.proto.as_str()).style(
                    Style::default()
                        .fg(proto_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Cell::from(pkt.len.to_string()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(pkt.info.as_str()).style(Style::default().fg(proto_color)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(21),
        Constraint::Length(21),
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Min(14),
    ];

    let title = format!("Packets ({} shown)", filtered.len());
    let table = Table::new(rows, widths)
        .header(header)
        .block(panel_block(title, true))
        .row_highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut tbl_state = TableState::default();
    if !filtered.is_empty() {
        tbl_state.select(Some(
            state.selected_packet.min(filtered.len().saturating_sub(1)),
        ));
    }
    frame.render_stateful_widget(table, table_area, &mut tbl_state);
    record_table_hitbox(state, table_area, tbl_state.offset());

    if let Some(d_area) = detail_area {
        let selected_pkt = filtered
            .get(state.selected_packet)
            .and_then(|&idx| state.snapshot.packets.get(idx))
            .cloned();

        let [tree_area, hex_area] = if d_area.width >= 96 {
            Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)])
                .areas(d_area)
        } else {
            Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                .areas(d_area)
        };

        render_protocol_tree_simple(frame, tree_area, selected_pkt.as_ref(), state);
        let span = selected_pkt
            .as_ref()
            .and_then(|p| p.layers.get(state.selected_layer).and_then(|l| l.span));
        render_hex_dump_span(frame, hex_area, selected_pkt.as_ref(), span);
    }
}

fn render_protocol_tree_simple(
    frame: &mut Frame<'_>,
    area: Rect,
    pkt: Option<&PacketRowSnapshot>,
    state: &AppState,
) {
    let block = panel_block(
        "Protocol Dissection Preview (p:toggle, Enter:Inspector)",
        false,
    );
    let Some(p) = pkt else {
        frame.render_widget(Paragraph::new("No packet selected").block(block), area);
        return;
    };

    let mut items: Vec<ListItem<'_>> = Vec::new();
    let mut selected_item_idx = 0usize;
    for (idx, layer) in p.layers.iter().enumerate() {
        let is_selected = idx == state.selected_layer;
        if is_selected {
            selected_item_idx = items.len();
        }
        let is_expanded = state.expanded_layers.contains(&idx);
        let marker = if is_expanded { "▼" } else { "▶" };
        let header_style = if is_selected {
            Style::default()
                .bg(BG_SURFACE0)
                .fg(CYAN)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD)
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled(format!("{marker} "), header_style),
            Span::styled(layer.title.clone(), header_style),
        ])));

        if is_expanded {
            let f_len = layer.fields.len();
            for (f_idx, f) in layer.fields.iter().enumerate() {
                let branch = if f_idx + 1 == f_len {
                    "└─ "
                } else {
                    "├─ "
                };
                let has_children = !f.children.is_empty();
                let f_expanded = has_children && state.expanded_fields.contains(&(idx, f_idx));
                let fold_mark = if has_children {
                    if f_expanded {
                        "▼ "
                    } else {
                        "▶ "
                    }
                } else {
                    ""
                };
                items.push(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("  {branch}{fold_mark}{}: ", f.name),
                        Style::default().fg(TEXT_DIM),
                    ),
                    Span::styled(f.value.clone(), Style::default().fg(TEXT_PRIMARY)),
                ])));
                if f_expanded {
                    let cont = if f_idx + 1 == f_len {
                        "     "
                    } else {
                        "  │  "
                    };
                    let c_len = f.children.len();
                    for (c_idx, sub) in f.children.iter().enumerate() {
                        let sub_branch = if c_idx + 1 == c_len {
                            "└─ "
                        } else {
                            "├─ "
                        };
                        items.push(ListItem::new(Line::from(vec![
                            Span::styled(
                                format!("{cont}{sub_branch}{}: ", sub.name),
                                Style::default().fg(TEXT_DIM),
                            ),
                            Span::styled(sub.value.clone(), Style::default().fg(TEXT_PRIMARY)),
                        ])));
                    }
                }
            }
        }
    }

    let list = List::new(items).block(block);
    let mut list_state = ListState::default();
    if !p.layers.is_empty() {
        list_state.select(Some(selected_item_idx));
    }
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_hex_dump_span(
    frame: &mut Frame<'_>,
    area: Rect,
    pkt: Option<&PacketRowSnapshot>,
    highlight_span: Option<ByteSpan>,
) {
    let title = match highlight_span {
        Some(sp) => format!(
            "Hex / ASCII Payload Viewer (off={} len={})",
            sp.offset, sp.len
        ),
        None => "Hex / ASCII Payload Viewer".to_string(),
    };
    let block = panel_block(title, false);
    let inner = block.inner(area);
    let inner_w = inner.width;
    let inner_h = inner.height;
    let Some(p) = pkt else {
        frame.render_widget(Paragraph::new("No bytes to display").block(block), area);
        return;
    };

    let bytes_per_row: usize = if inner_w >= 72 { 16 } else { 8 };
    let scroll_y = highlight_span
        .map(|sp| {
            let target_row = u16::try_from(sp.offset / bytes_per_row).unwrap_or(u16::MAX);
            target_row.saturating_sub(inner_h / 3)
        })
        .unwrap_or(0);
    let mut lines: Vec<Line<'_>> = Vec::new();

    for (row_idx, chunk) in p.raw_bytes.chunks(bytes_per_row).enumerate() {
        let base_off = row_idx.saturating_mul(bytes_per_row);
        let mut spans: Vec<Span<'_>> = Vec::new();
        spans.push(Span::styled(
            format!("{base_off:04x}: "),
            Style::default().fg(TEXT_DIM),
        ));

        for i in 0..bytes_per_row {
            if bytes_per_row == 16 && i == 8 {
                spans.push(Span::raw(" "));
            }
            let abs_off = base_off.saturating_add(i);
            let in_highlight =
                highlight_span.is_some_and(|sp| abs_off >= sp.offset && abs_off < sp.end());

            if let Some(&b) = chunk.get(i) {
                let style = if in_highlight {
                    Style::default()
                        .bg(BG_SURFACE1)
                        .fg(CYAN)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(TEXT_PRIMARY)
                };
                spans.push(Span::styled(format!("{b:02x}"), style));
                spans.push(Span::raw(" "));
            } else {
                spans.push(Span::raw("   "));
            }
        }

        spans.push(Span::styled(" │", Style::default().fg(BORDER_MUTED)));
        for (i, &b) in chunk.iter().enumerate() {
            let abs_off = base_off.saturating_add(i);
            let in_highlight =
                highlight_span.is_some_and(|sp| abs_off >= sp.offset && abs_off < sp.end());
            let ch = if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            };
            let style = if in_highlight {
                Style::default()
                    .bg(BG_SURFACE1)
                    .fg(EMERALD)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_SUBTLE)
            };
            spans.push(Span::styled(ch.to_string(), style));
        }
        spans.push(Span::styled("│", Style::default().fg(BORDER_MUTED)));
        lines.push(Line::from(spans));
    }

    let para = Paragraph::new(lines).block(block).scroll((scroll_y, 0));
    frame.render_widget(para, area);
}

fn render_alerts_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let alerts_len = state.snapshot.alerts.len();
    if alerts_len == 0 {
        state.hitboxes.dashboard_body = Rect::default();
        let empty = Paragraph::new(
            "No security alerts triggered yet. Threshold, signature, protocol-violation, PQC, and beacon rules are active.",
        )
        .block(panel_block("Alerts & Storyboards (0)", true))
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let (cards_area, detail_area) = if state.alert_detail_expanded && area.height >= 14 {
        let [top, bot] =
            Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
        (top, Some(bot))
    } else {
        (area, None)
    };

    let outer_block = panel_block(
        format!("Alerts & Incident Storyboards ({alerts_len} active)"),
        true,
    );
    let inner = outer_block.inner(cards_area);
    frame.render_widget(outer_block, cards_area);

    let card_height: u16 = 5;
    let visible_cards = usize::from(inner.height / card_height).max(1);
    let selected = state.selected_alert.min(alerts_len.saturating_sub(1));
    let start = if selected >= visible_cards {
        selected.saturating_sub(visible_cards.saturating_sub(1))
    } else {
        0
    };
    let end = min(alerts_len, start.saturating_add(visible_cards));

    state.hitboxes.dashboard_body = inner;
    state.hitboxes.dashboard_scroll_offset = start;
    state.hitboxes.dashboard_card_height = card_height;

    let mut y = inner.y;
    for idx in start..end {
        if y >= inner.y.saturating_add(inner.height) {
            break;
        }
        let h = min(
            card_height,
            inner.y.saturating_add(inner.height).saturating_sub(y),
        );
        if h < 3 {
            break;
        }
        let card_rect = Rect::new(inner.x, y, inner.width, h);
        if let Some(sb) = state.snapshot.alerts.get(idx) {
            render_incident_card(frame, card_rect, sb, idx == selected);
        }
        y = y.saturating_add(h);
    }

    if let Some(d_area) = detail_area {
        if let Some(sb) = state.snapshot.alerts.get(selected) {
            render_alert_detail_panel(frame, d_area, sb);
        }
    }
}

fn render_incident_card(
    frame: &mut Frame<'_>,
    area: Rect,
    sb: &IncidentStoryboard,
    selected: bool,
) {
    let sev_col = severity_color(sb.severity);
    let card_bg = if selected { BG_SURFACE0 } else { BG_MANTLE };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if selected { BLUE } else { sev_col }))
        .style(Style::default().bg(card_bg));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut hdr_spans = vec![
        Span::styled(
            format!(" {} ", sb.severity.as_str()),
            Style::default()
                .bg(sev_col)
                .fg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            sb.rule_id.as_str(),
            Style::default().fg(sev_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" — {} ", sb.title),
            Style::default().fg(TEXT_PRIMARY),
        ),
        Span::styled(
            format!("[hits: {}]", sb.hit_count),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            if sb.dst_ip.is_unspecified() && sb.dst_port == 0 {
                format!("  {} (L2 ARP/MAC)", sb.src_ip)
            } else {
                format!("  {} -> {}:{}", sb.src_ip, sb.dst_ip, sb.dst_port)
            },
            Style::default().fg(TEXT_SUBTLE),
        ),
    ];
    if selected {
        hdr_spans.insert(
            0,
            Span::styled("▸ ", Style::default().fg(BLUE).add_modifier(Modifier::BOLD)),
        );
    }

    let mut chain = Vec::new();
    if let Some(proc_info) = &sb.process {
        chain.push(Span::styled(
            format!("PID {} ({})", proc_info.pid, proc_info.comm),
            Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
        ));
    } else {
        chain.push(Span::styled("Process: -", Style::default().fg(TEXT_DIM)));
    }
    chain.push(Span::styled(" -> ", Style::default().fg(TEXT_DIM)));
    if let Some(dns) = &sb.dns_domain {
        chain.push(Span::styled(
            format!("DNS {dns}"),
            Style::default().fg(CYAN),
        ));
    } else {
        chain.push(Span::styled("DNS -", Style::default().fg(TEXT_DIM)));
    }
    chain.push(Span::styled(" -> ", Style::default().fg(TEXT_DIM)));
    if sb.tls_sni.is_some() || sb.ja4.is_some() || sb.pqc_status.is_some() {
        let pqc_col = sb.pqc_status.map(pqc_color).unwrap_or(TEXT_SUBTLE);
        let ja4_short = sb
            .ja4
            .as_deref()
            .map(|j| truncate_str(j, 22))
            .unwrap_or_else(|| "-".to_string());
        let pqc_str = sb
            .pqc_status
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        chain.push(Span::styled(
            format!(
                "TLS {} JA4:{ja4_short} PQC:{pqc_str}",
                sb.tls_sni.as_deref().unwrap_or("-")
            ),
            Style::default().fg(pqc_col),
        ));
    } else {
        chain.push(Span::styled("TLS -", Style::default().fg(TEXT_DIM)));
    }
    chain.push(Span::styled(" -> ", Style::default().fg(TEXT_DIM)));
    if let (Some(samples), Some(score)) = (sb.beacon_samples, sb.beacon_score) {
        chain.push(Span::styled(
            format!("{samples} beacons (score {score:.2})"),
            Style::default().fg(sev_col),
        ));
    } else {
        chain.push(Span::styled(
            format!("{} pkts / {}", sb.flow_packets, format_bytes(sb.flow_bytes)),
            Style::default().fg(TEXT_SUBTLE),
        ));
    }

    let ev_line = Line::from(vec![
        Span::styled("Evidence: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            sb.evidence_pcap.as_deref().unwrap_or("pending / none"),
            Style::default().fg(if sb.evidence_pcap.is_some() {
                EMERALD
            } else {
                TEXT_DIM
            }),
        ),
    ]);

    let lines = vec![Line::from(hdr_spans), Line::from(chain), ev_line];
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(card_bg)),
        inner,
    );
}

fn render_alert_detail_panel(frame: &mut Frame<'_>, area: Rect, sb: &IncidentStoryboard) {
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                "Summary Line: ",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(sb.summary_line.as_str(), Style::default().fg(TEXT_PRIMARY)),
        ]),
        Line::from(vec![
            Span::styled("Alert Detail: ", Style::default().fg(TEXT_DIM)),
            Span::styled(sb.alert_summary.as_str(), Style::default().fg(TEXT_SUBTLE)),
        ]),
    ];

    if let Some(proc_info) = &sb.process {
        lines.push(Line::from(vec![
            Span::styled(
                "Process: ",
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "pid={} uid={} comm={} exe={} cmdline={}",
                    proc_info.pid,
                    proc_info.uid,
                    proc_info.comm,
                    proc_info.exe_path.as_deref().unwrap_or("-"),
                    proc_info.cmdline.as_deref().unwrap_or("-")
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]));
    }

    if let Some(ev) = &sb.evidence_pcap {
        lines.push(Line::from(vec![
            Span::styled(
                "Evidence PCAP: ",
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(ev.as_str(), Style::default().fg(EMERALD)),
        ]));
    }

    let para = Paragraph::new(lines)
        .block(panel_block(
            format!("Alert #{} Storyboard Detail", sb.alert_id),
            false,
        ))
        .wrap(Wrap { trim: true });
    frame.render_widget(para, area);
}

fn render_flows_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let sorted_idx = state.sorted_flow_indices();
    let (table_area, detail_area) = if state.flow_detail_expanded && area.height >= 12 {
        let [top, bot] =
            Layout::vertical([Constraint::Percentage(65), Constraint::Percentage(35)]).areas(area);
        (top, Some(bot))
    } else {
        (area, None)
    };

    let max_bytes = state
        .snapshot
        .flows
        .iter()
        .map(|f| f.bytes)
        .max()
        .unwrap_or(1)
        .max(1);

    let sort_label = if state.flow_sort_by_packets {
        "Packets"
    } else {
        "Bytes"
    };

    let header = Row::new([
        "#",
        "Client -> Server",
        "Proto",
        "PID / Exe",
        "SNI",
        "Pkts",
        "Bytes",
        "Throughput",
        "RTT",
        "Retx",
    ])
    .style(
        Style::default()
            .fg(BLUE)
            .bg(BG_MANTLE)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = sorted_idx
        .iter()
        .enumerate()
        .filter_map(|(rank, &idx)| state.snapshot.flows.get(idx).map(|f| (rank, f)))
        .map(|(rank, flow)| {
            let pid_exe = match &flow.process {
                Some(p) => format!("{}/{}", p.pid, p.comm),
                None => "-".to_string(),
            };
            let sni = flow.sni.as_deref().unwrap_or("-");
            let ratio = (flow.bytes as f64) / (max_bytes as f64);
            let bar = bar_string(ratio, 10);
            let retx_color = if flow.retransmissions > 0 {
                AMBER
            } else {
                TEXT_DIM
            };
            let proto_svc = match &flow.service_name {
                Some(svc) => format!("{}/{svc}", flow.proto),
                None => flow.proto.clone(),
            };
            let display_rtt = flow.srtt_ns.or(flow.rtt_ns);
            let rtt_txt = match (display_rtt, flow.rtt_jitter_ns) {
                (Some(_), Some(j)) => {
                    format!("{} ±{}", format_rtt(display_rtt), format_rtt(Some(j)))
                }
                _ => format_rtt(display_rtt),
            };
            Row::new(vec![
                Cell::from((rank + 1).to_string()).style(Style::default().fg(TEXT_DIM)),
                Cell::from(format!(
                    "{}:{} -> {}:{}",
                    flow.client_ip, flow.client_port, flow.server_ip, flow.server_port
                ))
                .style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(truncate_str(&proto_svc, 12)).style(Style::default().fg(CYAN)),
                Cell::from(pid_exe).style(Style::default().fg(if flow.process.is_some() {
                    EMERALD
                } else {
                    TEXT_DIM
                })),
                Cell::from(truncate_str(sni, 22)).style(Style::default().fg(MAUVE)),
                Cell::from(flow.packets.to_string()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(format_bytes(flow.bytes)).style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(bar).style(Style::default().fg(BLUE)),
                Cell::from(rtt_txt).style(Style::default().fg(CYAN)),
                Cell::from(flow.retransmissions.to_string()).style(Style::default().fg(retx_color)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Min(24),
        Constraint::Length(12),
        Constraint::Length(16),
        Constraint::Length(20),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(11),
        Constraint::Length(13),
        Constraint::Length(6),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(panel_block(
            format!(
                "Flows & Top Talkers ({} flows, sorted by {sort_label} [s])",
                sorted_idx.len()
            ),
            true,
        ))
        .row_highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut tbl_state = TableState::default();
    if !sorted_idx.is_empty() {
        tbl_state.select(Some(
            state.selected_flow.min(sorted_idx.len().saturating_sub(1)),
        ));
    }
    frame.render_stateful_widget(table, table_area, &mut tbl_state);
    record_table_hitbox(state, table_area, tbl_state.offset());

    if let Some(d_area) = detail_area {
        if let Some(&idx) = sorted_idx.get(state.selected_flow) {
            if let Some(flow) = state.snapshot.flows.get(idx) {
                let proc_desc = match &flow.process {
                    Some(p) => format!(
                        "PID {} ({}) uid={} exe={} cmd={}",
                        p.pid,
                        p.comm,
                        p.uid,
                        p.exe_path.as_deref().unwrap_or("-"),
                        p.cmdline.as_deref().unwrap_or("-")
                    ),
                    None => {
                        "No live process attribution (offline replay or insufficient permissions)"
                            .to_string()
                    }
                };
                let lines = vec![
                    Line::from(vec![
                        Span::styled(
                            "Endpoint: ",
                            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(
                                "{}:{} -> {}:{} ({})",
                                flow.client_ip,
                                flow.client_port,
                                flow.server_ip,
                                flow.server_port,
                                flow.proto
                            ),
                            Style::default().fg(TEXT_PRIMARY),
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            "Process: ",
                            Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(proc_desc, Style::default().fg(TEXT_SUBTLE)),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            "TLS/PQC: ",
                            Style::default().fg(MAUVE).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(
                                "SNI={} JA4={} PQC={}",
                                flow.sni.as_deref().unwrap_or("-"),
                                flow.ja4.as_deref().unwrap_or("-"),
                                flow.pqc_status
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| "-".to_string())
                            ),
                            Style::default().fg(TEXT_PRIMARY),
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            "TCP Health: ",
                            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(
                                "RTT={} | Retransmissions={} | DupACKs={} | OutOfOrder={} | ZeroWin={}",
                                format_rtt(flow.rtt_ns),
                                flow.retransmissions,
                                flow.duplicate_acks,
                                flow.out_of_order,
                                flow.zero_window_stalls
                            ),
                            Style::default().fg(TEXT_SUBTLE),
                        ),
                    ]),
                ];
                let para = Paragraph::new(lines)
                    .block(panel_block("Flow Inspector", false))
                    .wrap(Wrap { trim: true });
                frame.render_widget(para, d_area);
            }
        }
    }
}

fn render_pqc_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let summary = &state.snapshot.pqc_summary;
    let [top_area, table_area] =
        Layout::vertical([Constraint::Length(7), Constraint::Min(6)]).areas(area);

    let [gauge_area, counts_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Length(4)]).areas(top_area);

    let completed = summary
        .pqc_protected
        .saturating_add(summary.pqc_downgrade)
        .saturating_add(summary.classical_only)
        .saturating_add(summary.obsolete_draft_pqc);
    let ratio = if completed == 0 {
        0.0
    } else {
        (summary.pqc_protected as f64) / (completed as f64)
    };
    let pct = (ratio * 100.0).round();
    let gauge_color = if completed == 0 {
        TEXT_DIM
    } else if summary.obsolete_draft_pqc > 0 {
        CRIMSON
    } else if summary.pqc_downgrade > 0 || summary.classical_only > 0 {
        if ratio >= 0.5 {
            AMBER
        } else {
            PEACH
        }
    } else {
        EMERALD
    };

    let gauge = Gauge::default()
        .block(panel_block("Post-Quantum TLS Posture (RFC 10024)", false))
        .gauge_style(Style::default().fg(gauge_color).bg(BG_SURFACE0))
        .ratio(ratio.clamp(0.0, 1.0))
        .label(Span::styled(
            format!(
                "PQC Protected: {}/{} ({pct:.0}%) | Downgrade: {} | Classical: {} | Draft-00: {}",
                summary.pqc_protected,
                completed,
                summary.pqc_downgrade,
                summary.classical_only,
                summary.obsolete_draft_pqc
            ),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, gauge_area);

    let bar_w = usize::from(counts_area.width)
        .saturating_sub(6)
        .clamp(10, 80);
    let ratio_spans = if let Some(prot_w) = (summary.pqc_protected * bar_w).checked_div(completed) {
        let down_w = (summary.pqc_downgrade * bar_w)
            .checked_div(completed)
            .unwrap_or(0);
        let clas_w = (summary.classical_only * bar_w)
            .checked_div(completed)
            .unwrap_or(0);
        let obso_w = bar_w.saturating_sub(prot_w + down_w + clas_w);
        vec![
            Span::styled("█".repeat(prot_w), Style::default().fg(EMERALD)),
            Span::styled("█".repeat(down_w), Style::default().fg(PEACH)),
            Span::styled("█".repeat(clas_w), Style::default().fg(AMBER)),
            Span::styled("█".repeat(obso_w), Style::default().fg(CRIMSON)),
        ]
    } else {
        vec![Span::styled(
            "No completed TLS handshakes yet",
            Style::default().fg(TEXT_DIM),
        )]
    };

    let stats_lines = vec![
        Line::from(ratio_spans),
        Line::from(vec![
            Span::styled(
                format!("PQC_PROTECTED: {}  ", summary.pqc_protected),
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("PQC_DOWNGRADE: {}  ", summary.pqc_downgrade),
                Style::default().fg(PEACH).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("CLASSICAL_ONLY: {}  ", summary.classical_only),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("OBSOLETE_DRAFT_PQC: {}  ", summary.obsolete_draft_pqc),
                Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "HRR Seen: {} (Downgrades: {})",
                    summary.hrr_count, state.snapshot.hrr_downgrade_count
                ),
                Style::default().fg(CYAN),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(stats_lines).block(panel_block("Class Breakdown & HRR Fallbacks", false)),
        counts_area,
    );

    let grouped = group_pqc_sessions(&state.snapshot.tls_sessions);

    let header = Row::new([
        "SNI",
        "Server",
        "Status",
        "Negotiated Group",
        "HRR",
        "Sessions",
        "JA4",
    ])
    .style(
        Style::default()
            .fg(BLUE)
            .bg(BG_MANTLE)
            .add_modifier(Modifier::BOLD),
    );

    let (tbl_area, det_area) = if state.pqc_detail_expanded && table_area.height >= 10 {
        let [t, d] = Layout::vertical([Constraint::Percentage(65), Constraint::Percentage(35)])
            .areas(table_area);
        (t, Some(d))
    } else {
        (table_area, None)
    };

    let rows: Vec<Row<'_>> = grouped
        .iter()
        .map(|r| {
            let col = pqc_color(r.status);
            Row::new(vec![
                Cell::from(truncate_str(r.sni, 26)).style(Style::default().fg(MAUVE)),
                Cell::from(r.server.clone()).style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(r.status.to_string())
                    .style(Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Cell::from(truncate_str(r.group, 24)).style(Style::default().fg(col)),
                Cell::from(r.hrr_count.to_string())
                    .style(Style::default().fg(if r.hrr_count > 0 { PEACH } else { TEXT_DIM })),
                Cell::from(r.sessions.to_string()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(truncate_str(r.ja4, 24)).style(Style::default().fg(CYAN)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(24),
        Constraint::Length(21),
        Constraint::Length(19),
        Constraint::Length(22),
        Constraint::Length(5),
        Constraint::Length(8),
        Constraint::Min(18),
    ];

    let row_count = grouped.len();
    let table = Table::new(rows, widths)
        .header(header)
        .block(panel_block(
            format!("Per-SNI TLS Breakdown ({row_count} entries)"),
            true,
        ))
        .row_highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut tbl_state = TableState::default();
    let selected_idx = state.selected_pqc.min(row_count.saturating_sub(1));
    if row_count > 0 {
        tbl_state.select(Some(selected_idx));
    }
    frame.render_stateful_widget(table, tbl_area, &mut tbl_state);

    let tbl_offset = tbl_state.offset();
    if let Some(d_area) = det_area {
        if let Some(row) = grouped.get(selected_idx) {
            let s = row.sample;
            let lines = vec![
                Line::from(vec![
                    Span::styled(
                        "TLS Session: ",
                        Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "{} -> {}:{} | SNI={} | Ver={}",
                            s.summary.src_ip,
                            s.summary.dst_ip,
                            s.summary.dst_port,
                            s.summary.sni.as_deref().unwrap_or("-"),
                            s.tls_version.as_deref().unwrap_or("-")
                        ),
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        "JA4 / Raw: ",
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "{} | raw={}",
                            s.summary.ja4.as_deref().unwrap_or("-"),
                            s.ja4_raw.as_deref().unwrap_or("-")
                        ),
                        Style::default().fg(TEXT_SUBTLE),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        "Offered Groups: ",
                        Style::default().fg(MAUVE).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        if s.offered_groups.is_empty() {
                            "-".to_string()
                        } else {
                            s.offered_groups.join(", ")
                        },
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .block(panel_block("TLS Handshake PQC Inspector", false))
                    .wrap(Wrap { trim: true }),
                d_area,
            );
        }
    }
    drop(grouped);
    record_table_hitbox(state, tbl_area, tbl_offset);
}

fn render_beacons_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let beacons_len = state.snapshot.beacons.len();
    let (tbl_area, det_area) = if state.beacon_detail_expanded && area.height >= 12 {
        let [t, d] =
            Layout::vertical([Constraint::Percentage(65), Constraint::Percentage(35)]).areas(area);
        (t, Some(d))
    } else {
        (area, None)
    };

    let header = Row::new([
        "Src -> Dst:Port",
        "Domain / SNI",
        "Samples",
        "Mean Int",
        "CV_t",
        "CV_s",
        "Score",
        "Confidence Meter",
    ])
    .style(
        Style::default()
            .fg(BLUE)
            .bg(BG_MANTLE)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = state
        .snapshot
        .beacons
        .iter()
        .map(|b| {
            let e = &b.eval;
            let col = match e.severity {
                Some(Severity::Critical) => CRIMSON,
                Some(Severity::Warn) => AMBER,
                _ => CYAN,
            };
            let meter = bar_string(e.beacon_score, 12);
            Row::new(vec![
                Cell::from(format!(
                    "{} -> {}:{}",
                    e.tuple.src_ip, e.tuple.dst_ip, e.tuple.dst_port
                ))
                .style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(truncate_str(b.domain.as_deref().unwrap_or("-"), 22))
                    .style(Style::default().fg(MAUVE)),
                Cell::from(e.sample_count.to_string()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(format!("{:.2}s", e.mean_interval_secs))
                    .style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(format!("{:.3}", e.cv_timing)).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(format!("{:.3}", e.cv_size)).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(format!("{:.2}", e.beacon_score))
                    .style(Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Cell::from(meter).style(Style::default().fg(col)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Min(24),
        Constraint::Length(22),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(6),
        Constraint::Length(16),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(panel_block(
            format!("C2 Beacon Monitor ({beacons_len} periodic tuples)"),
            true,
        ))
        .row_highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut tbl_state = TableState::default();
    if beacons_len > 0 {
        tbl_state.select(Some(
            state.selected_beacon.min(beacons_len.saturating_sub(1)),
        ));
    }
    frame.render_stateful_widget(table, tbl_area, &mut tbl_state);
    record_table_hitbox(state, tbl_area, tbl_state.offset());

    if let Some(d_area) = det_area {
        if let Some(b) = state.snapshot.beacons.get(state.selected_beacon) {
            let e = &b.eval;
            let lines = vec![
                Line::from(vec![
                    Span::styled(
                        "Target: ",
                        Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "{} -> {}:{} ({})",
                            e.tuple.src_ip,
                            e.tuple.dst_ip,
                            e.tuple.dst_port,
                            b.domain.as_deref().unwrap_or("unresolved")
                        ),
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        "Timing / Size: ",
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "mean_interval={:.3}s (cv_t={:.3}, timing_score={:.2}) | mean_payload={:.0}B (cv_s={:.3}, size_score={:.2})",
                            e.mean_interval_secs,
                            e.cv_timing,
                            e.timing_score,
                            e.mean_payload_bytes,
                            e.cv_size,
                            e.size_score
                        ),
                        Style::default().fg(TEXT_SUBTLE),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        "Composite Score: ",
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "beacon_score={:.3} (count_confidence={:.2}, samples={})",
                            e.beacon_score, e.count_confidence, e.sample_count
                        ),
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .block(panel_block("Beacon Scoring Breakdown", false))
                    .wrap(Wrap { trim: true }),
                d_area,
            );
        }
    }
}

// ============================================================================
// TAB 6: FULL-SCOPE NETWORK MAP (Src -> Dst Separation + Radial Hub)
// ============================================================================

fn role_color(role: TrafficRole) -> Color {
    match role {
        TrafficRole::Source => CYAN,
        TrafficRole::Gateway => AMBER,
        TrafficRole::Both => MAUVE,
        TrafficRole::Destination => BLUE,
    }
}

fn edge_highlight_color(edge: &TopologyEdge) -> Color {
    match edge.max_severity {
        Some(Severity::Critical) => CRIMSON,
        Some(Severity::Warn) => AMBER,
        _ => match edge.pqc_status {
            Some(PqcAuditStatus::PqcProtected) => EMERALD,
            Some(PqcAuditStatus::PqcDowngrade) => PEACH,
            Some(PqcAuditStatus::ObsoleteDraftPqc) => CRIMSON,
            _ if edge.active_recent => CYAN,
            _ => BLUE,
        },
    }
}

fn select_column_nodes<'a>(
    nodes: &[&'a TopologyNode],
    max_items: usize,
    selected_id: Option<&str>,
) -> (Vec<&'a TopologyNode>, usize) {
    let mut out: Vec<&'a TopologyNode> = Vec::with_capacity(max_items.min(nodes.len()));
    for &n in nodes.iter().take(max_items) {
        out.push(n);
    }
    if let Some(sel_id) = selected_id {
        if !out.iter().any(|n| n.id == sel_id) {
            if let Some(&sel_node) = nodes.iter().find(|n| n.id == sel_id) {
                if !out.is_empty() {
                    let last = out.len().saturating_sub(1);
                    if let Some(slot) = out.get_mut(last) {
                        *slot = sel_node;
                    }
                } else {
                    out.push(sel_node);
                }
            }
        }
    }
    let overflow = nodes.len().saturating_sub(out.len());
    (out, overflow)
}

type AnchorPair = ((f64, f64), (f64, f64));

struct TopologyCanvasOpts<'a> {
    topo: &'a NetworkTopologySnapshot,
    layout: NetworkLayoutMode,
    filter: NetworkRoleFilter,
    selected_node_id: Option<&'a str>,
    active_border: bool,
    title: String,
}

fn render_topology_canvas(frame: &mut Frame<'_>, area: Rect, opts: TopologyCanvasOpts<'_>) {
    let TopologyCanvasOpts {
        topo,
        layout,
        filter,
        selected_node_id,
        active_border,
        title,
    } = opts;
    if topo.nodes.is_empty() {
        let empty = Paragraph::new(
            "Waiting for packets to populate the full-scope network map (ARP, IPv4, IPv6, TCP, UDP, QUIC, DNS)...",
        )
        .block(panel_block(title, active_border))
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let inner_w = usize::from(area.width.saturating_sub(2));
    let inner_h = usize::from(area.height.saturating_sub(2));
    let max_per_col = (inner_h / 3).clamp(3, 8);
    let box_chars = (inner_w.saturating_mul(31) / 100).saturating_sub(1).max(15);
    let mid_chars = (inner_w.saturating_mul(26) / 100).saturating_sub(1).max(12);
    let radial_chars = (inner_w.saturating_mul(28) / 100)
        .saturating_sub(2)
        .clamp(15, 24);

    let compact_role_badge = |role: TrafficRole| -> &'static str {
        match role {
            TrafficRole::Gateway => "GW",
            TrafficRole::Source => "SRC",
            TrafficRole::Destination => "DST",
            TrafficRole::Both => "BOTH",
        }
    };

    let topo_owned = topo.clone();
    let sel_owned = selected_node_id.map(|s| s.to_string());

    let canvas = Canvas::default()
        .block(panel_block(title, active_border))
        .x_bounds([0.0, 100.0])
        .y_bounds([0.0, 100.0])
        .marker(Marker::Braille)
        .paint(move |ctx| {
            let dim_edge = Color::Rgb(58, 62, 86);
            let dim_node = Color::Rgb(92, 96, 122);
            let node_matches_filter = |role: TrafficRole| -> bool {
                match filter {
                    NetworkRoleFilter::All => true,
                    NetworkRoleFilter::SourcesOnly => {
                        matches!(role, TrafficRole::Source | TrafficRole::Both)
                    }
                    NetworkRoleFilter::DestinationsOnly => {
                        matches!(role, TrafficRole::Destination | TrafficRole::Both)
                    }
                }
            };

            match layout {
                NetworkLayoutMode::SrcDstSplit => {
                    ctx.print(
                        1.0,
                        95.0,
                        Span::styled(
                            format!("SOURCES ({})", topo_owned.source_count),
                            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                        ),
                    );
                    ctx.print(
                        36.5,
                        95.0,
                        Span::styled(
                            format!(
                                "GW / BOTH ({})",
                                topo_owned
                                    .gateway_count
                                    .saturating_add(topo_owned.bidirectional_count)
                            ),
                            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                        ),
                    );
                    ctx.print(
                        67.0,
                        95.0,
                        Span::styled(
                            format!("DESTINATIONS ({})", topo_owned.destination_count),
                            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                        ),
                    );

                    let src_all: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| n.role == TrafficRole::Source)
                        .collect();
                    let mid_all: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| matches!(n.role, TrafficRole::Gateway | TrafficRole::Both))
                        .collect();
                    let dst_all: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| n.role == TrafficRole::Destination)
                        .collect();

                    let (src_vis, src_more) =
                        select_column_nodes(&src_all, max_per_col, sel_owned.as_deref());
                    let (mid_vis, mid_more) =
                        select_column_nodes(&mid_all, max_per_col, sel_owned.as_deref());
                    let (dst_vis, dst_more) =
                        select_column_nodes(&dst_all, max_per_col, sel_owned.as_deref());

                    struct PlacedBox<'a> {
                        node: &'a TopologyNode,
                        x: f64,
                        y: f64,
                        w: f64,
                        h: f64,
                        anchor_left: (f64, f64),
                        anchor_right: (f64, f64),
                        max_chars: usize,
                    }

                    let mut placed: Vec<PlacedBox<'_>> = Vec::new();
                    // Collect into a single vector using non-'static lifetimes cleanly
                    let count_src = src_vis.len();
                    if count_src > 0 {
                        let slot_h = 80.0 / (count_src as f64);
                        let box_h = (slot_h * 0.78).clamp(7.0, 14.0);
                        for (i, &n) in src_vis.iter().enumerate() {
                            let cy = 88.0 - slot_h * ((i as f64) + 0.5);
                            placed.push(PlacedBox {
                                node: n,
                                x: 1.0,
                                y: cy - box_h / 2.0,
                                w: 32.0,
                                h: box_h,
                                anchor_left: (1.0, cy),
                                anchor_right: (33.0, cy),
                                max_chars: box_chars,
                            });
                        }
                    }
                    let count_mid = mid_vis.len();
                    if count_mid > 0 {
                        let slot_h = 80.0 / (count_mid as f64);
                        let box_h = (slot_h * 0.78).clamp(7.0, 14.0);
                        for (i, &n) in mid_vis.iter().enumerate() {
                            let cy = 88.0 - slot_h * ((i as f64) + 0.5);
                            placed.push(PlacedBox {
                                node: n,
                                x: 36.5,
                                y: cy - box_h / 2.0,
                                w: 27.0,
                                h: box_h,
                                anchor_left: (36.5, cy),
                                anchor_right: (63.5, cy),
                                max_chars: mid_chars,
                            });
                        }
                    }
                    let count_dst = dst_vis.len();
                    if count_dst > 0 {
                        let slot_h = 80.0 / (count_dst as f64);
                        let box_h = (slot_h * 0.78).clamp(7.0, 14.0);
                        for (i, &n) in dst_vis.iter().enumerate() {
                            let cy = 88.0 - slot_h * ((i as f64) + 0.5);
                            placed.push(PlacedBox {
                                node: n,
                                x: 67.0,
                                y: cy - box_h / 2.0,
                                w: 32.0,
                                h: box_h,
                                anchor_left: (67.0, cy),
                                anchor_right: (99.0, cy),
                                max_chars: box_chars,
                            });
                        }
                    }

                    let mut pos_map: HashMap<&str, AnchorPair> =
                        HashMap::with_capacity(placed.len());
                    for pb in &placed {
                        pos_map.insert(pb.node.id.as_str(), (pb.anchor_left, pb.anchor_right));
                    }

                    // Draw unrelated dimmed edges first, then incident highlighted edges on top
                    for pass_bright in [false, true] {
                        for edge in &topo_owned.edges {
                            let (Some(&(sl, sr)), Some(&(dl, dr))) = (
                                pos_map.get(edge.src_id.as_str()),
                                pos_map.get(edge.dst_id.as_str()),
                            ) else {
                                continue;
                            };
                            let is_incident = sel_owned
                                .as_deref()
                                .is_none_or(|sid| edge.src_id == sid || edge.dst_id == sid);
                            if is_incident != pass_bright {
                                continue;
                            }
                            let (x1, y1, x2, y2) = if sr.0 <= dl.0 {
                                (sr.0, sr.1, dl.0, dl.1)
                            } else {
                                (sl.0, sl.1, dr.0, dr.1)
                            };
                            let col = if pass_bright {
                                edge_highlight_color(edge)
                            } else {
                                dim_edge
                            };
                            ctx.draw(&CanvasLine::new(x1, y1, x2, y2, col));
                            if pass_bright {
                                let tick_dx = if x2 > x1 { -1.3 } else { 1.3 };
                                ctx.draw(&CanvasLine::new(
                                    x2,
                                    y2,
                                    x2 + tick_dx,
                                    (y2 + 1.2).min(98.0),
                                    col,
                                ));
                                ctx.draw(&CanvasLine::new(
                                    x2,
                                    y2,
                                    x2 + tick_dx,
                                    (y2 - 1.2).max(2.0),
                                    col,
                                ));
                            }
                        }
                    }

                    for pb in &placed {
                        let is_sel = sel_owned.as_deref() == Some(pb.node.id.as_str());
                        let is_incident_peer = sel_owned.as_deref().is_some_and(|sid| {
                            topo_owned.edges.iter().any(|e| {
                                (e.src_id == sid && e.dst_id == pb.node.id)
                                    || (e.dst_id == sid && e.src_id == pb.node.id)
                            })
                        });
                        let visible_by_filter = node_matches_filter(pb.node.role);
                        let border_col = if is_sel {
                            AMBER
                        } else if visible_by_filter && (sel_owned.is_none() || is_incident_peer) {
                            role_color(pb.node.role)
                        } else {
                            dim_node
                        };
                        ctx.draw(&Rectangle {
                            x: pb.x,
                            y: pb.y,
                            width: pb.w,
                            height: pb.h,
                            color: border_col,
                        });
                        let prefix = if is_sel { "▸" } else { "" };
                        let badge = compact_role_badge(pb.node.role);
                        let full_tag = format!("{prefix}{badge} {}", pb.node.id);
                        let sub = pb
                            .node
                            .process
                            .as_ref()
                            .map(|p| p.comm.as_str())
                            .or(pb.node.primary_sni.as_deref())
                            .or(pb.node.vendor.as_deref())
                            .unwrap_or(pb.node.category.label());
                        let (line1, line2) = if full_tag.chars().count() <= pb.max_chars {
                            (full_tag, sub.to_string())
                        } else {
                            (format!("{prefix}{}", pb.node.id), format!("{badge} {sub}"))
                        };
                        let cy = pb.y + (pb.h / 2.0);
                        let top_y = if pb.h >= 10.0 { cy + 1.5 } else { cy };
                        ctx.print(
                            pb.x + 1.0,
                            top_y,
                            Span::styled(
                                truncate_str(&line1, pb.max_chars),
                                Style::default()
                                    .fg(if is_sel { AMBER } else { border_col })
                                    .add_modifier(Modifier::BOLD),
                            ),
                        );
                        if pb.h >= 10.0 {
                            ctx.print(
                                pb.x + 1.0,
                                cy - 2.0,
                                Span::styled(
                                    truncate_str(&line2, pb.max_chars),
                                    Style::default().fg(if is_sel || is_incident_peer {
                                        TEXT_PRIMARY
                                    } else {
                                        TEXT_DIM
                                    }),
                                ),
                            );
                        }
                    }

                    if src_more > 0 {
                        ctx.print(
                            1.0,
                            2.0,
                            Span::styled(
                                format!("+{src_more} more sources"),
                                Style::default().fg(TEXT_DIM),
                            ),
                        );
                    }
                    if mid_more > 0 {
                        ctx.print(
                            36.5,
                            2.0,
                            Span::styled(
                                format!("+{mid_more} more"),
                                Style::default().fg(TEXT_DIM),
                            ),
                        );
                    }
                    if dst_more > 0 {
                        ctx.print(
                            67.0,
                            2.0,
                            Span::styled(
                                format!("+{dst_more} more dsts"),
                                Style::default().fg(TEXT_DIM),
                            ),
                        );
                    }
                }
                NetworkLayoutMode::RadialHub => {
                    let cx = 50.0;
                    let cy = 50.0;
                    ctx.draw(&Circle {
                        x: cx,
                        y: cy,
                        radius: 22.0,
                        color: Color::Rgb(49, 54, 78),
                    });
                    ctx.draw(&Circle {
                        x: cx,
                        y: cy,
                        radius: 41.0,
                        color: Color::Rgb(42, 46, 68),
                    });

                    let gws: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| n.role == TrafficRole::Gateway)
                        .collect();
                    let inner_all: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| matches!(n.role, TrafficRole::Source | TrafficRole::Both))
                        .collect();
                    let outer_all: Vec<&TopologyNode> = topo_owned
                        .nodes
                        .iter()
                        .filter(|n| n.role == TrafficRole::Destination)
                        .collect();

                    let (inner_vis, _) = select_column_nodes(&inner_all, 10, sel_owned.as_deref());
                    let (outer_vis, _) = select_column_nodes(&outer_all, 12, sel_owned.as_deref());

                    let mut coords: HashMap<&str, (f64, f64, &TopologyNode)> = HashMap::new();
                    for (idx, &gw) in gws.iter().take(2).enumerate() {
                        let gx = if gws.len() == 1 {
                            cx
                        } else if idx == 0 {
                            cx - 4.0
                        } else {
                            cx + 4.0
                        };
                        coords.insert(gw.id.as_str(), (gx, cy, gw));
                    }
                    if !inner_vis.is_empty() {
                        let denom = inner_vis.len() as f64;
                        for (i, &n) in inner_vis.iter().enumerate() {
                            let theta = (i as f64 / denom) * TAU - FRAC_PI_2;
                            let nx = cx + 23.0 * theta.cos();
                            let ny = cy + 21.0 * theta.sin();
                            coords.insert(n.id.as_str(), (nx, ny, n));
                        }
                    }
                    if !outer_vis.is_empty() {
                        let denom = outer_vis.len() as f64;
                        for (i, &n) in outer_vis.iter().enumerate() {
                            let theta = (i as f64 / denom) * TAU - FRAC_PI_2;
                            let nx = cx + 42.0 * theta.cos();
                            let ny = cy + 40.0 * theta.sin();
                            coords.insert(n.id.as_str(), (nx, ny, n));
                        }
                    }

                    for pass_bright in [false, true] {
                        for edge in &topo_owned.edges {
                            let (Some(&(x1, y1, _)), Some(&(x2, y2, _))) = (
                                coords.get(edge.src_id.as_str()),
                                coords.get(edge.dst_id.as_str()),
                            ) else {
                                continue;
                            };
                            let is_incident = sel_owned
                                .as_deref()
                                .is_none_or(|sid| edge.src_id == sid || edge.dst_id == sid);
                            if is_incident != pass_bright {
                                continue;
                            }
                            let col = if pass_bright {
                                edge_highlight_color(edge)
                            } else {
                                dim_edge
                            };
                            ctx.draw(&CanvasLine::new(x1, y1, x2, y2, col));
                        }
                    }

                    if gws.is_empty() {
                        ctx.draw(&Circle {
                            x: cx,
                            y: cy,
                            radius: 2.8,
                            color: AMBER,
                        });
                        ctx.print(
                            cx - 3.5,
                            cy - 4.2,
                            Span::styled("GW HUB", Style::default().fg(AMBER)),
                        );
                    }

                    struct RadialLabel {
                        is_priority: bool,
                        nx: f64,
                        ny: f64,
                        tag: String,
                        col: Color,
                        label_w: f64,
                    }

                    let mut labels_to_place: Vec<RadialLabel> = Vec::with_capacity(coords.len());
                    for (id, (nx, ny, node)) in &coords {
                        let is_sel = sel_owned.as_deref() == Some(*id);
                        let visible_by_filter = node_matches_filter(node.role);
                        let col = if is_sel {
                            AMBER
                        } else if visible_by_filter {
                            role_color(node.role)
                        } else {
                            dim_node
                        };
                        ctx.draw(&Circle {
                            x: *nx,
                            y: *ny,
                            radius: if is_sel { 2.2 } else { 1.6 },
                            color: col,
                        });
                        let prefix = if is_sel { "▸" } else { "" };
                        let raw_tag =
                            format!("{prefix}{} {}", compact_role_badge(node.role), node.id);
                        let tag = truncate_str(&raw_tag, radial_chars);
                        let label_w = ((tag.chars().count() as f64) * 100.0
                            / (inner_w.max(40) as f64))
                            .min(34.0);
                        labels_to_place.push(RadialLabel {
                            is_priority: is_sel || node.role == TrafficRole::Gateway,
                            nx: *nx,
                            ny: *ny,
                            tag,
                            col,
                            label_w,
                        });
                    }
                    labels_to_place.sort_by(|a, b| {
                        b.is_priority
                            .cmp(&a.is_priority)
                            .then_with(|| a.nx.total_cmp(&b.nx))
                            .then_with(|| b.ny.total_cmp(&a.ny))
                    });

                    let cell_h = (100.0 / (inner_h.max(12) as f64) * 1.15).clamp(3.0, 5.5);
                    let mut placed_boxes: Vec<(f64, f64, f64, f64)> = Vec::new();
                    for item in labels_to_place {
                        let vx = item.nx - cx;
                        let vy = item.ny - cy;
                        let dist = vx.hypot(vy);
                        let ideal_x = if dist < 5.5 {
                            item.nx - item.label_w * 0.5
                        } else if vx >= 2.0 {
                            item.nx + 2.4
                        } else if vx <= -2.0 {
                            item.nx - 2.4 - item.label_w
                        } else {
                            item.nx - item.label_w * 0.5
                        };
                        let ideal_y = if dist < 5.5 {
                            item.ny - 4.2
                        } else if vy >= 0.0 {
                            item.ny + 2.4
                        } else {
                            item.ny - 3.6
                        };
                        let lx = ideal_x.clamp(1.0, (98.5 - item.label_w).max(1.0));
                        let base_y = ideal_y.clamp(2.0, (98.5 - cell_h).max(2.0));
                        let offsets = [
                            0.0,
                            cell_h,
                            -cell_h,
                            2.0 * cell_h,
                            -2.0 * cell_h,
                            3.0 * cell_h,
                            -3.0 * cell_h,
                        ];
                        let mut chosen_y = base_y;
                        for dy in offsets {
                            let cand_y = (base_y + dy).clamp(2.0, (98.5 - cell_h).max(2.0));
                            let x0 = lx;
                            let x1 = lx + item.label_w;
                            let y0 = cand_y;
                            let y1 = cand_y + cell_h;
                            let collides = placed_boxes.iter().any(|&(px0, py0, px1, py1)| {
                                x0 < px1 && x1 > px0 && y0 < py1 && y1 > py0
                            });
                            if !collides {
                                chosen_y = cand_y;
                                break;
                            }
                        }
                        placed_boxes.push((lx, chosen_y, lx + item.label_w, chosen_y + cell_h));
                        ctx.print(
                            lx,
                            chosen_y,
                            Span::styled(
                                item.tag,
                                Style::default().fg(item.col).add_modifier(Modifier::BOLD),
                            ),
                        );
                    }
                }
            }
        });

    frame.render_widget(canvas, area);
}

fn render_network_map_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let topo = &state.snapshot.topology;
    let compact_strip = area.height < 20;
    let [strip_area, main_area] = Layout::vertical([
        Constraint::Length(if compact_strip { 1 } else { 3 }),
        Constraint::Min(8),
    ])
    .areas(area);

    let summary_line = Line::from(vec![
        Span::styled(
            " FULL SCOPE ",
            Style::default()
                .bg(CYAN)
                .fg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Sources: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            topo.source_count.to_string(),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Destinations: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            topo.destination_count.to_string(),
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Both: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            topo.bidirectional_count.to_string(),
            Style::default().fg(MAUVE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Active Links: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            topo.edge_count.to_string(),
            Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Filter [f]: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            state.netmap_filter.label(),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Layout [l]: ", Style::default().fg(TEXT_DIM)),
        Span::styled(
            state.netmap_layout.label(),
            Style::default().fg(PEACH).add_modifier(Modifier::BOLD),
        ),
    ]);

    let mut strip_para =
        Paragraph::new(summary_line).style(Style::default().bg(BG_MANTLE).fg(TEXT_PRIMARY));
    if !compact_strip {
        strip_para = strip_para.block(panel_block("Full-Scope Network Topology", false));
    }
    frame.render_widget(strip_para, strip_area);

    let [left_area, right_area] =
        Layout::horizontal([Constraint::Percentage(65), Constraint::Percentage(35)])
            .areas(main_area);
    state.hitboxes.netmap_left_pane = left_area;
    state.hitboxes.netmap_right_pane = right_area;

    let selected_node = state.selected_netmap_node_item().cloned();
    let selected_id = selected_node.as_ref().map(|n| n.id.as_str());
    let filtered_nodes = state.filtered_netmap_nodes();
    let node_pos_hint = if filtered_nodes.is_empty() {
        "0/0".to_string()
    } else {
        format!(
            "{}/{}",
            state
                .selected_netmap_node
                .min(filtered_nodes.len().saturating_sub(1))
                .saturating_add(1),
            filtered_nodes.len()
        )
    };
    let left_title = format!(
        "Network Graph ({}) [Node {node_pos_hint} | j/k:Select l:Layout f:Filter]",
        state.netmap_layout.label()
    );
    render_topology_canvas(
        frame,
        left_area,
        TopologyCanvasOpts {
            topo,
            layout: state.netmap_layout,
            filter: state.netmap_filter,
            selected_node_id: selected_id,
            active_border: state.netmap_focus == NetworkPaneFocus::Nodes,
            title: left_title,
        },
    );

    let [node_card_area, inter_area] =
        Layout::vertical([Constraint::Length(8), Constraint::Min(5)]).areas(right_area);

    if let Some(node) = &selected_node {
        let mac_vendor = match (&node.mac, &node.vendor) {
            (Some(m), Some(v)) => format!("{m} ({v})"),
            (Some(m), None) => m.clone(),
            (None, Some(v)) => v.clone(),
            (None, None) => "-".to_string(),
        };
        let meta = node
            .process
            .as_ref()
            .map(|p| format!("PID {} ({})", p.pid, p.comm))
            .or_else(|| node.primary_sni.clone())
            .or_else(|| node.asn_info.clone())
            .unwrap_or_else(|| "-".to_string());
        let card_lines = vec![
            Line::from(vec![
                Span::styled(
                    format!("{} ", node.role.badge()),
                    Style::default()
                        .fg(role_color(node.role))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    node.id.as_str(),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Category: ", Style::default().fg(TEXT_DIM)),
                Span::styled(node.category.label(), Style::default().fg(MAUVE)),
            ]),
            Line::from(vec![
                Span::styled("MAC/Vendor: ", Style::default().fg(TEXT_DIM)),
                Span::styled(mac_vendor, Style::default().fg(TEXT_SUBTLE)),
            ]),
            Line::from(vec![
                Span::styled("TX: ", Style::default().fg(TEXT_DIM)),
                Span::styled(format_bytes(node.tx_bytes), Style::default().fg(CYAN)),
                Span::styled("  RX: ", Style::default().fg(TEXT_DIM)),
                Span::styled(format_bytes(node.rx_bytes), Style::default().fg(EMERALD)),
                Span::styled(
                    format!("  Flows:{} Alerts:{}", node.flow_count, node.alert_count),
                    Style::default().fg(TEXT_SUBTLE),
                ),
            ]),
            Line::from(vec![
                Span::styled("Peers: ", Style::default().fg(TEXT_DIM)),
                Span::styled(
                    format!(
                        "Out {} dsts | In {} srcs",
                        node.outgoing_dst_count, node.incoming_src_count
                    ),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("Identity: ", Style::default().fg(TEXT_DIM)),
                Span::styled(meta, Style::default().fg(AMBER)),
            ]),
        ];
        frame.render_widget(
            Paragraph::new(card_lines)
                .block(panel_block("Selected Endpoint", false))
                .wrap(Wrap { trim: true }),
            node_card_area,
        );

        let interactions = state.netmap_interactions_for_node(node);
        let inter_header = match node.role {
            TrafficRole::Source | TrafficRole::Both => {
                format!("Interacting with {} Destinations:", interactions.len())
            }
            TrafficRole::Destination => {
                format!("Contacted by {} Sources:", interactions.len())
            }
            TrafficRole::Gateway => {
                format!("Transit / Connected Peers ({}):", interactions.len())
            }
        };

        let items: Vec<ListItem<'_>> = if interactions.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                "No directed edges recorded for this endpoint",
                Style::default().fg(TEXT_DIM),
            )))]
        } else {
            interactions
                .iter()
                .map(|(edge, is_outgoing)| {
                    let (arrow, peer) = if *is_outgoing {
                        ("->", edge.dst_id.as_str())
                    } else {
                        ("<-", edge.src_id.as_str())
                    };
                    let port_part = edge
                        .top_ports
                        .first()
                        .map(|p| format!(":{p}"))
                        .unwrap_or_default();
                    let proto_part = if edge.protocols.is_empty() {
                        "IP".to_string()
                    } else {
                        edge.protocols.join("/")
                    };
                    let sni_part = edge
                        .top_sni
                        .as_deref()
                        .map(|s| format!(" / {s}"))
                        .unwrap_or_default();
                    let edge_col = edge_highlight_color(edge);
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{arrow} {peer}{port_part} "),
                            Style::default().fg(edge_col).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("[{proto_part}{sni_part}] "),
                            Style::default().fg(MAUVE),
                        ),
                        Span::styled(
                            format!("{} pkts / {}", edge.packets, format_bytes(edge.bytes)),
                            Style::default().fg(TEXT_SUBTLE),
                        ),
                    ]))
                })
                .collect()
        };

        let inter_block = panel_block(
            inter_header,
            state.netmap_focus == NetworkPaneFocus::Interactions,
        );
        let inter_inner = inter_block.inner(inter_area);
        let list = List::new(items)
            .block(inter_block)
            .highlight_style(
                Style::default()
                    .bg(BG_SURFACE0)
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        let mut lstate = ListState::default();
        if !interactions.is_empty() {
            lstate.select(Some(
                state
                    .selected_netmap_interaction
                    .min(interactions.len().saturating_sub(1)),
            ));
        }
        frame.render_stateful_widget(list, inter_area, &mut lstate);
        state.hitboxes.netmap_interaction_body = inter_inner;
        state.hitboxes.netmap_interaction_offset = lstate.offset();
    } else {
        frame.render_widget(
            Paragraph::new("No node selected").block(panel_block("Selected Endpoint", false)),
            node_card_area,
        );
        let inter_block = panel_block(
            "Interactions (0)",
            state.netmap_focus == NetworkPaneFocus::Interactions,
        );
        state.hitboxes.netmap_interaction_body = inter_block.inner(inter_area);
        state.hitboxes.netmap_interaction_offset = 0;
        frame.render_widget(
            Paragraph::new("Waiting for traffic...").block(inter_block),
            inter_area,
        );
    }
}

// ============================================================================
// MULTI-MODE PACKET & FLOW INSPECTOR (Tabs [1] - [4])
// ============================================================================

fn render_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState, sub: InspectorTab) {
    let compact = area.height < 26;
    let [hdr_area, subtabs_area, body_area, footer_area] = Layout::vertical([
        Constraint::Length(if compact { 2 } else { 3 }),
        Constraint::Length(if compact { 1 } else { 3 }),
        Constraint::Min(8),
        Constraint::Length(if compact { 1 } else { 3 }),
    ])
    .areas(area);

    let flow_summary = if let Some(flow) = state.inspected_flow() {
        format!(
            "{}:{} -> {}:{} ({}, {} pkts, {})",
            flow.client_ip,
            flow.client_port,
            flow.server_ip,
            flow.server_port,
            flow.proto,
            flow.packets,
            format_bytes(flow.bytes)
        )
    } else if let Some(pkt) = state.selected_packet_row() {
        format!(
            "Frame #{} {} -> {} ({})",
            pkt.index, pkt.src, pkt.dst, pkt.proto
        )
    } else {
        "No active selection".to_string()
    };

    let hdr = Paragraph::new(Line::from(vec![
        Span::styled(
            " INSPECTOR ",
            Style::default()
                .bg(MAUVE)
                .fg(BG_MANTLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            flow_summary,
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(if compact {
                Borders::BOTTOM
            } else {
                Borders::ALL
            })
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(BORDER_MUTED))
            .style(Style::default().bg(BG_MANTLE)),
    );
    frame.render_widget(hdr, hdr_area);

    render_inspector_tabs(frame, subtabs_area, state, sub, compact);

    match sub {
        InspectorTab::Tree => render_inspector_tree(frame, body_area, state),
        InspectorTab::Graph => render_inspector_graph(frame, body_area, state),
        InspectorTab::Travel => render_inspector_travel(frame, body_area, state),
        InspectorTab::Stream => render_inspector_stream(frame, body_area, state),
    }

    render_inspector_footer(frame, footer_area, state, sub, compact);
}

fn render_inspector_tabs(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    sub: InspectorTab,
    compact: bool,
) {
    let narrow = area.width < 88;
    let labels: Vec<&'static str> = InspectorTab::ALL
        .iter()
        .map(|t| if narrow { t.short_title() } else { t.title() })
        .collect();

    let inner_rect = if compact {
        area
    } else {
        Rect::new(
            area.x.saturating_add(1),
            area.y.saturating_add(1),
            area.width.saturating_sub(2),
            area.height.saturating_sub(2),
        )
    };
    state.hitboxes.inspector_tabs.clear();
    let mut cx = inner_rect.x;
    for (idx, lbl) in labels.iter().enumerate() {
        let itab = InspectorTab::ALL
            .get(idx)
            .copied()
            .unwrap_or(InspectorTab::Tree);
        let w = u16::try_from(lbl.chars().count())
            .unwrap_or(10)
            .saturating_add(1);
        state.hitboxes.inspector_tabs.push((
            itab,
            Rect::new(cx, inner_rect.y, w, inner_rect.height.max(1)),
        ));
        cx = cx.saturating_add(w).saturating_add(3);
    }

    let titles: Vec<Line<'_>> = labels
        .into_iter()
        .map(|l| Line::from(Span::styled(l, Style::default().fg(TEXT_SUBTLE))))
        .collect();

    let mut tabs = Tabs::new(titles)
        .select(sub as usize)
        .style(Style::default().bg(BG_BASE).fg(TEXT_SUBTLE))
        .highlight_style(
            Style::default()
                .bg(BG_SURFACE0)
                .fg(MAUVE)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(BORDER_MUTED)));

    if !compact {
        tabs = tabs.block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(BORDER_MUTED))
                .style(Style::default().bg(BG_BASE)),
        );
    }
    frame.render_widget(tabs, area);
}

fn render_inspector_tree(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let selected_pkt = state.selected_packet_row().cloned();
    let [tree_area, hex_area] = if area.width >= 96 {
        Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)]).areas(area)
    } else {
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(area)
    };

    let block = panel_block(
        "Tree Structure (j/k: step layers & fields, h/l/Space: collapse/expand)",
        true,
    );
    let inner = block.inner(tree_area);
    state.hitboxes.inspector_tree_body = inner;

    let Some(pkt) = selected_pkt.as_ref() else {
        frame.render_widget(Paragraph::new("No packet selected").block(block), tree_area);
        render_hex_dump_span(frame, hex_area, None, None);
        return;
    };

    let vis_items = state.visible_tree_items(pkt);
    let cursor = state.tree_cursor.min(vis_items.len().saturating_sub(1));
    let mut list_items: Vec<ListItem<'_>> = Vec::with_capacity(vis_items.len());

    for (pos, item) in vis_items.iter().enumerate() {
        let is_cur = pos == cursor;
        match item {
            TreeCursorItem::Layer(l_idx) => {
                let layer = pkt.layers.get(*l_idx);
                let title = layer.map(|l| l.title.as_str()).unwrap_or("-");
                let is_expanded = state.expanded_layers.contains(l_idx);
                let marker = if is_expanded { "▼" } else { "▶" };
                let style = if is_cur {
                    Style::default()
                        .bg(BG_SURFACE0)
                        .fg(CYAN)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(BLUE).add_modifier(Modifier::BOLD)
                };
                list_items.push(ListItem::new(Line::from(vec![
                    Span::styled(format!("{marker} "), style),
                    Span::styled(title.to_string(), style),
                ])));
            }
            TreeCursorItem::Field(l_idx, f_idx) => {
                if let Some(layer) = pkt.layers.get(*l_idx) {
                    if let Some(field) = layer.fields.get(*f_idx) {
                        let f_len = layer.fields.len();
                        let branch = if *f_idx + 1 == f_len {
                            "└─ "
                        } else {
                            "├─ "
                        };
                        let has_children = !field.children.is_empty();
                        let f_expanded =
                            has_children && state.expanded_fields.contains(&(*l_idx, *f_idx));
                        let fold_mark = if has_children {
                            if f_expanded {
                                "▼ "
                            } else {
                                "▶ "
                            }
                        } else {
                            ""
                        };
                        let span_hint = match field.span {
                            Some(sp) => format!(" @[{}:{}]", sp.offset, sp.len),
                            None => String::new(),
                        };
                        let conn_style = if is_cur {
                            Style::default().bg(BG_SURFACE0).fg(CYAN)
                        } else {
                            Style::default().fg(BORDER_MUTED)
                        };
                        let name_style = if is_cur {
                            Style::default()
                                .bg(BG_SURFACE0)
                                .fg(CYAN)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(TEXT_DIM)
                        };
                        let val_style = if is_cur {
                            Style::default()
                                .bg(BG_SURFACE0)
                                .fg(TEXT_PRIMARY)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(TEXT_PRIMARY)
                        };
                        list_items.push(ListItem::new(Line::from(vec![
                            Span::styled(format!("  {branch}{fold_mark}"), conn_style),
                            Span::styled(format!("{}: ", field.name), name_style),
                            Span::styled(field.value.clone(), val_style),
                            Span::styled(span_hint, Style::default().fg(TEXT_DIM)),
                        ])));
                    }
                }
            }
            TreeCursorItem::SubField(l_idx, f_idx, c_idx) => {
                if let Some(layer) = pkt.layers.get(*l_idx) {
                    if let Some(field) = layer.fields.get(*f_idx) {
                        if let Some(sub) = field.children.get(*c_idx) {
                            let f_len = layer.fields.len();
                            let c_len = field.children.len();
                            let cont = if *f_idx + 1 == f_len {
                                "     "
                            } else {
                                "  │  "
                            };
                            let branch = if *c_idx + 1 == c_len {
                                "└─ "
                            } else {
                                "├─ "
                            };
                            let span_hint = match sub.span {
                                Some(sp) => format!(" @[{}:{}]", sp.offset, sp.len),
                                None => String::new(),
                            };
                            let conn_style = if is_cur {
                                Style::default().bg(BG_SURFACE0).fg(CYAN)
                            } else {
                                Style::default().fg(BORDER_MUTED)
                            };
                            let name_style = if is_cur {
                                Style::default()
                                    .bg(BG_SURFACE0)
                                    .fg(CYAN)
                                    .add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(TEXT_DIM)
                            };
                            let val_style = if is_cur {
                                Style::default()
                                    .bg(BG_SURFACE0)
                                    .fg(TEXT_PRIMARY)
                                    .add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(TEXT_PRIMARY)
                            };
                            list_items.push(ListItem::new(Line::from(vec![
                                Span::styled(format!("{cont}{branch}"), conn_style),
                                Span::styled(format!("{}: ", sub.name), name_style),
                                Span::styled(sub.value.clone(), val_style),
                                Span::styled(span_hint, Style::default().fg(TEXT_DIM)),
                            ])));
                        }
                    }
                }
            }
        }
    }

    let list = List::new(list_items).block(block);
    let mut list_state = ListState::default();
    if !vis_items.is_empty() {
        list_state.select(Some(cursor));
    }
    frame.render_stateful_widget(list, tree_area, &mut list_state);
    state.hitboxes.inspector_tree_offset = list_state.offset();

    let active_span = state.active_tree_span(pkt);
    render_hex_dump_span(frame, hex_area, Some(pkt), active_span);
}

fn render_per_flow_canvas(
    frame: &mut Frame<'_>,
    canvas_area: Rect,
    state: &AppState,
    title: String,
) {
    let flow_opt = state.inspected_flow();
    let trace_opt = state.inspected_flow_trace();
    let pkt_opt = state.selected_packet_row();

    let inner_w = usize::from(canvas_area.width.saturating_sub(2));
    let box_chars = (inner_w.saturating_mul(20) / 100).saturating_sub(2).max(10);
    let dst_chars = (inner_w.saturating_mul(21) / 100).saturating_sub(2).max(10);

    let (proc_l1, proc_l2, nic_l1, nic_l2, gw_l1, gw_l2, dst_l1, dst_l2, edge_col, bytes_lbl) =
        if let Some(flow) = flow_opt {
            let (p1, p2) = match &flow.process {
                Some(p) => (format!("[SRC] PID {}", p.pid), p.comm.clone()),
                None => ("[SRC] Process".to_string(), "unknown/offline".to_string()),
            };
            let n1 = format!("[NIC] {}", flow.interface.as_deref().unwrap_or("nic"));
            let n2 = format!("{}:{}", flow.client_ip, flow.client_port);
            let g1 = "[GW] Gateway".to_string();
            let g2 = trace_opt
                .and_then(|t| t.observed_gateway_mac.clone())
                .or_else(read_default_gateway_linux)
                .unwrap_or_else(|| "direct/local".to_string());
            let d1 = format!("[DST] {}:{}", flow.server_ip, flow.server_port);
            let d2 = match (flow.sni.as_deref(), flow.service_name.as_deref()) {
                (Some(sni), Some(svc)) => format!("{sni} ({svc})"),
                (Some(sni), None) => sni.to_string(),
                (None, Some(svc)) => flow
                    .asn_info
                    .as_deref()
                    .map(|a| format!("{svc} | {a}"))
                    .unwrap_or_else(|| svc.to_string()),
                (None, None) => flow.asn_info.clone().unwrap_or_else(|| flow.proto.clone()),
            };
            let col = flow.pqc_status.map(pqc_color).unwrap_or_else(|| {
                if flow.retransmissions > 0 {
                    AMBER
                } else {
                    EMERALD
                }
            });
            let rtt_part = flow
                .srtt_ns
                .or(flow.rtt_ns)
                .map(|r| format!(" | RTT {}", format_rtt(Some(r))))
                .unwrap_or_default();
            let b_lbl = format!(
                "{} | {} / {} pkts{rtt_part}",
                flow.proto,
                format_bytes(flow.bytes),
                flow.packets
            );
            (p1, p2, n1, n2, g1, g2, d1, d2, col, b_lbl)
        } else if let Some(pkt) = pkt_opt {
            (
                "[SRC] Process".to_string(),
                "untracked".to_string(),
                "[NIC] Source".to_string(),
                pkt.src.clone(),
                "[GW] Hop".to_string(),
                pkt.interface.clone().unwrap_or_else(|| "L2/L3".to_string()),
                format!("[DST] {}", pkt.dst),
                pkt.proto.clone(),
                pkt.pqc_status.map(pqc_color).unwrap_or(CYAN),
                format!("{} B ({})", pkt.len, pkt.proto),
            )
        } else {
            (
                "[SRC] Process".to_string(),
                "-".to_string(),
                "[NIC] Local".to_string(),
                "-".to_string(),
                "[GW] Gateway".to_string(),
                "-".to_string(),
                "[DST] Remote".to_string(),
                "-".to_string(),
                TEXT_DIM,
                "0 B".to_string(),
            )
        };

    let canvas = Canvas::default()
        .block(panel_block(title, true))
        .x_bounds([0.0, 100.0])
        .y_bounds([0.0, 40.0])
        .marker(Marker::Braille)
        .paint(move |ctx| {
            // Taller boxes (height 16.0 inside y_bounds [0.0, 40.0]) with 2 clean lines per node
            ctx.draw(&Rectangle {
                x: 2.0,
                y: 12.0,
                width: 21.0,
                height: 16.0,
                color: EMERALD,
            });
            ctx.draw(&Rectangle {
                x: 27.0,
                y: 12.0,
                width: 21.0,
                height: 16.0,
                color: BLUE,
            });
            ctx.draw(&Rectangle {
                x: 52.0,
                y: 12.0,
                width: 21.0,
                height: 16.0,
                color: CYAN,
            });
            ctx.draw(&Rectangle {
                x: 76.0,
                y: 12.0,
                width: 22.0,
                height: 16.0,
                color: edge_col,
            });

            ctx.draw(&CanvasLine::new(23.0, 20.0, 27.0, 20.0, BLUE));
            ctx.draw(&CanvasLine::new(48.0, 20.0, 52.0, 20.0, edge_col));
            ctx.draw(&CanvasLine::new(73.0, 20.0, 76.0, 20.0, edge_col));

            ctx.print(
                3.0,
                22.0,
                Span::styled(
                    truncate_str(&proc_l1, box_chars),
                    Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
                ),
            );
            ctx.print(
                3.0,
                16.0,
                Span::styled(
                    truncate_str(&proc_l2, box_chars),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            );

            ctx.print(
                28.0,
                22.0,
                Span::styled(
                    truncate_str(&nic_l1, box_chars),
                    Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
                ),
            );
            ctx.print(
                28.0,
                16.0,
                Span::styled(
                    truncate_str(&nic_l2, box_chars),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            );

            ctx.print(
                53.0,
                22.0,
                Span::styled(
                    truncate_str(&gw_l1, box_chars),
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                ),
            );
            ctx.print(
                53.0,
                16.0,
                Span::styled(truncate_str(&gw_l2, box_chars), Style::default().fg(CYAN)),
            );

            ctx.print(
                77.0,
                22.0,
                Span::styled(
                    truncate_str(&dst_l1, dst_chars),
                    Style::default().fg(edge_col).add_modifier(Modifier::BOLD),
                ),
            );
            ctx.print(
                77.0,
                16.0,
                Span::styled(
                    truncate_str(&dst_l2, dst_chars),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            );

            ctx.print(
                30.0,
                6.0,
                Span::styled(bytes_lbl.clone(), Style::default().fg(AMBER)),
            );
        });
    frame.render_widget(canvas, canvas_area);
}

fn compute_proto_bar_items(packets: &[PacketRowSnapshot]) -> Vec<(&str, u64)> {
    let mut proto_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for p in packets {
        let key = p.proto.as_str();
        *proto_counts.entry(key).or_insert(0) += 1;
    }
    if proto_counts.is_empty() {
        return vec![("NONE", 0)];
    }
    let mut sorted: Vec<(&str, u64)> = proto_counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if sorted.len() > 6 {
        let mut top: Vec<(&str, u64)> = sorted.iter().take(6).copied().collect();
        let other_sum: u64 = sorted.iter().skip(6).map(|(_, c)| *c).sum();
        if let Some(slot) = top.iter_mut().find(|(k, _)| *k == "Other") {
            slot.1 = slot.1.saturating_add(other_sum);
        } else {
            top.push(("Other", other_sum));
        }
        top
    } else {
        sorted
    }
}

fn render_inspector_graph(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if !state.inspector_dot_visual {
        let dot = state.active_inspector_dot();
        let lines: Vec<Line<'_>> = dot
            .lines()
            .enumerate()
            .map(|(i, l)| {
                Line::from(vec![
                    Span::styled(format!("{:>3} │ ", i + 1), Style::default().fg(TEXT_DIM)),
                    Span::styled(l.to_string(), Style::default().fg(TEXT_PRIMARY)),
                ])
            })
            .collect();
        let scroll =
            u16::try_from(state.dot_scroll.min(lines.len().saturating_sub(1))).unwrap_or(0);
        let para = Paragraph::new(lines)
            .block(panel_block(
                format!(
                    "DOT Source [Scope: {}] (v:Visual Graph | m:Scope | y:Copy | s:Save | g:SVG)",
                    state.inspector_scope.label()
                ),
                true,
            ))
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(para, area);
        return;
    }

    let [canvas_area, bottom_area] =
        Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
    let [spark_area, bar_area] =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
            .areas(bottom_area);

    match state.inspector_scope {
        InspectorScope::PerFlow => {
            render_per_flow_canvas(
                frame,
                canvas_area,
                state,
                "Graphical Structure [Scope: Per-Flow | m:Scope v:DOT Source y:Copy s:Save g:SVG]"
                    .to_string(),
            );
        }
        InspectorScope::FullScope => {
            render_topology_canvas(
                frame,
                canvas_area,
                TopologyCanvasOpts {
                    topo: &state.snapshot.topology,
                    layout: state.netmap_layout,
                    filter: state.netmap_filter,
                    selected_node_id: state.selected_netmap_node_item().map(|n| n.id.as_str()),
                    active_border: true,
                    title: format!(
                        "Graphical Structure [Scope: Full-Scope ({}) | m:Scope v:DOT Source]",
                        state.netmap_layout.label()
                    ),
                },
            );
        }
    }

    let spark_data: Vec<u64> = if state.snapshot.pps_history.is_empty() {
        vec![0]
    } else {
        state.snapshot.pps_history.clone()
    };
    let spark = Sparkline::default()
        .block(panel_block(
            format!("Traffic Rate ({} pkt/s)", state.snapshot.current_pps),
            false,
        ))
        .data(&spark_data)
        .style(Style::default().fg(EMERALD).bg(BG_BASE));
    frame.render_widget(spark, spark_area);

    let bar_items = compute_proto_bar_items(&state.snapshot.packets);
    let barchart = BarChart::default()
        .block(panel_block("Protocol Distribution", false))
        .data(&bar_items)
        .bar_width(6)
        .bar_gap(if bar_area.width < 56 { 1 } else { 2 })
        .bar_style(Style::default().fg(CYAN))
        .value_style(
            Style::default()
                .fg(BG_MANTLE)
                .bg(CYAN)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(barchart, bar_area);
}

fn render_inspector_travel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let [spatial_area, swim_area] =
        Layout::vertical([Constraint::Length(9), Constraint::Min(6)]).areas(area);

    let flow_opt = state.inspected_flow();
    let trace_opt = state.inspected_flow_trace();

    let mut spatial_lines = Vec::new();
    if let Some(flow) = flow_opt {
        let proc_txt = flow
            .process
            .as_ref()
            .map(|p| format!("PID {} ({})", p.pid, p.comm))
            .unwrap_or_else(|| "unknown/offline".to_string());
        let nic_txt = flow.interface.as_deref().unwrap_or("default-nic");
        let gw_txt = trace_opt
            .and_then(|t| t.observed_gateway_mac.clone())
            .or_else(read_default_gateway_linux)
            .unwrap_or_else(|| "auto/local".to_string());
        let ttl_hops = trace_opt
            .and_then(|t| t.estimated_hops)
            .map(|h| format!("~{h} passive TTL hops"))
            .unwrap_or_else(|| "passive TTL pending".to_string());
        let geo = match (&flow.asn_info, &flow.country) {
            (Some(a), Some(c)) => format!("{a} / {c}"),
            (Some(a), None) => a.clone(),
            (None, Some(c)) => c.clone(),
            (None, None) => "local/unenriched".to_string(),
        };

        spatial_lines.push(Line::from(vec![
            Span::styled(
                "Spatial Path: ",
                Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{proc_txt} -> "), Style::default().fg(EMERALD)),
            Span::styled(
                format!("{nic_txt} ({}:{}) -> ", flow.client_ip, flow.client_port),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled(format!("GW[{gw_txt}] -> "), Style::default().fg(CYAN)),
            Span::styled(format!("{ttl_hops} -> "), Style::default().fg(MAUVE)),
            Span::styled(
                format!("{}:{} ({geo})", flow.server_ip, flow.server_port),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
        ]));

        let probe_status = if !state.snapshot.is_live {
            "Active probes disabled during offline replay".to_string()
        } else if !state.enable_active_probes {
            "Active probes disabled (pass `--enable-active-probes` in live mode)".to_string()
        } else if let Ok(cache) = state.active_probe_cache.lock() {
            match cache.get(&flow.server_ip) {
                Some(hops) => format!("Active trace hops: {}", hops.join(" | ")),
                None => "Press `p` to run bounded non-blocking probe".to_string(),
            }
        } else {
            "Probe cache busy".to_string()
        };
        spatial_lines.push(Line::from(vec![
            Span::styled("Active Probe: ", Style::default().fg(TEXT_DIM)),
            Span::styled(probe_status, Style::default().fg(TEXT_SUBTLE)),
        ]));
        spatial_lines.push(Line::from(vec![
            Span::styled("Transport Health: ", Style::default().fg(CYAN)),
            Span::styled(
                format!(
                    "Svc={} | RTT={} Jitter={} | Retx={} | DupACK={} | OOO={} | ZeroWin={}",
                    flow.service_name.as_deref().unwrap_or("-"),
                    format_rtt(flow.srtt_ns.or(flow.rtt_ns)),
                    format_rtt(flow.rtt_jitter_ns),
                    flow.retransmissions,
                    flow.duplicate_acks,
                    flow.out_of_order,
                    flow.zero_window_stalls
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]));
    } else {
        spatial_lines.push(Line::from(Span::styled(
            "Select an IP flow to inspect its spatial path",
            Style::default().fg(TEXT_DIM),
        )));
    }

    frame.render_widget(
        Paragraph::new(spatial_lines)
            .block(panel_block(
                "Spatial Path (Local -> Gateway -> Remote)",
                false,
            ))
            .wrap(Wrap { trim: true }),
        spatial_area,
    );

    let mut swim_lines = Vec::new();
    if let Some(trace) = trace_opt {
        let base_ts = trace.swimlane.first().map(|e| e.timestamp_ns).unwrap_or(0);
        for ev in &trace.swimlane {
            let delta_ms = (ev.timestamp_ns.saturating_sub(base_ts) as f64) / 1_000_000.0;
            let (arrow, col) = match ev.direction {
                StreamDirection::ClientToServer => ("──▶", CYAN),
                StreamDirection::ServerToClient => ("◀──", EMERALD),
            };
            let label_col = if ev.is_anomaly { CRIMSON } else { col };
            swim_lines.push(Line::from(vec![
                Span::styled(
                    format!("#{:<4} +{delta_ms:>7.2}ms  ", ev.packet_index),
                    Style::default().fg(TEXT_DIM),
                ),
                Span::styled(
                    format!("Client {arrow} [{}]  ", ev.label),
                    Style::default().fg(label_col).add_modifier(Modifier::BOLD),
                ),
                Span::styled(ev.detail.clone(), Style::default().fg(TEXT_SUBTLE)),
            ]));
        }
    }
    if swim_lines.is_empty() {
        swim_lines.push(Line::from(Span::styled(
            "No temporal swimlane events captured for this selection",
            Style::default().fg(TEXT_DIM),
        )));
    }

    let scroll =
        u16::try_from(state.travel_scroll.min(swim_lines.len().saturating_sub(1))).unwrap_or(0);
    frame.render_widget(
        Paragraph::new(swim_lines)
            .block(panel_block("Temporal Swimlane Ladder (j/k: scroll)", true))
            .scroll((scroll, 0)),
        swim_area,
    );
}

fn format_stream_chunk_lines(
    direction: StreamDirection,
    data: &[u8],
    mode: StreamDisplayMode,
    query: Option<&str>,
) -> Vec<Line<'static>> {
    let (prefix, base_col) = match direction {
        StreamDirection::ClientToServer => ("C2S", CYAN),
        StreamDirection::ServerToClient => ("S2C", EMERALD),
    };
    let text_lines: Vec<String> = match mode {
        StreamDisplayMode::Utf8 => String::from_utf8_lossy(data)
            .lines()
            .map(|l| l.to_string())
            .collect(),
        StreamDisplayMode::Ascii => {
            let clean: String = data
                .iter()
                .map(|&b| {
                    if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                        char::from(b)
                    } else {
                        '.'
                    }
                })
                .collect();
            clean.lines().map(|l| l.to_string()).collect()
        }
        StreamDisplayMode::Hex => data
            .chunks(16)
            .enumerate()
            .map(|(idx, ch)| {
                let hex: String = ch.iter().map(|b| format!("{b:02x} ")).collect();
                let asc: String = ch
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            char::from(b)
                        } else {
                            '.'
                        }
                    })
                    .collect();
                format!("{:04x}: {:<48} |{asc}|", idx * 16, hex)
            })
            .collect(),
    };

    let q_lower = query.map(|q| q.to_ascii_lowercase());
    let mut out = Vec::with_capacity(text_lines.len().max(1));
    if text_lines.is_empty() {
        out.push(Line::from(vec![
            Span::styled(
                format!("[{prefix}] "),
                Style::default().fg(base_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled("<empty>", Style::default().fg(TEXT_DIM)),
        ]));
        return out;
    }
    for l in text_lines {
        let matched = q_lower
            .as_deref()
            .is_some_and(|q| !q.is_empty() && l.to_ascii_lowercase().contains(q));
        let style = if matched {
            Style::default()
                .bg(BG_SURFACE1)
                .fg(AMBER)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(base_col)
        };
        out.push(Line::from(vec![
            Span::styled(
                format!("[{prefix}] "),
                Style::default().fg(base_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(l, style),
        ]));
    }
    out
}

fn render_inspector_stream(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let mut lines: Vec<Line<'_>> = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated = false;

    if let Some(trace) = state.inspected_flow_trace() {
        total_bytes = trace.transcript.total_bytes;
        truncated = trace.transcript.truncated;
        for chunk in &trace.transcript.chunks {
            lines.extend(format_stream_chunk_lines(
                chunk.direction,
                &chunk.data,
                state.stream_mode,
                state.stream_search_query.as_deref(),
            ));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No reassembled application payload captured for this flow.",
            Style::default().fg(TEXT_DIM),
        )));
    }

    let trunc_tag = if truncated {
        " [TRUNCATED AT 64KiB]"
    } else {
        ""
    };
    let title = format!(
        "Follow Stream ({} | {} bytes{trunc_tag}) [m:mode /:search s:save]",
        state.stream_mode.label(),
        total_bytes
    );

    let scroll = u16::try_from(state.stream_scroll.min(lines.len().saturating_sub(1))).unwrap_or(0);
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(title, true))
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_inspector_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    sub: InspectorTab,
    compact: bool,
) {
    let content = if state.stream_search_editing {
        Line::from(vec![
            Span::styled(
                " Stream Search (/): ",
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}_", state.stream_search_input),
                Style::default().fg(TEXT_PRIMARY).bg(BG_SURFACE0),
            ),
            Span::styled(
                "  [Enter:search  Esc:cancel]",
                Style::default().fg(TEXT_DIM),
            ),
        ])
    } else {
        let mut spans = Vec::new();
        if let Some(msg) = &state.status_message {
            spans.push(Span::styled(
                format!(" [{msg}] "),
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            ));
        }
        spans.push(Span::styled(
            " Esc",
            Style::default().fg(PEACH).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Back ", Style::default().fg(TEXT_DIM)));
        spans.push(Span::styled(
            "1-4/Tab",
            Style::default().fg(MAUVE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Mode ", Style::default().fg(TEXT_DIM)));
        match sub {
            InspectorTab::Tree => {
                spans.push(Span::styled(
                    "j/k:Field  h/l/Space:Fold  ",
                    Style::default().fg(TEXT_SUBTLE),
                ));
            }
            InspectorTab::Graph => {
                let g_hint = if state.inspector_dot_visual {
                    "m:Scope  v:DOTSource  y:Copy  s:Save  g:SVG  x:Export  "
                } else {
                    "m:Scope  v:Visual  j/k:Scroll  y:Copy  s:Save  g:SVG  "
                };
                spans.push(Span::styled(g_hint, Style::default().fg(TEXT_SUBTLE)));
            }
            InspectorTab::Travel => {
                spans.push(Span::styled(
                    "j/k:Scroll  p:Probe  ",
                    Style::default().fg(TEXT_SUBTLE),
                ));
            }
            InspectorTab::Stream => {
                spans.push(Span::styled(
                    "m:Utf8/Asc/Hex  /:Search  s:Save  ",
                    Style::default().fg(TEXT_SUBTLE),
                ));
            }
        }
        spans.push(Span::styled(
            "q",
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Quit", Style::default().fg(TEXT_DIM)));
        Line::from(spans)
    };

    let mut para = Paragraph::new(content).style(Style::default().bg(BG_MANTLE).fg(TEXT_PRIMARY));
    if !compact {
        para = para.block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(if state.stream_search_editing {
                    CYAN
                } else {
                    BORDER_MUTED
                }))
                .style(Style::default().bg(BG_MANTLE)),
        );
    }
    frame.render_widget(para, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use tempfile::TempDir;

    use crate::attribution::ProcessInfo;
    use crate::capture::LinkType;
    use crate::config::PacketFilterTarget;
    use crate::decode::pqc::PqcAuditStatus;
    use crate::decode::ByteSpan;
    use crate::detect::beacon::{BeaconEvaluation, BeaconTuple};
    use crate::incident::topology::{
        DeviceCategory, NetworkTopologySnapshot, SourceMapping, SourceTargetEntry, TopologyEdge,
        TopologyNode, TrafficRole,
    };
    use crate::incident::{
        FlowTraceKey, StreamDirection, StreamTranscript, SwimlaneEvent, TrackedFlow, UiFlowTrace,
    };
    use crate::ui::{
        BeaconSnapshotRow, PacketRowSnapshot, ProtocolFieldNode, ProtocolLayerNode, UiSnapshot,
        UiTlsSession,
    };
    use crate::{PqcPostureSummary, TlsSessionSummary};

    fn sample_snapshot() -> UiSnapshot {
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15));
        let server_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let raw_bytes = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x3c, 0x16, 0x03, 0x01, 0x00, 0x20, b'H', b'E', b'L', b'L', b'O',
        ];
        let ftk = FlowTraceKey {
            client_ip,
            client_port: 51001,
            server_ip,
            server_port: 443,
            proto: "TCP".to_string(),
        };
        let mut transcript = StreamTranscript::default();
        transcript.append(
            StreamDirection::ClientToServer,
            1_000_000_000,
            b"GET /pqc HTTP/1.1\r\n",
        );
        transcript.append(
            StreamDirection::ServerToClient,
            1_010_000_000,
            b"HTTP/1.1 200 OK\r\n",
        );

        UiSnapshot {
            source_label: "demo.pcap".to_string(),
            is_live: false,
            capture_finished: true,
            captured_packets: 42,
            decoded_packets: 42,
            decode_errors: 0,
            dropped_packets: 0,
            total_flows: 2,
            active_alerts: 1,
            pps_history: vec![5, 12, 8, 20, 15],
            current_pps: 15,
            packets: vec![PacketRowSnapshot {
                index: 1,
                timestamp_ns: 1_000_000_000,
                time_display: "+0.000s".to_string(),
                src: "10.0.2.15:51001".to_string(),
                dst: "93.184.216.34:443".to_string(),
                proto: "TLS".to_string(),
                len: 1320,
                info: "TLS ClientHello SNI=pqc.example.com [PQC_PROTECTED]".to_string(),
                pqc_status: Some(PqcAuditStatus::PqcProtected),
                has_alert_signal: false,
                link_type: LinkType::Ethernet,
                interface: Some("eth0".to_string()),
                flow_trace_key: Some(ftk.clone()),
                raw_bytes,
                layers: vec![
                    ProtocolLayerNode {
                        title: "Frame #1".to_string(),
                        span: Some(ByteSpan::new(0, 28)),
                        fields: vec![ProtocolFieldNode {
                            name: "Wire Len".to_string(),
                            value: "1320 B".to_string(),
                            span: Some(ByteSpan::new(0, 28)),
                            children: Vec::new(),
                        }],
                    },
                    ProtocolLayerNode {
                        title: "TLS Handshake [PQC_PROTECTED]".to_string(),
                        span: Some(ByteSpan::new(18, 10)),
                        fields: vec![
                            ProtocolFieldNode {
                                name: "SNI".to_string(),
                                value: "pqc.example.com".to_string(),
                                span: Some(ByteSpan::new(23, 5)),
                                children: Vec::new(),
                            },
                            ProtocolFieldNode {
                                name: "JA4".to_string(),
                                value: "t13d0306h2_abc_def".to_string(),
                                span: Some(ByteSpan::new(18, 10)),
                                children: Vec::new(),
                            },
                        ],
                    },
                ],
                filter_target: PacketFilterTarget {
                    src_ip: Some(client_ip),
                    dst_ip: Some(server_ip),
                    dst_port: Some(443),
                    has_tls: true,
                    snis_lower: vec!["pqc.example.com".to_string()],
                    ..PacketFilterTarget::default()
                },
            }],
            alerts: vec![IncidentStoryboard {
                alert_id: 1,
                rule_id: "C2_BEACON_SUSPECTED".to_string(),
                severity: Severity::Critical,
                hit_count: 3,
                src_ip: client_ip,
                dst_ip: server_ip,
                dst_port: 443,
                first_seen_ns: 1_000_000_000,
                last_seen_ns: 120_000_000_000,
                title: "Periodic C2 beaconing suspected".to_string(),
                alert_summary: "12 beacons".to_string(),
                process: Some(ProcessInfo {
                    pid: 4182,
                    uid: 1000,
                    comm: "python3".to_string(),
                    exe_path: Some("/usr/bin/python3".to_string()),
                    cmdline: Some("python3 agent.py".to_string()),
                }),
                dns_domain: Some("evil-c2.test".to_string()),
                tls_sni: Some("evil-c2.test".to_string()),
                tls_version: Some("TLS 1.3".to_string()),
                ja4: Some("t13d0206h2_111111111111_222222222222".to_string()),
                pqc_status: Some(PqcAuditStatus::ClassicalOnly),
                hrr_seen: Some(false),
                flow_packets: 60,
                flow_bytes: 14_400,
                beacon_samples: Some(12),
                beacon_avg_bytes: Some(240.0),
                beacon_score: Some(0.89),
                evidence_pcap: Some("evidence/alert_0001_C2_BEACON_SUSPECTED.pcap".to_string()),
                summary_line: "[CRIT] PID 4182 (python3) -> DNS evil-c2.test".to_string(),
            }],
            flows: vec![TrackedFlow {
                client_ip,
                client_port: 51001,
                server_ip,
                server_port: 443,
                proto: "TCP".to_string(),
                packets: 24,
                bytes: 8400,
                first_seen_ns: 1_000_000_000,
                last_seen_ns: 5_000_000_000,
                process: Some(ProcessInfo {
                    pid: 4182,
                    uid: 1000,
                    comm: "python3".to_string(),
                    exe_path: Some("/usr/bin/python3".to_string()),
                    cmdline: Some("python3 agent.py".to_string()),
                }),
                sni: Some("pqc.example.com".to_string()),
                ja4: Some("t13d0306h2_abc_def".to_string()),
                pqc_status: Some(PqcAuditStatus::PqcProtected),
                rtt_ns: Some(2_500_000),
                srtt_ns: Some(2_500_000),
                rtt_jitter_ns: Some(350_000),
                retransmissions: 2,
                duplicate_acks: 1,
                out_of_order: 0,
                zero_window_stalls: 1,
                service_name: Some("https".to_string()),
                asn_info: Some("AS15133 Edgecast".to_string()),
                country: Some("US".to_string()),
                interface: Some("eth0".to_string()),
            }],
            tls_sessions: vec![
                UiTlsSession {
                    summary: TlsSessionSummary {
                        src_ip: client_ip,
                        dst_ip: server_ip,
                        dst_port: 443,
                        sni: Some("pqc.example.com".to_string()),
                        ja4: Some("t13d0306h2_abc_def".to_string()),
                        status: PqcAuditStatus::PqcProtected,
                        negotiated_group: Some("X25519MLKEM768 (0x11ec)".to_string()),
                        hrr_seen: false,
                    },
                    tls_version: Some("TLS 1.3".to_string()),
                    ja4_raw: Some("t13d0306h2_1301_0033".to_string()),
                    offered_groups: vec!["X25519MLKEM768".to_string()],
                },
                UiTlsSession {
                    summary: TlsSessionSummary {
                        src_ip: client_ip,
                        dst_ip: server_ip,
                        dst_port: 443,
                        sni: Some("hrr.example.com".to_string()),
                        ja4: Some("t13d0205h2_123_456".to_string()),
                        status: PqcAuditStatus::PqcDowngrade,
                        negotiated_group: Some("X25519 (0x001d)".to_string()),
                        hrr_seen: true,
                    },
                    tls_version: Some("TLS 1.3".to_string()),
                    ja4_raw: None,
                    offered_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
                },
            ],
            pqc_summary: PqcPostureSummary {
                total_sessions: 2,
                pqc_protected: 1,
                pqc_downgrade: 1,
                classical_only: 0,
                obsolete_draft_pqc: 0,
                pending: 0,
                hrr_count: 1,
            },
            hrr_downgrade_count: 1,
            beacons: vec![BeaconSnapshotRow {
                eval: BeaconEvaluation {
                    tuple: BeaconTuple {
                        src_ip: client_ip,
                        dst_ip: server_ip,
                        dst_port: 443,
                    },
                    sample_count: 12,
                    mean_interval_secs: 10.0,
                    cv_timing: 0.05,
                    mean_payload_bytes: 240.0,
                    cv_size: 0.01,
                    timing_score: 0.85,
                    size_score: 0.96,
                    count_confidence: 1.0,
                    beacon_score: 0.89,
                    severity: Some(Severity::Critical),
                },
                domain: Some("evil-c2.test".to_string()),
            }],
            flow_traces: vec![UiFlowTrace {
                key: ftk,
                transcript,
                swimlane: vec![
                    SwimlaneEvent {
                        packet_index: 1,
                        timestamp_ns: 1_000_000_000,
                        direction: StreamDirection::ClientToServer,
                        label: "SYN".to_string(),
                        detail: "seq=1000 win=65535".to_string(),
                        is_anomaly: false,
                    },
                    SwimlaneEvent {
                        packet_index: 2,
                        timestamp_ns: 1_005_000_000,
                        direction: StreamDirection::ServerToClient,
                        label: "SYN-ACK".to_string(),
                        detail: "seq=2000 ack=1001".to_string(),
                        is_anomaly: false,
                    },
                ],
                observed_gateway_mac: Some("66:77:88:99:aa:bb".to_string()),
                estimated_hops: Some(4),
                interface: Some("eth0".to_string()),
            }],
            topology: NetworkTopologySnapshot {
                source_count: 2,
                destination_count: 2,
                bidirectional_count: 0,
                gateway_count: 1,
                edge_count: 3,
                nodes: vec![
                    TopologyNode {
                        id: "10.0.2.1".to_string(),
                        ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
                        mac: Some("66:77:88:99:aa:bb".to_string()),
                        vendor: Some("Cisco".to_string()),
                        role: TrafficRole::Gateway,
                        category: DeviceCategory::Gateway,
                        label: "Cisco 10.0.2.1".to_string(),
                        process: None,
                        primary_sni: None,
                        asn_info: None,
                        country: None,
                        outgoing_dst_count: 0,
                        incoming_src_count: 0,
                        tx_bytes: 500,
                        rx_bytes: 500,
                        flow_count: 0,
                        alert_count: 0,
                        last_seen_ns: 5_000_000_000,
                    },
                    TopologyNode {
                        id: "10.0.2.15".to_string(),
                        ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15))),
                        mac: Some("a4:83:e7:00:00:01".to_string()),
                        vendor: Some("Apple".to_string()),
                        role: TrafficRole::Source,
                        category: DeviceCategory::LocalHost,
                        label: "python3 (4182)".to_string(),
                        process: Some(ProcessInfo {
                            pid: 4182,
                            uid: 1000,
                            comm: "python3".to_string(),
                            exe_path: Some("/usr/bin/python3".to_string()),
                            cmdline: None,
                        }),
                        primary_sni: Some("pqc.example.com".to_string()),
                        asn_info: None,
                        country: None,
                        outgoing_dst_count: 2,
                        incoming_src_count: 0,
                        tx_bytes: 4000,
                        rx_bytes: 4400,
                        flow_count: 2,
                        alert_count: 1,
                        last_seen_ns: 5_000_000_000,
                    },
                    TopologyNode {
                        id: "10.0.2.25".to_string(),
                        ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 25))),
                        mac: Some("24:0a:c4:00:00:02".to_string()),
                        vendor: Some("Espressif".to_string()),
                        role: TrafficRole::Source,
                        category: DeviceCategory::IoT,
                        label: "Espressif 10.0.2.25".to_string(),
                        process: None,
                        primary_sni: None,
                        asn_info: None,
                        country: None,
                        outgoing_dst_count: 1,
                        incoming_src_count: 0,
                        tx_bytes: 900,
                        rx_bytes: 300,
                        flow_count: 1,
                        alert_count: 0,
                        last_seen_ns: 5_000_000_000,
                    },
                    TopologyNode {
                        id: "93.184.216.34".to_string(),
                        ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                        mac: None,
                        vendor: None,
                        role: TrafficRole::Destination,
                        category: DeviceCategory::ServerCloud,
                        label: "pqc.example.com".to_string(),
                        process: None,
                        primary_sni: Some("pqc.example.com".to_string()),
                        asn_info: Some("AS15133 Edgecast".to_string()),
                        country: Some("US".to_string()),
                        outgoing_dst_count: 0,
                        incoming_src_count: 2,
                        tx_bytes: 4400,
                        rx_bytes: 4000,
                        flow_count: 2,
                        alert_count: 1,
                        last_seen_ns: 5_000_000_000,
                    },
                    TopologyNode {
                        id: "1.1.1.1".to_string(),
                        ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                        mac: None,
                        vendor: None,
                        role: TrafficRole::Destination,
                        category: DeviceCategory::ServerCloud,
                        label: "1.1.1.1".to_string(),
                        process: None,
                        primary_sni: None,
                        asn_info: Some("AS13335 Cloudflare".to_string()),
                        country: Some("US".to_string()),
                        outgoing_dst_count: 0,
                        incoming_src_count: 1,
                        tx_bytes: 300,
                        rx_bytes: 900,
                        flow_count: 1,
                        alert_count: 0,
                        last_seen_ns: 5_000_000_000,
                    },
                ],
                edges: vec![
                    TopologyEdge {
                        src_id: "10.0.2.15".to_string(),
                        dst_id: "93.184.216.34".to_string(),
                        packets: 24,
                        bytes: 8400,
                        protocols: vec!["TCP".to_string()],
                        top_ports: vec![443],
                        top_sni: Some("pqc.example.com".to_string()),
                        pqc_status: Some(PqcAuditStatus::PqcProtected),
                        max_severity: Some(Severity::Critical),
                        last_seen_ns: 5_000_000_000,
                        active_recent: true,
                    },
                    TopologyEdge {
                        src_id: "10.0.2.15".to_string(),
                        dst_id: "1.1.1.1".to_string(),
                        packets: 4,
                        bytes: 1200,
                        protocols: vec!["DNS".to_string()],
                        top_ports: vec![53],
                        top_sni: None,
                        pqc_status: None,
                        max_severity: None,
                        last_seen_ns: 5_000_000_000,
                        active_recent: true,
                    },
                    TopologyEdge {
                        src_id: "10.0.2.25".to_string(),
                        dst_id: "93.184.216.34".to_string(),
                        packets: 6,
                        bytes: 1200,
                        protocols: vec!["TCP".to_string()],
                        top_ports: vec![443],
                        top_sni: None,
                        pqc_status: None,
                        max_severity: None,
                        last_seen_ns: 5_000_000_000,
                        active_recent: true,
                    },
                ],
                source_mappings: vec![SourceMapping {
                    source_id: "10.0.2.15".to_string(),
                    source_label: "python3 (4182)".to_string(),
                    source_role: TrafficRole::Source,
                    source_category: DeviceCategory::LocalHost,
                    total_tx_bytes: 4000,
                    total_rx_bytes: 4400,
                    destinations: vec![
                        SourceTargetEntry {
                            dst_id: "93.184.216.34".to_string(),
                            dst_label: "pqc.example.com".to_string(),
                            dst_category: DeviceCategory::ServerCloud,
                            packets: 24,
                            bytes: 8400,
                            protocols: vec!["TCP".to_string()],
                            top_ports: vec![443],
                            top_sni: Some("pqc.example.com".to_string()),
                            max_severity: Some(Severity::Critical),
                            active_recent: true,
                        },
                        SourceTargetEntry {
                            dst_id: "1.1.1.1".to_string(),
                            dst_label: "1.1.1.1".to_string(),
                            dst_category: DeviceCategory::ServerCloud,
                            packets: 4,
                            bytes: 1200,
                            protocols: vec!["DNS".to_string()],
                            top_ports: vec![53],
                            top_sni: None,
                            max_severity: None,
                            active_recent: true,
                        },
                    ],
                }],
            },
            web_url: Some("127.0.0.1:7878".to_string()),
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn test_backend_renders_dashboard_and_all_4_inspector_tabs_compact_and_wide() {
        for (width, height) in [(80u16, 24u16), (160u16, 45u16)] {
            for state_snap in [UiSnapshot::default(), sample_snapshot()] {
                let mut state = AppState::new(state_snap, None);
                for tab in Tab::ALL {
                    state.mode = UiMode::Dashboard;
                    state.active_tab = tab;
                    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("tb");
                    terminal
                        .draw(|frame| render(frame, &mut state))
                        .expect("render dashboard");
                }
                // Enter Inspector and cycle all 4 Inspector tabs
                state.active_tab = Tab::Packets;
                state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));
                for sub_key in ['1', '2', '3', '4'] {
                    state.handle_key(KeyEvent::new(KeyCode::Char(sub_key), KeyModifiers::NONE));
                    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("tb");
                    terminal
                        .draw(|frame| render(frame, &mut state))
                        .expect("render inspector subtab");
                }
                state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
                assert_eq!(state.mode, UiMode::Dashboard);
            }
        }

        // Verify domain text across Dashboard + Inspector tabs at 160x45
        let mut state = AppState::new(sample_snapshot(), None);
        let mut terminal = Terminal::new(TestBackend::new(160, 45)).expect("wide backend");

        terminal.draw(|f| render(f, &mut state)).expect("tab 1");
        let t1 = buffer_text(&terminal);
        assert!(t1.contains("pqc.example.com"));
        assert!(t1.contains("Hex / ASCII"));

        state.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("tab 2");
        let t2 = buffer_text(&terminal);
        assert!(t2.contains("C2_BEACON_SUSPECTED"));
        assert!(t2.contains("4182"));
        assert!(t2.contains("evidence/alert_0001_C2_BEACON_SUSPECTED.pcap"));

        state.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("tab 3");
        let t3 = buffer_text(&terminal);
        assert!(t3.contains("4182/python3"));
        assert!(t3.contains("2.50ms"));

        state.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("tab 4");
        let t4 = buffer_text(&terminal);
        assert!(t4.contains("PQC_PROTECTED"));
        assert!(t4.contains("PQC_DOWNGRADE"));

        state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("tab 5");
        let t5 = buffer_text(&terminal);
        assert!(t5.contains("evil-c2.test"));
        assert!(t5.contains("0.89"));
        assert!(t5.contains("Confidence Meter"));

        state.handle_key(KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("tab 6");
        let t6 = buffer_text(&terminal);
        assert!(t6.contains("FULL SCOPE"));
        assert!(t6.contains("Sources: 2"));
        assert!(t6.contains("Destinations: 2"));
        assert!(t6.contains("Src->Dst Split"));

        // Enter Inspector and verify all 4 consolidated Inspector tabs text
        state.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("insp 1");
        assert!(buffer_text(&terminal).contains("Tree Structure"));

        state.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        terminal
            .draw(|f| render(f, &mut state))
            .expect("insp 2 visual graph");
        let i2 = buffer_text(&terminal);
        assert!(i2.contains("Graphical Structure"));
        assert!(
            i2.contains("10.0.2.15:51001") && i2.contains("pqc.example.com"),
            "wide terminal Inspector [2] must render full node labels without 16-char truncation, got: {i2}"
        );
        // Toggle DOT Source (`v`) and Scope (`m`) right inside [2] Flow Graph
        state.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        terminal
            .draw(|f| render(f, &mut state))
            .expect("insp 2 dot source");
        assert!(buffer_text(&terminal).contains("digraph pktwatch_flow"));
        state.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        terminal
            .draw(|f| render(f, &mut state))
            .expect("insp 2 full-scope dot");
        assert!(buffer_text(&terminal).contains("digraph pktwatch_network"));
        // Restore defaults
        state.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));

        state.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("insp 3");
        let i3 = buffer_text(&terminal);
        assert!(i3.contains("Spatial Path"));
        assert!(i3.contains("SYN-ACK"));

        state.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &mut state)).expect("insp 4");
        let i4 = buffer_text(&terminal);
        assert!(i4.contains("GET /pqc HTTP/1.1"));
        assert!(i4.contains("HTTP/1.1 200 OK"));
    }

    #[test]
    fn keyboard_controls_input_focus_isolation_filter_mouse_and_inspector() {
        let dir = TempDir::new().expect("tempdir");
        let mut state = AppState::new(sample_snapshot(), None).with_runtime_context(
            dir.path().to_path_buf(),
            false,
            None,
        );
        let mut terminal = Terminal::new(TestBackend::new(140, 40)).expect("term");
        terminal.draw(|f| render(f, &mut state)).expect("init draw");

        // Tab cycling & wrap-around across all 6 tabs + Pause toggle
        state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(state.active_tab, Tab::Alerts);
        state.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(state.active_tab, Tab::Packets);
        state.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(state.active_tab, Tab::NetworkMap);
        state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(state.active_tab, Tab::Packets);
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert!(state.paused);
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert!(!state.paused);

        // Input-focus isolation in Dashboard filter bar: typing q,1..6,p,s,x must NOT quit or switch tabs!
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        assert!(state.filter_editing);
        for ch in "q123456psx".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        assert!(!state.should_quit, "typing 'q' inside filter MUST NOT quit");
        assert_eq!(
            state.active_tab,
            Tab::Packets,
            "typing 1-6 inside filter MUST NOT switch tab"
        );
        assert!(
            state.filter_error.is_some(),
            "invalid filter shows instant syntax feedback"
        );
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!state.filter_editing);

        // Valid filter, then invalid filter keeps last valid filter active
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        for ch in "proto==tls".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.active_filter_expr.as_deref(), Some("proto==tls"));
        assert_eq!(state.filtered_packet_indices().len(), 1);

        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        for ch in " bogus_token".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        assert!(state.filter_error.is_some());
        assert_eq!(
            state.filtered_packet_indices().len(),
            1,
            "last valid filter stays active while editing invalid expression"
        );
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

        // Clear filter -> `proto==dns` -> 0 packets -> clear
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        while !state.filter_input.is_empty() {
            state.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        for ch in "proto==dns".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.filtered_packet_indices().len(), 0);

        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        while !state.filter_input.is_empty() {
            state.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.filtered_packet_indices().len(), 1);

        // Mouse click on Tab 3 ("Flows") via stored hitbox
        let flows_rect = state
            .hitboxes
            .dashboard_tabs
            .iter()
            .find(|(t, _)| *t == Tab::Flows)
            .expect("flows hitbox")
            .1;
        state.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: flows_rect.x,
            row: flows_rect.y,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(state.active_tab, Tab::Flows);

        // Open Inspector via Enter, step through Tree fields (`j`/`k`/`l`), verify byte span highlight changes
        state.active_tab = Tab::Packets;
        state.expanded_layers.insert(1);
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));
        let pkt = state.selected_packet_row().expect("pkt").clone();
        let initial_span = state.active_tree_span(&pkt);
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        let child_span = state.active_tree_span(&pkt);
        assert_ne!(initial_span, child_span);

        // Test Inspector [2] Flow Graph DOT copy (`y`), save (`s`), SVG (`g`), wrap Tab/BackTab, and `'5'` no-op
        state.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        assert!(state
            .last_copied_dot
            .as_deref()
            .is_some_and(|d| d.contains("digraph")));
        state.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
        assert!(state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Saved DOT")));
        state.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        if std::path::Path::new("/usr/bin/dot").exists() {
            assert!(state
                .status_message
                .as_deref()
                .is_some_and(|m| m.contains("Rendered SVG")));
        }
        // Pressing '5' in 4-tab Inspector is a no-op
        state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Graph));
        // Tab / BackTab wraps across [1..=4]
        state.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));
        state.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Stream));
        state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));

        // Test Inspector [4] Follow Stream search input isolation
        state.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        assert!(state.stream_search_editing);
        for ch in "q12345psx".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        assert!(
            !state.should_quit,
            "typing 'q' in stream search MUST NOT quit"
        );
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Stream));
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.stream_search_query.as_deref(), Some("q12345psx"));

        // Esc returns to Dashboard, `q` quits
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Dashboard);
        state.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(state.should_quit);

        let mut state2 = AppState::new(sample_snapshot(), None);
        state2.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(state2.should_quit);
    }

    #[test]
    fn tab6_network_map_interactions_filters_layouts_exports_and_enter_jump() {
        let dir = TempDir::new().expect("tempdir");
        let mut state = AppState::new(sample_snapshot(), None).with_runtime_context(
            dir.path().to_path_buf(),
            false,
            None,
        );
        let mut terminal = Terminal::new(TestBackend::new(160, 45)).expect("tb");

        state.handle_key(KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE));
        assert_eq!(state.active_tab, Tab::NetworkMap);
        assert_eq!(state.netmap_layout, NetworkLayoutMode::SrcDstSplit);
        assert_eq!(state.netmap_filter, NetworkRoleFilter::All);
        assert_eq!(state.netmap_focus, NetworkPaneFocus::Nodes);

        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw tab6 split");
        let split_txt = buffer_text(&terminal);
        assert!(split_txt.contains("SOURCES (2)"));
        assert!(split_txt.contains("DESTINATIONS (2)"));

        // Toggle layout `l` -> Radial Hub
        state.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
        assert_eq!(state.netmap_layout, NetworkLayoutMode::RadialHub);
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw tab6 radial");
        assert!(buffer_text(&terminal).contains("Radial Hub"));

        // Cycle role filter `f`: All -> SourcesOnly -> DestinationsOnly -> All
        state.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
        assert_eq!(state.netmap_filter, NetworkRoleFilter::SourcesOnly);
        assert_eq!(state.filtered_netmap_nodes().len(), 2);
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw sources only");
        assert!(buffer_text(&terminal).contains("Interacting with 2 Destinations:"));

        // Switch focus Right -> Interactions, move down to 2nd interaction, then Left -> Nodes and j -> reset interaction cursor!
        state.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(state.netmap_focus, NetworkPaneFocus::Interactions);
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(state.selected_netmap_interaction, 1);

        state.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert_eq!(state.netmap_focus, NetworkPaneFocus::Nodes);
        state.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(state.selected_netmap_node, 1);
        assert_eq!(
            state.selected_netmap_interaction, 0,
            "changing Left node must reset Right interaction cursor to 0"
        );

        // Save full DOT (`s`), copy (`y`), render SVG (`g`)
        state.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        assert!(state
            .last_copied_dot
            .as_deref()
            .is_some_and(|d| d.contains("digraph pktwatch_network")));
        state.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
        assert!(dir.path().join("network_full.dot").exists());
        state.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        if std::path::Path::new("/usr/bin/dot").exists()
            || std::path::Path::new("/usr/bin/twopi").exists()
        {
            assert!(dir.path().join("network_full.svg").exists());
        }

        // Cycle filter to DestinationsOnly and check Contacted by K Sources header
        state.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
        assert_eq!(state.netmap_filter, NetworkRoleFilter::DestinationsOnly);
        terminal
            .draw(|f| render(f, &mut state))
            .expect("draw dsts only");
        assert!(buffer_text(&terminal).contains("Contacted by 2 Sources:"));

        // Enter on edge with matching TrackedFlow jumps to Per-Flow Inspector; Esc returns to Tab 6
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));
        assert_eq!(state.inspector_scope, InspectorScope::PerFlow);
        state.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Dashboard);
        assert_eq!(state.active_tab, Tab::NetworkMap);

        // Enter on edge WITHOUT a TrackedFlow applies Packet filter and switches to Tab 1
        state.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE)); // All
        state.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE)); // SourcesOnly
        state.selected_netmap_node = 1; // 10.0.2.25 -> 93.184.216.34 (no TrackedFlow in sample_snapshot)
        state.selected_netmap_interaction = 0;
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.active_tab, Tab::Packets);
        assert_eq!(
            state.active_filter_expr.as_deref(),
            Some("ip==10.0.2.25 and ip==93.184.216.34")
        );
    }

    #[test]
    fn inspector_tree_connectors_barchart_status_ttl_beacon_width_and_tab6_ipv4() {
        use crate::capture::{LinkType, RawPacket};
        use crate::decode::analyzer::ProtocolAnalyzer;
        use crate::decode::tcp_reassembly::ReassemblerConfig;
        use crate::incident::topology::{
            DeviceCategory, NetworkTopologySnapshot, TopologyEdge, TopologyNode, TrafficRole,
        };
        use std::time::{Duration, Instant};

        // 1. Build a real Ethernet + IPv4 + TCP SYN frame via build_packet_row -> check Tree connectors & Flags bit children at byte 47
        let mut frame = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst mac
            0xa4, 0x83, 0xe7, 0x00, 0x00, 0x01, // src mac
            0x08, 0x00, // EtherType IPv4
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00, // IPv4 hdr
            192, 168, 29, 123, // src ip
            140, 82, 114, 25, // dst ip
        ];
        // TCP header (20 B): sport=51001, dport=443, seq=1, ack=0, data_off=0x50, flags=0x02 (SYN)
        frame.extend_from_slice(&51001u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(0x02); // offset 14 + 20 + 13 = 47
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());

        let raw = RawPacket {
            index: 1,
            timestamp_ns: 1_000_000_000,
            link_type: LinkType::Ethernet,
            interface: Some("wlan0".to_string()),
            orig_len: u32::try_from(frame.len()).unwrap_or(54),
            data: frame,
        };
        let mut analyzer = ProtocolAnalyzer::new(ReassemblerConfig::default());
        let decoded = crate::decode::dissect_packet(&raw).expect("dissect tcp");
        let analysis = analyzer.process_packet(decoded);
        let tcp_row = crate::ui::build_packet_row(&raw, &analysis, 0);
        let tcp_layer_idx = tcp_row
            .layers
            .iter()
            .position(|l| l.title.starts_with("TCP "))
            .expect("tcp layer");
        let flags_field_idx = tcp_row.layers[tcp_layer_idx]
            .fields
            .iter()
            .position(|f| f.name == "Flags")
            .expect("flags field");
        assert_eq!(
            tcp_row.layers[tcp_layer_idx].fields[flags_field_idx]
                .children
                .len(),
            8
        );

        let mut snap = sample_snapshot();
        // Inject 8 protocols to verify top-6 descending BarChart + Other aggregation
        let proto_list = [
            ("TCP", 10),
            ("UDP", 6),
            ("TLS", 4),
            ("QUIC", 3),
            ("DNS", 3),
            ("HTTP", 2),
            ("ARP", 2),
            ("ICMP", 1),
        ];
        snap.packets.clear();
        snap.packets.push(tcp_row);
        for (proto, count) in proto_list {
            for _ in 0..count {
                let mut cloned = snap.packets[0].clone();
                cloned.proto = proto.to_string();
                snap.packets.push(cloned);
            }
        }
        // Check L2 alert (dst_ip unspecified, dst_port=0) and Tab 6 long IPv4s
        if let Some(a0) = snap.alerts.get_mut(0) {
            a0.rule_id = "BASELINE_NEW_MAC".to_string();
            a0.dst_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            a0.dst_port = 0;
        }
        snap.topology = NetworkTopologySnapshot {
            source_count: 1,
            destination_count: 1,
            bidirectional_count: 0,
            gateway_count: 1,
            edge_count: 1,
            nodes: vec![
                TopologyNode {
                    id: "192.168.29.1".to_string(),
                    ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 29, 1))),
                    mac: Some("00:11:22:33:44:01".to_string()),
                    vendor: Some("TP-Link".to_string()),
                    role: TrafficRole::Gateway,
                    category: DeviceCategory::Gateway,
                    label: "Gateway".to_string(),
                    process: None,
                    primary_sni: None,
                    asn_info: None,
                    country: None,
                    outgoing_dst_count: 0,
                    incoming_src_count: 0,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    flow_count: 0,
                    alert_count: 0,
                    last_seen_ns: 1,
                },
                TopologyNode {
                    id: "192.168.29.123".to_string(),
                    ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123))),
                    mac: None,
                    vendor: None,
                    role: TrafficRole::Source,
                    category: DeviceCategory::LocalHost,
                    label: "brave".to_string(),
                    process: None,
                    primary_sni: None,
                    asn_info: None,
                    country: None,
                    outgoing_dst_count: 1,
                    incoming_src_count: 0,
                    tx_bytes: 1200,
                    rx_bytes: 4000,
                    flow_count: 1,
                    alert_count: 0,
                    last_seen_ns: 1,
                },
                TopologyNode {
                    id: "140.82.114.25".to_string(),
                    ip: Some(IpAddr::V4(Ipv4Addr::new(140, 82, 114, 25))),
                    mac: None,
                    vendor: None,
                    role: TrafficRole::Destination,
                    category: DeviceCategory::ServerCloud,
                    label: "github.com".to_string(),
                    process: None,
                    primary_sni: Some("github.com".to_string()),
                    asn_info: None,
                    country: None,
                    outgoing_dst_count: 0,
                    incoming_src_count: 1,
                    tx_bytes: 4000,
                    rx_bytes: 1200,
                    flow_count: 1,
                    alert_count: 0,
                    last_seen_ns: 1,
                },
            ],
            edges: vec![TopologyEdge {
                src_id: "192.168.29.123".to_string(),
                dst_id: "140.82.114.25".to_string(),
                packets: 10,
                bytes: 5200,
                protocols: vec!["TLS".to_string()],
                top_ports: vec![443],
                top_sni: Some("github.com".to_string()),
                pqc_status: Some(PqcAuditStatus::PqcProtected),
                max_severity: None,
                last_seen_ns: 1,
                active_recent: true,
            }],
            source_mappings: Vec::new(),
        };

        let bar_items = compute_proto_bar_items(&snap.packets);
        assert_eq!(bar_items[0], ("TCP", 11)); // +1 from tcp_row
        assert_eq!(bar_items[1], ("UDP", 6));
        assert_eq!(bar_items.len(), 7);
        assert_eq!(bar_items[6], ("Other", 3)); // ARP(2) + ICMP(1)

        let mut state = AppState::new(snap, None);
        // Verify L2 alert card omits 0.0.0.0:0 and Tab 5 Confidence Meter not clipped
        state.active_tab = Tab::Alerts;
        let mut term110 = Terminal::new(TestBackend::new(110, 30)).expect("tb");
        term110
            .draw(|f| render(f, &mut state))
            .expect("draw alerts");
        let a_txt = buffer_text(&term110);
        assert!(a_txt.contains("BASELINE_NEW_MAC"));
        assert!(!a_txt.contains("0.0.0.0:0"));

        state.active_tab = Tab::Beacons;
        term110
            .draw(|f| render(f, &mut state))
            .expect("draw beacons");
        assert!(buffer_text(&term110).contains("Confidence Meter"));

        // Tab 6 Split + Radial render full IPv4 addresses untruncated at 120x35
        state.active_tab = Tab::NetworkMap;
        let mut term120 = Terminal::new(TestBackend::new(120, 35)).expect("tb120");
        term120
            .draw(|f| render(f, &mut state))
            .expect("draw split120");
        let s_txt = buffer_text(&term120);
        assert!(s_txt.contains("192.168.29.123"));
        assert!(s_txt.contains("140.82.114.25"));
        assert!(!s_txt.contains("192.168.29..."));

        state.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE));
        term120
            .draw(|f| render(f, &mut state))
            .expect("draw radial120");
        let r_txt = buffer_text(&term120);
        assert!(r_txt.contains("192.168.29.123"));
        assert!(r_txt.contains("140.82.114.25"));

        // status_message auto-clear on tab switch and TTL expiry
        state.set_status("Transient Notice");
        assert!(state.status_message.is_some());
        state.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        assert!(
            state.status_message.is_none(),
            "status_message clears on tab switch"
        );
        state.set_status("Timed Notice");
        state.status_set_at = Instant::now().checked_sub(Duration::from_secs(5));
        state.poll_async_status();
        assert!(
            state.status_message.is_none(),
            "status_message clears after TTL"
        );

        // Inspector [1] Unicode Tree connectors + expandable TCP Flags bit sub-fields
        state.expanded_layers.clear();
        state.expanded_layers.insert(tcp_layer_idx);
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.mode, UiMode::Inspector(InspectorTab::Tree));

        // Navigate tree cursor to TCP Flags field
        let vis = state.visible_tree_items(&state.snapshot.packets[0]);
        let flags_pos = vis
            .iter()
            .position(|it| *it == TreeCursorItem::Field(tcp_layer_idx, flags_field_idx))
            .expect("flags item pos");
        state.tree_cursor = flags_pos;
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert!(state
            .expanded_fields
            .contains(&(tcp_layer_idx, flags_field_idx)));

        term120.draw(|f| render(f, &mut state)).expect("draw tree");
        let tree_txt = buffer_text(&term120);
        assert!(tree_txt.contains("├─ ") || tree_txt.contains("└─ "));
        assert!(tree_txt.contains("│  "));
        assert!(tree_txt.contains("SYN"));

        // Step down into SYN child and verify active_tree_span targets l4_off + 13 (47, len=1)
        let pkt_ref = state.snapshot.packets[0].clone();
        let vis_after = state.visible_tree_items(&pkt_ref);
        let syn_pos = vis_after
            .iter()
            .position(|it| matches!(it, TreeCursorItem::SubField(l, f, 6) if *l == tcp_layer_idx && *f == flags_field_idx))
            .expect("syn bit child pos");
        state.tree_cursor = syn_pos;
        assert_eq!(state.active_tree_span(&pkt_ref), Some(ByteSpan::new(47, 1)));
    }
}
