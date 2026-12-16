use std::cmp::min;

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row, Sparkline,
    Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

use crate::config::Severity;
use crate::decode::pqc::PqcAuditStatus;
use crate::incident::storyboard::IncidentStoryboard;
use crate::ui::{format_bytes, format_rtt, group_pqc_sessions, AppState, Tab};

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

pub fn render(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    let compact = area.height < 28;
    let [header_area, tabs_area, body_area, footer_area] = Layout::vertical([
        Constraint::Length(if compact { 3 } else { 4 }),
        Constraint::Length(if compact { 1 } else { 3 }),
        Constraint::Min(8),
        Constraint::Length(if compact { 1 } else { 3 }),
    ])
    .areas(area);

    frame.render_widget(Block::default().style(Style::default().bg(BG_BASE)), area);
    render_header(frame, header_area, state, compact);
    render_tabs(frame, tabs_area, state, compact);

    match state.active_tab {
        Tab::Packets => render_packets_tab(frame, body_area, state),
        Tab::Alerts => render_alerts_tab(frame, body_area, state),
        Tab::Flows => render_flows_tab(frame, body_area, state),
        Tab::Pqc => render_pqc_tab(frame, body_area, state),
        Tab::Beacons => render_beacons_tab(frame, body_area, state),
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

    let max_src = usize::from(left_area.width).saturating_sub(26).max(8);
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

fn render_tabs(frame: &mut Frame<'_>, area: Rect, state: &AppState, compact: bool) {
    let narrow = area.width < 102;
    let titles: Vec<Line<'_>> = Tab::ALL
        .iter()
        .map(|&t| {
            let base = if narrow { t.short_title() } else { t.title() };
            let label = match t {
                Tab::Alerts if !state.snapshot.alerts.is_empty() => {
                    format!("{base} ({})", state.snapshot.alerts.len())
                }
                Tab::Beacons if !state.snapshot.beacons.is_empty() => {
                    format!("{base} ({})", state.snapshot.beacons.len())
                }
                _ => base.to_string(),
            };
            Line::from(Span::styled(label, Style::default().fg(TEXT_SUBTLE)))
        })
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
                format!("  ERR: {err}"),
                Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
            ));
        }
        Line::from(spans)
    } else {
        let mut spans = Vec::new();
        if let Some(expr) = &state.active_filter_expr {
            spans.push(Span::styled(
                format!(" [Filter: {expr}] "),
                Style::default().fg(EMERALD).add_modifier(Modifier::BOLD),
            ));
        }
        spans.push(Span::styled(
            " 1-5/Tab",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Tabs ", Style::default().fg(TEXT_DIM)));
        spans.push(Span::styled(
            "j/k",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Nav ", Style::default().fg(TEXT_DIM)));
        spans.push(Span::styled(
            "/",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Filter ", Style::default().fg(TEXT_DIM)));
        spans.push(Span::styled(
            "Enter",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Inspect ", Style::default().fg(TEXT_DIM)));
        spans.push(Span::styled(
            "Space",
            Style::default().fg(BLUE).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(":Pause ", Style::default().fg(TEXT_DIM)));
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
                .border_style(Style::default().fg(if state.filter_editing {
                    CYAN
                } else {
                    BORDER_MUTED
                }))
                .style(Style::default().bg(BG_MANTLE)),
        );
    }
    frame.render_widget(para, area);
}

fn render_packets_tab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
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
                    "TLS" => MAUVE,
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

    if let Some(d_area) = detail_area {
        let selected_pkt = filtered
            .get(state.selected_packet)
            .and_then(|&idx| state.snapshot.packets.get(idx));

        let [tree_area, hex_area] = if d_area.width >= 96 {
            Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)])
                .areas(d_area)
        } else {
            Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                .areas(d_area)
        };

        render_protocol_tree(frame, tree_area, selected_pkt, state);
        render_hex_dump(frame, hex_area, selected_pkt, state);
    }
}

fn render_protocol_tree(
    frame: &mut Frame<'_>,
    area: Rect,
    pkt: Option<&crate::ui::PacketRowSnapshot>,
    state: &AppState,
) {
    let block = panel_block(
        "Protocol Dissection Tree (h/l: layer, Enter: toggle)",
        false,
    );
    let Some(p) = pkt else {
        let empty = Paragraph::new("No packet selected").block(block);
        frame.render_widget(empty, area);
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
            for (k, v) in &layer.fields {
                items.push(ListItem::new(Line::from(vec![
                    Span::styled(format!("   {k}: "), Style::default().fg(TEXT_DIM)),
                    Span::styled(v.clone(), Style::default().fg(TEXT_PRIMARY)),
                ])));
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

fn render_hex_dump(
    frame: &mut Frame<'_>,
    area: Rect,
    pkt: Option<&crate::ui::PacketRowSnapshot>,
    state: &AppState,
) {
    let block = panel_block("Hex / ASCII Payload Viewer", false);
    let inner = block.inner(area);
    let inner_w = inner.width;
    let inner_h = inner.height;
    let Some(p) = pkt else {
        let empty = Paragraph::new("No bytes to display").block(block);
        frame.render_widget(empty, area);
        return;
    };

    let highlight_range = p
        .layers
        .get(state.selected_layer)
        .and_then(|l| l.byte_range);

    let bytes_per_row: usize = if inner_w >= 72 { 16 } else { 8 };
    let scroll_y = highlight_range
        .map(|(start, _)| {
            let target_row = u16::try_from(start / bytes_per_row).unwrap_or(u16::MAX);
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
            let in_highlight = highlight_range.is_some_and(|(s, e)| abs_off >= s && abs_off < e);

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
            let in_highlight = highlight_range.is_some_and(|(s, e)| abs_off >= s && abs_off < e);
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

fn render_alerts_tab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let alerts = &state.snapshot.alerts;
    if alerts.is_empty() {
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
        format!("Alerts & Incident Storyboards ({} active)", alerts.len()),
        true,
    );
    let inner = outer_block.inner(cards_area);
    frame.render_widget(outer_block, cards_area);

    let card_height: u16 = 5;
    let visible_cards = usize::from(inner.height / card_height).max(1);
    let selected = state.selected_alert.min(alerts.len().saturating_sub(1));
    let start = if selected >= visible_cards {
        selected.saturating_sub(visible_cards.saturating_sub(1))
    } else {
        0
    };
    let end = min(alerts.len(), start.saturating_add(visible_cards));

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
        if let Some(sb) = alerts.get(idx) {
            render_incident_card(frame, card_rect, sb, idx == selected);
        }
        y = y.saturating_add(h);
    }

    if let Some(d_area) = detail_area {
        if let Some(sb) = alerts.get(selected) {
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
            format!("  {} -> {}:{}", sb.src_ip, sb.dst_ip, sb.dst_port),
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

fn render_flows_tab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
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
            Row::new(vec![
                Cell::from((rank + 1).to_string()).style(Style::default().fg(TEXT_DIM)),
                Cell::from(format!(
                    "{}:{} -> {}:{}",
                    flow.client_ip, flow.client_port, flow.server_ip, flow.server_port
                ))
                .style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(flow.proto.as_str()).style(Style::default().fg(CYAN)),
                Cell::from(pid_exe).style(Style::default().fg(if flow.process.is_some() {
                    EMERALD
                } else {
                    TEXT_DIM
                })),
                Cell::from(truncate_str(sni, 22)).style(Style::default().fg(MAUVE)),
                Cell::from(flow.packets.to_string()).style(Style::default().fg(TEXT_SUBTLE)),
                Cell::from(format_bytes(flow.bytes)).style(Style::default().fg(TEXT_PRIMARY)),
                Cell::from(bar).style(Style::default().fg(BLUE)),
                Cell::from(format_rtt(flow.rtt_ns)).style(Style::default().fg(CYAN)),
                Cell::from(flow.retransmissions.to_string()).style(Style::default().fg(retx_color)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Min(26),
        Constraint::Length(6),
        Constraint::Length(16),
        Constraint::Length(20),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(11),
        Constraint::Length(9),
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
                                "RTT={} | Retransmissions={} | DupACKs={} | OutOfOrder={}",
                                format_rtt(flow.rtt_ns),
                                flow.retransmissions,
                                flow.duplicate_acks,
                                flow.out_of_order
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

fn render_pqc_tab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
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
}

fn render_beacons_tab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let beacons = &state.snapshot.beacons;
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

    let rows: Vec<Row<'_>> = beacons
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
        Constraint::Length(13),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(panel_block(
            format!("C2 Beacon Monitor ({} periodic tuples)", beacons.len()),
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
    if !beacons.is_empty() {
        tbl_state.select(Some(
            state.selected_beacon.min(beacons.len().saturating_sub(1)),
        ));
    }
    frame.render_stateful_widget(table, tbl_area, &mut tbl_state);

    if let Some(d_area) = det_area {
        if let Some(b) = beacons.get(state.selected_beacon) {
            let e = &b.eval;
            let lines = vec![
                Line::from(vec![
                    Span::styled("Target: ", Style::default().fg(BLUE).add_modifier(Modifier::BOLD)),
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
                    Span::styled("Timing / Size: ", Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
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
                    Span::styled("Composite Score: ", Style::default().fg(AMBER).add_modifier(Modifier::BOLD)),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    use crate::attribution::ProcessInfo;
    use crate::config::PacketFilterTarget;
    use crate::decode::pqc::PqcAuditStatus;
    use crate::detect::beacon::{BeaconEvaluation, BeaconTuple};
    use crate::incident::TrackedFlow;
    use crate::ui::{
        BeaconSnapshotRow, PacketRowSnapshot, ProtocolLayerNode, UiSnapshot, UiTlsSession,
    };
    use crate::{PqcPostureSummary, TlsSessionSummary};

    fn sample_snapshot() -> UiSnapshot {
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15));
        let server_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let raw_bytes = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x3c, 0x16, 0x03, 0x01, 0x00, 0x20, b'H', b'E', b'L', b'L', b'O',
        ];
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
                raw_bytes,
                layers: vec![
                    ProtocolLayerNode {
                        title: "Frame #1".to_string(),
                        byte_range: Some((0, 28)),
                        fields: vec![("Wire Len".to_string(), "1320 B".to_string())],
                    },
                    ProtocolLayerNode {
                        title: "TLS Handshake [PQC_PROTECTED]".to_string(),
                        byte_range: Some((18, 28)),
                        fields: vec![
                            ("SNI".to_string(), "pqc.example.com".to_string()),
                            ("JA4".to_string(), "t13d0306h2_abc_def".to_string()),
                        ],
                    },
                ],
                filter_target: PacketFilterTarget {
                    src_ip: Some(client_ip),
                    dst_ip: Some(server_ip),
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
                retransmissions: 2,
                duplicate_acks: 1,
                out_of_order: 0,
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
    fn test_backend_renders_all_5_tabs_compact_and_wide_without_panics() {
        for (width, height) in [(80u16, 24u16), (160u16, 45u16)] {
            for state_snap in [UiSnapshot::default(), sample_snapshot()] {
                let mut state = AppState::new(state_snap, None);
                for tab in Tab::ALL {
                    state.active_tab = tab;
                    let backend = TestBackend::new(width, height);
                    let mut terminal = Terminal::new(backend).expect("test backend");
                    terminal
                        .draw(|frame| render(frame, &state))
                        .expect("render collapsed");

                    // Toggle Enter detail inspection and render again
                    state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                    terminal
                        .draw(|frame| render(frame, &state))
                        .expect("render expanded");
                }
            }
        }

        // Verify key domain text appears in rendered buffers at 160x45
        let mut state = AppState::new(sample_snapshot(), None);
        let backend = TestBackend::new(160, 45);
        let mut terminal = Terminal::new(backend).expect("wide backend");

        terminal.draw(|f| render(f, &state)).expect("tab 1");
        let t1 = buffer_text(&terminal);
        assert!(t1.contains("pqc.example.com"));
        assert!(t1.contains("Hex / ASCII"));

        state.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &state)).expect("tab 2");
        let t2 = buffer_text(&terminal);
        assert!(t2.contains("C2_BEACON_SUSPECTED"));
        assert!(t2.contains("4182"));
        assert!(t2.contains("evidence/alert_0001_C2_BEACON_SUSPECTED.pcap"));

        state.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &state)).expect("tab 3");
        let t3 = buffer_text(&terminal);
        assert!(t3.contains("4182/python3"));
        assert!(t3.contains("2.50ms"));

        state.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &state)).expect("tab 4");
        let t4 = buffer_text(&terminal);
        assert!(t4.contains("PQC_PROTECTED"));
        assert!(t4.contains("PQC_DOWNGRADE"));

        state.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE));
        terminal.draw(|f| render(f, &state)).expect("tab 5");
        let t5 = buffer_text(&terminal);
        assert!(t5.contains("evil-c2.test"));
        assert!(t5.contains("0.89"));
    }

    #[test]
    fn keyboard_controls_filter_pause_navigation_and_quit() {
        let mut state = AppState::new(sample_snapshot(), None);
        assert_eq!(state.active_tab, Tab::Packets);

        state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(state.active_tab, Tab::Alerts);
        state.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(state.active_tab, Tab::Packets);

        // Pause toggle
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert!(state.paused);
        state.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        assert!(!state.paused);

        // Live display filter edit (`/` -> `proto==tls` -> Enter)
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        assert!(state.filter_editing);
        for ch in "proto==dns".chars() {
            state.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(!state.filter_editing);
        assert_eq!(state.active_filter_expr.as_deref(), Some("proto==dns"));
        assert_eq!(state.filtered_packet_indices().len(), 0);

        // Clear filter
        state.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        while !state.filter_input.is_empty() {
            state.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        state.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.filtered_packet_indices().len(), 1);

        // Quit with q or Ctrl+C
        state.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(state.should_quit);

        let mut state2 = AppState::new(sample_snapshot(), None);
        state2.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(state2.should_quit);
    }
}
