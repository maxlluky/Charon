//! Drawing of the terminal user interface.

use std::time::Duration;

use charon_core::{Conn, Monitor, TlsRecord};
use charon_proto::fmt::{self, bytes, rate};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize as _},
    text::{Line, Span},
    widgets::{Block, Cell, Paragraph, Row, Table, TableState},
};

use super::{Pane, Tui};

const STATUS_TTL: Duration = Duration::from_secs(5);
/// Lines shown per plaintext record before it is cut off.
const MAX_LINES_PER_RECORD: usize = 40;
const HELP: &str =
    " ↑↓ select  Tab/1-3 view  PgUp/PgDn scroll  b block  c capture  s sort  l loopback  q quit";

pub(super) fn draw(frame: &mut Frame, tui: &mut Tui, monitor: &Monitor) {
    let [header, procs, detail, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Percentage(40),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .areas(frame.area());

    draw_header(frame, monitor, header);
    draw_procs(frame, tui, monitor, procs);
    match tui.pane {
        Pane::Conns => draw_conns(frame, tui, monitor, detail),
        Pane::Plaintext => draw_plaintext(frame, tui, monitor, detail),
        Pane::Rules => draw_rules(frame, tui, monitor, detail),
    }
    draw_footer(frame, tui, monitor, footer);
}

fn draw_header(frame: &mut Frame, monitor: &Monitor, area: Rect) {
    let procs = monitor.procs();
    let tx: f64 = procs.values().map(|p| p.tx_rate).sum();
    let rx: f64 = procs.values().map(|p| p.rx_rate).sum();
    let open = monitor.conns().filter(|c| c.closed_at.is_none()).count();
    let line = Line::from(vec![
        " Charon ".bold().reversed(),
        format!(
            "  {} processes  {} connections  ↑ {}  ↓ {}  ",
            procs.len(),
            open,
            rate(tx),
            rate(rx)
        )
        .into(),
        match monitor.tls_libs().len() {
            0 => "TLS plaintext: off".fg(Color::DarkGray),
            n => format!("TLS plaintext: {n} libraries").fg(Color::Green),
        },
    ]);
    frame.render_widget(line, area);
}

fn right(text: String) -> Cell<'static> {
    Cell::from(Line::from(text).right_aligned())
}

fn count(n: usize) -> String {
    if n == 0 {
        "–".to_owned()
    } else {
        n.to_string()
    }
}

fn draw_procs(frame: &mut Frame, tui: &Tui, monitor: &Monitor, area: Rect) {
    let order = tui.order(monitor);
    let rows = order.iter().map(|pid| {
        let proc = &monitor.procs()[pid];
        let state = if proc.blocked {
            format!("BLOCKED ({} dropped)", proc.dropped)
        } else {
            proc.exe.clone().unwrap_or_default()
        };
        let row = Row::new([
            right(pid.to_string()),
            Cell::from(proc.name.clone()),
            right(bytes(proc.tx)),
            right(bytes(proc.rx)),
            right(rate(proc.tx_rate)),
            right(rate(proc.rx_rate)),
            right(proc.open_conns.to_string()),
            right(count(proc.tls.len())),
            Cell::from(state),
        ]);
        if proc.blocked {
            row.fg(Color::Red)
        } else if proc.tx_rate + proc.rx_rate > 0.0 {
            row
        } else {
            row.fg(Color::Gray)
        }
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(22),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Fill(1),
        ],
    )
    .header(
        Row::new([
            "    PID",
            "Process",
            "↑ sent",
            "↓ received",
            "       ↑/s",
            "       ↓/s",
            "Conns",
            "Plaintext",
            "Program",
        ])
        .bold(),
    )
    .row_highlight_style(Style::new().reversed())
    .block(Block::bordered().title(format!(" Processes · by {} ", tui.sort.label())));

    let selected = tui
        .selected
        .and_then(|pid| order.iter().position(|&p| p == pid));
    let mut state = TableState::default().with_selected(selected);
    frame.render_stateful_widget(table, area, &mut state);
}

/// Frame of the lower pane, with the pane tabs as its title.
fn detail_block(tui: &Tui, monitor: &Monitor) -> Block<'static> {
    let tab = |pane: Pane, label: &'static str| {
        if tui.pane == pane {
            Span::from(label).bold().reversed()
        } else {
            Span::from(label)
        }
    };
    let name = tui
        .selected
        .and_then(|pid| Some(format!("{} ({pid})", monitor.procs().get(&pid)?.name)))
        .unwrap_or_default();
    Block::bordered().title(Line::from(vec![
        " ".into(),
        tab(Pane::Conns, " 1 Connections "),
        " ".into(),
        tab(Pane::Plaintext, " 2 Plaintext "),
        " ".into(),
        tab(Pane::Rules, " 3 Rules "),
        format!("  {name} ").into(),
    ]))
}

fn draw_conns(frame: &mut Frame, tui: &mut Tui, monitor: &Monitor, area: Rect) {
    // Open connections first, then by bytes sent.
    let mut conns: Vec<&Conn> = monitor
        .conns()
        .filter(|c| Some(c.pid) == tui.selected)
        .collect();
    conns.sort_by_key(|c| (c.closed_at.is_some(), std::cmp::Reverse(c.tx), c.port));

    let visible = area.height.saturating_sub(3) as usize;
    tui.scroll = tui.scroll.min(conns.len().saturating_sub(visible));

    let rows = conns.iter().skip(tui.scroll).map(|conn| {
        let row = Row::new([
            Cell::from(fmt::proto(conn.proto)),
            Cell::from(monitor.host(&conn.remote).unwrap_or("").to_owned()),
            Cell::from(format!("{}:{}", conn.remote, conn.port)),
            right(bytes(conn.tx)),
            right(bytes(conn.rx)),
            right(rate(conn.tx_rate)),
            right(rate(conn.rx_rate)),
            Cell::from(if conn.dropped > 0 {
                format!("{} dropped", conn.dropped)
            } else if conn.closed_at.is_some() {
                "closed".to_owned()
            } else {
                "open".to_owned()
            }),
        ]);
        if conn.dropped > 0 {
            row.fg(Color::Red)
        } else if conn.closed_at.is_some() {
            row.fg(Color::DarkGray)
        } else {
            row
        }
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Fill(3),
            Constraint::Fill(2),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new([
            "Proto",
            "Hostname",
            "Address",
            "↑ sent",
            "↓ received",
            "       ↑/s",
            "       ↓/s",
            "Status",
        ])
        .bold(),
    )
    .block(detail_block(tui, monitor));
    frame.render_widget(table, area);
}

fn draw_plaintext(frame: &mut Frame, tui: &mut Tui, monitor: &Monitor, area: Rect) {
    let block = detail_block(tui, monitor);
    let inner = block.inner(area);
    let height = inner.height as usize;
    let width = (inner.width as usize).max(20);

    let records = tui
        .selected
        .and_then(|pid| monitor.procs().get(&pid))
        .map(|proc| &proc.tls);
    let mut lines: Vec<Line> = Vec::new();
    match records {
        Some(records) if !records.is_empty() => {
            // Newest records are at the bottom; render only as far back as
            // the window and scroll position reach.
            let mut chunks = Vec::new();
            let mut total = 0;
            for record in records.iter().rev() {
                let chunk = record_lines(record, width);
                total += chunk.len();
                chunks.push(chunk);
                if total >= height + tui.scroll {
                    break;
                }
            }
            tui.scroll = tui.scroll.min(total.saturating_sub(height));
            lines.extend(chunks.into_iter().rev().flatten());
            let end = lines.len() - tui.scroll;
            lines.truncate(end);
            lines.drain(..end.saturating_sub(height));
        }
        _ => {
            lines.push(Line::from(
                "No plaintext captured for this process yet.".fg(Color::DarkGray),
            ));
            lines.push(Line::from(
                "Captured are programs using OpenSSL, GnuTLS or NSS as system libraries."
                    .fg(Color::DarkGray),
            ));
        }
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// Formats one captured TLS read or write: a header line and the payload.
fn record_lines(record: &TlsRecord, width: usize) -> Vec<Line<'static>> {
    let color = if record.outgoing {
        Color::Yellow
    } else {
        Color::Cyan
    };
    let header = fmt::tls_header(
        record.outgoing,
        record.time,
        record.total,
        record.data.len(),
        &record.comm,
    );
    let mut lines = vec![Line::from(header.fg(color).bold())];

    let body = fmt::payload_lines(&record.data, width);
    let cut = body.len() > MAX_LINES_PER_RECORD;
    lines.extend(body.into_iter().take(MAX_LINES_PER_RECORD).map(Line::from));
    if cut {
        lines.push(Line::from("  … truncated".fg(Color::DarkGray)));
    }
    lines.push(Line::default());
    lines
}

fn draw_rules(frame: &mut Frame, tui: &Tui, monitor: &Monitor, area: Rect) {
    let mut lines: Vec<Line> = monitor
        .rules()
        .into_iter()
        .enumerate()
        .map(|(i, rule)| {
            let line = Line::from(format!("  {rule}")).fg(Color::Red);
            if i == tui.selected_rule {
                line.reversed()
            } else {
                line
            }
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::from(
            "No programs blocked. Select a process and press b.".fg(Color::DarkGray),
        ));
    }
    if !monitor.warnings().is_empty() {
        lines.push(Line::default());
        lines.push(Line::from("Startup warnings:".bold()));
        for warning in monitor.warnings() {
            lines.push(Line::from(format!("  {warning}")).fg(Color::Yellow));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).block(detail_block(tui, monitor)),
        area,
    );
}

fn draw_footer(frame: &mut Frame, tui: &Tui, monitor: &Monitor, area: Rect) {
    let warnings = monitor.warnings().len();
    let line = match &tui.status {
        Some((text, at)) if at.elapsed() < STATUS_TTL => Line::from(format!(" {text}")).bold(),
        _ if warnings > 0 && tui.pane != Pane::Rules => Line::from(vec![
            format!(" {warnings} warnings under 3 ").fg(Color::Yellow),
            HELP.fg(Color::DarkGray),
        ]),
        _ => Line::from(HELP.fg(Color::DarkGray)),
    };
    frame.render_widget(line, area);
}
