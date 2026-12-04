//! Terminal user interface: view state and input handling. Drawing is in
//! [`view`].

mod view;

use std::time::{Duration, Instant};

use anyhow::Result;
use charon_core::Monitor;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

const PAGE: usize = 10;
const INPUT_POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Sent,
    Rate,
    Name,
    Pid,
}

impl Sort {
    fn next(self) -> Self {
        match self {
            Self::Sent => Self::Rate,
            Self::Rate => Self::Name,
            Self::Name => Self::Pid,
            Self::Pid => Self::Sent,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Rate => "Rate",
            Self::Name => "Name",
            Self::Pid => "PID",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pane {
    Conns,
    Plaintext,
    Rules,
}

/// What the user is looking at.
struct Tui {
    selected: Option<u32>,
    selected_rule: usize,
    sort: Sort,
    pane: Pane,
    /// Scroll position of the lower pane: rows from the top (connections) or
    /// lines back from the newest entry (plaintext).
    scroll: usize,
    status: Option<(String, Instant)>,
}

/// Runs the interface until the user quits.
pub fn run(monitor: &mut Monitor) -> Result<()> {
    let mut tui = Tui {
        selected: None,
        selected_rule: 0,
        sort: Sort::Sent,
        pane: Pane::Conns,
        scroll: 0,
        status: None,
    };
    let mut terminal = ratatui::init();
    let result = (|| {
        loop {
            monitor.update();
            tui.keep_selection_valid(monitor);
            terminal.draw(|frame| view::draw(frame, &mut tui, monitor))?;
            if event::poll(INPUT_POLL)?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
                && tui.on_key(monitor, key)
            {
                return Ok(());
            }
        }
    })();
    ratatui::restore();
    result
}

impl Tui {
    /// Process ids in display order.
    fn order(&self, monitor: &Monitor) -> Vec<u32> {
        let procs = monitor.procs();
        let mut order: Vec<u32> = procs.keys().copied().collect();
        match self.sort {
            Sort::Sent => order.sort_by_key(|pid| std::cmp::Reverse(procs[pid].tx)),
            Sort::Rate => order.sort_by(|a, b| {
                let rate = |pid: &u32| procs[pid].tx_rate + procs[pid].rx_rate;
                rate(b)
                    .total_cmp(&rate(a))
                    .then(procs[b].tx.cmp(&procs[a].tx))
            }),
            Sort::Name => order.sort_by_key(|pid| procs[pid].name.to_lowercase()),
            Sort::Pid => {}
        }
        order
    }

    fn keep_selection_valid(&mut self, monitor: &Monitor) {
        if self
            .selected
            .is_none_or(|pid| !monitor.procs().contains_key(&pid))
        {
            self.selected = self.order(monitor).first().copied();
        }
        self.selected_rule = self
            .selected_rule
            .min(monitor.rules().len().saturating_sub(1));
    }

    fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some((text.into(), Instant::now()));
    }

    fn set_pane(&mut self, pane: Pane) {
        self.pane = pane;
        self.scroll = 0;
    }

    /// Returns `true` to quit.
    fn on_key(&mut self, monitor: &mut Monitor, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(monitor, -1),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(monitor, 1),
            KeyCode::Tab => self.set_pane(match self.pane {
                Pane::Conns => Pane::Plaintext,
                Pane::Plaintext => Pane::Rules,
                Pane::Rules => Pane::Conns,
            }),
            KeyCode::Char('1') => self.set_pane(Pane::Conns),
            KeyCode::Char('2') => self.set_pane(Pane::Plaintext),
            KeyCode::Char('3') => self.set_pane(Pane::Rules),
            // The plaintext pane scrolls back from the newest entry.
            KeyCode::PageUp if self.pane == Pane::Plaintext => self.scroll += PAGE,
            KeyCode::PageDown if self.pane == Pane::Plaintext => {
                self.scroll = self.scroll.saturating_sub(PAGE);
            }
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(PAGE),
            KeyCode::PageDown => self.scroll += PAGE,
            KeyCode::End | KeyCode::Home => self.scroll = 0,
            KeyCode::Char('b') => self.toggle_block(monitor),
            KeyCode::Char('c') => match self.selected {
                Some(pid) => {
                    let outcome = monitor.toggle_capture(pid, None, None);
                    self.set_status(outcome);
                }
                None => self.set_status("No process selected"),
            },
            KeyCode::Char('s') => self.sort = self.sort.next(),
            KeyCode::Char('l') => {
                let on = !monitor.show_local();
                monitor.set_show_local(on);
                self.set_status(if on {
                    "Showing local traffic (loopback)"
                } else {
                    "Hiding local traffic (loopback)"
                });
            }
            _ => {}
        }
        false
    }

    fn move_selection(&mut self, monitor: &Monitor, delta: isize) {
        if self.pane == Pane::Rules {
            self.selected_rule = step(self.selected_rule, delta, monitor.rules().len());
            return;
        }
        let order = self.order(monitor);
        let current = self
            .selected
            .and_then(|pid| order.iter().position(|&p| p == pid))
            .unwrap_or(0);
        self.selected = order.get(step(current, delta, order.len())).copied();
        self.scroll = 0;
    }

    /// Blocks or unblocks the selected process's program or, in the rules
    /// pane, the selected rule.
    fn toggle_block(&mut self, monitor: &mut Monitor) {
        let exe = if self.pane == Pane::Rules {
            monitor.rules().get(self.selected_rule).cloned()
        } else {
            self.selected
                .and_then(|pid| monitor.procs().get(&pid))
                .and_then(|proc| proc.exe.clone())
        };
        match exe {
            Some(exe) => {
                let outcome = monitor.toggle_block(&exe).describe(&exe);
                self.set_status(outcome);
            }
            None => self.set_status("Program path unknown, cannot block"),
        }
    }
}

/// Moves an index by `delta` within a list of `len` entries.
fn step(current: usize, delta: isize, len: usize) -> usize {
    current
        .saturating_add_signed(delta)
        .min(len.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_stays_in_bounds() {
        assert_eq!(step(0, -1, 3), 0);
        assert_eq!(step(2, 1, 3), 2);
        assert_eq!(step(1, 1, 3), 2);
        assert_eq!(step(0, 5, 0), 0);
    }

    #[test]
    fn sort_cycles_through_all_orders() {
        let mut sort = Sort::Sent;
        for _ in 0..4 {
            sort = sort.next();
        }
        assert!(sort == Sort::Sent);
    }
}
