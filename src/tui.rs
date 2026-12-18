use crate::types::{
    DestinationSummary, DetectedDependency, EventOrigin, Finding, HookCoverage, PositiveControl,
    RuntimeEvent, Severity,
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs};
use ratatui::{Frame, Terminal};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, IsTerminal, Stdout};
use std::time::{Duration, Instant};

const MAX_EVENT_BUFFER: usize = 500;
const TAB_TITLES: [&str; 5] = [
    "[1] Overview",
    "[2] API Monitor",
    "[3] Findings",
    "[4] Network & Deps",
    "[5] Hooks",
];

#[derive(Debug, Clone)]
pub struct LiveEventRow {
    pub seq: u64,
    pub time: String,
    pub category: String,
    pub event: String,
    pub origin: EventOrigin,
    pub summary: String,
    pub is_alert: bool,
}

#[derive(Debug, Clone)]
pub struct LiveSessionMeta {
    pub session_id: String,
    pub package: String,
    pub pid: u32,
    pub attach_mode: String,
    pub serial: String,
    pub model: String,
    pub abi: String,
    pub android_release: String,
    pub sdk_int: u32,
    pub root_mode: String,
    pub frida_version: String,
    pub max_duration_secs: u64,
}

pub struct LiveConsoleState {
    pub meta: LiveSessionMeta,
    pub events: VecDeque<LiveEventRow>,
    pub findings: Vec<Finding>,
    pub controls: Vec<PositiveControl>,
    pub dependencies: Vec<DetectedDependency>,
    pub destinations: Vec<DestinationSummary>,
    pub hooks: Vec<HookCoverage>,
    pub total_received: u64,
    pub total_persisted: u64,
    pub total_throttled: u64,
    pub total_malformed: u64,
    pub eps: f64,
    pub active_tab: usize,
    pub paused: bool,
    /// Offset from the bottom (newest) of the live stream (Tabs 0 & 1).
    pub stream_scroll: usize,
    /// Offset from the top of list tables (Tabs 2, 3, 4).
    pub table_scroll: usize,
    eps_timestamps: VecDeque<Instant>,
}

impl LiveConsoleState {
    pub fn new(meta: LiveSessionMeta) -> Self {
        Self {
            meta,
            events: VecDeque::with_capacity(MAX_EVENT_BUFFER),
            findings: Vec::new(),
            controls: Vec::new(),
            dependencies: Vec::new(),
            destinations: Vec::new(),
            hooks: Vec::new(),
            total_received: 0,
            total_persisted: 0,
            total_throttled: 0,
            total_malformed: 0,
            eps: 0.0,
            active_tab: 0,
            paused: false,
            stream_scroll: 0,
            table_scroll: 0,
            eps_timestamps: VecDeque::new(),
        }
    }

    pub fn record_event(&mut self, ev: &RuntimeEvent, now: Instant, alert_added: bool) {
        self.eps_timestamps.push_back(now);
        self.prune_eps(now);

        if self.paused {
            return;
        }
        if self.events.len() >= MAX_EVENT_BUFFER {
            self.events.pop_front();
        }
        self.events.push_back(LiveEventRow {
            seq: ev.seq,
            time: ev.timestamp.format("%H:%M:%S").to_string(),
            category: ev.category.clone(),
            event: ev.event.clone(),
            origin: ev.origin,
            summary: summarize_event_fields(ev),
            is_alert: alert_added || is_high_signal_event(ev),
        });
    }

    pub fn refresh_eps(&mut self, now: Instant) {
        self.prune_eps(now);
    }

    fn prune_eps(&mut self, now: Instant) {
        while let Some(front) = self.eps_timestamps.front() {
            if now.duration_since(*front) > Duration::from_secs(5) {
                self.eps_timestamps.pop_front();
            } else {
                break;
            }
        }
        self.eps = self.eps_timestamps.len() as f64 / 5.0;
    }

    pub fn sync_verifier_snapshots(
        &mut self,
        findings_map: &BTreeMap<String, Finding>,
        controls_map: &BTreeMap<String, PositiveControl>,
        deps_map: &BTreeMap<(String, String), DetectedDependency>,
        dests_map: &BTreeMap<String, DestinationSummary>,
        hooks_map: &BTreeMap<String, HookCoverage>,
    ) {
        let mut f: Vec<Finding> = findings_map.values().cloned().collect();
        f.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        self.findings = f;

        self.controls = controls_map.values().cloned().collect();
        self.dependencies = deps_map.values().cloned().collect();

        let mut d: Vec<DestinationSummary> = dests_map.values().cloned().collect();
        d.sort_by_key(|a| std::cmp::Reverse(a.total_requests));
        self.destinations = d;

        self.hooks = hooks_map.values().cloned().collect();
    }

    pub fn severity_counts(&self) -> (usize, usize, usize, usize) {
        let mut crit = 0;
        let mut high = 0;
        let mut med = 0;
        let mut low = 0;
        for f in &self.findings {
            match f.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Medium => med += 1,
                Severity::Low | Severity::Info => low += 1,
            }
        }
        (crit, high, med, low)
    }

    pub fn clear_events(&mut self) {
        self.events.clear();
        self.stream_scroll = 0;
    }

    pub fn switch_tab(&mut self, idx: usize) {
        if idx < TAB_TITLES.len() {
            self.active_tab = idx;
            self.stream_scroll = 0;
            self.table_scroll = 0;
        }
    }

    pub fn next_tab(&mut self) {
        self.switch_tab((self.active_tab + 1) % TAB_TITLES.len());
    }

    pub fn prev_tab(&mut self) {
        let prev = if self.active_tab == 0 {
            TAB_TITLES.len() - 1
        } else {
            self.active_tab - 1
        };
        self.switch_tab(prev);
    }

    pub fn scroll_up(&mut self, step: usize) {
        if self.active_tab <= 1 {
            self.stream_scroll = self.stream_scroll.saturating_add(step);
        } else {
            self.table_scroll = self.table_scroll.saturating_sub(step);
        }
    }

    pub fn scroll_down(&mut self, step: usize) {
        if self.active_tab <= 1 {
            self.stream_scroll = self.stream_scroll.saturating_sub(step);
        } else {
            let max_rows = match self.active_tab {
                2 => self.findings.len(),
                3 => self.destinations.len().max(self.dependencies.len()),
                _ => self.hooks.len(),
            };
            self.table_scroll = self
                .table_scroll
                .saturating_add(step)
                .min(max_rows.saturating_sub(1));
        }
    }

    pub fn jump_home(&mut self) {
        if self.active_tab <= 1 {
            self.stream_scroll = self.events.len().saturating_sub(1);
        } else {
            self.table_scroll = 0;
        }
    }

    pub fn jump_end(&mut self) {
        if self.active_tab <= 1 {
            self.stream_scroll = 0;
        } else {
            self.table_scroll = match self.active_tab {
                2 => self.findings.len().saturating_sub(1),
                3 => self
                    .destinations
                    .len()
                    .max(self.dependencies.len())
                    .saturating_sub(1),
                _ => self.hooks.len().saturating_sub(1),
            };
        }
    }
}

/// Interactive raw-mode terminal wrapper that guarantees terminal restoration on drop.
pub struct LiveConsole {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollOutcome {
    pub quit: bool,
    pub dirty: bool,
}

impl LiveConsole {
    /// Enters raw/alternate-screen mode only when both stdout and stdin are interactive TTYs.
    pub fn try_new() -> Option<Self> {
        if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
            return None;
        }
        enable_raw_mode().ok()?;
        let mut stdout = io::stdout();
        if execute!(stdout, EnterAlternateScreen).is_err() {
            let _ = disable_raw_mode();
            return None;
        }
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(_) => {
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                return None;
            }
        };
        let _ = terminal.hide_cursor();
        let _ = terminal.clear();
        Some(Self { terminal })
    }

    /// Polls pending keyboard/resize events without blocking.
    pub fn poll_input(&mut self, state: &mut LiveConsoleState) -> PollOutcome {
        let mut out = PollOutcome {
            quit: false,
            dirty: false,
        };
        while event::poll(Duration::from_millis(0)).unwrap_or(false) {
            match event::read() {
                Ok(Event::Resize(_, _)) => {
                    out.dirty = true;
                }
                Ok(Event::Key(key)) => {
                    if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                    {
                        out.quit = true;
                        return out;
                    }
                    out.dirty = true;
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                            out.quit = true;
                            return out;
                        }
                        KeyCode::Char('1') => state.switch_tab(0),
                        KeyCode::Char('2') => state.switch_tab(1),
                        KeyCode::Char('3') => state.switch_tab(2),
                        KeyCode::Char('4') => state.switch_tab(3),
                        KeyCode::Char('5') => state.switch_tab(4),
                        KeyCode::Tab => state.next_tab(),
                        KeyCode::BackTab => state.prev_tab(),
                        KeyCode::Char(' ') => state.paused = !state.paused,
                        KeyCode::Char('c') | KeyCode::Char('C') => state.clear_events(),
                        KeyCode::Up | KeyCode::Char('k') => state.scroll_up(1),
                        KeyCode::Down | KeyCode::Char('j') => state.scroll_down(1),
                        KeyCode::PageUp => state.scroll_up(10),
                        KeyCode::PageDown => state.scroll_down(10),
                        KeyCode::Home => state.jump_home(),
                        KeyCode::End => state.jump_end(),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn draw(&mut self, state: &LiveConsoleState, elapsed: Duration) {
        let _ = self.terminal.draw(|f| render_console(f, state, elapsed));
    }
}

impl Drop for LiveConsole {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn render_console(f: &mut Frame<'_>, state: &LiveConsoleState, elapsed: Duration) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // 2-line Header bar
            Constraint::Length(3), // KPI strip
            Constraint::Length(1), // Tabs
            Constraint::Min(8),    // Workspace
            Constraint::Length(1), // Footer help
        ])
        .split(f.area());

    render_header(f, chunks[0], state, elapsed);
    render_kpi_strip(f, chunks[1], state);
    render_tabs(f, chunks[2], state.active_tab);

    match state.active_tab {
        0 => render_overview_tab(f, chunks[3], state),
        1 => render_event_stream_panel(f, chunks[3], state, true),
        2 => render_findings_tab(f, chunks[3], state),
        3 => render_network_deps_tab(f, chunks[3], state),
        _ => render_hooks_tab(f, chunks[3], state),
    }

    render_footer(f, chunks[4], state);
}

fn render_header(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState, elapsed: Duration) {
    let secs = elapsed.as_secs();
    let timer = if state.meta.max_duration_secs > 0 {
        let m = state.meta.max_duration_secs;
        format!(
            "{:02}:{:02}/{:02}:{:02}",
            secs / 60,
            secs % 60,
            m / 60,
            m % 60
        )
    } else {
        format!("{:02}:{:02} MANUAL", secs / 60, secs % 60)
    };

    let (status_txt, status_bg) = if state.paused {
        (" PAUSED ", Color::Yellow)
    } else {
        (" LIVE ", Color::Green)
    };

    let line1 = Line::from(vec![
        Span::styled(
            " DYNAMIC MONITOR ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            status_txt,
            Style::default()
                .fg(Color::Black)
                .bg(status_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {} (PID {})  [{}]  |  {}  |  {:.1} ev/s",
            state.meta.package, state.meta.pid, state.meta.attach_mode, timer, state.eps,
        )),
    ]);

    let line2 = Line::from(vec![Span::styled(
        format!(
            " Device: {} ({}, {}) | Android {} (API {}) | {} | Frida {}",
            state.meta.model,
            state.meta.serial,
            state.meta.abi,
            state.meta.android_release,
            state.meta.sdk_int,
            state.meta.root_mode,
            state.meta.frida_version,
        ),
        Style::default().fg(Color::Gray),
    )]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            format!(" Session: {} ", state.meta.session_id),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(Paragraph::new(vec![line1, line2]).block(block), area);
}

fn render_kpi_strip(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let (crit, high, med, low) = state.severity_counts();
    let installed_hooks = state
        .hooks
        .iter()
        .filter(|h| h.status == "INSTALLED" || h.status == "EXECUTED")
        .count();

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(11),
            Constraint::Percentage(11),
            Constraint::Percentage(11),
            Constraint::Percentage(11),
            Constraint::Percentage(12),
            Constraint::Percentage(12),
            Constraint::Percentage(12),
            Constraint::Percentage(20),
        ])
        .split(area);

    draw_kpi(
        f,
        cols[0],
        "CRIT",
        crit.to_string(),
        if crit > 0 {
            Color::Red
        } else {
            Color::DarkGray
        },
    );
    draw_kpi(
        f,
        cols[1],
        "HIGH",
        high.to_string(),
        if high > 0 {
            Color::LightRed
        } else {
            Color::DarkGray
        },
    );
    draw_kpi(
        f,
        cols[2],
        "MED",
        med.to_string(),
        if med > 0 {
            Color::Yellow
        } else {
            Color::DarkGray
        },
    );
    draw_kpi(
        f,
        cols[3],
        "LOW",
        low.to_string(),
        if low > 0 {
            Color::Blue
        } else {
            Color::DarkGray
        },
    );
    draw_kpi(
        f,
        cols[4],
        "CTRL",
        state.controls.len().to_string(),
        Color::Green,
    );
    draw_kpi(
        f,
        cols[5],
        "DEPS",
        state.dependencies.len().to_string(),
        Color::Cyan,
    );
    draw_kpi(
        f,
        cols[6],
        "HOSTS",
        state.destinations.len().to_string(),
        Color::Magenta,
    );
    draw_kpi(
        f,
        cols[7],
        &format!("HOOK {installed_hooks}/{}", state.hooks.len()),
        format!("{} ev", state.total_persisted),
        Color::White,
    );
}

fn draw_kpi(f: &mut Frame<'_>, area: Rect, label: &str, value: String, color: Color) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(color));
    let p = Paragraph::new(Line::from(vec![
        Span::styled(format!("{label}: "), Style::default().fg(Color::Gray)),
        Span::styled(
            value,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(block);
    f.render_widget(p, area);
}

fn render_tabs(f: &mut Frame<'_>, area: Rect, active: usize) {
    let titles: Vec<Line<'_>> = TAB_TITLES.iter().map(|t| Line::from(*t)).collect();
    let tabs = Tabs::new(titles)
        .select(active)
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(Span::styled(" | ", Style::default().fg(Color::DarkGray)));
    f.render_widget(tabs, area);
}

fn render_overview_tab(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    render_event_stream_panel(f, cols[0], state, false);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(cols[1]);

    render_findings_summary_panel(f, right[0], state);
    render_net_deps_summary_panel(f, right[1], state);
}

fn render_event_stream_panel(
    f: &mut Frame<'_>,
    area: Rect,
    state: &LiveConsoleState,
    full_width: bool,
) {
    let visible_rows = area.height.saturating_sub(3) as usize;
    let total = state.events.len();
    let max_offset = total.saturating_sub(visible_rows);
    let offset = state.stream_scroll.min(max_offset);
    let end = total.saturating_sub(offset);
    let start = end.saturating_sub(visible_rows);

    let rows: Vec<Row<'_>> = state
        .events
        .iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|ev| {
            let cat_color = if ev.is_alert {
                Color::Red
            } else {
                match ev.category.as_str() {
                    "TLS" | "NETWORK" => Color::Magenta,
                    "CRYPTO" | "PREFS" | "STORAGE" | "AT_REST" => Color::Yellow,
                    "DISCOVERY" | "UI" => Color::Cyan,
                    "IPC" | "WEBVIEW" | "PRIVACY" => Color::LightBlue,
                    "RESILIENCE" | "PROCESS" | "LIBLOAD" => Color::White,
                    _ => Color::Gray,
                }
            };
            let orig_color = match ev.origin {
                EventOrigin::App => Color::Green,
                EventOrigin::ThirdPartySdk => Color::Blue,
                EventOrigin::AndroidFramework => Color::DarkGray,
                EventOrigin::Unknown => Color::Gray,
            };
            Row::new(vec![
                Cell::from(ev.time.as_str()).style(Style::default().fg(Color::DarkGray)),
                Cell::from(format!("{}:{}", ev.category, ev.event))
                    .style(Style::default().fg(cat_color).add_modifier(Modifier::BOLD)),
                Cell::from(origin_short(ev.origin)).style(Style::default().fg(orig_color)),
                Cell::from(ev.summary.as_str()),
            ])
        })
        .collect();

    let widths = if full_width {
        vec![
            Constraint::Length(9),
            Constraint::Length(34),
            Constraint::Length(8),
            Constraint::Min(20),
        ]
    } else {
        vec![
            Constraint::Length(8),
            Constraint::Length(28),
            Constraint::Length(6),
            Constraint::Min(15),
        ]
    };

    let pause_note = if state.paused { " [PAUSED]" } else { "" };
    let scroll_note = if offset > 0 {
        format!(" [-{offset}]")
    } else {
        String::new()
    };

    let table = Table::new(rows, widths)
        .header(
            Row::new(vec!["TIME", "API EVENT", "ORIGIN", "ARGUMENTS"])
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )
                .bottom_margin(0),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    format!(" Live API Stream ({total}){pause_note}{scroll_note} "),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                )),
        );
    f.render_widget(table, area);
}

fn render_findings_summary_panel(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if state.findings.is_empty() {
            Color::Green
        } else {
            Color::Red
        }))
        .title(Span::styled(
            format!(
                " Findings ({}) & Controls ({}) ",
                state.findings.len(),
                state.controls.len()
            ),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));

    if state.findings.is_empty() && state.controls.is_empty() {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                "0 findings triggered so far.",
                Style::default().fg(Color::Green),
            )),
            Line::from(Span::styled(
                "Navigate app screens manually to exercise runtime flows.",
                Style::default().fg(Color::DarkGray),
            )),
        ])
        .block(block);
        f.render_widget(p, area);
        return;
    }

    let mut lines = Vec::new();
    for finding in state
        .findings
        .iter()
        .take(area.height.saturating_sub(2) as usize)
    {
        let col = severity_color(finding.severity);
        lines.push(Line::from(vec![
            Span::styled(
                format!("[{}] ", finding.severity.as_str()),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} (x{}) ", finding.rule_id, finding.occurrence_count),
                Style::default().fg(Color::White),
            ),
            Span::styled(finding.title.clone(), Style::default().fg(Color::Gray)),
        ]));
    }
    for ctrl in state
        .controls
        .iter()
        .take(area.height.saturating_sub(2 + lines.len() as u16) as usize)
    {
        lines.push(Line::from(vec![
            Span::styled(
                "[PASS] ",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} (x{}) ", ctrl.rule_id, ctrl.occurrence_count),
                Style::default().fg(Color::White),
            ),
            Span::styled(ctrl.title.clone(), Style::default().fg(Color::Gray)),
        ]));
    }

    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_net_deps_summary_panel(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            format!(
                " Deps ({}) & Hosts ({}) ",
                state.dependencies.len(),
                state.destinations.len()
            ),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let max_lines = area.height.saturating_sub(2) as usize;
    let mut lines = Vec::new();
    for dep in state.dependencies.iter().take(max_lines / 2 + 2) {
        let ver = dep.version.as_deref().unwrap_or("runtime");
        lines.push(Line::from(vec![
            Span::styled("[DEP] ", Style::default().fg(Color::Cyan)),
            Span::styled(
                format!("{}@{}", dep.name, ver),
                Style::default().fg(Color::White),
            ),
            Span::styled(
                format!(" ({})", dep.detection_source),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
    }
    for dest in state
        .destinations
        .iter()
        .take(max_lines.saturating_sub(lines.len()))
    {
        let (tag, col) = if dest.cleartext_count > 0 {
            ("[HTTP]", Color::Red)
        } else {
            ("[TLS] ", Color::Green)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{tag} "), Style::default().fg(col)),
            Span::styled(dest.host.clone(), Style::default().fg(Color::White)),
            Span::styled(
                format!(" ({} reqs, {})", dest.total_requests, dest.classification),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No dependencies or outbound hosts observed yet.",
            Style::default().fg(Color::DarkGray),
        )));
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_findings_tab(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let skip = state
        .table_scroll
        .min(state.findings.len().saturating_sub(1));
    let rows: Vec<Row<'_>> = state
        .findings
        .iter()
        .skip(skip)
        .map(|fi| {
            Row::new(vec![
                Cell::from(fi.severity.as_str()).style(
                    Style::default()
                        .fg(severity_color(fi.severity))
                        .add_modifier(Modifier::BOLD),
                ),
                Cell::from(fi.rule_id.as_str()),
                Cell::from(origin_short(fi.origin)),
                Cell::from(fi.occurrence_count.to_string()),
                Cell::from(fi.title.as_str()),
                Cell::from(fi.evidence_summary.as_str()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(32),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["SEV", "RULE", "ORIGIN", "COUNT", "TITLE", "EVIDENCE"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Findings ({}) ", state.findings.len())),
    );
    f.render_widget(table, area);
}

fn render_network_deps_tab(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let net_skip = state
        .table_scroll
        .min(state.destinations.len().saturating_sub(1));
    let net_rows: Vec<Row<'_>> = state
        .destinations
        .iter()
        .skip(net_skip)
        .map(|d| {
            let col = if d.cleartext_count > 0 {
                Color::Red
            } else {
                Color::Green
            };
            Row::new(vec![
                Cell::from(d.host.as_str()).style(Style::default().fg(col)),
                Cell::from(d.classification.as_str()),
                Cell::from(d.tls_count.to_string()),
                Cell::from(d.cleartext_count.to_string()),
            ])
        })
        .collect();

    let net_table = Table::new(
        net_rows,
        [
            Constraint::Percentage(45),
            Constraint::Percentage(29),
            Constraint::Percentage(13),
            Constraint::Percentage(13),
        ],
    )
    .header(
        Row::new(vec!["HOST", "CLASS", "TLS", "HTTP"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Network Hosts ({}) ", state.destinations.len())),
    );
    f.render_widget(net_table, cols[0]);

    let dep_skip = state
        .table_scroll
        .min(state.dependencies.len().saturating_sub(1));
    let dep_rows: Vec<Row<'_>> = state
        .dependencies
        .iter()
        .skip(dep_skip)
        .map(|d| {
            Row::new(vec![
                Cell::from(d.ecosystem.as_str()),
                Cell::from(d.name.as_str()),
                Cell::from(d.version.as_deref().unwrap_or("runtime")),
                Cell::from(d.detection_source.as_str()),
            ])
        })
        .collect();

    let dep_table = Table::new(
        dep_rows,
        [
            Constraint::Length(10),
            Constraint::Percentage(38),
            Constraint::Length(14),
            Constraint::Min(15),
        ],
    )
    .header(
        Row::new(vec!["ECO", "PACKAGE", "VERSION", "SOURCE"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Dependencies ({}) ", state.dependencies.len())),
    );
    f.render_widget(dep_table, cols[1]);
}

fn render_hooks_tab(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let skip = state.table_scroll.min(state.hooks.len().saturating_sub(1));
    let rows: Vec<Row<'_>> = state
        .hooks
        .iter()
        .skip(skip)
        .map(|h| {
            let st_col = if h.status == "EXECUTED" || h.status == "INSTALLED" {
                Color::Green
            } else {
                Color::Yellow
            };
            Row::new(vec![
                Cell::from(h.subsystem.as_str()),
                Cell::from(h.hook_name.as_str()),
                Cell::from(h.status.as_str()).style(Style::default().fg(st_col)),
                Cell::from(h.execution_count.to_string()),
                Cell::from(h.reason.as_deref().unwrap_or("")),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(38),
            Constraint::Length(11),
            Constraint::Length(7),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["SUBSYSTEM", "HOOK", "STATUS", "EXECS", "NOTE"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Frida Probe Coverage ({}) ", state.hooks.len())),
    );
    f.render_widget(table, area);
}

fn render_footer(f: &mut Frame<'_>, area: Rect, state: &LiveConsoleState) {
    let p = Paragraph::new(Line::from(vec![
        Span::styled(
            " [1-5 / Tab] View | [Up/Dn] Scroll | [Space] Pause | [c] Clear | [q / Ctrl+C] Stop ",
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(
            format!(
                "| recv={} pers={} throt={} mal={}",
                state.total_received,
                state.total_persisted,
                state.total_throttled,
                state.total_malformed
            ),
            Style::default().fg(Color::DarkGray),
        ),
    ]));
    f.render_widget(p, area);
}

fn origin_short(o: EventOrigin) -> &'static str {
    match o {
        EventOrigin::App => "APP",
        EventOrigin::ThirdPartySdk => "SDK",
        EventOrigin::AndroidFramework => "OS",
        EventOrigin::Unknown => "UNK",
    }
}

fn severity_color(s: Severity) -> Color {
    match s {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
        Severity::Info => Color::Gray,
    }
}

fn is_high_signal_event(ev: &RuntimeEvent) -> bool {
    matches!(
        (ev.category.as_str(), ev.event.as_str()),
        ("TLS", "TRUSTMANAGER_BYPASS_PROVEN")
            | ("TLS", "HOSTNAME_VERIFIER_BYPASS_PROVEN")
            | ("CRYPTO", "WEAK_CIPHER_ENCRYPT_PROVEN")
            | ("CRYPTO", "CIPHER_ENCRYPT_IV")
            | ("CRYPTO", "HARDCODED_KEY_PROVEN")
            | ("CRYPTO", "WEAK_PBKDF2_PROVEN")
            | ("CRYPTO", "WEAK_KEY_SIZE_PROVEN")
            | ("PREFS", "PLAINTEXT_SECRET_PROVEN")
            | ("PREFS", "WORLD_ACCESSIBLE_PREFS_PROVEN")
            | ("RESILIENCE", "LOG_SECRET_LEAK_PROVEN")
            | ("WEBVIEW", "JS_BRIDGE_UNTRUSTED_URL_PROVEN")
            | ("WEBVIEW", "UNIVERSAL_FILE_ACCESS_PROVEN")
            | ("WEBVIEW", "MIXED_CONTENT_PROVEN")
            | ("WEBVIEW", "SSL_ERROR_PROCEED_PROVEN")
            | ("IPC", "IMPLICIT_MUTABLE_PENDING_INTENT_PROVEN")
            | ("PROCESS", "UNSAFE_EXEC_PROVEN")
            | ("LIBLOAD", "WRITABLE_CODE_LOAD_PROVEN")
            | ("PRIVACY", "CLIPBOARD_SECRET_PROVEN")
            | ("NETWORK", "CLEARTEXT_HTTP_PROVEN")
            | ("NETWORK", "CLEARTEXT_CREDENTIAL_HEADER_PROVEN")
    ) || (ev.category == "NETWORK"
        && ev
            .fields
            .get("url")
            .and_then(|v| v.as_str())
            .is_some_and(|u| u.starts_with("http://")))
}

fn summarize_event_fields(ev: &RuntimeEvent) -> String {
    for k in [
        "url",
        "host",
        "ip",
        "name",
        "className",
        "transformation",
        "algorithm",
        "command",
        "key",
        "sql",
        "path",
        "action",
        "package",
    ] {
        if let Some(v) = ev.fields.get(k).and_then(|v| v.as_str()) {
            let ver = ev
                .fields
                .get("version")
                .and_then(|x| x.as_str())
                .map(|x| format!("@{x}"))
                .unwrap_or_default();
            if k == "ip" {
                if let Some(p) = ev.fields.get("port").and_then(|x| x.as_u64()) {
                    return format!("{k}={v}:{p}");
                }
            }
            return format!("{k}={v}{ver}");
        }
    }
    ev.fields
        .iter()
        .take(2)
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn sample_meta() -> LiveSessionMeta {
        LiveSessionMeta {
            session_id: "sess-test".into(),
            package: "com.example.app".into(),
            pid: 1234,
            attach_mode: "attach".into(),
            serial: "emulator-5554".into(),
            model: "sdk_gphone64_x86_64".into(),
            abi: "x86_64".into(),
            android_release: "16".into(),
            sdk_int: 36,
            root_mode: "su-0".into(),
            frida_version: "17.27.4".into(),
            max_duration_secs: 0,
        }
    }

    fn sample_event(seq: u64, url: &str) -> RuntimeEvent {
        let mut fields = BTreeMap::new();
        fields.insert("url".into(), serde_json::json!(url));
        RuntimeEvent {
            schema_version: "1.0".into(),
            session_id: "sess-test".into(),
            seq,
            timestamp: Utc::now(),
            pid: Some(1234),
            tid: Some(1235),
            process_name: Some("com.example.app".into()),
            category: "NETWORK".into(),
            event: "CLEARTEXT_HTTP_PROVEN".into(),
            fields,
            stack: None,
            stack_truncated: false,
            origin: EventOrigin::App,
            origin_detail: None,
            sdk_id: None,
            value_fingerprint: None,
        }
    }

    #[test]
    fn bounds_event_ring_buffer_and_handles_tabs_and_scroll() {
        let mut state = LiveConsoleState::new(sample_meta());
        let now = Instant::now();
        for seq in 1..=550 {
            let ev = sample_event(seq, "http://api.example.com/v1");
            state.record_event(&ev, now, false);
        }
        assert_eq!(state.events.len(), MAX_EVENT_BUFFER);
        assert_eq!(state.events.front().map(|e| e.seq), Some(51));
        assert!(state.events.back().is_some_and(|e| e.is_alert));

        state.scroll_up(15);
        assert_eq!(state.stream_scroll, 15);
        state.next_tab();
        assert_eq!(state.active_tab, 1);
        assert_eq!(state.stream_scroll, 0);
        state.switch_tab(4);
        state.scroll_up(5);
        assert_eq!(state.table_scroll, 0);
        state.clear_events();
        assert!(state.events.is_empty());
    }
}
