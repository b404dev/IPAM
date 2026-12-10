//! The single-screen TUI: host table, status line, keybar, and overlays.

use std::collections::HashSet;
use std::io::{self, Stdout};
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ipnet::Ipv4Net;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Gauge, Paragraph, Row, Table, TableState};
use ratatui::{Frame, Terminal};
use unicode_width::UnicodeWidthChar;

use crate::clip;
use crate::config::Config;
use crate::model::{Cache, Host};
use crate::net;
use crate::output::{ago, dwidth, ellipsize};
use crate::scan::{self, ScanEvent};
use crate::splash;
use crate::store;
use crate::theme::{self, mix, Theme, THEMES};
use crate::virgin;

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const TOAST_TTL: Duration = Duration::from_secs(8);
/// Startup splash lifetime: any key/click dismisses it sooner.
const SPLASH_TTL: Duration = Duration::from_millis(2_500);
/// Drop-shadow offset (columns) for the splash logo; see `splash_art_lines`.
const SPLASH_SHADOW_DX: usize = 2;

pub fn run(theme_override: Option<&str>) -> Result<()> {
    // Validate --theme before entering the alternate screen, so a bad flag
    // never leaves the terminal in raw mode.
    if let Some(name) = theme_override {
        if theme::by_name(name).is_none() {
            bail!(
                "unknown theme '{name}' (available: {})",
                THEMES.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")
            );
        }
    }

    // Restore the terminal even if we panic, so the user's shell survives.
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        original(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let result = event_loop(&mut terminal, theme_override);
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    theme_override: Option<&str>,
) -> Result<()> {
    let mut app = App::new(theme_override);
    while !app.quit {
        app.drain_scan();
        app.drain_ports();
        app.drain_net();
        app.drain_reserve();
        app.restore_cursor();
        // Errors are sticky — a missed "save failed" is data loss.
        if app.status_at.elapsed() > TOAST_TTL && app.status.1 != Toast::Err {
            app.status.0.clear();
        }
        if app.splash && app.splash_at.elapsed() >= SPLASH_TTL {
            app.splash = false;
        }
        terminal.draw(|f| ui(f, &mut app))?;
        if event::poll(Duration::from_millis(80))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.on_key(key),
                Event::Mouse(m) => app.on_mouse(m),
                _ => {}
            }
        }
        app.sync_cursor();
        // Adopt CLI edits made by another process every ~2s.
        if app.last_refresh.elapsed() >= Duration::from_secs(2) {
            app.last_refresh = Instant::now();
            app.refresh_from_disk();
        }
        if app.auto && app.scan_rx.is_none() {
            let due = app.last_scan.is_none_or(|t| {
                t.elapsed() >= Duration::from_secs(app.config.auto_rescan_secs.max(10))
            });
            if due {
                app.start_scan();
            }
        }
        app.tick = app.tick.wrapping_add(1);
    }
    // Merge-safe exit save. A scan in flight has NOT marked anything offline
    // (that only happens on Finished), so quitting mid-scan keeps prior state.
    app.persist();
    Ok(())
}

// ---------- sorting ----------

#[derive(Clone, Copy, PartialEq)]
enum SortKey {
    Ip,
    Status,
    Name,
    Hostname,
    Vendor,
    Mac,
    Rtt,
    Seen,
}

impl SortKey {
    fn next(self) -> Self {
        match self {
            Self::Ip => Self::Status,
            Self::Status => Self::Name,
            Self::Name => Self::Hostname,
            Self::Hostname => Self::Vendor,
            Self::Vendor => Self::Mac,
            Self::Mac => Self::Rtt,
            Self::Rtt => Self::Seen,
            Self::Seen => Self::Ip,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Status => "status",
            Self::Name => "name",
            Self::Hostname => "hostname",
            Self::Vendor => "vendor",
            Self::Mac => "mac",
            Self::Rtt => "rtt",
            Self::Seen => "last seen",
        }
    }
}

fn cmp_opt_str(a: &Option<String>, b: &Option<String>) -> std::cmp::Ordering {
    // Empty values sort last, then case-insensitive alphabetical.
    match (a, b) {
        (Some(x), Some(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn cmp_hosts(a: &Host, b: &Host, key: SortKey) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let tie = a.ip.cmp(&b.ip);
    match key {
        SortKey::Ip => tie,
        SortKey::Status => b.online.cmp(&a.online).then(tie),
        SortKey::Name => cmp_opt_str(&a.name, &b.name).then(tie),
        SortKey::Hostname => cmp_opt_str(&a.hostname, &b.hostname).then(tie),
        SortKey::Vendor => cmp_opt_str(&a.vendor, &b.vendor).then(tie),
        SortKey::Mac => cmp_opt_str(&a.mac, &b.mac).then(tie),
        SortKey::Rtt => match (a.rtt_ms, b.rtt_ms) {
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal).then(tie),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => tie,
        },
        SortKey::Seen => b.last_seen.cmp(&a.last_seen).then(tie),
    }
}

fn sorted_visible<'a>(cache: &'a Cache, filter: &str, key: SortKey, desc: bool) -> Vec<&'a Host> {
    let mut v = cache.filtered(filter, false);
    v.sort_by(|a, b| {
        let o = cmp_hosts(a, b, key);
        if desc {
            o.reverse()
        } else {
            o
        }
    });
    v
}

/// The rows the current view shows: all hosts, or only router DHCP reservations.
fn visible_hosts<'a>(
    cache: &'a Cache,
    tab: Tab,
    filter: &str,
    key: SortKey,
    desc: bool,
) -> Vec<&'a Host> {
    let mut v = sorted_visible(cache, filter, key, desc);
    if tab == Tab::Dhcp {
        // Router DHCP reservations only (imported via `ipam router sync`).
        v.retain(|h| h.reserved && h.source_router.is_some());
    }
    v
}

/// Every usable address in the local subnets, paired with its host (if any).
fn map_rows(cache: &Cache) -> Vec<(IpAddr, Option<&Host>)> {
    let mut rows = Vec::new();
    for net in scan::local_subnets() {
        for ip in net.hosts() {
            let addr = IpAddr::V4(ip);
            let h = cache.hosts.get(&addr).filter(|h| !h.forgotten);
            rows.push((addr, h));
        }
    }
    rows
}

// ---------- app state ----------

#[derive(Clone, Copy, PartialEq)]
enum Toast {
    Info,
    Ok,
    Err,
}

/// Which table the main view shows.
#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Hosts,
    Dhcp,
    Map,
}

impl Tab {
    fn next(self) -> Self {
        match self {
            Self::Hosts => Self::Dhcp,
            Self::Dhcp => Self::Map,
            Self::Map => Self::Hosts,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Hosts => " hosts ",
            Self::Dhcp => " dhcp ",
            Self::Map => " map ",
        }
    }
}

struct Edit {
    ips: Vec<IpAddr>,
    /// [name, note, tags-as-csv]; bulk mode only edits tags.
    fields: [String; 3],
    field: usize,
    pos: usize,
    bulk: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum NetMode {
    Ping,
    Tcp,
    Banner,
}

enum NetMsg {
    Line(String),
    Done,
}

/// One router reservation/unreservation result, streamed back from a worker.
struct ReserveOutcome {
    ip: IpAddr,
    mac: String,
    reserved: bool,
    result: Result<(), String>,
}

struct NetTool {
    ips: Vec<IpAddr>,
    port: String,
    lines: Vec<String>,
    busy: bool,
}

/// "Copy as…" menu: pick which field of the cursor host to yank.
struct CopyMenu {
    ip: IpAddr,
    idx: usize,
}

struct App {
    cache: Cache,
    /// What we loaded / last saved — the base for 3-way merge-on-save.
    baseline: Cache,
    last_mtime: Option<std::time::SystemTime>,
    last_refresh: Instant,
    /// Hosts this session touched; only these may override disk on save.
    dirty: HashSet<IpAddr>,
    config: Config,
    theme_idx: usize,
    table: TableState,
    table_area: Rect,
    body_h: u16,
    /// Cursor pinned to a host across live re-sorts (survives reordering).
    cursor_ip: Option<IpAddr>,
    filter: String,
    filter_mode: bool,
    detail: bool,
    help: bool,
    help_scroll: usize,
    edit: Option<Edit>,
    net_tool: Option<NetTool>,
    net_rx: Option<Receiver<NetMsg>>,
    copy_menu: Option<CopyMenu>,
    picker: Option<usize>,
    picker_orig: usize,
    picker_offset: usize,
    confirm_forget: bool,
    selection: HashSet<IpAddr>,
    sort_key: SortKey,
    sort_desc: bool,
    tab: Tab,
    scan_rx: Option<Receiver<ScanEvent>>,
    scan_nets: Vec<Ipv4Net>,
    scan_found: HashSet<IpAddr>,
    progress: Option<(usize, usize)>,
    port_rx: Option<Receiver<(IpAddr, Vec<u16>)>>,
    port_busy: bool,
    reserve_rx: Option<Receiver<ReserveOutcome>>,
    reserve_busy: bool,
    /// Router settings password (in-memory only, entered via the prompt).
    router_password: Option<String>,
    prompt_password: bool,
    password_input: String,
    auto: bool,
    last_scan: Option<Instant>,
    status: (String, Toast),
    status_at: Instant,
    tick: usize,
    quit: bool,
    /// Startup splash is showing (first key/click or `SPLASH_TTL` hides it).
    splash: bool,
    splash_at: Instant,
}

impl App {
    fn new(theme_override: Option<&str>) -> Self {
        let (cache, note) = store::load_noted();
        let config = crate::config::load();
        let name = theme_override.unwrap_or(&config.theme);
        let (idx, theme_note) = match theme::by_name(name) {
            Some(t) => (
                THEMES.iter().position(|x| x.name == t.name).unwrap_or(0),
                None,
            ),
            None => (
                0,
                Some(format!("unknown theme '{name}' in config — using midnight")),
            ),
        };
        let mut table = TableState::default();
        table.select(Some(0));
        let msg = note
            .or(theme_note)
            .unwrap_or_else(|| "press s to scan · ? for help".into());
        let kind = if msg.starts_with("press") {
            Toast::Info
        } else {
            Toast::Err
        };
        Self {
            baseline: cache.clone(),
            cache,
            last_mtime: std::fs::metadata(store::path())
                .and_then(|m| m.modified())
                .ok(),
            last_refresh: Instant::now(),
            dirty: HashSet::new(),
            config,
            theme_idx: idx,
            table,
            table_area: Rect::default(),
            body_h: 0,
            cursor_ip: None,
            filter: String::new(),
            filter_mode: false,
            detail: false,
            help: false,
            help_scroll: 0,
            edit: None,
            net_tool: None,
            net_rx: None,
            copy_menu: None,
            picker: None,
            picker_orig: 0,
            picker_offset: 0,
            confirm_forget: false,
            selection: HashSet::new(),
            sort_key: SortKey::Ip,
            sort_desc: false,
            tab: Tab::Hosts,
            scan_rx: None,
            scan_nets: Vec::new(),
            scan_found: HashSet::new(),
            progress: None,
            port_rx: None,
            port_busy: false,
            reserve_rx: None,
            reserve_busy: false,
            router_password: None,
            prompt_password: false,
            password_input: String::new(),
            auto: false,
            last_scan: None,
            status: (msg, kind),
            status_at: Instant::now(),
            tick: 0,
            quit: false,
            splash: true,
            splash_at: Instant::now(),
        }
    }

    fn theme(&self) -> &'static Theme {
        &THEMES[self.theme_idx]
    }

    fn toast(&mut self, msg: impl Into<String>, kind: Toast) {
        self.status = (msg.into(), kind);
        self.status_at = Instant::now();
    }

    /// Switch between the hosts table and the router DHCP-reservations view.
    fn toggle_tab(&mut self) {
        self.tab = self.tab.next();
        self.selection.clear();
        self.detail = false;
        self.clamp_selection();
        self.toast(format!("view: {}", self.tab.label().trim()), Toast::Info);
    }

    /// Save via 3-way merge against disk; toasts (and returns false) on failure.
    fn persist(&mut self) -> bool {
        match store::merge_save(&self.cache, &self.baseline, &self.dirty) {
            Ok(merged) => {
                self.cache = merged;
                self.baseline = self.cache.clone();
                self.dirty.clear();
                self.last_mtime = std::fs::metadata(store::path())
                    .and_then(|m| m.modified())
                    .ok();
                true
            }
            Err(e) => {
                self.toast(format!("save failed: {e:#}"), Toast::Err);
                false
            }
        }
    }

    /// Adopt disk changes for hosts we haven't touched this session.
    fn refresh_from_disk(&mut self) {
        let Ok(mt) = std::fs::metadata(store::path()).and_then(|m| m.modified()) else {
            return;
        };
        if self.last_mtime == Some(mt) {
            return;
        }
        self.last_mtime = Some(mt);
        let p = store::path();
        let (disk, note) = store::load_from(&p);
        if note.is_some() || !p.exists() {
            return; // corrupt/missing snapshot: don't wipe the view
        }
        for (ip, h) in &disk.hosts {
            if !self.dirty.contains(ip) {
                self.cache.hosts.insert(*ip, h.clone());
            }
        }
        // Hosts deleted externally (manual file edit) drop out of the view,
        // unless we touched them this session.
        let gone: Vec<IpAddr> = self
            .cache
            .hosts
            .keys()
            .filter(|ip| !self.dirty.contains(ip) && !disk.hosts.contains_key(ip))
            .copied()
            .collect();
        for ip in gone {
            self.cache.hosts.remove(&ip);
            self.selection.remove(&ip);
        }
        self.clamp_selection();
    }

    fn visible(&self) -> Vec<&Host> {
        visible_hosts(
            &self.cache,
            self.tab,
            &self.filter,
            self.sort_key,
            self.sort_desc,
        )
    }

    fn selected(&self) -> Option<&Host> {
        if self.tab == Tab::Map {
            return self.selected_map().and_then(|(_, h)| h);
        }
        let v = self.visible();
        self.table.selected().and_then(|i| v.get(i)).copied()
    }

    fn selected_map(&self) -> Option<(IpAddr, Option<&Host>)> {
        let rows = map_rows(&self.cache);
        self.table.selected().and_then(|i| rows.get(i)).copied()
    }

    /// The IP under the cursor, regardless of whether it has a host.
    fn selected_ip(&self) -> Option<IpAddr> {
        if self.tab == Tab::Map {
            self.selected_map().map(|(ip, _)| ip)
        } else {
            self.selected().map(|h| h.ip)
        }
    }

    /// Number of rows in the current view (map or host table).
    fn row_count(&self) -> usize {
        if self.tab == Tab::Map {
            map_rows(&self.cache).len()
        } else {
            self.visible().len()
        }
    }

    /// IPs that bulk actions apply to: the selection, or just the cursor row.
    fn targets(&self) -> Vec<IpAddr> {
        if self.selection.is_empty() {
            self.selected().map(|h| h.ip).into_iter().collect()
        } else {
            let mut v: Vec<IpAddr> = self.selection.iter().copied().collect();
            v.sort();
            v
        }
    }

    fn no_target(&mut self) -> bool {
        if self.targets().is_empty() {
            self.toast("no host selected — press s to scan", Toast::Info);
            true
        } else {
            false
        }
    }

    fn clamp_selection(&mut self) {
        let len = self.row_count();
        if len == 0 {
            self.table.select(None);
        } else {
            let i = self.table.selected().unwrap_or(0).min(len - 1);
            self.table.select(Some(i));
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.row_count();
        if len == 0 {
            return;
        }
        let cur = self.table.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, len as isize - 1) as usize;
        self.table.select(Some(next));
    }

    /// Keep the cursor on the same HOST when rows reorder under it.
    fn restore_cursor(&mut self) {
        if let Some(ip) = self.cursor_ip {
            let idx = if self.tab == Tab::Map {
                map_rows(&self.cache)
                    .iter()
                    .position(|(row_ip, _)| *row_ip == ip)
            } else {
                self.visible().iter().position(|h| h.ip == ip)
            };
            if let Some(idx) = idx {
                if self.table.selected() != Some(idx) {
                    self.table.select(Some(idx));
                }
            }
        }
    }

    fn sync_cursor(&mut self) {
        self.cursor_ip = self.selected_ip();
    }

    fn sort_toast(&mut self) {
        self.toast(
            format!(
                "sort: {} {}",
                self.sort_key.label(),
                if self.sort_desc { "▼" } else { "▲" }
            ),
            Toast::Info,
        );
    }

    fn on_mouse(&mut self, m: MouseEvent) {
        if self.splash {
            // A click (or wheel tick) only dismisses the splash; the table
            // hasn't rendered yet, so there is nothing to act on anyway.
            if matches!(
                m.kind,
                MouseEventKind::Down(_) | MouseEventKind::ScrollUp | MouseEventKind::ScrollDown
            ) {
                self.splash = false;
            }
            return;
        }
        if self.help
            || self.edit.is_some()
            || self.picker.is_some()
            || self.copy_menu.is_some()
            || self.net_tool.is_some()
            || self.confirm_forget
        {
            return;
        }
        let inner = self.table_area;
        let inside = m.column >= inner.x
            && m.column < inner.x + inner.width
            && m.row >= inner.y
            && m.row < inner.y + inner.height;
        match m.kind {
            MouseEventKind::Down(_) if inside => {
                let rel = (m.row - inner.y) as usize;
                if rel == 0 {
                    // Header click sorts by column; spacing(1) MUST match the
                    // Table's column_spacing or clicks hit the wrong column.
                    let cols = cols_for(inner.width);
                    let widths: Vec<Constraint> = cols.iter().map(|(_, w)| *w).collect();
                    let rects = Layout::horizontal(widths).spacing(1).split(inner);
                    for (i, (c, _)) in cols.iter().enumerate() {
                        if m.column >= rects[i].x && m.column < rects[i].x + rects[i].width {
                            if let Some(key) = col_sort_key(*c) {
                                if self.sort_key == key {
                                    self.sort_desc = !self.sort_desc;
                                } else {
                                    self.sort_key = key;
                                    self.sort_desc = false;
                                }
                                self.sort_toast();
                            }
                            break;
                        }
                    }
                } else {
                    // Data rows start one line below the header.
                    let idx = self.table.offset() + rel - 1;
                    if idx < self.row_count() {
                        self.table.select(Some(idx));
                    }
                }
            }
            MouseEventKind::ScrollUp => self.move_selection(-3),
            MouseEventKind::ScrollDown => self.move_selection(3),
            _ => {}
        }
    }

    fn on_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.splash {
            // First keypress at startup just dismisses the splash (it's
            // swallowed, so e.g. a fast `s` doesn't also start a scan).
            self.splash = false;
            return;
        }
        // Overlay priority: password > confirm > help > picker > copy-menu > edit > net > filter > global.
        if self.prompt_password {
            match key.code {
                KeyCode::Esc => {
                    self.prompt_password = false;
                    self.password_input.clear();
                    self.toast("cancelled", Toast::Info);
                }
                KeyCode::Enter => self.submit_password(),
                KeyCode::Backspace => {
                    self.password_input.pop();
                }
                KeyCode::Char(c) if !ctrl => self.password_input.push(c),
                _ => {}
            }
            return;
        }
        if self.confirm_forget {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.do_bulk_forget(),
                _ => {
                    self.confirm_forget = false;
                    self.toast("forget cancelled", Toast::Info);
                }
            }
            return;
        }
        if self.help {
            match key.code {
                KeyCode::Char('j') | KeyCode::Down => self.help_scroll += 1,
                KeyCode::Char('k') | KeyCode::Up => {
                    self.help_scroll = self.help_scroll.saturating_sub(1)
                }
                _ => {
                    self.help = false;
                    self.help_scroll = 0;
                }
            }
            return;
        }
        if let Some(cursor) = self.picker {
            match key.code {
                KeyCode::Esc => {
                    self.theme_idx = self.picker_orig;
                    self.picker = None;
                }
                KeyCode::Enter => {
                    self.config.theme = self.theme().name.into();
                    let saved = self.config.save().is_ok();
                    self.picker = None;
                    self.toast(
                        format!(
                            "theme: {}{}",
                            self.theme().name,
                            if saved { "" } else { " (not saved)" }
                        ),
                        Toast::Ok,
                    );
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    let c = (cursor + 1).min(THEMES.len() - 1);
                    self.picker = Some(c);
                    self.theme_idx = c;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    let c = cursor.saturating_sub(1);
                    self.picker = Some(c);
                    self.theme_idx = c;
                }
                _ => {}
            }
            return;
        }
        if let Some(mut menu) = self.copy_menu.take() {
            let opts = self
                .cache
                .hosts
                .get(&menu.ip)
                .map(copy_options)
                .unwrap_or_default();
            let last = opts.len().saturating_sub(1);
            match key.code {
                KeyCode::Esc => {} // close
                KeyCode::Enter => {
                    if let Some((label, value)) = opts.get(menu.idx) {
                        self.do_copy(value.clone(), label);
                    }
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    menu.idx = (menu.idx + 1).min(last);
                    self.copy_menu = Some(menu);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    menu.idx = menu.idx.saturating_sub(1);
                    self.copy_menu = Some(menu);
                }
                _ => self.copy_menu = Some(menu),
            }
            return;
        }
        if let Some(mut e) = self.edit.take() {
            let len = e.fields[e.field].chars().count();
            e.pos = e.pos.min(len);
            match key.code {
                KeyCode::Esc => {} // dropping the edit cancels it
                KeyCode::Enter => self.apply_edit(e),
                KeyCode::Tab if !e.bulk => {
                    e.field = (e.field + 1) % 3;
                    e.pos = e.fields[e.field].chars().count();
                    self.edit = Some(e);
                }
                KeyCode::BackTab if !e.bulk => {
                    e.field = (e.field + 2) % 3;
                    e.pos = e.fields[e.field].chars().count();
                    self.edit = Some(e);
                }
                KeyCode::Left => {
                    e.pos = e.pos.saturating_sub(1);
                    self.edit = Some(e);
                }
                KeyCode::Right => {
                    e.pos = (e.pos + 1).min(len);
                    self.edit = Some(e);
                }
                KeyCode::Home => {
                    e.pos = 0;
                    self.edit = Some(e);
                }
                KeyCode::End => {
                    e.pos = len;
                    self.edit = Some(e);
                }
                KeyCode::Backspace => {
                    if e.pos > 0 {
                        let mut chars: Vec<char> = e.fields[e.field].chars().collect();
                        chars.remove(e.pos - 1);
                        e.fields[e.field] = chars.into_iter().collect();
                        e.pos -= 1;
                    }
                    self.edit = Some(e);
                }
                KeyCode::Delete => {
                    if e.pos < len {
                        let mut chars: Vec<char> = e.fields[e.field].chars().collect();
                        chars.remove(e.pos);
                        e.fields[e.field] = chars.into_iter().collect();
                    }
                    self.edit = Some(e);
                }
                KeyCode::Char('u') if ctrl => {
                    e.fields[e.field].clear();
                    e.pos = 0;
                    self.edit = Some(e);
                }
                KeyCode::Char('w') if ctrl => {
                    let mut chars: Vec<char> = e.fields[e.field].chars().collect();
                    let mut p = e.pos;
                    while p > 0 && chars[p - 1] == ' ' {
                        p -= 1;
                    }
                    while p > 0 && chars[p - 1] != ' ' {
                        p -= 1;
                    }
                    chars.drain(p..e.pos);
                    e.fields[e.field] = chars.into_iter().collect();
                    e.pos = p;
                    self.edit = Some(e);
                }
                KeyCode::Char(c) => {
                    let mut chars: Vec<char> = e.fields[e.field].chars().collect();
                    chars.insert(e.pos, c);
                    e.fields[e.field] = chars.into_iter().collect();
                    e.pos += 1;
                    self.edit = Some(e);
                }
                _ => self.edit = Some(e),
            }
            return;
        }
        if let Some(mut tool) = self.net_tool.take() {
            let mut action = None;
            match key.code {
                KeyCode::Esc => {}
                KeyCode::Backspace => {
                    tool.port.pop();
                }
                KeyCode::Char(c) if c.is_ascii_digit() && !ctrl => {
                    if tool.port.len() < 5 {
                        tool.port.push(c);
                    }
                }
                KeyCode::Enter if !ctrl => action = Some(NetMode::Tcp),
                KeyCode::Char('p') | KeyCode::Char('P') if !ctrl => action = Some(NetMode::Ping),
                KeyCode::Char('t') | KeyCode::Char('T') if !ctrl => action = Some(NetMode::Tcp),
                KeyCode::Char('b') | KeyCode::Char('B') if !ctrl => action = Some(NetMode::Banner),
                _ => {}
            }
            if key.code == KeyCode::Esc {
                self.net_rx = None; // stop draining results for a closed panel
            } else {
                self.net_tool = Some(tool);
                if let Some(mode) = action {
                    self.start_net(mode);
                }
            }
            return;
        }
        if self.filter_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.filter_mode = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.clamp_selection();
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Tab => self.toggle_tab(),
            KeyCode::Esc => {
                if !self.selection.is_empty() {
                    self.selection.clear();
                    self.toast("selection cleared", Toast::Info);
                } else if self.detail {
                    self.detail = false;
                } else if !self.filter.is_empty() {
                    self.filter.clear();
                    self.clamp_selection();
                } else {
                    self.quit = true;
                }
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('t') => {
                self.picker_orig = self.theme_idx;
                self.picker = Some(self.theme_idx);
                self.picker_offset = 0;
            }
            KeyCode::Char('s') => self.start_scan(),
            KeyCode::Char('a') if ctrl => {
                let v: Vec<IpAddr> = self.visible().iter().map(|h| h.ip).collect();
                if v.iter().all(|ip| self.selection.contains(ip)) && !v.is_empty() {
                    self.selection.clear();
                } else {
                    self.selection.extend(v);
                }
            }
            KeyCode::Char('a') => {
                self.auto = !self.auto;
                if self.auto {
                    self.last_scan = Some(Instant::now()); // so this toast isn't instantly clobbered
                    self.toast(
                        format!(
                            "auto-rescan on — every {}s",
                            self.config.auto_rescan_secs.max(10)
                        ),
                        Toast::Ok,
                    );
                } else {
                    self.toast("auto-rescan off", Toast::Info);
                }
            }
            KeyCode::Char('/') => {
                if self.tab == Tab::Map {
                    self.toast("filter applies to the hosts view", Toast::Info);
                } else {
                    self.filter_mode = true;
                }
            }
            KeyCode::Char('e') => self.open_edit(),
            KeyCode::Char('i') => self.open_net(),
            KeyCode::Char('r') => self.toggle_reserved(),
            KeyCode::Char('d') => self.forget(),
            KeyCode::Char('p') => self.start_ports(),
            KeyCode::Char('w') => self.wake(),
            KeyCode::Char('n') => self.next_free(),
            KeyCode::Char('y') => self.copy_ip(),
            KeyCode::Char('Y') => self.open_copy_menu(),
            KeyCode::Char('o') => {
                self.sort_key = self.sort_key.next();
                self.sort_desc = false;
                self.sort_toast();
                self.clamp_selection();
            }
            KeyCode::Char('O') => {
                self.sort_desc = !self.sort_desc;
                self.sort_toast();
            }
            KeyCode::Char(' ') => {
                if let Some(h) = self.selected() {
                    let ip = h.ip;
                    if !self.selection.remove(&ip) {
                        self.selection.insert(ip);
                    }
                }
            }
            KeyCode::Enter => {
                if self.selected().is_some() {
                    if !self.detail && self.body_h < 10 {
                        self.toast(
                            "terminal too short for details — resize taller",
                            Toast::Info,
                        );
                    } else {
                        self.detail = !self.detail;
                    }
                }
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => self.table.select(Some(0)),
            KeyCode::Char('G') | KeyCode::End => {
                let len = self.row_count();
                if len > 0 {
                    self.table.select(Some(len - 1));
                }
            }
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            _ => {}
        }
    }

    // ----- actions -----

    fn start_scan(&mut self) {
        if self.scan_rx.is_some() {
            self.toast("scan already running", Toast::Info);
            return;
        }
        let nets = scan::local_subnets();
        if nets.is_empty() {
            self.toast("no local subnets found", Toast::Err);
            return;
        }
        // NOTE: no offline-marking here. Unseen hosts are marked offline only
        // when the scan FINISHES, so quitting mid-scan keeps prior state.
        self.scan_nets = nets.clone();
        self.scan_found.clear();
        self.scan_rx = Some(scan::spawn_scan(nets));
        self.progress = Some((0, 0));
        self.last_scan = Some(Instant::now());
        self.toast("scanning…", Toast::Info);
    }

    fn drain_scan(&mut self) {
        let Some(rx) = self.scan_rx.take() else {
            return;
        };
        let mut finished = false;
        loop {
            match rx.try_recv() {
                Ok(ScanEvent::Progress { done, total }) => self.progress = Some((done, total)),
                Ok(ScanEvent::Found(h)) => {
                    self.dirty.insert(h.ip);
                    self.scan_found.insert(h.ip);
                    self.cache.merge_scan(*h);
                    self.clamp_selection();
                }
                Ok(ScanEvent::Failed(msg)) => self.toast(format!("scan failed: {msg}"), Toast::Err),
                Ok(ScanEvent::Finished) => {
                    // Only now mark unseen hosts in the scanned subnets offline.
                    let nets = self.scan_nets.clone();
                    let found = self.scan_found.clone();
                    let mut changed = Vec::new();
                    for h in self.cache.hosts.values_mut() {
                        if let IpAddr::V4(v4) = h.ip {
                            if h.online
                                && !found.contains(&h.ip)
                                && nets.iter().any(|n| n.contains(&v4))
                            {
                                h.online = false;
                                changed.push(h.ip);
                            }
                        }
                    }
                    self.dirty.extend(changed);
                    let up = self
                        .cache
                        .hosts
                        .values()
                        .filter(|h| h.online && !h.forgotten)
                        .count();
                    self.toast(format!("scan done — {up} host(s) up"), Toast::Ok);
                    self.persist();
                    finished = true;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished = true;
                    break;
                }
            }
        }
        if finished {
            self.progress = None;
            self.clamp_selection();
        } else {
            self.scan_rx = Some(rx);
        }
    }

    fn start_ports(&mut self) {
        if self.no_target() {
            return;
        }
        if self.port_busy {
            self.toast("port probe already running", Toast::Info);
            return;
        }
        let targets = self.targets();
        let ports = self.config.ports.clone();
        let nports = ports.len();
        let nhosts = targets.len();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for ip in targets {
                let open = net::scan_ports(ip, &ports, Duration::from_millis(400));
                if tx.send((ip, open)).is_err() {
                    break;
                }
            }
        });
        self.port_rx = Some(rx);
        self.port_busy = true;
        self.toast(
            format!("probing {nports} ports on {nhosts} host(s)…"),
            Toast::Info,
        );
    }

    fn drain_ports(&mut self) {
        let Some(rx) = self.port_rx.take() else {
            return;
        };
        let mut results: Vec<(IpAddr, Vec<u16>)> = Vec::new();
        let mut done = false;
        loop {
            match rx.try_recv() {
                Ok((ip, open)) => {
                    if let Some(h) = self.cache.hosts.get_mut(&ip) {
                        h.ports = open.clone();
                        h.ports_at = Some(crate::model::now());
                    }
                    self.dirty.insert(ip);
                    results.push((ip, open));
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if !results.is_empty() && self.persist() {
            // Aggregate results arriving in one tick so fast bulk probes
            // don't coalesce into only the last host's toast.
            let fmt = |open: &[u16]| {
                let mut s = open
                    .iter()
                    .take(4)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                if open.len() > 4 {
                    s.push_str(&format!("+{}", open.len() - 4));
                }
                s
            };
            let msg = if results.len() == 1 {
                let (ip, open) = &results[0];
                format!("{ip}: {} open port(s) [{}]", open.len(), fmt(open))
            } else {
                let parts: Vec<String> = results
                    .iter()
                    .map(|(ip, open)| format!("{ip} [{}]", fmt(open)))
                    .collect();
                format!("probed {} host(s): {}", results.len(), parts.join(" · "))
            };
            self.toast(msg, Toast::Ok);
        }
        if done {
            self.port_busy = false;
        } else {
            self.port_rx = Some(rx);
        }
    }

    fn open_net(&mut self) {
        if self.no_target() {
            return;
        }
        self.net_tool = Some(NetTool {
            ips: self.targets(),
            port: "22".into(),
            lines: Vec::new(),
            busy: false,
        });
    }

    fn start_net(&mut self, mode: NetMode) {
        let Some(tool) = self.net_tool.as_ref() else {
            return;
        };
        if tool.busy {
            self.toast("net check already running", Toast::Info);
            return;
        }
        let port = match mode {
            NetMode::Ping => 0,
            _ => match tool.port.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    self.toast("enter a valid port (1-65535)", Toast::Err);
                    return;
                }
            },
        };
        let ips = tool.ips.clone();
        let n = ips.len();
        let (tx, rx) = mpsc::channel();
        if let Some(t) = self.net_tool.as_mut() {
            t.busy = true;
            t.lines.clear();
        }
        self.net_rx = Some(rx);
        let msg = match mode {
            NetMode::Ping => format!("pinging {n} host(s)…"),
            NetMode::Tcp => format!("checking tcp/{port} on {n} host(s)…"),
            NetMode::Banner => format!("grabbing banners on {n} host(s)…"),
        };
        self.toast(msg, Toast::Info);
        // Bounded batches: selections can be large, but checks stay snappy.
        std::thread::spawn(move || {
            for chunk in ips.chunks(16) {
                let mut handles = Vec::new();
                for &ip in chunk {
                    let tx = tx.clone();
                    handles.push(std::thread::spawn(move || {
                        let _ = tx.send(NetMsg::Line(net_result(ip, mode, port)));
                    }));
                }
                for h in handles {
                    let _ = h.join();
                }
            }
            let _ = tx.send(NetMsg::Done);
        });
    }

    fn drain_net(&mut self) {
        let Some(rx) = self.net_rx.take() else {
            return;
        };
        let mut done = false;
        loop {
            match rx.try_recv() {
                Ok(NetMsg::Line(line)) => {
                    if let Some(t) = self.net_tool.as_mut() {
                        t.lines.push(line);
                        if t.lines.len() > 500 {
                            let extra = t.lines.len() - 500;
                            t.lines.drain(..extra);
                        }
                    }
                }
                Ok(NetMsg::Done) => {
                    done = true;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if done {
            if let Some(t) = self.net_tool.as_mut() {
                t.busy = false;
            }
        } else {
            self.net_rx = Some(rx);
        }
    }

    fn wake(&mut self) {
        if self.no_target() {
            return;
        }
        let targets = self.targets();
        let mut sent = 0;
        let mut skipped = 0;
        let mut first_mac = String::new();
        for ip in &targets {
            let mac = self.cache.hosts.get(ip).and_then(|h| h.mac.clone());
            match mac {
                Some(mac) => match net::wake(&mac) {
                    Ok(()) => {
                        sent += 1;
                        if first_mac.is_empty() {
                            first_mac = format!("{mac} ({ip})");
                        }
                    }
                    Err(_) => skipped += 1,
                },
                None => skipped += 1,
            }
        }
        if skipped == 0 && sent == 1 {
            self.toast(format!("magic packet sent to {first_mac}"), Toast::Ok);
        } else if skipped == 0 && sent > 1 {
            self.toast(format!("magic packets sent to {sent} host(s)"), Toast::Ok);
        } else if sent > 0 {
            self.toast(
                format!("wake: sent {sent} · skipped {skipped} (no MAC or send failed)"),
                Toast::Info,
            );
        } else {
            self.toast(
                "wake: no MACs known — scan first (local interfaces: ipam set <ip> --mac …)",
                Toast::Err,
            );
        }
    }

    fn next_free(&mut self) {
        let nets = scan::local_subnets();
        match self.cache.next_free(&nets) {
            Some(ip) => self.toast(format!("next free address: {ip}"), Toast::Ok),
            None => self.toast("no free addresses found", Toast::Err),
        }
    }

    fn copy_ip(&mut self) {
        // In the map view, a free address is still copyable (to assign later).
        let targets = if self.tab == Tab::Map && self.selection.is_empty() {
            match self.selected_ip() {
                Some(ip) => vec![ip],
                None => {
                    self.toast("no address selected", Toast::Info);
                    return;
                }
            }
        } else {
            if self.no_target() {
                return;
            }
            self.targets()
        };
        let text = targets
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let label = if targets.len() == 1 {
            targets[0].to_string()
        } else {
            format!("{} IPs", targets.len())
        };
        self.do_copy(text, &label);
    }

    fn open_copy_menu(&mut self) {
        if self.no_target() {
            return;
        }
        let Some(h) = self.selected() else { return };
        self.copy_menu = Some(CopyMenu { ip: h.ip, idx: 0 });
    }

    fn do_copy(&mut self, text: String, label: &str) {
        match clip::set(&text) {
            Ok(()) => self.toast(format!("copied {label} to clipboard"), Toast::Ok),
            Err(e) => self.toast(format!("copy failed: {e}"), Toast::Err),
        }
    }

    fn open_edit(&mut self) {
        if self.no_target() {
            return;
        }
        let targets = self.targets();
        if targets.len() == 1 {
            let Some(h) = self.cache.hosts.get(&targets[0]).cloned() else {
                return;
            };
            let fields = [
                h.name.unwrap_or_default(),
                h.note.unwrap_or_default(),
                h.tags.join(", "),
            ];
            let pos = fields[0].chars().count();
            self.edit = Some(Edit {
                ips: targets,
                fields,
                field: 0,
                pos,
                bulk: false,
            });
        } else {
            self.edit = Some(Edit {
                ips: targets,
                fields: [String::new(), String::new(), String::new()],
                field: 2,
                pos: 0,
                bulk: true,
            });
        }
    }

    fn apply_edit(&mut self, e: Edit) {
        let tags: Vec<String> = e.fields[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for ip in &e.ips {
            if let Some(h) = self.cache.hosts.get_mut(ip) {
                if !e.bulk {
                    h.name = clean(&e.fields[0]);
                    h.note = clean(&e.fields[1]);
                }
                h.tags = tags.clone();
            }
            self.dirty.insert(*ip);
        }
        if self.persist() {
            self.toast(
                if e.bulk {
                    format!("tags replaced on {} host(s)", e.ips.len())
                } else {
                    format!("saved {}", e.ips[0])
                },
                Toast::Ok,
            );
        }
    }

    fn toggle_reserved(&mut self) {
        if self.no_target() {
            return;
        }
        if self.reserve_busy {
            self.toast("reservation already in progress", Toast::Info);
            return;
        }
        let targets = self.targets();
        // Any unreserved in the set → reserve all; otherwise unreserve all.
        let do_reserve = targets
            .iter()
            .filter_map(|ip| self.cache.hosts.get(ip))
            .any(|h| !h.reserved);

        // No router configured: keep the old local-only toggle.
        if self.config.routers.is_empty() {
            self.local_toggle_reserved(&targets, do_reserve, "no router configured");
            return;
        }

        let router_name = self.config.routers[0].name.clone();
        match virgin::resolve_router(&router_name, &self.config, self.router_password.as_deref()) {
            Ok(router) => self.start_router_reserve(targets, do_reserve, router, router_name),
            Err(e) if e.to_string().contains("settings password") => {
                // Prompt for the settings password (kept in memory this session).
                self.prompt_password = true;
                self.password_input.clear();
                self.toast("enter the router settings password", Toast::Info);
            }
            Err(e) => self.local_toggle_reserved(&targets, do_reserve, &e.to_string()),
        }
    }

    /// Submit the router password prompt and retry the reserve.
    fn submit_password(&mut self) {
        let pw = std::mem::take(&mut self.password_input);
        self.prompt_password = false;
        if pw.is_empty() {
            self.toast("password empty — cancelled", Toast::Info);
            return;
        }
        self.router_password = Some(pw);
        self.toggle_reserved();
    }

    /// Reserve/unreserve the targets on the router, on a background thread.
    fn start_router_reserve(
        &mut self,
        targets: Vec<IpAddr>,
        do_reserve: bool,
        router: virgin::Connection,
        router_name: String,
    ) {
        // Collect (ip, mac) jobs; a router reservation needs a MAC.
        let mut jobs: Vec<(IpAddr, String)> = Vec::new();
        let mut no_mac = 0;
        for ip in &targets {
            match self.cache.hosts.get(ip).and_then(|h| h.mac.clone()) {
                Some(mac) => jobs.push((*ip, mac)),
                None => no_mac += 1,
            }
        }
        if jobs.is_empty() {
            self.toast("no MAC known — run `ipam scan` first", Toast::Err);
            return;
        }

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for (ip, mac) in jobs {
                let result = if do_reserve {
                    virgin::reserve_on_router(&router, &mac, &ip)
                } else {
                    virgin::unreserve_on_router(&router, &mac)
                }
                .map_err(|e| format!("{e:#}"));
                if tx
                    .send(ReserveOutcome {
                        ip,
                        mac,
                        reserved: do_reserve,
                        result,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        self.reserve_rx = Some(rx);
        self.reserve_busy = true;
        let verb = if do_reserve {
            "reserving"
        } else {
            "unreserving"
        };
        let extra = if no_mac > 0 {
            format!(" · {no_mac} skipped (no MAC)")
        } else {
            String::new()
        };
        self.toast(
            format!("{verb} on router {router_name}…{extra}"),
            Toast::Info,
        );
    }

    /// Flip `reserved` locally (used when no router is available).
    fn local_toggle_reserved(&mut self, targets: &[IpAddr], new: bool, note: &str) {
        for ip in targets {
            if let Some(h) = self.cache.hosts.get_mut(ip) {
                h.reserved = new;
            }
            self.dirty.insert(*ip);
        }
        if self.persist() {
            self.toast(
                format!(
                    "{} {} host(s) (local — {note})",
                    if new { "★ reserved" } else { "unreserved" },
                    targets.len()
                ),
                Toast::Ok,
            );
        }
    }

    fn drain_reserve(&mut self) {
        let Some(rx) = self.reserve_rx.take() else {
            return;
        };
        let router_name = self
            .config
            .routers
            .first()
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "virgin".into());
        let mut ok = 0usize;
        let mut failed = 0usize;
        let mut done = false;
        let mut first_err = String::new();
        let mut changed = false;
        loop {
            match rx.try_recv() {
                Ok(outcome) => match outcome.result {
                    Ok(()) => {
                        ok += 1;
                        changed = true;
                        if let Some(h) = self.cache.hosts.get_mut(&outcome.ip) {
                            h.reserved = outcome.reserved;
                            if outcome.reserved {
                                h.mac = Some(outcome.mac.clone());
                                h.vendor = crate::net::vendor(&outcome.mac).map(String::from);
                                h.source_router = Some(router_name.clone());
                                h.last_sync = Some(crate::model::now());
                            }
                            self.dirty.insert(outcome.ip);
                        }
                    }
                    Err(e) => {
                        failed += 1;
                        if first_err.is_empty() {
                            first_err = e;
                        }
                    }
                },
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if changed {
            self.persist();
        }
        if done {
            self.reserve_busy = false;
        } else {
            self.reserve_rx = Some(rx);
        }
        let msg = if failed > 0 {
            format!("done: {ok} ok · {failed} failed ({first_err})")
        } else {
            format!("done: {ok} changed on router")
        };
        self.toast(msg, if failed > 0 { Toast::Err } else { Toast::Ok });
    }

    fn forget(&mut self) {
        if self.no_target() {
            return;
        }
        let targets = self.targets();
        if targets.len() > 1 {
            self.confirm_forget = true;
            return;
        }
        let ip = targets[0];
        if let Some(h) = self.cache.hosts.get_mut(&ip) {
            // Tombstone: annotations survive; a rescan restores the host.
            h.forgotten = true;
            h.online = false;
        }
        self.dirty.insert(ip);
        self.selection.remove(&ip);
        self.clamp_selection();
        if self.persist() {
            self.toast(
                format!("forgot {ip} — annotations kept, s restores"),
                Toast::Info,
            );
        }
    }

    fn do_bulk_forget(&mut self) {
        self.confirm_forget = false;
        let targets = self.targets();
        let n = targets.len();
        for ip in &targets {
            if let Some(h) = self.cache.hosts.get_mut(ip) {
                h.forgotten = true;
                h.online = false;
            }
            self.dirty.insert(*ip);
            self.selection.remove(ip);
        }
        self.clamp_selection();
        if self.persist() {
            self.toast(
                format!("forgot {n} host(s) — annotations kept, s restores"),
                Toast::Ok,
            );
        }
    }
}

fn clean(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// (label, value) options for the "copy as…" menu; empty fields are skipped.
fn copy_options(h: &Host) -> Vec<(&'static str, String)> {
    let mut v = vec![("ip", h.ip.to_string())];
    if let Some(m) = &h.mac {
        v.push(("mac", m.clone()));
    }
    if let Some(n) = &h.hostname {
        v.push(("hostname", n.clone()));
    }
    if let Some(n) = &h.name {
        v.push(("name", n.clone()));
    }
    let ssh_target = h
        .name
        .clone()
        .or_else(|| h.hostname.clone())
        .unwrap_or_else(|| h.ip.to_string());
    v.push(("ssh", format!("ssh {ssh_target}")));
    if let Ok(j) = serde_json::to_string(h) {
        v.push(("json", j));
    }
    v
}

fn net_result(ip: IpAddr, mode: NetMode, port: u16) -> String {
    match mode {
        NetMode::Ping => match net::ping(ip, 3) {
            Some(s) if s.received > 0 => match s.avg_ms {
                Some(ms) => format!("✔ {ip:<15} ping {}/{} · avg {ms:.1} ms", s.received, s.sent),
                None => format!("✔ {ip:<15} ping {}/{}", s.received, s.sent),
            },
            Some(s) => format!("✖ {ip:<15} ping 0/{} · no reply", s.sent),
            None => "✖ ping unavailable (is `ping` installed?)".to_string(),
        },
        NetMode::Tcp => match net::tcp_probe(ip, port, Duration::from_millis(1200)) {
            Ok(d) => format!("✔ {ip}:{port} open ({:.0} ms)", d.as_secs_f64() * 1000.0),
            Err(e) => format!("✖ {ip}:{port} {}", net_error(&e)),
        },
        NetMode::Banner => match net::tcp_banner(ip, port, Duration::from_millis(800)) {
            Ok(s) if s.is_empty() => format!("• {ip}:{port} connected, no banner"),
            Ok(s) => format!("✔ {ip}:{port} {s}"),
            Err(e) => format!("✖ {ip}:{port} {}", net_error(&e)),
        },
    }
}

fn net_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut => "timeout".into(),
        ErrorKind::ConnectionRefused => "closed (refused)".into(),
        ErrorKind::PermissionDenied => "denied".into(),
        _ => e.to_string(),
    }
}

// ---------- rendering ----------

#[derive(Clone, Copy, PartialEq)]
enum Col {
    Status,
    Ip,
    Mac,
    Vendor,
    Hostname,
    Name,
    Ports,
    Tags,
    Rtt,
    Seen,
}

/// Responsive column set: drop low-priority columns on narrow terminals.
fn cols_for(width: u16) -> Vec<(Col, Constraint)> {
    let mut v = vec![
        (Col::Status, Constraint::Length(2)),
        (Col::Ip, Constraint::Min(15)),
    ];
    if width >= 55 {
        v.push((Col::Mac, Constraint::Length(18)));
    }
    if width >= 80 {
        v.push((Col::Vendor, Constraint::Min(12)));
    }
    if width >= 70 {
        v.push((Col::Hostname, Constraint::Min(14)));
    }
    v.push((Col::Name, Constraint::Min(12)));
    if width >= 90 {
        v.push((Col::Ports, Constraint::Min(13)));
    }
    if width >= 100 {
        v.push((Col::Tags, Constraint::Min(8)));
    }
    if width >= 110 {
        v.push((Col::Rtt, Constraint::Length(7)));
    }
    if width >= 125 {
        v.push((Col::Seen, Constraint::Length(6)));
    }
    v
}

fn col_sort_key(c: Col) -> Option<SortKey> {
    match c {
        Col::Status => Some(SortKey::Status),
        Col::Ip => Some(SortKey::Ip),
        Col::Mac => Some(SortKey::Mac),
        Col::Vendor => Some(SortKey::Vendor),
        Col::Hostname => Some(SortKey::Hostname),
        Col::Name => Some(SortKey::Name),
        Col::Ports => None,
        Col::Rtt => Some(SortKey::Rtt),
        Col::Seen => Some(SortKey::Seen),
        Col::Tags => None,
    }
}

fn col_label(c: Col) -> &'static str {
    match c {
        Col::Status => "",
        Col::Ip => "IP",
        Col::Mac => "MAC",
        Col::Vendor => "VENDOR",
        Col::Hostname => "HOSTNAME",
        Col::Name => "NAME",
        Col::Ports => "PORTS",
        Col::Tags => "TAGS",
        Col::Rtt => "RTT",
        Col::Seen => "SEEN",
    }
}

fn ui(f: &mut Frame, app: &mut App) {
    let t = *app.theme();
    let base = Style::new().bg(t.bg).fg(t.fg);
    f.render_widget(Block::default().style(base), f.area());

    if app.splash {
        render_splash(f, app, &t, f.area());
        return;
    }

    let scanning = app.progress.is_some();
    let filter_line = app.filter_mode || !app.filter.is_empty();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(u16::from(scanning)),
        Constraint::Min(3),
        Constraint::Length(u16::from(filter_line)),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(f.area());

    render_header(f, app, &t, chunks[0]);
    if let Some((done, total)) = app.progress {
        render_gauge(f, app, &t, chunks[1], done, total);
    }

    let visible = visible_hosts(
        &app.cache,
        app.tab,
        &app.filter,
        app.sort_key,
        app.sort_desc,
    );

    // Details pane: adaptive height, always leaves the table >= 5 rows.
    let body_h = chunks[2].height;
    app.body_h = body_h;
    let table_area = if app.detail && app.selected().is_some() && body_h >= 10 {
        let dh = 14.min(body_h - 5);
        let parts = Layout::vertical([Constraint::Min(3), Constraint::Length(dh)]).split(chunks[2]);
        render_detail(f, app, &t, parts[1]);
        parts[0]
    } else {
        chunks[2]
    };

    if app.tab == Tab::Map {
        let map = map_rows(&app.cache);
        app.table_area = render_map(f, &t, &map, table_area, &mut app.table);
    } else if visible.is_empty() {
        let msg = if app.tab == Tab::Dhcp {
            "No DHCP reservations.\n\nRun `ipam router sync` to import them from the router."
        } else if app.cache.hosts.values().all(|h| h.forgotten) && !app.cache.hosts.is_empty() {
            "All hosts forgotten.\n\nPress s to rediscover them (annotations are kept)."
        } else if app.cache.hosts.is_empty() {
            "No hosts yet.\n\nPress s to scan your network."
        } else {
            "Nothing matches the filter.\n\nPress Esc to clear it."
        };
        let p = Paragraph::new(msg)
            .style(Style::new().fg(t.muted))
            .alignment(Alignment::Center)
            .block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(t.muted)),
            );
        f.render_widget(p, table_area);
    } else {
        let title = if app.tab == Tab::Dhcp {
            "dhcp reservations"
        } else {
            "hosts"
        };
        app.table_area = render_table(
            f,
            &t,
            title,
            &visible,
            table_area,
            &app.selection,
            (app.sort_key, app.sort_desc),
            &mut app.table,
        );
    }

    if filter_line && app.tab != Tab::Map {
        render_filter(f, app, &t, chunks[3], visible.len());
    }

    f.render_widget(
        Paragraph::new(toast_line(app, &t, chunks[4].width)),
        chunks[4],
    );
    f.render_widget(Paragraph::new(keybar(app, &t, chunks[5].width)), chunks[5]);

    if app.help {
        render_help(f, app, &t, f.area());
    }
    if let Some(edit) = &app.edit {
        render_edit(f, edit, &t, f.area());
    }
    if let Some(cursor) = app.picker {
        render_picker(f, app, &t, cursor, f.area());
    }
    if app.copy_menu.is_some() {
        render_copy_menu(f, app, &t, f.area());
    }
    if app.confirm_forget {
        render_confirm(f, app, &t, f.area());
    }
    if app.prompt_password {
        render_password(f, app, &t, f.area());
    }
    if app.net_tool.is_some() {
        render_net(f, app, &t, f.area());
    }
}

/// Per-character color gradient (wordmark).
fn gradient(s: &str, a: Color, b: Color) -> Vec<Span<'static>> {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len().max(1) as f32;
    chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let t = if n <= 1.0 { 0.0 } else { i as f32 / (n - 1.0) };
            Span::styled(
                c.to_string(),
                Style::new().fg(mix(a, b, t)).add_modifier(Modifier::BOLD),
            )
        })
        .collect()
}

/// Colored pill badge: text on a soft tint of its own color.
fn pill(text: &str, color: Color, t: &Theme) -> Span<'static> {
    Span::styled(
        format!(" {text} "),
        Style::new()
            .fg(color)
            .bg(mix(color, t.bg, 0.84))
            .add_modifier(Modifier::BOLD),
    )
}

fn auto_badge(app: &App, t: &Theme) -> Span<'static> {
    if app.auto {
        Span::styled(
            " ⟳ AUTO ",
            Style::new()
                .fg(t.bg)
                .bg(t.accent)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(" ⟳ auto ", Style::new().fg(t.muted))
    }
}

/// Logo rows with simple top-lighting and (on the wide block font) a drop
/// shadow: the art is drawn twice — a dim copy offset
/// `(SPLASH_SHADOW_DX, 1)` behind, and the themed gradient on top
/// (lightened near the top edge, darkened at the baseline). The shadow is
/// masked to the exterior of the silhouette (flood-filled from the
/// border), so it never falls inside enclosed letter counters. It is
/// skipped for the compact thin-stroke art, where ghost glyphs in the
/// notches would read as duplicate letterforms. Every line is padded to
/// the same width so the centered paragraph keeps the shadow registered
/// under the art.
fn splash_art_lines(art: &[String], t: &Theme, shadow: bool) -> Vec<Line<'static>> {
    let grid: Vec<Vec<char>> = art.iter().map(|l| l.chars().collect()).collect();
    let h = grid.len();
    let w = grid.first().map_or(0, |r| r.len());
    // Exterior mask: blank cells reachable from the border of the padded
    // grid without crossing a solid glyph cell.
    let pad = SPLASH_SHADOW_DX + 2;
    let (pw, ph) = (w + 2 * pad, h + 2 * pad);
    let mut solid = vec![vec![false; pw]; ph];
    for y in 0..h {
        for x in 0..w {
            if grid[y].get(x).copied().unwrap_or(' ') != ' ' {
                solid[y + pad][x + pad] = true;
            }
        }
    }
    let mut exterior = vec![vec![false; pw]; ph];
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    exterior[0][0] = true;
    while let Some((cx, cy)) = stack.pop() {
        for (nx, ny) in [
            (cx + 1, cy),
            (cx.saturating_sub(1), cy),
            (cx, cy + 1),
            (cx, cy.saturating_sub(1)),
        ] {
            if nx < pw && ny < ph && !solid[ny][nx] && !exterior[ny][nx] {
                exterior[ny][nx] = true;
                stack.push((nx, ny));
            }
        }
    }
    let ghost_fg = mix(t.accent2, t.bg, 0.55);
    let dx = if shadow { SPLASH_SHADOW_DX } else { 0 };
    let rows = if shadow { h + 1 } else { h };
    let mut out = Vec::with_capacity(rows);
    for y in 0..rows {
        let mut spans: Vec<Span<'static>> = Vec::with_capacity(w + dx);
        for x in 0..w + dx {
            let main = if y < h {
                grid[y].get(x).copied().unwrap_or(' ')
            } else {
                ' '
            };
            // Shadow only outside the silhouette: interior counters are not
            // exterior, so the ghost never fills them.
            let ghost = if shadow && y > 0 && x >= SPLASH_SHADOW_DX && exterior[y + pad][x + pad] {
                grid[y - 1]
                    .get(x - SPLASH_SHADOW_DX)
                    .copied()
                    .unwrap_or(' ')
            } else {
                ' '
            };
            if main != ' ' {
                let tx = if w <= 1 {
                    0.0
                } else {
                    x as f32 / (w - 1) as f32
                };
                let base = mix(t.accent, t.accent2, tx);
                let fg = if y + 1 == h {
                    mix(base, t.bg, 0.25)
                } else if y == 0 {
                    mix(base, t.fg, 0.22)
                } else if y == 1 {
                    mix(base, t.fg, 0.10)
                } else {
                    base
                };
                spans.push(Span::styled(
                    main.to_string(),
                    Style::new().fg(fg).add_modifier(Modifier::BOLD),
                ));
            } else if ghost != ' ' {
                spans.push(Span::styled(ghost.to_string(), Style::new().fg(ghost_fg)));
            } else {
                spans.push(Span::raw(" "));
            }
        }
        out.push(Line::from(spans));
    }
    out
}

/// Full-screen startup splash: block-letter logo (gradient, drop shadow,
/// top-lighting), a circuit-trace rule under it, tagline, version/theme/
/// counts line, dismiss hint, and a thin countdown gauge for the
/// auto-dismiss. Any key/click hides it sooner (handled in
/// `on_key`/`on_mouse`). On terminals too narrow for the art it degrades to
/// the gradient wordmark.
fn render_splash(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let art = splash::art_for_width(area.width);
    let main_w = art
        .as_ref()
        .and_then(|a| a.first())
        .map_or(0, |l| dwidth(l));
    // Drop shadow only on the wide block font (see `splash_art_lines`).
    let shadow = main_w > 40;
    let art_w = if shadow {
        main_w + SPLASH_SHADOW_DX
    } else {
        main_w
    };
    if let Some(art) = &art {
        lines.extend(splash_art_lines(art, t, shadow));
    } else {
        lines.push(Line::from(gradient("◆ ipam ◆", t.accent, t.accent2)));
    }
    lines.push(Line::from(""));
    let rule_w = art_w.max(21).min(area.width as usize);
    lines.push(Line::from(Span::styled(
        splash::rule(rule_w),
        Style::new().fg(t.accent2),
    )));
    lines.push(Line::from(Span::styled(
        ellipsize(splash::TAGLINE, area.width as usize),
        Style::new().fg(t.fg).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));

    let live: Vec<&Host> = app.cache.hosts.values().filter(|h| !h.forgotten).collect();
    let hosts = live.len();
    let up = live.iter().filter(|h| h.online).count();
    let info: Vec<Span<'static>> = vec![
        Span::styled(
            format!("v{}", env!("CARGO_PKG_VERSION")),
            Style::new().fg(t.accent2).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ·  ", Style::new().fg(t.muted)),
        Span::styled(t.name.to_string(), Style::new().fg(t.accent)),
        Span::styled(
            format!("  ·  {hosts} hosts · {up} up"),
            Style::new().fg(t.muted),
        ),
    ];
    let info_w: usize = info.iter().map(|s| dwidth(&s.content)).sum();
    if info_w <= area.width as usize {
        lines.push(Line::from(info));
    } else {
        let plain: String = info.iter().map(|s| &*s.content).collect();
        lines.push(Line::from(Span::styled(
            ellipsize(&plain, area.width as usize),
            Style::new().fg(t.muted),
        )));
    }
    lines.push(Line::from(Span::styled(
        ellipsize(splash::HINT, area.width as usize),
        Style::new().fg(t.muted),
    )));

    // Center the block vertically; a shorter terminal just shows its top.
    let text_h = lines.len() as u16;
    let total_h = text_h + 2; // blank row + countdown gauge
    let y = area.y + area.height.saturating_sub(total_h) / 2;
    let block = Rect {
        x: area.x,
        y,
        width: area.width,
        height: total_h.min(area.height),
    };
    let text_area = Rect {
        height: text_h.min(block.height),
        ..block
    };
    f.render_widget(
        Paragraph::new(lines).alignment(Alignment::Center),
        text_area,
    );

    if block.height > text_h {
        let gw = u16::try_from(art_w.max(24))
            .unwrap_or(u16::MAX)
            .min(area.width.saturating_sub(4))
            .max(1);
        let ratio = (app.splash_at.elapsed().as_millis() as f64 / SPLASH_TTL.as_millis() as f64)
            .clamp(0.0, 1.0);
        let gauge = Gauge::default()
            .ratio(ratio)
            .label("")
            .gauge_style(Style::new().fg(t.accent).bg(t.alt_bg));
        f.render_widget(
            gauge,
            Rect {
                x: area.x + (area.width - gw) / 2,
                y: block.y + text_h + 1,
                width: gw,
                height: 1,
            },
        );
    }
}

fn render_header(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let live: Vec<&Host> = app.cache.hosts.values().filter(|h| !h.forgotten).collect();
    let hosts = live.len();
    let up = live.iter().filter(|h| h.online).count();
    let off = hosts - up;
    let res = live.iter().filter(|h| h.reserved).count();
    let age = live
        .iter()
        .filter_map(|h| h.last_seen)
        .max()
        .map(|ts| format!("scan {} ago", ago(ts)))
        .unwrap_or_else(|| "never scanned".into());

    let mut right: Vec<Span> = Vec::new();
    if area.width >= 70 {
        right.push(Span::styled(format!(" {age} "), Style::new().fg(t.muted)));
        right.push(auto_badge(app, t));
    } else if app.auto {
        right.push(Span::styled(" ⟳ auto ", Style::new().fg(t.muted)));
    }
    right.push(Span::styled(
        format!(" {} ", app.theme().name),
        Style::new().fg(t.muted),
    ));
    let right_w = right
        .iter()
        .map(|s| dwidth(&s.content))
        .sum::<usize>()
        .max(1) as u16;
    let parts = Layout::horizontal([Constraint::Min(10), Constraint::Length(right_w)]).split(area);

    let mut left = vec![
        Span::raw(" "),
        Span::styled("◆", Style::new().fg(t.accent).add_modifier(Modifier::BOLD)),
        Span::raw(" "),
    ];
    left.extend(gradient("ipam", t.accent, t.accent2));
    left.push(Span::raw("  "));
    for tab in [Tab::Hosts, Tab::Dhcp, Tab::Map] {
        let color = if app.tab == tab { t.accent } else { t.muted };
        left.push(pill(tab.label(), color, t));
    }
    left.push(pill(&format!("{hosts} hosts"), t.fg, t));
    left.push(pill(&format!("● {up} up"), t.online, t));
    left.push(pill(&format!("○ {off} off"), t.offline, t));
    left.push(pill(&format!("★ {res} res"), t.warn, t));
    if !app.selection.is_empty() {
        left.push(pill(
            &format!("◉ {} selected", app.selection.len()),
            t.accent2,
            t,
        ));
    }

    f.render_widget(Paragraph::new(Line::from(left)), parts[0]);
    f.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        parts[1],
    );
}

fn render_gauge(f: &mut Frame, app: &App, t: &Theme, area: Rect, done: usize, total: usize) {
    let ratio = if total == 0 {
        0.0
    } else {
        done as f64 / total as f64
    };
    let spin = SPINNER[app.tick % SPINNER.len()];
    let gauge = Gauge::default()
        .ratio(ratio)
        .label(format!(
            "{spin} scanning {done}/{total} ({:.0}%)",
            ratio * 100.0
        ))
        .gauge_style(Style::new().fg(t.accent).bg(t.alt_bg));
    f.render_widget(gauge, area);
}

#[allow(clippy::too_many_arguments)]
fn render_table(
    f: &mut Frame,
    t: &Theme,
    title: &str,
    visible: &[&Host],
    area: Rect,
    selection: &HashSet<IpAddr>,
    sort: (SortKey, bool),
    state: &mut TableState,
) -> Rect {
    let cols = cols_for(area.width);
    let widths: Vec<Constraint> = cols.iter().map(|(_, w)| *w).collect();
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(t.muted))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(t.accent),
        ));
    let inner = block.inner(area);
    // Column rects drive per-cell ellipsizing; spacing(1) matches Table's column_spacing.
    let rects = Layout::horizontal(widths.clone()).spacing(1).split(inner);

    let header_cells: Vec<Line> = cols
        .iter()
        .enumerate()
        .map(|(i, (c, _))| {
            let active = col_sort_key(*c) == Some(sort.0);
            let mut label = col_label(*c).to_string();
            if active {
                label.push_str(if sort.1 { " ▼" } else { " ▲" });
            }
            let label = ellipsize(&label, rects[i].width.saturating_sub(1) as usize);
            let style = if active {
                Style::new()
                    .fg(t.accent2)
                    .bg(t.alt_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::new()
                    .fg(t.accent)
                    .bg(t.alt_bg)
                    .add_modifier(Modifier::BOLD)
            };
            Line::from(Span::styled(label, style))
        })
        .collect();
    let header = Row::new(header_cells);

    let rows: Vec<Row> = visible
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let cells: Vec<Line> = cols
                .iter()
                .enumerate()
                .map(|(ci, (c, _))| {
                    let w = rects[ci].width.saturating_sub(1) as usize;
                    match c {
                        Col::Status => {
                            if selection.contains(&h.ip) {
                                Line::from(Span::styled("◉", Style::new().fg(t.accent2)))
                            } else if h.online {
                                Line::from(Span::styled("●", Style::new().fg(t.online)))
                            } else {
                                Line::from(Span::styled("○", Style::new().fg(t.offline)))
                            }
                        }
                        Col::Ip => Line::from(ellipsize(&h.ip.to_string(), w)),
                        Col::Mac => Line::from(ellipsize(h.mac.as_deref().unwrap_or("—"), w)),
                        Col::Vendor => Line::from(Span::styled(
                            ellipsize(h.vendor.as_deref().unwrap_or(""), w),
                            Style::new().fg(t.muted),
                        )),
                        Col::Hostname => {
                            Line::from(ellipsize(h.hostname.as_deref().unwrap_or(""), w))
                        }
                        Col::Name => {
                            let name = match (&h.name, h.reserved) {
                                (Some(n), true) => format!("{n} ★"),
                                (Some(n), false) => n.clone(),
                                (None, true) => "★".into(),
                                (None, false) => String::new(),
                            };
                            Line::from(Span::styled(
                                ellipsize(&name, w),
                                Style::new().fg(t.accent2),
                            ))
                        }
                        Col::Ports => {
                            let text = if h.ports.is_empty() {
                                "—".to_string()
                            } else {
                                h.ports
                                    .iter()
                                    .map(|p| p.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",")
                            };
                            Line::from(ellipsize(&text, w))
                        }
                        Col::Tags => Line::from(Span::styled(
                            ellipsize(&h.tags.join(","), w),
                            Style::new().fg(t.accent2),
                        )),
                        Col::Rtt => {
                            let (txt, color) = match h.rtt_ms {
                                Some(r) if r < 1.0 => (format!("{r:.1}"), t.online),
                                Some(r) if r < 5.0 => (format!("{r:.1}"), t.warn),
                                Some(r) => (format!("{r:.1}"), t.muted),
                                None => ("—".into(), t.muted),
                            };
                            Line::from(Span::styled(txt, Style::new().fg(color)))
                        }
                        Col::Seen => Line::from(Span::styled(
                            h.last_seen.map(ago).unwrap_or_else(|| "—".into()),
                            Style::new().fg(t.muted),
                        )),
                    }
                })
                .collect();
            let style = if i % 2 == 1 {
                Style::new().bg(t.alt_bg)
            } else {
                Style::new()
            };
            Row::new(cells).style(style)
        })
        .collect();

    let table = Table::new(rows, widths)
        .header(header)
        .row_highlight_style(
            Style::new()
                .bg(t.sel_bg)
                .fg(t.sel_fg)
                .add_modifier(Modifier::BOLD),
        )
        .block(block);
    f.render_stateful_widget(table, area, state);
    inner
}

/// Full-subnet map: every usable address, marking free vs. used.
fn render_map(
    f: &mut Frame,
    t: &Theme,
    rows: &[(IpAddr, Option<&Host>)],
    area: Rect,
    state: &mut TableState,
) -> Rect {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(t.muted))
        .title(Span::styled(" network map ", Style::new().fg(t.accent)));
    let inner = block.inner(area);
    let widths = [
        Constraint::Length(2),
        Constraint::Min(15),
        Constraint::Length(18),
        Constraint::Min(14),
        Constraint::Min(12),
    ];
    let rects = Layout::horizontal(widths).spacing(1).split(inner);
    let cw = |i: usize| rects[i].width.saturating_sub(1) as usize;

    let header = Row::new(
        ["", "IP", "MAC", "HOSTNAME", "NAME"]
            .iter()
            .enumerate()
            .map(|(i, h)| {
                Line::from(Span::styled(
                    ellipsize(h, cw(i)),
                    Style::new()
                        .fg(t.accent)
                        .bg(t.alt_bg)
                        .add_modifier(Modifier::BOLD),
                ))
            })
            .collect::<Vec<_>>(),
    );

    let table_rows: Vec<Row> = rows
        .iter()
        .enumerate()
        .map(|(i, (ip, host))| {
            let cells: Vec<Line> = match host {
                None => vec![
                    Line::from(Span::styled("·", Style::new().fg(t.muted))),
                    Line::from(Span::styled(
                        ellipsize(&ip.to_string(), cw(1)),
                        Style::new().fg(t.muted),
                    )),
                    Line::from("—"),
                    Line::from(""),
                    Line::from(""),
                ],
                Some(h) => {
                    let (dot, color) = if h.reserved {
                        ("★", t.warn)
                    } else if h.online {
                        ("●", t.online)
                    } else {
                        ("○", t.offline)
                    };
                    let name = match (&h.name, h.reserved) {
                        (Some(n), true) => format!("{n} ★"),
                        (Some(n), false) => n.clone(),
                        (None, true) => "★".into(),
                        (None, false) => String::new(),
                    };
                    vec![
                        Line::from(Span::styled(dot, Style::new().fg(color))),
                        Line::from(ellipsize(&ip.to_string(), cw(1))),
                        Line::from(ellipsize(h.mac.as_deref().unwrap_or("—"), cw(2))),
                        Line::from(ellipsize(h.hostname.as_deref().unwrap_or(""), cw(3))),
                        Line::from(Span::styled(
                            ellipsize(&name, cw(4)),
                            Style::new().fg(t.accent2),
                        )),
                    ]
                }
            };
            let style = if i % 2 == 1 {
                Style::new().bg(t.alt_bg)
            } else {
                Style::new()
            };
            Row::new(cells).style(style)
        })
        .collect();

    let table = Table::new(table_rows, widths)
        .header(header)
        .row_highlight_style(
            Style::new()
                .bg(t.sel_bg)
                .fg(t.sel_fg)
                .add_modifier(Modifier::BOLD),
        )
        .block(block);
    f.render_stateful_widget(table, area, state);
    inner
}

fn render_detail(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let Some(h) = app.selected() else { return };
    let w = area.width.saturating_sub(13) as usize;
    let field = |label: &str, value: String| {
        Line::from(vec![
            Span::styled(
                format!("{label:<11}"),
                Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::raw(ellipsize(&value, w)),
        ])
    };
    let mac = match (&h.mac, &h.vendor) {
        (Some(m), Some(v)) => format!("{m}  ({v})"),
        (Some(m), None) => m.clone(),
        _ => "—".into(),
    };
    let ports = if h.ports.is_empty() {
        "—  (press p to probe)".to_string()
    } else {
        h.ports
            .iter()
            .map(|p| match net::port_name(*p) {
                Some(n) => format!("{p}/{n}"),
                None => p.to_string(),
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    let status = match (h.online, h.rtt_ms) {
        (true, Some(r)) => format!("online ●  {r:.2} ms"),
        (true, None) => "online ●".into(),
        (false, _) => "offline ○".into(),
    };
    // Priority order: the most important fields survive short panes.
    let lines = vec![
        field("ip", h.ip.to_string()),
        field("mac", mac),
        field("status", status),
        field("ports", ports),
        field("name", h.name.clone().unwrap_or_else(|| "—".into())),
        field("hostname", h.hostname.clone().unwrap_or_else(|| "—".into())),
        field(
            "tags",
            if h.tags.is_empty() {
                "—".into()
            } else {
                h.tags.join(", ")
            },
        ),
        field("note", h.note.clone().unwrap_or_else(|| "—".into())),
        field("reserved", if h.reserved { "yes ★" } else { "no" }.into()),
        field(
            "source",
            h.source_router.clone().unwrap_or_else(|| "—".into()),
        ),
        field("synced", h.last_sync.map(ago).unwrap_or_else(|| "—".into())),
        field(
            "observed",
            h.last_observed.map(ago).unwrap_or_else(|| "—".into()),
        ),
        field(
            "first seen",
            h.first_seen.map(ago).unwrap_or_else(|| "never".into()),
        ),
        field("history", format!("seen in {} scan(s)", h.seen_count)),
        field(
            "last seen",
            h.last_seen.map(ago).unwrap_or_else(|| "never".into()),
        ),
    ];
    let p = Paragraph::new(lines).block(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .title(Span::styled(
                " details — y copy · Y copy as ",
                Style::new().fg(t.accent),
            ))
            .border_style(Style::new().fg(t.muted)),
    );
    f.render_widget(p, area);
}

fn render_filter(f: &mut Frame, app: &App, t: &Theme, area: Rect, matches: usize) {
    let counter = format!("  {matches} match(es)");
    let avail = (area.width as usize).saturating_sub(dwidth(&counter) + 3);
    let shown = tail_str(&app.filter, avail);
    let cursor = if app.filter_mode { "▏" } else { "" };
    let p = Paragraph::new(Line::from(vec![
        Span::styled(" / ", Style::new().fg(t.warn)),
        Span::raw(shown),
        Span::styled(cursor, Style::new().fg(t.warn)),
        Span::styled(counter, Style::new().fg(t.muted)),
    ]));
    f.render_widget(p, area);
}

/// Full-width status banner; tinted by kind so it can't be missed.
fn toast_line(app: &App, t: &Theme, width: u16) -> Line<'static> {
    if app.status.0.is_empty() {
        return Line::from("");
    }
    let (icon, color) = match app.status.1 {
        Toast::Ok => ("✔ ", t.online),
        Toast::Err => ("✖ ", t.error),
        Toast::Info => ("ℹ ", t.accent),
    };
    let bg = mix(color, t.bg, 0.85);
    let msg = ellipsize(&app.status.0, width.saturating_sub(4) as usize);
    let text = format!(" {icon}{msg}");
    let pad = " ".repeat(width.saturating_sub(dwidth(&text) as u16) as usize);
    Line::from(vec![
        Span::styled(text, Style::new().fg(color).bg(bg)),
        Span::styled(pad, Style::new().bg(bg)),
    ])
}

/// Reversed-video mode chip shown when a modal overlay is active.
fn mode_chip(app: &App, t: &Theme) -> Option<Span<'static>> {
    let (label, color) = if app.edit.is_some() {
        (" EDIT ", t.accent)
    } else if app.filter_mode {
        (" FILTER ", t.warn)
    } else if app.copy_menu.is_some() {
        (" COPY ", t.accent)
    } else if app.net_tool.is_some() {
        (" NET ", t.accent2)
    } else if app.picker.is_some() {
        (" THEME ", t.accent2)
    } else if app.confirm_forget {
        (" CONFIRM ", t.error)
    } else if app.prompt_password {
        (" PASSWORD ", t.warn)
    } else if app.help {
        (" HELP ", t.accent2)
    } else {
        return None;
    };
    Some(Span::styled(
        label.to_string(),
        Style::new().fg(t.bg).bg(color).add_modifier(Modifier::BOLD),
    ))
}

/// Width-aware keybar: drops low-priority pairs first, ALWAYS keeps ? and q.
fn keybar(app: &App, t: &Theme, width: u16) -> Line<'static> {
    let pairs: Vec<(&str, &str)> = if app.edit.is_some() {
        vec![
            ("tab", "field"),
            ("←→", "move"),
            ("enter", "save"),
            ("esc", "cancel"),
        ]
    } else if app.filter_mode {
        vec![("type", "filter"), ("enter", "apply"), ("esc", "done")]
    } else if let Some(net) = &app.net_tool {
        if net.busy {
            vec![("…", "running"), ("esc", "hide")]
        } else {
            vec![
                ("p", "ping"),
                ("t", "tcp"),
                ("b", "banner"),
                ("↵", "tcp"),
                ("esc", "close"),
            ]
        }
    } else if app.picker.is_some() {
        vec![("j/k", "preview"), ("enter", "save"), ("esc", "cancel")]
    } else if app.copy_menu.is_some() {
        vec![("j/k", "move"), ("enter", "copy"), ("esc", "close")]
    } else if app.confirm_forget {
        vec![("y", "confirm"), ("any", "cancel")]
    } else if app.prompt_password {
        vec![("enter", "save"), ("esc", "cancel")]
    } else if app.help {
        vec![("j/k", "scroll"), ("any", "close")]
    } else {
        // (key, desc, drop-priority: 0 = never drop)
        let all: &[(&str, &str, u8)] = &[
            ("s", "scan", 0),
            ("⇥", "view", 1),
            ("/", "filter", 0),
            ("e", "edit", 0),
            ("r", "reserve", 1),
            ("d", "forget", 1),
            ("p", "ports", 1),
            ("w", "wake", 1),
            ("y", "copy", 2),
            ("i", "net", 2),
            ("␣", "select", 2),
            ("t", "theme", 2),
            ("o", "sort", 3),
            ("Y", "copy-as", 3),
            ("?", "help", 0),
            ("q", "quit", 0),
        ];
        let cost = |p: &(&str, &str, u8)| dwidth(p.0) + 1 + p.1.len() + 3;
        let mut keep: Vec<usize> = (0..all.len()).collect();
        let mut total: usize = keep.iter().map(|&i| cost(&all[i])).sum();
        while total + 1 > width as usize {
            let drop = keep
                .iter()
                .filter(|&&i| all[i].2 > 0)
                .max_by_key(|&&i| (all[i].2, i))
                .copied();
            match drop {
                Some(i) => {
                    keep.retain(|&k| k != i);
                    total -= cost(&all[i]);
                }
                None => break,
            }
        }
        // Tiny terminals: keys-only fallback (still keeps ? and q).
        if total + 1 > width as usize {
            let mut spans = vec![Span::raw(" ")];
            for (i, &k) in keep.iter().enumerate() {
                if i > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    all[k].0.to_string(),
                    Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
                ));
            }
            return Line::from(spans);
        }
        keep.iter().map(|&i| (all[i].0, all[i].1)).collect()
    };
    let mut spans = Vec::new();
    if let Some(chip) = mode_chip(app, t) {
        spans.push(chip);
        spans.push(Span::raw(" "));
    } else {
        spans.push(Span::raw(" "));
    }
    for (i, (k, d)) in pairs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" │ ", Style::new().fg(t.muted)));
        }
        spans.push(Span::styled(
            k.to_string(),
            Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(format!(" {d}"), Style::new().fg(t.fg)));
    }
    Line::from(spans)
}

/// Centered popup rect, clamped to the terminal.
fn popup_area(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2));
    let h = h.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn popup_block(title: &str, t: &Theme) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
        ))
        .border_style(Style::new().fg(t.accent))
        .style(Style::new().bg(t.bg))
}

fn help_lines(t: &Theme, width: usize) -> Vec<Line<'static>> {
    let hdr = |s: &str| {
        Line::from(Span::styled(
            s.to_string(),
            Style::new().fg(t.accent2).add_modifier(Modifier::BOLD),
        ))
    };
    let entry = |k: &str, d: &str| -> Line<'static> {
        const KCOL: usize = 12;
        let pad = " ".repeat(KCOL.saturating_sub(dwidth(k)));
        let d = ellipsize(d, width.saturating_sub(KCOL + 2));
        Line::from(vec![
            Span::raw("  "),
            Span::styled(
                k.to_string(),
                Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::raw(pad),
            Span::styled(d, Style::new().fg(t.fg)),
        ])
    };
    let muted = |d: &str| Line::from(Span::styled(ellipsize(d, width), Style::new().fg(t.muted)));

    let mut out = Vec::new();
    let section = |out: &mut Vec<Line<'static>>, title: &str, entries: &[(&str, &str)]| {
        out.push(hdr(title));
        for (k, d) in entries {
            out.push(entry(k, d));
        }
        out.push(Line::from(""));
    };
    section(
        &mut out,
        "navigate",
        &[
            ("j / k", "move down / up  (also ↑ ↓)"),
            ("g / G", "first / last row"),
            ("PgUp / PgDn", "page up / down"),
            ("enter", "details pane"),
            ("mouse", "click row · click header to sort · wheel scrolls"),
        ],
    );
    section(
        &mut out,
        "view",
        &[
            ("tab", "switch hosts / dhcp / network-map views"),
            ("/", "filter  (ip, mac, name, note, vendor, tags)"),
            ("o / O", "sort column / reverse direction"),
            ("t", "theme picker (live preview)"),
        ],
    );
    section(
        &mut out,
        "network",
        &[
            ("s", "scan local subnets"),
            ("a", "auto-rescan toggle"),
            ("p", "probe TCP ports"),
            ("w", "wake-on-lan"),
            ("n", "next free IP"),
        ],
    );
    section(
        &mut out,
        "tools",
        &[("i", "net tools: p ping · t tcp · b banner")],
    );
    section(
        &mut out,
        "edit",
        &[
            ("e", "edit name / note / tags"),
            ("r", "reserve / unreserve (on the router when configured)"),
            ("d", "forget (annotations kept)"),
        ],
    );
    section(
        &mut out,
        "bulk",
        &[
            ("space", "select host"),
            ("ctrl-a", "select all visible"),
            ("esc", "clear selection"),
        ],
    );
    section(
        &mut out,
        "copy",
        &[
            ("y", "copy IP (or all selected IPs)"),
            ("Y", "copy as mac / hostname / name / ssh / json"),
        ],
    );
    section(&mut out, "system", &[("?", "this help"), ("q", "quit")]);
    out.push(muted("forget keeps annotations; a rescan restores the host. next-free treats forgotten IPs as released."));
    out.push(Line::from(""));
    out.push(hdr("data"));
    out.push(muted("  ~/.local/state/ipam/hosts.json"));
    out.push(hdr("config"));
    out.push(muted(
        "  ~/.config/ipam/config.json  (theme, ports, auto-rescan)",
    ));
    out.push(hdr("scripts"));
    out.push(muted("  ipam scan --json | jq '.[].ip'"));
    out
}

fn render_help(f: &mut Frame, app: &mut App, t: &Theme, area: Rect) {
    let area = popup_area(area, 100, 22);
    let lines = help_lines(t, area.width.saturating_sub(2) as usize);
    let visible_n = area.height.saturating_sub(2) as usize;
    let max_scroll = lines.len().saturating_sub(visible_n);
    app.help_scroll = app.help_scroll.min(max_scroll);
    let shown: Vec<Line> = lines.into_iter().skip(app.help_scroll).collect();
    let p = Paragraph::new(shown).block(popup_block("help — j/k scroll · any key close", t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}
fn render_edit(f: &mut Frame, edit: &Edit, t: &Theme, area: Rect) {
    let height = if edit.bulk { 6 } else { 8 };
    let area = popup_area(area, 64, height);
    let width = area.width.saturating_sub(14).max(1) as usize;
    let mut lines = Vec::new();
    let fields: &[(usize, &str)] = if edit.bulk {
        &[(2, "tags")]
    } else {
        &[(0, "name"), (1, "note"), (2, "tags")]
    };
    for (i, label) in fields {
        let active = *i == edit.field;
        let value = &edit.fields[*i];
        let (left, right) = if active {
            field_window(value, edit.pos, width)
        } else {
            (ellipsize(value, width), String::new())
        };
        let cursor = if active { "▏" } else { "" };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{label:<6}"),
                if active {
                    Style::new().fg(t.accent).add_modifier(Modifier::BOLD)
                } else {
                    Style::new().fg(t.muted)
                },
            ),
            Span::raw(left),
            Span::styled(cursor, Style::new().fg(t.warn)),
            Span::raw(right),
        ]));
    }
    lines.push(Line::from(""));
    let hint = if edit.bulk {
        format!("REPLACES tags on {} hosts · enter saves", edit.ips.len())
    } else {
        "tags: comma-separated · enter saves".to_string()
    };
    lines.push(Line::from(Span::styled(
        ellipsize(&hint, area.width.saturating_sub(2) as usize),
        Style::new().fg(t.muted),
    )));
    let title = if edit.bulk {
        format!("edit tags — {} hosts", edit.ips.len())
    } else {
        format!("edit {}", edit.ips[0])
    };
    let p = Paragraph::new(lines).block(popup_block(&title, t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

/// Window of a field around the cursor, display-width aware.
/// Returns (text-before-cursor, text-after-cursor) so the caret stays visible.
fn field_window(s: &str, pos: usize, width: usize) -> (String, String) {
    let chars: Vec<char> = s.chars().collect();
    let pos = pos.min(chars.len());
    let budget = width.saturating_sub(2);
    let mut start = pos;
    let mut w = 0;
    while start > 0 {
        let cw = chars[start - 1].width().unwrap_or(0);
        if w + cw > budget {
            break;
        }
        w += cw;
        start -= 1;
    }
    let left: String = chars[start..pos].iter().collect();
    let left = if start > 0 {
        format!("…{left}")
    } else {
        left
    };
    let right: String = chars[pos..].iter().collect();
    let right = ellipsize(&right, width.saturating_sub(dwidth(&left) + 1));
    (left, right)
}

fn render_net(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let Some(tool) = &app.net_tool else { return };
    let area = popup_area(area, 78, 18);
    let inner = area.width.saturating_sub(2) as usize;
    let hosts = match tool.ips.as_slice() {
        [ip] => format!("host   {ip}"),
        ips => {
            let mut sample: Vec<String> = ips.iter().take(3).map(ToString::to_string).collect();
            if ips.len() > 3 {
                sample.push(format!("+{} more", ips.len() - 3));
            }
            format!("hosts  {} selected · {}", ips.len(), sample.join(", "))
        }
    };
    let mut lines = vec![
        Line::from(Span::styled(
            ellipsize(&hosts, inner),
            Style::new().fg(t.fg),
        )),
        Line::from(vec![
            Span::styled("port   ", Style::new().fg(t.muted)),
            Span::styled(
                tool.port.clone(),
                Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(if tool.busy { "" } else { "▏" }, Style::new().fg(t.warn)),
        ]),
        Line::from(""),
    ];
    let visible = area.height.saturating_sub(6) as usize;
    if tool.lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "no checks yet — p ping · t tcp · b banner · enter tcp",
            Style::new().fg(t.muted),
        )));
    } else {
        let start = tool.lines.len().saturating_sub(visible);
        for line in &tool.lines[start..] {
            let style = if line.starts_with('✔') {
                Style::new().fg(t.online)
            } else if line.starts_with('✖') {
                Style::new().fg(t.error)
            } else {
                Style::new().fg(t.muted)
            };
            lines.push(Line::from(Span::styled(ellipsize(line, inner), style)));
        }
    }
    let hint = if tool.busy {
        format!("{} running… · esc hides", SPINNER[app.tick % SPINNER.len()])
    } else {
        "p ping · t tcp · b banner · enter tcp · esc close".to_string()
    };
    lines.push(Line::from(Span::styled(
        ellipsize(&hint, inner),
        Style::new().fg(t.muted),
    )));
    let p = Paragraph::new(lines).block(popup_block("net tools", t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

fn render_picker(f: &mut Frame, app: &mut App, t: &Theme, cursor: usize, area: Rect) {
    let area = popup_area(area, 36, THEMES.len() as u16 + 4);
    let visible_n = area.height.saturating_sub(4) as usize;
    // Keep the cursor inside the viewport.
    if cursor < app.picker_offset {
        app.picker_offset = cursor;
    }
    if visible_n > 0 && cursor >= app.picker_offset + visible_n {
        app.picker_offset = cursor - visible_n + 1;
    }
    let mut lines = Vec::new();
    for (i, th) in THEMES
        .iter()
        .enumerate()
        .skip(app.picker_offset)
        .take(visible_n)
    {
        let active = i == cursor;
        let marker = if active { "▸ " } else { "  " };
        let style = if active {
            Style::new()
                .bg(t.sel_bg)
                .fg(t.sel_fg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(t.fg)
        };
        lines.push(Line::from(Span::styled(
            format!("{marker}{}", th.name),
            style,
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "live preview · enter saves",
        Style::new().fg(t.muted),
    )));
    let p = Paragraph::new(lines).block(popup_block("theme", t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

fn render_copy_menu(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let Some(menu) = &app.copy_menu else { return };
    let Some(h) = app.cache.hosts.get(&menu.ip) else {
        return;
    };
    let opts = copy_options(h);
    let area = popup_area(area, 52, opts.len() as u16 + 5);
    let visible_n = area.height.saturating_sub(5) as usize;
    let start = menu.idx.saturating_sub(visible_n.saturating_sub(1));
    let mut lines = vec![Line::from(Span::styled(
        format!(" copy {} as ", menu.ip),
        Style::new().fg(t.muted),
    ))];
    for (i, (label, value)) in opts.iter().enumerate().skip(start).take(visible_n) {
        let active = i == menu.idx;
        let marker = if active { "▸ " } else { "  " };
        let label_style = if active {
            Style::new()
                .bg(t.sel_bg)
                .fg(t.accent2)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(t.accent).add_modifier(Modifier::BOLD)
        };
        let value_style = if active {
            Style::new().bg(t.sel_bg).fg(t.sel_fg)
        } else {
            Style::new().fg(t.fg)
        };
        let preview = ellipsize(value, area.width.saturating_sub(15) as usize);
        lines.push(Line::from(vec![
            Span::styled(marker.to_string(), label_style),
            Span::styled(format!("{label:<9}"), label_style),
            Span::styled(preview, value_style),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "enter copies · esc close",
        Style::new().fg(t.muted),
    )));
    let p = Paragraph::new(lines).block(popup_block("copy", t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

/// Router settings-password prompt (input is masked; never persisted).
fn render_password(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let area = popup_area(area, 56, 7);
    let masked = "•".repeat(app.password_input.chars().count());
    let lines = vec![
        Line::from(Span::styled(
            "enter the router settings password",
            Style::new().fg(t.fg),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  ", Style::new().fg(t.muted)),
            Span::styled(
                format!("{masked}▏"),
                Style::new().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "enter saves · esc cancels  (kept in memory for this session only)",
            Style::new().fg(t.muted),
        )),
    ];
    let p = Paragraph::new(lines).block(popup_block("router password", t));
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

fn render_confirm(f: &mut Frame, app: &App, t: &Theme, area: Rect) {
    let targets = app.targets();
    let visible_ips: HashSet<IpAddr> = app.visible().iter().map(|h| h.ip).collect();
    let hidden = targets
        .iter()
        .filter(|ip| !visible_ips.contains(ip))
        .count();
    let height =
        5 + targets.len().min(4) as u16 + u16::from(hidden > 0) + u16::from(targets.len() > 4);
    let area = popup_area(area, 56, height);
    // Fit the list to the (possibly clamped) popup, reserving the more/hidden
    // and hint lines so they always survive.
    let shown_n = targets
        .len()
        .min(4)
        .min(area.height.saturating_sub(7) as usize);
    let mut lines = vec![Line::from(format!("forget {} host(s)?", targets.len()))];
    for ip in targets.iter().take(shown_n) {
        let name = app
            .cache
            .hosts
            .get(ip)
            .and_then(|h| h.name.clone())
            .map(|n| format!("  {n}"))
            .unwrap_or_default();
        lines.push(Line::from(Span::styled(
            format!("  {ip}{name}"),
            Style::new().fg(t.fg),
        )));
    }
    if targets.len() > shown_n {
        lines.push(Line::from(Span::styled(
            format!("  … +{} more", targets.len() - shown_n),
            Style::new().fg(t.muted),
        )));
    }
    if hidden > 0 {
        lines.push(Line::from(Span::styled(
            format!("  ({hidden} hidden by current filter)"),
            Style::new().fg(t.warn),
        )));
    }
    lines.push(Line::from(Span::styled(
        "annotations kept · y confirm · any key cancels",
        Style::new().fg(t.muted),
    )));
    let p = Paragraph::new(lines).block(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .title(Span::styled(
                " confirm ",
                Style::new().fg(t.error).add_modifier(Modifier::BOLD),
            ))
            .border_style(Style::new().fg(t.error))
            .style(Style::new().bg(t.bg)),
    );
    f.render_widget(Clear, area);
    f.render_widget(p, area);
}

/// Keep the tail of a string within a display width (for filter line etc).
fn tail_str(s: &str, n: usize) -> String {
    if dwidth(s) <= n {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut w = 0;
    let mut start = chars.len();
    while start > 0 {
        let cw = chars[start - 1].width().unwrap_or(0);
        if w + cw > n.saturating_sub(1) {
            break;
        }
        w += cw;
        start -= 1;
    }
    format!("…{}", chars[start..].iter().collect::<String>())
}
