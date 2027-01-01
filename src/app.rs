use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime};

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::description_list::{DescriptionItem, DescriptionList};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{ActiveTheme, Icon, IconName, Selectable, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::Styled as _;
use gpui_kit::{
    div, uniform_list, AppContext as _, AsyncApp, Context, Entity, FontWeight,
    InteractiveElement as _, IntoElement, ParentElement, Render, SharedString,
    StatefulInteractiveElement as _, Subscription, Task, Window,
};

use crate::collect::{self, Worker};
use crate::dns;
use crate::model::{fmt_mem, FileVersion, ProcInfo, ProcessDetail, Snapshot, SocketInfo};
use crate::ports;
use crate::report;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ListFilter {
    All,
    Network,
    Listen,
    Conns,
    Denied,
}

impl ListFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "Tous",
            Self::Network => "Réseau",
            Self::Listen => "Écoute",
            Self::Conns => "Connexions",
            Self::Denied => "Refusés",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Network => "network",
            Self::Listen => "listen",
            Self::Conns => "conns",
            Self::Denied => "denied",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(Self::All),
            "network" => Some(Self::Network),
            "listen" => Some(Self::Listen),
            "conns" => Some(Self::Conns),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }

    fn matches(self, p: &ProcInfo) -> bool {
        match self {
            Self::All => true,
            Self::Network => p.listen_count + p.conn_count > 0,
            Self::Listen => p.listen_count > 0,
            Self::Conns => p.conn_count > 0,
            Self::Denied => p.access_denied,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetailView {
    All,
    Identity,
    Memory,
    Modules,
    Services,
    Conns,
    Listen,
}

impl DetailView {
    fn label(self) -> &'static str {
        match self {
            Self::All => "Tout",
            Self::Identity => "Identité",
            Self::Memory => "Mémoire",
            Self::Modules => "Modules",
            Self::Services => "Services",
            Self::Conns => "Connexions",
            Self::Listen => "Écoute",
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::All => "view-all",
            Self::Identity => "view-identity",
            Self::Memory => "view-memory",
            Self::Modules => "view-modules",
            Self::Services => "view-services",
            Self::Conns => "view-conns",
            Self::Listen => "view-listen",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SortKey {
    Name,
    Pid,
    Cpu,
    Memory,
    Listen,
}

impl SortKey {
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Nom",
            Self::Pid => "PID",
            Self::Cpu => "CPU",
            Self::Memory => "Mémoire",
            Self::Listen => "Écoute",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Pid => "pid",
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Listen => "listen",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "name" => Some(Self::Name),
            "pid" => Some(Self::Pid),
            "cpu" => Some(Self::Cpu),
            "memory" => Some(Self::Memory),
            "listen" => Some(Self::Listen),
            _ => None,
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::Name => "sort-name",
            Self::Pid => "sort-pid",
            Self::Cpu => "sort-cpu",
            Self::Memory => "sort-memory",
            Self::Listen => "sort-listen",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListMode {
    Processes,
    Services,
}

fn shorten(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        format!(
            "{}…",
            s.chars().take(n.saturating_sub(1)).collect::<String>()
        )
    }
}

pub struct AppView {
    worker: Worker,
    rx: Receiver<Snapshot>,
    snapshot: Option<Snapshot>,
    search: Entity<InputState>,
    module_search: Entity<InputState>,
    cpu_min_input: Entity<InputState>,
    mem_min_input: Entity<InputState>,
    net_port_input: Entity<InputState>,
    net_ip_input: Entity<InputState>,
    net_state_input: Entity<InputState>,
    query: String,
    module_query: String,
    cpu_min: f32,
    mem_min_mb: u64,
    net_port: Option<u16>,
    net_ip: String,
    net_state: String,
    filter: ListFilter,
    sort: SortKey,
    detail_view: DetailView,
    selected: Option<u32>,
    dns_rx: Receiver<(IpAddr, Option<String>)>,
    update_rx: Receiver<crate::update::UpdateResult>,
    update_tx: std::sync::mpsc::Sender<crate::update::UpdateResult>,
    update_available: Option<crate::update::Latest>,
    update_notice: Option<String>,
    dns_queue_tx: std::sync::mpsc::Sender<IpAddr>,
    dns_cache: HashMap<IpAddr, Option<String>>,
    dns_pending: HashSet<IpAddr>,
    version_rx: Receiver<(CacheKey, FileVersion)>,
    version_tx: std::sync::mpsc::Sender<(CacheKey, FileVersion)>,
    version_cache: HashMap<CacheKey, FileVersion>,
    version_pending: HashSet<CacheKey>,
    detail_rx: Receiver<(CacheKey, ProcessDetail)>,
    detail_tx: std::sync::mpsc::Sender<(CacheKey, ProcessDetail)>,
    detail_cache: HashMap<CacheKey, ProcessDetail>,
    detail_pending: HashSet<CacheKey>,
    hash_rx: Receiver<(CacheKey, Option<String>)>,
    hash_tx: std::sync::mpsc::Sender<(CacheKey, Option<String>)>,
    hash_cache: HashMap<CacheKey, Option<String>>,
    hash_pending: HashSet<CacheKey>,
    sig_rx: Receiver<(CacheKey, Option<crate::signature::SigInfo>)>,
    sig_tx: std::sync::mpsc::Sender<(CacheKey, Option<crate::signature::SigInfo>)>,
    sig_cache: HashMap<CacheKey, Option<crate::signature::SigInfo>>,
    sig_pending: HashSet<CacheKey>,
    suspended: HashSet<CacheKey>,
    history: HashMap<CacheKey, Vec<(f32, u64, u64, u64)>>,
    pinned: HashSet<String>,
    pinned_epoch: u64,
    visible_cache: Option<(VisibleKey, Vec<ProcInfo>)>,
    last_pid: Option<u32>,
    restored: bool,
    list_mode: ListMode,
    list_scroll: gpui_kit::UniformListScrollHandle,
    list_focus: gpui_kit::FocusHandle,
    last_taken: Option<SystemTime>,
    interval_ms: u32,
    dark: bool,
    _subscriptions: Vec<Subscription>,
    _poll: Task<()>,
}

/// Cache keyed by (pid, start_time) so PID recycling never serves stale data.
type CacheKey = (u32, u64);

/// Identity of a filtered/sorted list computation, for caching.
type VisibleKey = (
    SystemTime,
    String,
    ListFilter,
    SortKey,
    u32,
    u64,
    Option<u16>,
    String,
    String,
    u64,
);

impl AppView {
    fn is_pinned(&self, p: &ProcInfo) -> bool {
        p.exe
            .as_ref()
            .is_some_and(|e| self.pinned.contains(&e.to_string_lossy().to_lowercase()))
    }

    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let settings = crate::settings::load();
        let interval = Duration::from_millis(settings.interval() as u64);
        let interval_ms = settings.interval();
        let (worker, rx) = collect::spawn_worker(interval_ms);
        let (dns_tx, dns_rx) = mpsc::channel();
        let (update_tx, update_rx) = mpsc::channel();
        // DNS dispatcher: one lookup thread per IP, with a 5 s deadline so a
        // stuck getnameinfo never blocks the queue or leaves pending forever.
        let (dns_queue_tx, dns_queue_rx) = mpsc::channel::<IpAddr>();
        {
            let tx = dns_tx.clone();
            std::thread::spawn(move || {
                while let Ok(ip) = dns_queue_rx.recv() {
                    let tx = tx.clone();
                    let (done_tx, done_rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let _ = done_tx.send(crate::dns::reverse_lookup(ip));
                    });
                    std::thread::spawn(move || {
                        let host = done_rx.recv_timeout(Duration::from_secs(5)).unwrap_or(None);
                        let _ = tx.send((ip, host));
                    });
                }
            });
        }
        let (version_tx, version_rx) = mpsc::channel();
        let (detail_tx, detail_rx) = mpsc::channel();
        let (hash_tx, hash_rx) = mpsc::channel();
        let (sig_tx, sig_rx) = mpsc::channel();

        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Rechercher un nom, un PID, un chemin…")
        });
        let module_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filtrer une DLL ou un chemin…"));
        let cpu_min_input = cx.new(|cx| InputState::new(window, cx).placeholder("CPU ≥ %"));
        let mem_min_input = cx.new(|cx| InputState::new(window, cx).placeholder("Mémoire ≥ Mo"));
        let net_port_input = cx.new(|cx| InputState::new(window, cx).placeholder("Port"));
        let net_ip_input = cx.new(|cx| InputState::new(window, cx).placeholder("IP distante"));
        let net_state_input = cx.new(|cx| InputState::new(window, cx).placeholder("État socket"));

        let mut subscriptions = Vec::new();
        subscriptions.push(
            cx.subscribe_in(&search, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.query = state.read(cx).value().to_string();
                    cx.notify();
                }
            }),
        );
        subscriptions.push(
            cx.subscribe_in(&module_search, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.module_query = state.read(cx).value().to_string();
                    cx.notify();
                }
            }),
        );
        subscriptions.push(
            cx.subscribe_in(&cpu_min_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.cpu_min = state
                        .read(cx)
                        .value()
                        .trim()
                        .replace(',', ".")
                        .parse()
                        .unwrap_or(0.0);
                    cx.notify();
                }
            }),
        );
        subscriptions.push(
            cx.subscribe_in(&mem_min_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.mem_min_mb = state.read(cx).value().trim().parse().unwrap_or(0);
                    cx.notify();
                }
            }),
        );
        subscriptions.push(cx.subscribe_in(
            &net_port_input,
            window,
            |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.net_port = state.read(cx).value().trim().parse().ok();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(
            cx.subscribe_in(&net_ip_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.net_ip = state.read(cx).value().trim().to_lowercase();
                    cx.notify();
                }
            }),
        );
        subscriptions.push(cx.subscribe_in(
            &net_state_input,
            window,
            |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.net_state = state.read(cx).value().trim().to_lowercase();
                    cx.notify();
                }
            },
        ));

        let poll = cx.spawn(async move |this, cx: &mut AsyncApp| loop {
            cx.background_executor().timer(interval).await;
            let _ = this.update(cx, |this, cx| {
                if this.drain() {
                    cx.notify();
                }
            });
        });

        let view = Self {
            worker,
            rx,
            snapshot: None,
            search,
            module_search,
            cpu_min_input,
            mem_min_input,
            net_port_input,
            net_ip_input,
            net_state_input,
            query: String::new(),
            module_query: String::new(),
            cpu_min: 0.0,
            mem_min_mb: 0,
            net_port: None,
            net_ip: String::new(),
            net_state: String::new(),
            filter: settings.filter.unwrap_or(ListFilter::All),
            sort: settings.sort.unwrap_or(SortKey::Name),
            selected: None,
            dns_rx,
            update_rx,
            update_tx,
            update_available: None,
            update_notice: None,
            dns_queue_tx,
            dns_cache: HashMap::new(),
            dns_pending: HashSet::new(),
            version_rx,
            version_tx,
            version_cache: HashMap::new(),
            version_pending: HashSet::new(),
            detail_rx,
            detail_tx,
            detail_cache: HashMap::new(),
            detail_pending: HashSet::new(),
            hash_rx,
            hash_tx,
            hash_cache: HashMap::new(),
            hash_pending: HashSet::new(),
            sig_rx,
            sig_tx,
            sig_cache: HashMap::new(),
            sig_pending: HashSet::new(),
            suspended: HashSet::new(),
            history: HashMap::new(),
            pinned: settings.pinned.into_iter().collect(),
            pinned_epoch: 0,
            visible_cache: None,
            last_pid: settings.last_pid,
            restored: false,
            list_mode: ListMode::Processes,
            list_scroll: gpui_kit::UniformListScrollHandle::new(),
            list_focus: cx.focus_handle(),
            last_taken: None,
            interval_ms,
            detail_view: DetailView::All,
            dark: settings.dark,
            _subscriptions: subscriptions,
            _poll: poll,
        };
        theme_mode(view.dark, cx);
        // Focus the list immediately: keyboard navigation works without a click.
        window.focus(&view.list_focus, cx);
        window.on_window_should_close(cx, |window, _cx| {
            let b = window.bounds();
            crate::settings::save_window_size(
                b.size.width.to_i32().max(0) as u32,
                b.size.height.to_i32().max(0) as u32,
                b.origin.x.to_i32(),
                b.origin.y.to_i32(),
            );
            true
        });
        view
    }

    fn drain(&mut self) -> bool {
        let mut changed = false;
        let mut got_snap = false;
        while let Ok(snap) = self.rx.try_recv() {
            changed = true;
            got_snap = true;
            if self.last_taken != Some(snap.taken_at) {
                self.last_taken = Some(snap.taken_at);
                let alive: HashSet<CacheKey> = snap
                    .processes
                    .iter()
                    .map(|p| (p.pid, p.start_time))
                    .collect();
                self.history.retain(|key, _| alive.contains(key));
                for p in &snap.processes {
                    let entry = self.history.entry((p.pid, p.start_time)).or_default();
                    entry.push((p.cpu, p.memory, p.disk_read, p.disk_written));
                    if entry.len() > 60 {
                        entry.remove(0);
                    }
                }
            }
            self.snapshot = Some(snap);
            if !self.restored {
                self.restored = true;
                if self.selected.is_none() {
                    if let Some(pid) = self.last_pid {
                        if self
                            .snapshot
                            .as_ref()
                            .is_some_and(|s| s.processes.iter().any(|p| p.pid == pid))
                        {
                            self.select(pid);
                        }
                    }
                }
            }
        }
        while let Ok((ip, host)) = self.dns_rx.try_recv() {
            changed = true;
            self.dns_pending.remove(&ip);
            self.dns_cache.insert(ip, host);
        }
        while let Ok(result) = self.update_rx.try_recv() {
            changed = true;
            match result {
                crate::update::UpdateResult::UpToDate => {
                    self.update_notice =
                        Some(format!("Version {} à jour.", env!("CARGO_PKG_VERSION")));
                }
                crate::update::UpdateResult::Available(l) => {
                    self.update_available = Some(l);
                }
                crate::update::UpdateResult::Failed(e) => {
                    self.update_notice = Some(format!("Mise à jour indisponible : {e}"));
                }
            }
        }
        while let Ok((key, v)) = self.version_rx.try_recv() {
            changed = true;
            self.version_pending.remove(&key);
            self.version_cache.insert(key, v);
        }
        while let Ok((key, d)) = self.detail_rx.try_recv() {
            changed = true;
            self.detail_pending.remove(&key);
            self.detail_cache.insert(key, d);
        }
        while let Ok((key, h)) = self.hash_rx.try_recv() {
            changed = true;
            self.hash_pending.remove(&key);
            self.hash_cache.insert(key, h);
        }
        while let Ok((key, s)) = self.sig_rx.try_recv() {
            changed = true;
            self.sig_pending.remove(&key);
            self.sig_cache.insert(key, s);
        }
        if got_snap {
            if let Some(snap) = &self.snapshot {
                let sockets = snap.sockets.clone();
                self.queue_dns(&sockets);
            }
        }
        changed
    }

    fn queue_dns(&mut self, sockets: &[SocketInfo]) {
        for s in sockets {
            if let Some(ip_s) = &s.remote_ip {
                let Ok(ip) = ip_s.parse::<IpAddr>() else {
                    continue;
                };
                if !dns::is_public_ip(ip) {
                    continue;
                }
                if self.dns_cache.contains_key(&ip) || !self.dns_pending.insert(ip) {
                    continue;
                }
                let _ = self.dns_queue_tx.send(ip);
            }
        }
    }

    fn request_version(&mut self, p: &ProcInfo) {
        let Some(exe) = p.exe.clone() else { return };
        let key: CacheKey = (p.pid, p.start_time);
        if self.version_cache.contains_key(&key) || !self.version_pending.insert(key) {
            return;
        }
        let tx = self.version_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((key, collect::file_version(&exe)));
        });
    }

    fn request_detail(&mut self, p: &ProcInfo) {
        let key: CacheKey = (p.pid, p.start_time);
        if self.detail_cache.contains_key(&key) || !self.detail_pending.insert(key) {
            return;
        }
        let tx = self.detail_tx.clone();
        let pid = p.pid;
        std::thread::spawn(move || {
            let _ = tx.send((key, crate::detail::collect_detail(pid)));
        });
    }

    fn select(&mut self, pid: u32) {
        self.selected = Some(pid);
        if self.last_pid != Some(pid) {
            self.last_pid = Some(pid);
            self.save_settings();
        }
        self.detail_view = DetailView::All;
        if let Some(p) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.processes.iter().find(|p| p.pid == pid).cloned())
        {
            self.request_version(&p);
            self.request_fingerprint(&p);
            self.request_detail(&p);
        }
    }

    fn request_fingerprint(&mut self, p: &ProcInfo) {
        let Some(exe) = p.exe.clone() else { return };
        let key: CacheKey = (p.pid, p.start_time);
        let need_hash = !self.hash_cache.contains_key(&key) && self.hash_pending.insert(key);
        let need_sig = !self.sig_cache.contains_key(&key) && self.sig_pending.insert(key);
        if need_hash || need_sig {
            let hash_tx = self.hash_tx.clone();
            let sig_tx = self.sig_tx.clone();
            let exe_hash = exe.clone();
            std::thread::spawn(move || {
                if need_hash {
                    let _ = hash_tx.send((key, crate::sha256::file(&exe_hash)));
                }
                if need_sig {
                    let _ = sig_tx.send((key, crate::signature::verify(&exe)));
                }
            });
        }
    }

    fn visible_processes(&mut self) -> Vec<ProcInfo> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        let key: VisibleKey = (
            snap.taken_at,
            self.query.clone(),
            self.filter,
            self.sort,
            self.cpu_min.to_bits(),
            self.mem_min_mb,
            self.net_port,
            self.net_ip.clone(),
            self.net_state.clone(),
            self.pinned_epoch,
        );
        if let Some((cached_key, cached)) = &self.visible_cache {
            if *cached_key == key {
                return cached.clone();
            }
        }
        // Index sockets once instead of scanning the whole table per process.
        let mut by_pid: HashMap<u32, Vec<&SocketInfo>> = HashMap::new();
        for s in &snap.sockets {
            by_pid.entry(s.pid).or_default().push(s);
        }
        let mut v = filter_sort(
            &snap.processes,
            &by_pid,
            &self.query,
            self.filter,
            self.sort,
            self.cpu_min,
            self.mem_min_mb.saturating_mul(1024 * 1024),
            self.net_port,
            &self.net_ip,
            &self.net_state,
        );
        if !self.pinned.is_empty() {
            // Stable: pinned first, the active sort order is preserved.
            v.sort_by_key(|p| !self.is_pinned(p));
        }
        self.visible_cache = Some((key, v.clone()));
        v
    }

    fn save_settings(&self) {
        let pinned: Vec<String> = self.pinned.iter().cloned().collect();
        crate::settings::save(
            self.dark,
            self.sort,
            self.filter,
            self.interval_ms,
            &pinned,
            self.selected,
        );
    }

    fn sockets_for(&self, pid: u32) -> Vec<SocketInfo> {
        self.snapshot
            .as_ref()
            .map(|s| s.sockets.iter().filter(|s| s.pid == pid).cloned().collect())
            .unwrap_or_default()
    }

    fn services_for(&self, pid: u32) -> Vec<crate::model::ServiceInfo> {
        self.snapshot
            .as_ref()
            .and_then(|s| s.services.get(&pid).cloned())
            .unwrap_or_default()
    }

    fn render_header(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let paused = self.worker.paused.load(Ordering::Relaxed);
        let is_admin = self.snapshot.as_ref().map(|s| s.is_admin).unwrap_or(false);
        let count = self
            .snapshot
            .as_ref()
            .map(|s| s.processes.len())
            .unwrap_or(0);
        let errors = self.snapshot.as_ref().map(|s| s.errors.len()).unwrap_or(0);
        let age = self
            .snapshot
            .as_ref()
            .and_then(|s| s.taken_at.elapsed().ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_4()
            .px_5()
            .py_4()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("INSPECTEUR DE PROCESSUS"),
                    )
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Process Inspector"),
                    ),
            )
            .child(div().size_2().rounded_full().bg(if paused {
                cx.theme().warning
            } else {
                cx.theme().success
            }))
            .child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(if paused {
                        "En pause".to_string()
                    } else {
                        format!("{count} processus · MAJ il y a {age} s")
                    }),
            )
            .child(div().flex_1())
            .child(
                div()
                    .text_xs()
                    .px_2()
                    .py_1()
                    .rounded_full()
                    .border_1()
                    .border_color(cx.theme().border)
                    .text_color(if is_admin {
                        cx.theme().success
                    } else {
                        cx.theme().warning
                    })
                    .child(if is_admin {
                        "Administrateur"
                    } else {
                        "Utilisateur standard"
                    }),
            )
            .when(errors > 0, |this| {
                this.child(
                    div()
                        .text_xs()
                        .px_2()
                        .py_1()
                        .rounded_full()
                        .border_1()
                        .border_color(cx.theme().border)
                        .text_color(cx.theme().danger)
                        .child(format!("{errors} erreur(s) de collecte")),
                )
            })
            .child(
                Button::new("update")
                    .small()
                    .label("Mettre à jour")
                    .on_click(cx.listener(|this, _, window, cx| {
                        window.push_notification("Recherche de mise à jour…", cx);
                        let tx = this.update_tx.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(crate::update::check_latest());
                        });
                    })),
            )
            .child(
                Button::new("export-csv")
                    .small()
                    .label("Exporter CSV")
                    .on_click(cx.listener(|this, _, window, cx| {
                        let Some(snap) = this.snapshot.clone() else {
                            return;
                        };
                        match crate::export::write_snapshot_csv(&snap) {
                            Ok(path) => window.push_notification(
                                format!("Snapshot écrit : {}", path.display()),
                                cx,
                            ),
                            Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                        }
                    })),
            )
            .child(
                Button::new("pause")
                    .small()
                    .label(if paused { "Reprendre" } else { "Pause" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        let paused = this.worker.paused.load(Ordering::Relaxed);
                        this.worker.paused.store(!paused, Ordering::Relaxed);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("theme")
                    .small()
                    .label(if self.dark { "Clair" } else { "Sombre" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.dark = !this.dark;
                        theme_mode(this.dark, cx);
                        this.save_settings();
                        cx.notify();
                    })),
            )
    }

    fn render_list(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let visible = self.visible_processes();
        let visible_count = visible.len();
        let net_count = visible
            .iter()
            .filter(|p| p.listen_count + p.conn_count > 0)
            .count();

        let list = div()
            .id("proc-list-focus")
            .flex_1()
            .min_h_0()
            .focusable()
            .track_focus(&self.list_focus)
            .on_key_down(cx.listener(|this, event: &gpui_kit::KeyDownEvent, _, cx| {
                // Shortcuts: 1-7 quick views, p pause, arrows navigate.
                match event.keystroke.key.as_str() {
                    "1" => {
                        this.detail_view = DetailView::All;
                        cx.notify();
                        return;
                    }
                    "2" => {
                        this.detail_view = DetailView::Identity;
                        cx.notify();
                        return;
                    }
                    "3" => {
                        this.detail_view = DetailView::Memory;
                        cx.notify();
                        return;
                    }
                    "4" => {
                        this.detail_view = DetailView::Modules;
                        cx.notify();
                        return;
                    }
                    "5" => {
                        this.detail_view = DetailView::Services;
                        cx.notify();
                        return;
                    }
                    "6" => {
                        this.detail_view = DetailView::Conns;
                        cx.notify();
                        return;
                    }
                    "7" => {
                        this.detail_view = DetailView::Listen;
                        cx.notify();
                        return;
                    }
                    "p" => {
                        let paused = this.worker.paused.load(Ordering::Relaxed);
                        this.worker.paused.store(!paused, Ordering::Relaxed);
                        cx.notify();
                        return;
                    }
                    _ => {}
                }
                let visible = this.visible_processes();
                if visible.is_empty() {
                    return;
                }
                let current = this
                    .selected
                    .and_then(|pid| visible.iter().position(|p| p.pid == pid));
                let next = match event.keystroke.key.as_str() {
                    "down" => current.map_or(0, |i| (i + 1).min(visible.len() - 1)),
                    "up" => current.map_or(0, |i| i.saturating_sub(1)),
                    _ => return,
                };
                this.select(visible[next].pid);
                this.list_scroll
                    .scroll_to_item(next, gpui_kit::ScrollStrategy::Nearest);
                cx.notify();
            }))
            .child(
                uniform_list(
                    "proc-list",
                    visible_count,
                    cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                        let visible = this.visible_processes();
                        range
                            .filter_map(|i| visible.get(i))
                            .map(|p| this.proc_row(p, cx))
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.list_scroll)
                .size_full(),
            );
        let list = if self.list_mode == ListMode::Services {
            self.services_list(cx)
        } else if visible.is_empty() {
            div()
                .flex_1()
                .min_h_0()
                .p_4()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child("Aucun résultat. Modifiez la recherche ou désactivez le filtre réseau.")
                .into_any_element()
        } else {
            list.into_any_element()
        };

        let mut sort_row = div().flex().flex_row().gap_1().flex_wrap().items_center();
        for key in [
            SortKey::Name,
            SortKey::Pid,
            SortKey::Cpu,
            SortKey::Memory,
            SortKey::Listen,
        ] {
            sort_row = sort_row.child(
                Button::new(key.id())
                    .small()
                    .selected(self.sort == key)
                    .label(key.label())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sort = key;
                        this.save_settings();
                        cx.notify();
                    })),
            );
        }

        div()
            .w_96()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .min_h_0()
            .border_r_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .p_4()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .items_center()
                            .child(div().text_base().font_weight(FontWeight::SEMIBOLD).child(
                                if self.list_mode == ListMode::Services {
                                    "Services"
                                } else {
                                    "Processus"
                                },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{visible_count} affichés")),
                            )
                            .when(net_count > 0, |this| {
                                this.child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().success)
                                        .child(format!("{net_count} avec réseau")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_1()
                            .child(
                                Button::new("mode-processes")
                                    .small()
                                    .selected(self.list_mode == ListMode::Processes)
                                    .label("Processus")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.list_mode = ListMode::Processes;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("mode-services")
                                    .small()
                                    .selected(self.list_mode == ListMode::Services)
                                    .label("Services")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.list_mode = ListMode::Services;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        Input::new(&self.search)
                            .cleanable(true)
                            .prefix(Icon::new(IconName::Search).small()),
                    )
                    .when(self.list_mode == ListMode::Processes, |this| {
                        this.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("Trier"),
                                )
                                .child(sort_row),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .items_center()
                                .child(
                                    Input::new(&self.cpu_min_input)
                                        .cleanable(true)
                                        .w(gpui_kit::px(112.)),
                                )
                                .child(
                                    Input::new(&self.mem_min_input)
                                        .cleanable(true)
                                        .w(gpui_kit::px(128.)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .items_center()
                                .child(
                                    Input::new(&self.net_port_input)
                                        .cleanable(true)
                                        .w(gpui_kit::px(72.)),
                                )
                                .child(
                                    Input::new(&self.net_ip_input)
                                        .cleanable(true)
                                        .w(gpui_kit::px(110.)),
                                )
                                .child(
                                    Input::new(&self.net_state_input)
                                        .cleanable(true)
                                        .w(gpui_kit::px(104.)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .flex_wrap()
                                .items_center()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("Filtre"),
                                )
                                .children(
                                    [
                                        ListFilter::All,
                                        ListFilter::Network,
                                        ListFilter::Listen,
                                        ListFilter::Conns,
                                        ListFilter::Denied,
                                    ]
                                    .into_iter()
                                    .map(|f| {
                                        Button::new(format!("filter-{}", f.name()))
                                            .small()
                                            .selected(self.filter == f)
                                            .label(f.label())
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.filter = f;
                                                this.save_settings();
                                                cx.notify();
                                            }))
                                            .into_any_element()
                                    }),
                                ),
                        )
                    }),
            )
            .child(list)
    }

    fn proc_row(&self, p: &ProcInfo, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected == Some(p.pid);
        let pid = p.pid;
        let mut row = div()
            .id(("proc", pid))
            .h_24()
            .overflow_hidden()
            .flex()
            .flex_col()
            .gap_1()
            .px_4()
            .py_3()
            .border_b_1()
            .border_color(cx.theme().border)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select(pid);
                cx.notify();
            }));
        if selected {
            row = row.bg(cx.theme().secondary);
        }
        row = row.child(
            div().flex().flex_row().gap_1().items_center().child(
                div()
                    .text_base()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(shorten(&p.name, 40)),
            ),
        );
        row = row.child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(format!(
                    "PID {} · {} · {:.1}% CPU",
                    p.pid,
                    fmt_mem(p.memory),
                    p.cpu
                )),
        );
        if self.is_pinned(p) {
            row = row.child(pill("Épinglé".to_string(), cx));
        }
        if p.listen_count > 0 || p.conn_count > 0 || p.access_denied {
            let mut chips = div().flex().flex_row().gap_1().flex_wrap();
            if p.listen_count > 0 {
                chips = chips.child(pill(format!("{} écoute", p.listen_count), cx));
            }
            if p.conn_count > 0 {
                chips = chips.child(pill(format!("{} conn.", p.conn_count), cx));
            }
            if p.access_denied {
                chips = chips.child(pill("Accès refusé".to_string(), cx));
            }
            row = row.child(chips);
        }
        row
    }

    fn services_list(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let q = self.query.trim().to_lowercase();
        let all: Vec<crate::model::ServiceInfo> = self
            .snapshot
            .as_ref()
            .map(|s| {
                s.all_services
                    .iter()
                    .filter(|svc| {
                        q.is_empty()
                            || svc.name.to_lowercase().contains(&q)
                            || svc.display_name.to_lowercase().contains(&q)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let count = all.len();
        div()
            .flex_1()
            .min_h_0()
            .child(
                uniform_list(
                    "svc-list",
                    count,
                    cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                        let q = this.query.trim().to_lowercase();
                        let all: Vec<crate::model::ServiceInfo> = this
                            .snapshot
                            .as_ref()
                            .map(|s| {
                                s.all_services
                                    .iter()
                                    .filter(|svc| {
                                        q.is_empty()
                                            || svc.name.to_lowercase().contains(&q)
                                            || svc.display_name.to_lowercase().contains(&q)
                                    })
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();
                        range
                            .filter_map(|i| all.get(i).map(|svc| (i, svc)))
                            .map(|(i, svc)| this.svc_row(svc, i, cx))
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.list_scroll)
                .size_full(),
            )
            .into_any_element()
    }

    fn svc_row(
        &self,
        svc: &crate::model::ServiceInfo,
        idx: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let name = svc.name.clone();
        let host = svc.host_pid;
        let running = svc.state == "En cours d'exécution";
        let mut row = div()
            .id(("svc", idx))
            .h_24()
            .overflow_hidden()
            .flex()
            .flex_col()
            .gap_1()
            .px_4()
            .py_3()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                div()
                    .text_base()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(shorten(&svc.display_name, 40)),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "{} · {}",
                        svc.state,
                        svc.start_type.as_deref().unwrap_or("Inconnu")
                    )),
            );
        if let Some(pid) = host {
            row = row.on_click(cx.listener(move |this, _, _, cx| {
                this.select(pid);
                cx.notify();
            }));
        }
        let mut actions = div().flex().flex_row().gap_1();
        if running {
            actions = actions.child(
                Button::new(("svc-stop", idx))
                    .small()
                    .label("Arrêter")
                    .on_click(cx.listener(
                        move |_, _, window, cx| match crate::control::service_stop(&name) {
                            Ok(()) => {
                                window.push_notification(format!("Service {name} arrêté."), cx)
                            }
                            Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                        },
                    )),
            );
        } else {
            actions = actions.child(
                Button::new(("svc-start", idx))
                    .small()
                    .label("Démarrer")
                    .on_click(cx.listener(move |_, _, window, cx| {
                        match crate::control::service_start(&name) {
                            Ok(()) => {
                                window.push_notification(format!("Service {name} démarré."), cx)
                            }
                            Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                        }
                    })),
            );
        }
        row.child(actions)
    }

    fn render_detail(&mut self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let Some(pid) = self.selected else {
            return div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                .text_color(cx.theme().muted_foreground)
                .child(
                    "Sélectionnez un processus pour voir son identité, ses services et son réseau.",
                )
                .into_any_element();
        };
        let Some(p) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.processes.iter().find(|p| p.pid == pid).cloned())
        else {
            return div()
                .flex_1()
                .min_w_0()
                .p_4()
                .text_color(cx.theme().muted_foreground)
                .child("Processus terminé ou plus présent.")
                .into_any_element();
        };
        let sockets = self.sockets_for(pid);
        let services = self.services_for(pid);
        let version = self.version_cache.get(&(pid, p.start_time)).cloned();
        let detail = self.detail_cache.get(&(pid, p.start_time)).cloned();
        let listens: Vec<&SocketInfo> = sockets.iter().filter(|s| s.is_listen).collect();
        let conns: Vec<&SocketInfo> = sockets.iter().filter(|s| !s.is_listen).collect();

        let mut body = div().flex().flex_col().gap_5().p_5();

        // Hero
        let mut hero = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_5()
            .bg(cx.theme().group_box)
            .border_1()
            .border_color(cx.theme().border)
            .rounded(cx.theme().radius)
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("PROCESSUS"),
            )
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(shorten(&p.name, 50)),
            );
        let mut meta = div().flex().flex_row().gap_1().flex_wrap();
        meta = meta.child(pill(format!("PID {}", p.pid), cx));
        if let Some(ppid) = p.ppid {
            meta = meta.child(pill(format!("Parent {ppid}"), cx));
        }
        meta = meta.child(pill(
            if p.access_denied {
                "Accès refusé"
            } else {
                "Accès OK"
            }
            .to_string(),
            cx,
        ));
        hero = hero.child(meta);
        if let Some(exe) = &p.exe {
            hero = hero.child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(shorten(&exe.display().to_string(), 90)),
            );
        }
        body = body.child(hero);

        // KPI
        let mut kpis = div().flex().flex_row().gap_2().flex_wrap();
        for (label, value) in [
            ("CPU", format!("{:.1}%", p.cpu)),
            ("Mémoire", fmt_mem(p.memory)),
            ("Ports en écoute", listens.len().to_string()),
            ("Connexions", conns.len().to_string()),
            ("Services", services.len().to_string()),
        ] {
            kpis = kpis.child(
                div()
                    .flex_1()
                    .min_w_24()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_4()
                    .bg(cx.theme().group_box)
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius)
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(label),
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(value),
                    ),
            );
        }
        body = body.child(kpis);

        // Actions
        let exe = p.exe.clone();
        let mut actions = div()
            .flex()
            .flex_row()
            .gap_2()
            .flex_wrap()
            .items_center()
            .p_4()
            .border_1()
            .border_color(cx.theme().border)
            .rounded(cx.theme().radius)
            .child(
                div()
                    .text_base()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Actions"),
            );
        // Kill-tree: descendants from the current snapshot.
        let pairs: Vec<(u32, Option<u32>)> = self
            .snapshot
            .as_ref()
            .map(|s| s.processes.iter().map(|p| (p.pid, p.ppid)).collect())
            .unwrap_or_default();
        let tree_count = crate::control::descendants(p.pid, &pairs).len();
        let kill_pid = p.pid;
        let kill_name = p.name.clone();
        let pin_key = p
            .exe
            .as_ref()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let is_pinned = self.is_pinned(&p);
        if !pin_key.is_empty() {
            actions = actions.child(
                Button::new("pin")
                    .label(if is_pinned {
                        "Désépingler"
                    } else {
                        "Épingler"
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.pinned.remove(&pin_key) {
                            this.pinned.insert(pin_key.clone());
                        }
                        this.pinned_epoch += 1;
                        this.save_settings();
                        cx.notify();
                    })),
            );
        }
        if tree_count > 0 {
            let tree_pid = p.pid;
            let tree_name = p.name.clone();
            let tree_pairs = pairs.clone();
            actions = actions.child(Button::new("kill-tree").danger().label(format!("Terminer l'arbre ({tree_count})")) .on_click(
                cx.listener(move |_this, _, window, cx| {
                    let pid = tree_pid;
                    let name = tree_name.clone();
                    let pairs = std::rc::Rc::new(tree_pairs.clone());
                    window.open_alert_dialog(cx, move |alert, _, _| {
                        alert
                            .title(format!("Terminer l'arbre « {name} » ?"))
                            .description(format!(
                                "{tree_count} descendant(s) et le processus seront terminés. Cette action est irréversible."
                            ))
                            .confirm()
                            .ok_text("Terminer l'arbre")
                            .ok_variant(gpui_kit::component::button::ButtonVariant::Danger)
                            .on_ok({
                                let pairs = pairs.clone();
                                move |_, window, cx| {
                                let n = crate::control::terminate_tree(pid, &pairs);
                                if n == 0 {
                                    window.push_notification(
                                        format!("Aucun processus terminé (PID {pid})."),
                                        cx,
                                    );
                                } else {
                                    window.push_notification(
                                        format!("{n} processus terminés (arbre du PID {pid})."),
                                        cx,
                                    );
                                }
                                true
                            }
                            })
                    });
                }),
            ));
        }
        actions = actions.child(Button::new("kill").danger().label("Terminer").on_click(
            cx.listener(move |_this, _, window, cx| {
                let pid = kill_pid;
                let name = kill_name.clone();
                window.open_alert_dialog(cx, move |alert, _, _| {
                    alert
                        .title(format!("Terminer « {name} » ?"))
                        .description("Cette action est irréversible.")
                        .confirm()
                        .ok_text("Terminer")
                        .ok_variant(gpui_kit::component::button::ButtonVariant::Danger)
                        .on_ok(move |_, window, cx| {
                            match collect::terminate_process(pid) {
                                Ok(()) => {
                                    window
                                        .push_notification(format!("Processus {pid} terminé."), cx);
                                }
                                Err(e) => {
                                    window.push_notification(format!("Échec : {e}"), cx);
                                }
                            }
                            true
                        })
                });
            }),
        ));
        actions = actions.child(
            Button::new("copy-report")
                .label("Copier le rapport")
                .on_click(cx.listener(move |this, _, _, cx| {
                    let Some(p) = this
                        .snapshot
                        .as_ref()
                        .and_then(|s| s.processes.iter().find(|p| p.pid == pid).cloned())
                    else {
                        return;
                    };
                    let report = report::build_report(
                        &p,
                        this.version_cache.get(&(pid, p.start_time)),
                        &this.services_for(pid),
                        &this.sockets_for(pid),
                        &this.dns_cache,
                    );
                    let app: &mut gpui_kit::App = cx;
                    app.write_to_clipboard(gpui_kit::ClipboardItem::new_string(report));
                    cx.notify();
                })),
        );
        if let Some(exe_path) = exe {
            actions = actions.child(
                Button::new("open-folder")
                    .label("Ouvrir le dossier")
                    .on_click(cx.listener(move |_, _, _, _| {
                        collect::open_file_location(&exe_path);
                    })),
            );
        }
        let suspend_key: CacheKey = (p.pid, p.start_time);
        let suspended = self.suspended.contains(&suspend_key);
        actions = actions.child(
            Button::new("suspend")
                .label(if suspended { "Reprendre" } else { "Suspendre" })
                .on_click(cx.listener(move |this, _, window, cx| {
                    let r = if this.suspended.contains(&suspend_key) {
                        crate::control::resume_process(pid).map(|()| {
                            this.suspended.remove(&suspend_key);
                        })
                    } else {
                        crate::control::suspend_process(pid).map(|()| {
                            this.suspended.insert(suspend_key);
                        })
                    };
                    match r {
                        Ok(()) => {
                            window.push_notification(format!("PID {pid} : état mis à jour."), cx)
                        }
                        Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                    }
                    cx.notify();
                })),
        );
        for (id, label, class) in [
            ("prio-high", "Priorité élevée", 0x80u32),
            ("prio-normal", "Priorité normale", 0x20u32),
            ("prio-below", "Priorité basse", 0x4000u32),
        ] {
            actions = actions.child(Button::new(id).small().label(label).on_click(cx.listener(
                move |this, _, window, cx| {
                    this.detail_cache.retain(|k, _| k.0 != pid);
                    match crate::control::set_priority(pid, class) {
                        Ok(()) => {
                            window.push_notification(format!("Priorité du PID {pid} modifiée."), cx)
                        }
                        Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                    }
                },
            )));
        }
        actions =
            actions.child(
                Button::new("affinity-one")
                    .small()
                    .label("CPU 0 seul")
                    .on_click(cx.listener(
                        move |_, _, window, cx| match crate::control::set_affinity(pid, 1) {
                            Ok(()) => {
                                window.push_notification(format!("PID {pid} limité au CPU 0."), cx)
                            }
                            Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                        },
                    )),
            );
        actions = actions.child(
            Button::new("affinity-all")
                .small()
                .label("Tous les CPU")
                .on_click(cx.listener(
                    move |_, _, window, cx| match crate::control::set_affinity_all(pid) {
                        Ok(()) => {
                            window.push_notification(format!("PID {pid} : affinité libre."), cx)
                        }
                        Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                    },
                )),
        );
        for (id, label, json) in [
            ("export-txt", "Exporter .txt", false),
            ("export-json", "Exporter .json", true),
        ] {
            actions = actions.child(Button::new(id).label(label).on_click(cx.listener(
                move |this, _, window, cx| {
                    let Some(p) = this
                        .snapshot
                        .as_ref()
                        .and_then(|s| s.processes.iter().find(|p| p.pid == pid).cloned())
                    else {
                        return;
                    };
                    let content = if json {
                        crate::export::build_json(
                            &p,
                            this.version_cache.get(&(pid, p.start_time)),
                            &this.services_for(pid),
                            &this.sockets_for(pid),
                            &this.dns_cache,
                            this.detail_cache.get(&(pid, p.start_time)),
                        )
                    } else {
                        crate::export::build_txt(
                            &p,
                            this.version_cache.get(&(pid, p.start_time)),
                            &this.services_for(pid),
                            &this.sockets_for(pid),
                            &this.dns_cache,
                            this.detail_cache.get(&(pid, p.start_time)),
                        )
                    };
                    match crate::export::write_export(pid, json, &content) {
                        Ok(path) => window
                            .push_notification(format!("Rapport écrit : {}", path.display()), cx),
                        Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                    }
                },
            )));
        }
        body = body.child(actions);

        // Accès rapide : une vue par section, sans défilement.
        let mut quick = div()
            .flex()
            .flex_row()
            .gap_1()
            .flex_wrap()
            .items_center()
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("Accès rapide"),
            );
        for view in [
            DetailView::All,
            DetailView::Identity,
            DetailView::Memory,
            DetailView::Modules,
            DetailView::Services,
            DetailView::Conns,
            DetailView::Listen,
        ] {
            quick = quick.child(
                Button::new(view.id())
                    .small()
                    .selected(self.detail_view == view)
                    .label(view.label())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.detail_view = view;
                        cx.notify();
                    })),
            );
        }
        body = body.child(quick);

        // Identité
        let mut identity = DescriptionList::new()
            .columns(2)
            .bordered(false)
            .child(DescriptionItem::new("PID").value(p.pid.to_string()))
            .child(
                DescriptionItem::new("Parent").value(
                    p.ppid
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "Inconnu".into()),
                ),
            )
            .child(
                DescriptionItem::new("Chemin").value(
                    p.exe
                        .as_ref()
                        .map(|e| e.display().to_string())
                        .unwrap_or_else(|| "Inaccessible".into()),
                ),
            )
            .child(DescriptionItem::new("Commande").value(if p.cmd.is_empty() {
                "Inaccessible".into()
            } else {
                p.cmd.join(" ")
            }))
            .child(DescriptionItem::new("CPU").value(format!("{:.1}%", p.cpu)))
            .child(DescriptionItem::new("Mémoire").value(fmt_mem(p.memory)));
        match &version {
            Some(v) => {
                if let Some(x) = &v.company {
                    identity = identity.child(DescriptionItem::new("Éditeur").value(x.clone()));
                }
                if let Some(x) = &v.description {
                    identity = identity.child(DescriptionItem::new("Description").value(x.clone()));
                }
                if let Some(x) = &v.version {
                    identity = identity.child(DescriptionItem::new("Version").value(x.clone()));
                }
                if let Some(x) = &v.product {
                    identity = identity.child(DescriptionItem::new("Produit").value(x.clone()));
                }
            }
            None => {
                identity = identity.child(
                    DescriptionItem::new("Métadonnées").value("Lecture du fichier en cours…"),
                );
            }
        }
        let hash = self.hash_cache.get(&(pid, p.start_time)).cloned().flatten();
        let sig = self.sig_cache.get(&(pid, p.start_time)).cloned().flatten();
        let sig_label = match &sig {
            Some(s) if s.valid => match &s.signer {
                Some(name) => format!("Signature Authenticode : valide · {name}"),
                None => "Signature Authenticode : valide".to_string(),
            },
            Some(_) => "Signature Authenticode : invalide ou absente".to_string(),
            None if self.sig_pending.contains(&(pid, p.start_time)) => {
                "Signature : vérification en cours…".to_string()
            }
            None => "Signature Authenticode : inconnue".to_string(),
        };
        let mut identity_section = section("Identité", cx).child(identity);
        if self.hash_cache.contains_key(&(pid, p.start_time))
            || self.hash_pending.contains(&(pid, p.start_time))
        {
            identity_section = identity_section.child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(match hash {
                        Some(h) => format!("SHA-256 : {}…", &h[..16.min(h.len())]),
                        None if self.hash_pending.contains(&(pid, p.start_time)) => {
                            "SHA-256 : calcul en cours…".to_string()
                        }
                        None => "SHA-256 : indisponible".to_string(),
                    }),
            );
        }
        if self.sig_cache.contains_key(&(pid, p.start_time))
            || self.sig_pending.contains(&(pid, p.start_time))
        {
            identity_section = identity_section.child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(sig_label),
            );
        }
        if matches!(self.detail_view, DetailView::All | DetailView::Identity) {
            body = body.child(identity_section);
        }

        // Mémoire et ressources
        let mut rows: Vec<(&str, String)> = vec![
            ("Mémoire virtuelle", fmt_mem(p.virtual_memory)),
            (
                "Temps CPU",
                crate::model::fmt_duration(p.accumulated_cpu_time),
            ),
            (
                "Durée d'exécution",
                if p.start_time == 0 {
                    "Inconnue".to_string()
                } else {
                    crate::model::fmt_duration(p.run_time)
                },
            ),
            (
                "Démarrage",
                if p.start_time == 0 {
                    "Inconnue".to_string()
                } else {
                    crate::model::fmt_unix(p.start_time)
                },
            ),
            ("Disque lu", fmt_mem(p.disk_read)),
            ("Disque écrit", fmt_mem(p.disk_written)),
            (
                "Utilisateur",
                p.user_id.clone().unwrap_or_else(|| "Inconnu".into()),
            ),
            (
                "Session",
                p.session_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "Inconnue".into()),
            ),
        ];
        if let Some(d) = &detail {
            if let Some(m) = &d.memory {
                rows.push(("Working set", fmt_mem(m.working_set as u64)));
                rows.push(("Working set (pic)", fmt_mem(m.peak_working_set as u64)));
                rows.push(("Pagefile", fmt_mem(m.pagefile_usage as u64)));
                rows.push(("Pagefile (pic)", fmt_mem(m.peak_pagefile_usage as u64)));
                rows.push(("Mémoire privée", fmt_mem(m.private_usage as u64)));
                rows.push(("Page faults", m.page_faults.to_string()));
            }
            if let Some(n) = d.thread_count {
                rows.push(("Threads", n.to_string()));
            }
            if let Some(n) = d.handle_count {
                rows.push(("Handles", n.to_string()));
            }
            if let Some(pr) = &d.priority {
                rows.push(("Priorité", pr.clone()));
            }
        } else {
            rows.push(("Modules / threads / handles", "Chargement en cours…".into()));
        }
        let mut memory = DescriptionList::new().columns(2).bordered(false);
        for (k, v) in rows {
            memory = memory.child(DescriptionItem::new(k).value(v));
        }
        let mut memory_section = section("Mémoire et ressources", cx).child(memory);
        if let Some(err) = detail.as_ref().and_then(|d| d.error.as_ref()) {
            memory_section = memory_section.child(
                div()
                    .text_xs()
                    .text_color(cx.theme().warning)
                    .child(err.clone()),
            );
        }
        if matches!(self.detail_view, DetailView::All | DetailView::Memory) {
            let hist = self
                .history
                .get(&(pid, p.start_time))
                .cloned()
                .unwrap_or_default();
            if hist.len() >= 2 {
                let points: Vec<(f32, u64, u64, u64)> = hist
                    .iter()
                    .skip(hist.len().saturating_sub(20))
                    .copied()
                    .collect();
                let max_cpu = points.iter().map(|(c, _, _, _)| *c).fold(1.0f32, f32::max);
                let mut bars = div().flex().flex_row().gap_1().items_end().h_10();
                for (cpu, _, _, _) in &points {
                    let h = ((*cpu / max_cpu) * 36.0).max(2.0);
                    bars = bars.child(
                        div()
                            .w_2()
                            .h(gpui_kit::px(h))
                            .bg(cx.theme().accent)
                            .border_1()
                            .border_color(cx.theme().border),
                    );
                }
                memory_section = memory_section.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Historique CPU (20 derniers relevés)"),
                        )
                        .child(bars),
                );
                let max_mem = points
                    .iter()
                    .map(|(_, m, _, _)| *m)
                    .max()
                    .unwrap_or(1)
                    .max(1);
                let mut bars = div().flex().flex_row().gap_1().items_end().h_10();
                for (_, mem, _, _) in &points {
                    let h = ((*mem as f32 / max_mem as f32) * 36.0).max(2.0);
                    bars = bars.child(
                        div()
                            .w_2()
                            .h(gpui_kit::px(h))
                            .bg(cx.theme().accent)
                            .border_1()
                            .border_color(cx.theme().border),
                    );
                }
                memory_section = memory_section.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Historique mémoire (20 derniers relevés)"),
                        )
                        .child(bars),
                );
                let (last_r, last_w) = (
                    points.last().map(|(_, _, r, _)| *r).unwrap_or(0),
                    points.last().map(|(_, _, _, w)| *w).unwrap_or(0),
                );
                let (first_r, first_w) = (
                    points.first().map(|(_, _, r, _)| *r).unwrap_or(0),
                    points.first().map(|(_, _, _, w)| *w).unwrap_or(0),
                );
                memory_section = memory_section.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "Disque sur la fenêtre : +{} lu, +{} écrit",
                            fmt_mem(last_r.saturating_sub(first_r)),
                            fmt_mem(last_w.saturating_sub(first_w)),
                        )),
                );
            }
            body = body.child(memory_section);
        }

        // Modules
        let mut modules_section = section(
            format!(
                "Modules chargés (DLL){}",
                detail
                    .as_ref()
                    .map(|d| format!(" · {}", d.modules.len()))
                    .unwrap_or_default()
            ),
            cx,
        )
        .child(Input::new(&self.module_search).cleanable(true));
        let Some(d) = &detail else {
            modules_section = modules_section.child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child("Lecture des modules en cours…"),
            );
            if matches!(self.detail_view, DetailView::All | DetailView::Modules) {
                body = body.child(modules_section);
            }
            // Continue to services/network below.
            return self.finish_detail(body, cx, pid, &services, &sockets, &listens, &conns);
        };
        if d.modules.is_empty() {
            modules_section = modules_section.child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child("Aucun module détecté."),
            );
            if matches!(self.detail_view, DetailView::All | DetailView::Modules) {
                body = body.child(modules_section);
            }
            return self.finish_detail(body, cx, pid, &services, &sockets, &listens, &conns);
        }
        let total: u64 = d.modules.iter().map(|m| m.size as u64).sum();
        let system = d
            .modules
            .iter()
            .filter(|m| m.path.to_lowercase().contains("\\windows\\"))
            .count();
        let mut chips = div().flex().flex_row().gap_1().flex_wrap();
        chips = chips.child(pill(format!("Total {} Mo", total / 1_048_576), cx));
        chips = chips.child(pill(format!("{system} système"), cx));
        chips = chips.child(pill(format!("{} externe", d.modules.len() - system), cx));
        modules_section = modules_section.child(chips);
        let q = self.module_query.trim().to_lowercase();
        let mut module_rows = div().flex().flex_col().gap_2();
        for m in d.modules.iter().filter(|m| {
            q.is_empty() || m.name.to_lowercase().contains(&q) || m.path.to_lowercase().contains(&q)
        }) {
            module_rows = module_rows.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius)
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(shorten(&m.name, 60)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("0x{:X} · {}", m.base, fmt_mem(m.size as u64))),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(shorten(&m.path, 90)),
                    ),
            );
        }
        modules_section =
            modules_section.child(div().h_96().overflow_y_scrollbar().child(module_rows));
        if matches!(self.detail_view, DetailView::All | DetailView::Modules) {
            body = body.child(modules_section);
        }

        // Environnement
        if self.detail_view == DetailView::All && !p.environ.is_empty() {
            let mut env_rows = div().flex().flex_col().gap_1();
            for line in p.environ.iter() {
                env_rows = env_rows.child(
                    div()
                        .text_xs()
                        .child(redact_env(line).chars().take(120).collect::<String>()),
                );
            }
            body = body.child(
                section(
                    format!("Variables d'environnement · {}", p.environ.len()),
                    cx,
                )
                .child(div().h_56().overflow_y_scrollbar().child(env_rows)),
            );
        }

        self.finish_detail(body, cx, pid, &services, &sockets, &listens, &conns)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_detail(
        &mut self,
        mut body: gpui_kit::Div,
        cx: &mut Context<Self>,
        _pid: u32,
        services: &[crate::model::ServiceInfo],
        sockets: &[SocketInfo],
        listens: &[&SocketInfo],
        conns: &[&SocketInfo],
    ) -> gpui_kit::AnyElement {
        // Services
        let mut services_section = section(
            format!("Services Windows hébergés · {}", services.len()),
            cx,
        );
        if services.is_empty() {
            services_section = services_section.child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child("Aucun service Windows associé à ce PID."),
            );
        }
        for s in services {
            let running = s.state == "En cours d'exécution";
            let paused = s.state == "En pause";
            let mut row = div()
                .flex()
                .flex_row()
                .gap_2()
                .items_center()
                .flex_wrap()
                .child(div().size_2().rounded_full().bg(if running {
                    cx.theme().success
                } else {
                    cx.theme().muted
                }))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(shorten(&format!("{} · {}", s.display_name, s.name), 70)),
                )
                .child(pill(s.state.clone(), cx));
            if let Some(d) = &s.description {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(d.clone()),
                );
            }
            let mut meta = String::new();
            if let Some(t) = &s.start_type {
                meta.push_str(&format!("Démarrage : {t} · "));
            }
            if let Some(a) = &s.account {
                meta.push_str(&format!("Compte : {a} · "));
            }
            if let Some(b) = &s.binary_path {
                meta.push_str(&format!("Binaire : {b} · "));
            }
            if !s.dependencies.is_empty() {
                meta.push_str(&format!("Dépendances : {} · ", s.dependencies.join(", ")));
            }
            if !meta.is_empty() {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(meta.trim_end_matches(" · ").to_string()),
                );
            }
            let mut svc_actions = div().flex().flex_row().gap_1();
            if s.state == "Arrêté" {
                let svc_name = s.name.clone();
                svc_actions = svc_actions.child(
                    Button::new(format!("svc-start-{}", s.name))
                        .small()
                        .label("Démarrer")
                        .on_click(cx.listener(move |_, _, window, cx| {
                            match crate::control::service_start(&svc_name) {
                                Ok(()) => window
                                    .push_notification(format!("Service {svc_name} démarré."), cx),
                                Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                            }
                        })),
                );
            }
            if running {
                let stop_name = s.name.clone();
                let pause_name = s.name.clone();
                svc_actions = svc_actions.child(
                    Button::new(format!("svc-stop-{}", s.name))
                        .small()
                        .label("Arrêter")
                        .on_click(cx.listener(move |_, _, window, cx| {
                            match crate::control::service_stop(&stop_name) {
                                Ok(()) => window
                                    .push_notification(format!("Service {stop_name} arrêté."), cx),
                                Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                            }
                        })),
                );
                svc_actions = svc_actions.child(
                    Button::new(format!("svc-pause-{}", s.name))
                        .small()
                        .label("Pause")
                        .on_click(cx.listener(move |_, _, window, cx| {
                            match crate::control::service_pause(&pause_name) {
                                Ok(()) => window.push_notification(
                                    format!("Service {pause_name} mis en pause."),
                                    cx,
                                ),
                                Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                            }
                        })),
                );
            }
            if paused {
                let cont_name = s.name.clone();
                svc_actions = svc_actions.child(
                    Button::new(format!("svc-continue-{}", s.name))
                        .small()
                        .label("Reprendre")
                        .on_click(cx.listener(move |_, _, window, cx| {
                            match crate::control::service_continue(&cont_name) {
                                Ok(()) => window
                                    .push_notification(format!("Service {cont_name} repris."), cx),
                                Err(e) => window.push_notification(format!("Échec : {e}"), cx),
                            }
                        })),
                );
            }
            row = row.child(svc_actions);
            services_section = services_section.child(row);
        }
        if matches!(self.detail_view, DetailView::All | DetailView::Services) {
            body = body.child(services_section);
        }

        // Réseau
        if matches!(
            self.detail_view,
            DetailView::All | DetailView::Conns | DetailView::Listen
        ) {
            let mut network = section(format!("Réseau · {}", sockets.len()), cx);
            if sockets.is_empty() {
                network = network.child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().muted_foreground)
                        .child("Aucune activité réseau détectée."),
                );
            } else {
                if matches!(self.detail_view, DetailView::All | DetailView::Listen)
                    && !listens.is_empty()
                {
                    network = network.child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Ports en écoute"),
                    );
                    for s in listens {
                        let mut card = div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_3()
                            .border_1()
                            .border_color(cx.theme().border)
                            .rounded(cx.theme().radius)
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .items_center()
                                    .flex_wrap()
                                    .child(pill(
                                        format!("{} / {}", s.local_port, s.proto.to_uppercase()),
                                        cx,
                                    ))
                                    .child(div().text_sm().child(s.local_ip.clone()))
                                    .child(pill(
                                        if s.proto == "udp" {
                                            "UDP lié"
                                        } else {
                                            "Écoute"
                                        }
                                        .to_string(),
                                        cx,
                                    )),
                            );
                        if let Some(info) = ports::lookup(s.local_port, s.proto) {
                            card = card.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{} — {}", info.name, info.role)),
                            );
                        } else {
                            card = card.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Port non répertorié."),
                            );
                        }
                        network = network.child(card);
                    }
                }
                if matches!(self.detail_view, DetailView::All | DetailView::Conns)
                    && !conns.is_empty()
                {
                    // Agrégation par destination distante.
                    let mut by_dest: HashMap<String, usize> = HashMap::new();
                    for s in conns {
                        if let Some(ip) = &s.remote_ip {
                            let key = ip
                                .parse::<IpAddr>()
                                .ok()
                                .and_then(|a| self.dns_cache.get(&a).cloned().flatten())
                                .unwrap_or_else(|| ip.clone());
                            *by_dest.entry(key).or_default() += 1;
                        }
                    }
                    let mut agg: Vec<(String, usize)> = by_dest.into_iter().collect();
                    agg.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
                    let mut agg_row = div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .flex_wrap()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Destinations"),
                        );
                    for (dest, n) in agg.iter().take(6) {
                        agg_row = agg_row.child(pill(format!("{dest} ×{n}"), cx));
                    }
                    network = network.child(agg_row);
                    network = network.child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Connexions actives"),
                    );
                    for s in conns {
                        let remote_addr = s
                            .remote_ip
                            .as_deref()
                            .and_then(|ip| ip.parse::<IpAddr>().ok());
                        let host =
                            remote_addr.and_then(|a| self.dns_cache.get(&a).cloned().flatten());
                        let resolving = remote_addr
                            .is_some_and(|a| dns::is_public_ip(a) && self.dns_pending.contains(&a));
                        let mut header = div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .items_center()
                            .flex_wrap()
                            .child(div().text_sm().child(match &host {
                                Some(h) => format!(
                                    "{h} · {} → {}:{}",
                                    s.local_port,
                                    s.remote_ip.as_deref().unwrap_or("?"),
                                    s.remote_port.unwrap_or(0)
                                ),
                                None => format!(
                                    "{} → {}:{}",
                                    s.local_port,
                                    s.remote_ip.as_deref().unwrap_or("?"),
                                    s.remote_port.unwrap_or(0)
                                ),
                            }));
                        if resolving {
                            header = header.child(pill("Résolution…".to_string(), cx));
                        }
                        header = header.when_some(s.state, |this, state| {
                            this.child(pill(crate::model::state_fr(Some(state)).to_string(), cx))
                        });
                        let card = div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_3()
                            .border_1()
                            .border_color(cx.theme().border)
                            .rounded(cx.theme().radius)
                            .child(header)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(report::describe_conn(s, &self.dns_cache)),
                            );
                        network = network.child(card);
                    }
                }
            }
            if matches!(self.detail_view, DetailView::Conns) && conns.is_empty() {
                network = network.child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().muted_foreground)
                        .child("Aucune connexion active."),
                );
            }
            if matches!(self.detail_view, DetailView::Listen) && listens.is_empty() {
                network = network.child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().muted_foreground)
                        .child("Aucun port en écoute."),
                );
            }
            body = body.child(network);
        }

        div()
            .flex_1()
            .min_w_0()
            .overflow_y_scrollbar()
            .child(body)
            .into_any_element()
    }
}

fn pill(label: String, cx: &mut Context<AppView>) -> impl IntoElement {
    div()
        .text_xs()
        .px_2()
        .py_0()
        .rounded_full()
        .bg(cx.theme().accent)
        .border_1()
        .border_color(cx.theme().border)
        .text_color(cx.theme().accent_foreground)
        .child(label)
}

fn section(title: impl Into<SharedString>, cx: &mut Context<AppView>) -> gpui_kit::Div {
    div()
        .flex()
        .flex_col()
        .gap_4()
        .p_5()
        .bg(cx.theme().group_box)
        .border_1()
        .border_color(cx.theme().border)
        .rounded(cx.theme().radius)
        .child(
            div()
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
}

fn theme_mode(dark: bool, cx: &mut Context<AppView>) {
    use gpui_kit::component::{Theme, ThemeMode};
    let app: &mut gpui_kit::App = cx;
    Theme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        app,
    );
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(notice) = self.update_notice.take() {
            window.push_notification(notice, cx);
        }
        if let Some(latest) = self.update_available.take() {
            let tag = latest.tag.clone();
            let url = std::sync::Arc::new(latest.url.clone());
            window.open_alert_dialog(cx, move |alert, _, _| {
                let url = url.clone();
                alert
                    .title(format!("Mise à jour {tag} disponible"))
                    .description(
                        "Télécharger et installer la nouvelle version ? L'application redémarrera.",
                    )
                    .confirm()
                    .ok_text("Mettre à jour")
                    .on_ok(move |_, _, _| {
                        let url = url.clone();
                        std::thread::spawn(move || {
                            if let Ok(data) = crate::update::download(&url) {
                                let _ = crate::update::install(data);
                            }
                        });
                        true
                    })
            });
        }
        let errors: Vec<String> = self
            .snapshot
            .as_ref()
            .map(|s| s.errors.clone())
            .unwrap_or_default();
        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_header(cx));
        if !errors.is_empty() {
            let mut strip = div()
                .flex()
                .flex_col()
                .gap_1()
                .px_5()
                .py_2()
                .border_b_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().group_box);
            for e in errors.iter().take(3) {
                strip = strip.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().danger)
                        .child(e.clone()),
                );
            }
            root = root.child(strip);
        }
        root.child(
            div()
                .flex()
                .flex_row()
                .items_stretch()
                .flex_1()
                .min_h_0()
                .child(self.render_list(cx))
                .child(self.render_detail(cx)),
        )
    }
}

/// Masque la valeur des variables d'environnement dont le nom évoque un
/// secret (jeton, mot de passe, clé). L'export exclut l'environnement.
fn redact_env(line: &str) -> String {
    let Some((key, _)) = line.split_once('=') else {
        return line.to_owned();
    };
    let k = key.to_uppercase();
    const SENSITIVE: &[&str] = &[
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "_KEY",
        "CREDENTIAL",
        "PRIVATE",
    ];
    if SENSITIVE.iter().any(|needle| k.contains(needle)) {
        format!("{key}=***")
    } else {
        line.to_owned()
    }
}

/// Accepte les libellés anglais et français des états de socket.
fn state_matches(state: &str, needle: &str) -> bool {
    let n = needle.to_lowercase();
    let raw = state.to_lowercase().replace(['_', '-'], " ");
    let fr = crate::model::state_fr(Some(state)).to_lowercase();
    raw.contains(&n) || fr.contains(&n)
}

#[allow(clippy::too_many_arguments)]
fn filter_sort(
    processes: &[ProcInfo],
    sockets_by_pid: &HashMap<u32, Vec<&SocketInfo>>,
    query: &str,
    filter: ListFilter,
    sort: SortKey,
    min_cpu: f32,
    min_mem: u64,
    net_port: Option<u16>,
    net_ip: &str,
    net_state: &str,
) -> Vec<ProcInfo> {
    let q = query.trim().to_lowercase();
    let net_ip = net_ip.trim().to_lowercase();
    let net_state = net_state.trim().to_lowercase();
    let net_active = net_port.is_some() || !net_ip.is_empty() || !net_state.is_empty();
    let mut v: Vec<ProcInfo> = processes
        .iter()
        .filter(|p| {
            if !filter.matches(p) || p.cpu < min_cpu || p.memory < min_mem {
                return false;
            }
            if net_active {
                let ok = sockets_by_pid.get(&p.pid).is_some_and(|list| {
                    list.iter().any(|s| {
                        net_port
                            .is_none_or(|port| s.local_port == port || s.remote_port == Some(port))
                            && (net_ip.is_empty()
                                || s.remote_ip
                                    .as_deref()
                                    .unwrap_or("")
                                    .to_lowercase()
                                    .contains(&net_ip))
                            && (net_state.is_empty()
                                || state_matches(s.state.unwrap_or(""), &net_state))
                    })
                });
                if !ok {
                    return false;
                }
            }
            q.is_empty()
                || p.name.to_lowercase().contains(&q)
                || p.pid.to_string().contains(&q)
                || p.cmd.join(" ").to_lowercase().contains(&q)
                || p.exe
                    .as_ref()
                    .map(|e| e.to_string_lossy().to_lowercase().contains(&q))
                    .unwrap_or(false)
        })
        .cloned()
        .collect();
    match sort {
        SortKey::Name => v.sort_by_cached_key(|p| p.name.to_lowercase()),
        SortKey::Pid => v.sort_by_key(|p| p.pid),
        SortKey::Cpu => v.sort_by(|a, b| {
            b.cpu
                .partial_cmp(&a.cpu)
                .unwrap_or(std::cmp::Ordering::Equal)
        }),
        SortKey::Memory => v.sort_by_key(|p| std::cmp::Reverse(p.memory)),
        SortKey::Listen => v.sort_by_key(|p| std::cmp::Reverse(p.listen_count)),
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn redact_env_masks_secrets_only() {
        assert_eq!(redact_env("GITHUB_TOKEN=abc123"), "GITHUB_TOKEN=***");
        assert_eq!(redact_env("API_KEY=xyz"), "API_KEY=***");
        assert_eq!(redact_env("Path=C:\\Windows"), "Path=C:\\Windows");
        assert_eq!(redact_env("no-equals"), "no-equals");
    }

    #[test]
    fn state_matches_french_and_raw_labels() {
        assert!(state_matches("established", "établie"));
        assert!(state_matches("established", "established"));
        assert!(state_matches("time_wait", "timewait"));
        assert!(state_matches("close_wait", "closewait"));
        assert!(state_matches("closed", "fermée"));
        assert!(state_matches("listen", "écoute"));
        assert!(!state_matches("listen", "établie"));
    }

    fn proc(pid: u32, name: &str, cpu: f32, memory: u64, listen: usize, conn: usize) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: None,
            name: name.into(),
            exe: Some(PathBuf::from(format!(r"C:\\{name}"))),
            cmd: std::sync::Arc::new(vec![]),
            cpu,
            memory,
            virtual_memory: 0,
            accumulated_cpu_time: 0,
            run_time: 0,
            start_time: 0,
            disk_read: 0,
            disk_written: 0,
            user_id: None,
            session_id: None,
            environ: std::sync::Arc::new(vec![]),
            access_denied: false,
            listen_count: listen,
            conn_count: conn,
        }
    }

    fn sample() -> Vec<ProcInfo> {
        vec![
            proc(10, "b.exe", 5.0, 100, 0, 0),
            proc(2, "A.exe", 50.0, 200, 3, 1),
            proc(30, "c.exe", 1.0, 300, 0, 2),
        ]
    }

    #[test]
    fn query_matches_name_pid_and_path() {
        assert_eq!(
            filter_sort(
                &sample(),
                &HashMap::new(),
                "a",
                ListFilter::All,
                SortKey::Name,
                0.0,
                0,
                None,
                "",
                ""
            )
            .len(),
            1
        );
        assert_eq!(
            filter_sort(
                &sample(),
                &HashMap::new(),
                "30",
                ListFilter::All,
                SortKey::Name,
                0.0,
                0,
                None,
                "",
                ""
            )
            .len(),
            1
        );
        assert_eq!(
            filter_sort(
                &sample(),
                &HashMap::new(),
                "c:\\",
                ListFilter::All,
                SortKey::Name,
                0.0,
                0,
                None,
                "",
                ""
            )
            .len(),
            3
        );
        assert!(filter_sort(
            &sample(),
            &HashMap::new(),
            "zzz",
            ListFilter::All,
            SortKey::Name,
            0.0,
            0,
            None,
            "",
            ""
        )
        .is_empty());
    }

    #[test]
    fn filters_drop_non_matching_processes() {
        let count = |f: ListFilter| {
            filter_sort(
                &sample(),
                &HashMap::new(),
                "",
                f,
                SortKey::Name,
                0.0,
                0,
                None,
                "",
                "",
            )
            .len()
        };
        assert_eq!(count(ListFilter::All), 3);
        assert_eq!(count(ListFilter::Network), 2);
        assert_eq!(count(ListFilter::Listen), 1);
        assert_eq!(count(ListFilter::Conns), 2);
        assert_eq!(count(ListFilter::Denied), 0);
    }

    #[test]
    fn net_filters_match_socket_port_ip_and_state() {
        let socks = [SocketInfo {
            pid: 2,
            proto: "tcp",
            local_ip: "0.0.0.0".into(),
            local_port: 443,
            remote_ip: Some("203.0.113.9".into()),
            remote_port: Some(51234),
            state: Some("established"),
            is_listen: false,
        }];
        let by_pid: HashMap<u32, Vec<&SocketInfo>> =
            socks.iter().map(|s| (s.pid, vec![s])).collect();
        let pids = |port: Option<u16>, ip: &str, state: &str| -> Vec<u32> {
            filter_sort(
                &sample(),
                &by_pid,
                "",
                ListFilter::All,
                SortKey::Pid,
                0.0,
                0,
                port,
                ip,
                state,
            )
            .iter()
            .map(|p| p.pid)
            .collect()
        };
        assert_eq!(pids(Some(443), "", ""), vec![2]);
        assert_eq!(pids(Some(9999), "", ""), Vec::<u32>::new());
        assert_eq!(pids(None, "203.0.113", ""), vec![2]);
        assert_eq!(pids(None, "", "ESTAB"), vec![2]);
        assert_eq!(pids(None, "", "listen"), Vec::<u32>::new());
    }

    #[test]
    fn sorts() {
        let pids = |sort: SortKey| -> Vec<u32> {
            filter_sort(
                &sample(),
                &HashMap::new(),
                "",
                ListFilter::All,
                sort,
                0.0,
                0,
                None,
                "",
                "",
            )
            .iter()
            .map(|p| p.pid)
            .collect()
        };
        assert_eq!(pids(SortKey::Name), vec![2, 10, 30]);
        assert_eq!(pids(SortKey::Pid), vec![2, 10, 30]);
        assert_eq!(pids(SortKey::Cpu), vec![2, 10, 30]);
        assert_eq!(pids(SortKey::Memory), vec![30, 2, 10]);
        assert_eq!(pids(SortKey::Listen), vec![2, 10, 30]);
    }
}

#[cfg(test)]
mod threshold_tests {
    use super::*;

    #[test]
    fn thresholds_filter_by_cpu_and_memory() {
        let p = |pid: u32, cpu: f32, mem: u64| ProcInfo {
            pid,
            ppid: None,
            name: format!("p{pid}.exe"),
            exe: None,
            cmd: std::sync::Arc::new(vec![]),
            cpu,
            memory: mem,
            virtual_memory: 0,
            accumulated_cpu_time: 0,
            run_time: 0,
            start_time: 0,
            disk_read: 0,
            disk_written: 0,
            user_id: None,
            session_id: None,
            environ: std::sync::Arc::new(vec![]),
            access_denied: false,
            listen_count: 0,
            conn_count: 0,
        };
        let all = vec![p(1, 1.0, 100), p(2, 50.0, 200), p(3, 60.0, 50)];
        assert_eq!(
            filter_sort(
                &all,
                &HashMap::new(),
                "",
                ListFilter::All,
                SortKey::Pid,
                10.0,
                0,
                None,
                "",
                ""
            )
            .iter()
            .map(|x| x.pid)
            .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(
            filter_sort(
                &all,
                &HashMap::new(),
                "",
                ListFilter::All,
                SortKey::Pid,
                0.0,
                150,
                None,
                "",
                ""
            )
            .iter()
            .map(|x| x.pid)
            .collect::<Vec<_>>(),
            vec![2]
        );
    }
}
