use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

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

#[derive(Clone, Copy, PartialEq, Eq)]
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

#[derive(Clone, Copy, PartialEq, Eq)]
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
    query: String,
    module_query: String,
    filter: ListFilter,
    sort: SortKey,
    detail_view: DetailView,
    selected: Option<u32>,
    dns_rx: Receiver<(IpAddr, Option<String>)>,
    dns_tx: std::sync::mpsc::Sender<(IpAddr, Option<String>)>,
    dns_cache: HashMap<IpAddr, Option<String>>,
    dns_pending: HashSet<IpAddr>,
    version_rx: Receiver<(u32, FileVersion)>,
    version_tx: std::sync::mpsc::Sender<(u32, FileVersion)>,
    version_cache: HashMap<u32, FileVersion>,
    version_pending: HashSet<u32>,
    detail_rx: Receiver<(u32, ProcessDetail)>,
    detail_tx: std::sync::mpsc::Sender<(u32, ProcessDetail)>,
    detail_cache: HashMap<u32, ProcessDetail>,
    detail_pending: HashSet<u32>,
    dark: bool,
    _subscriptions: Vec<Subscription>,
    _poll: Task<()>,
}

impl AppView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let settings = crate::settings::load();
        let (worker, rx) = collect::spawn_worker();
        let (dns_tx, dns_rx) = mpsc::channel();
        let (version_tx, version_rx) = mpsc::channel();
        let (detail_tx, detail_rx) = mpsc::channel();

        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Rechercher un nom, un PID, un chemin…")
        });
        let module_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filtrer une DLL ou un chemin…"));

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

        let poll = cx.spawn(async move |this, cx: &mut AsyncApp| loop {
            cx.background_executor()
                .timer(Duration::from_millis(200))
                .await;
            let _ = this.update(cx, |this, cx| {
                this.drain();
                cx.notify();
            });
        });

        let view = Self {
            worker,
            rx,
            snapshot: None,
            search,
            module_search,
            query: String::new(),
            module_query: String::new(),
            filter: settings.filter.unwrap_or(ListFilter::All),
            sort: settings.sort.unwrap_or(SortKey::Name),
            selected: None,
            dns_rx,
            dns_tx,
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
            detail_view: DetailView::All,
            dark: settings.dark,
            _subscriptions: subscriptions,
            _poll: poll,
        };
        theme_mode(view.dark, cx);
        view
    }

    fn drain(&mut self) {
        while let Ok(snap) = self.rx.try_recv() {
            self.snapshot = Some(snap);
        }
        while let Ok((ip, host)) = self.dns_rx.try_recv() {
            self.dns_pending.remove(&ip);
            self.dns_cache.insert(ip, host);
        }
        while let Ok((pid, v)) = self.version_rx.try_recv() {
            self.version_pending.remove(&pid);
            self.version_cache.insert(pid, v);
        }
        while let Ok((pid, d)) = self.detail_rx.try_recv() {
            self.detail_pending.remove(&pid);
            self.detail_cache.insert(pid, d);
        }
        if let Some(snap) = &self.snapshot {
            let sockets = snap.sockets.clone();
            self.queue_dns(&sockets);
        }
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
                dns::spawn_lookup(ip, self.dns_tx.clone());
            }
        }
    }

    fn request_version(&mut self, p: &ProcInfo) {
        let Some(exe) = p.exe.clone() else { return };
        let pid = p.pid;
        if self.version_cache.contains_key(&pid) || !self.version_pending.insert(pid) {
            return;
        }
        let tx = self.version_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((pid, collect::file_version(&exe)));
        });
    }

    fn request_detail(&mut self, pid: u32) {
        if self.detail_cache.contains_key(&pid) || !self.detail_pending.insert(pid) {
            return;
        }
        let tx = self.detail_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((pid, crate::detail::collect_detail(pid)));
        });
    }

    fn select(&mut self, pid: u32) {
        self.selected = Some(pid);
        self.detail_view = DetailView::All;
        if let Some(p) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.processes.iter().find(|p| p.pid == pid).cloned())
        {
            self.request_version(&p);
        }
        self.request_detail(pid);
    }

    fn visible_processes(&self) -> Vec<ProcInfo> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        filter_sort(&snap.processes, &self.query, self.filter, self.sort)
    }

    fn save_settings(&self) {
        crate::settings::save(self.dark, self.sort, self.filter);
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
            .bg(cx.theme().group_box)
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
            .on_key_down(cx.listener(|this, event: &gpui_kit::KeyDownEvent, _, cx| {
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
                .size_full(),
            );
        let list = if visible.is_empty() {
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
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Processus"),
                            )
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
                        Input::new(&self.search)
                            .cleanable(true)
                            .prefix(Icon::new(IconName::Search).small()),
                    )
                    .child(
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
                    ),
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
            div()
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .child(shorten(&p.name, 40)),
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
        let version = self.version_cache.get(&pid).cloned();
        let detail = self.detail_cache.get(&pid).cloned();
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
        let kill_pid = p.pid;
        let kill_name = p.name.clone();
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
                        this.version_cache.get(&pid),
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
        if matches!(self.detail_view, DetailView::All | DetailView::Identity) {
            body = body.child(section("Identité", cx).child(identity));
        }

        // Mémoire et ressources
        let mut rows: Vec<(&str, String)> = vec![
            ("Working set", fmt_mem(p.memory)),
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
        let total: u32 = d.modules.iter().map(|m| m.size).sum();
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
            for line in &p.environ {
                env_rows = env_rows.child(
                    div()
                        .text_xs()
                        .child(line.chars().take(120).collect::<String>()),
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
            let running = s.state.contains("cours") || s.state.contains("Exécution");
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
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_header(cx))
            .child(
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

fn filter_sort(
    processes: &[ProcInfo],
    query: &str,
    filter: ListFilter,
    sort: SortKey,
) -> Vec<ProcInfo> {
    let q = query.trim().to_lowercase();
    let mut v: Vec<ProcInfo> = processes
        .iter()
        .filter(|p| {
            if !filter.matches(p) {
                return false;
            }
            q.is_empty()
                || p.name.to_lowercase().contains(&q)
                || p.pid.to_string().contains(&q)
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

    fn proc(pid: u32, name: &str, cpu: f32, memory: u64, listen: usize, conn: usize) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: None,
            name: name.into(),
            exe: Some(PathBuf::from(format!(r"C:\\{name}"))),
            cmd: vec![],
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
            environ: vec![],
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
            filter_sort(&sample(), "a", ListFilter::All, SortKey::Name).len(),
            1
        );
        assert_eq!(
            filter_sort(&sample(), "30", ListFilter::All, SortKey::Name).len(),
            1
        );
        assert_eq!(
            filter_sort(&sample(), "c:\\", ListFilter::All, SortKey::Name).len(),
            3
        );
        assert!(filter_sort(&sample(), "zzz", ListFilter::All, SortKey::Name).is_empty());
    }

    #[test]
    fn filters_drop_non_matching_processes() {
        let count = |f: ListFilter| filter_sort(&sample(), "", f, SortKey::Name).len();
        assert_eq!(count(ListFilter::All), 3);
        assert_eq!(count(ListFilter::Network), 2);
        assert_eq!(count(ListFilter::Listen), 1);
        assert_eq!(count(ListFilter::Conns), 2);
        assert_eq!(count(ListFilter::Denied), 0);
    }

    #[test]
    fn sorts() {
        let pids = |sort: SortKey| -> Vec<u32> {
            filter_sort(&sample(), "", ListFilter::All, sort)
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
