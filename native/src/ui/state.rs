use super::*;
use crate::engine::{
    api::{Connections, Proxies, Rule, Speed, Summary},
    events::{DnsIndex, Editor, Event, LOG_HISTORY, Log, Provider, Status},
    service::Client,
    update::State as UpdateState,
    usage::{Dimension, Range, Report},
};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    sync::Arc,
};

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct DelayProgress {
    pub pending: HashSet<String>,
    keep_visible: HashSet<String>,
    pub group: Option<String>,
    batch: bool,
}

impl DelayProgress {
    pub fn new(names: &[String]) -> Self {
        let pending: HashSet<String> = names.iter().cloned().collect();
        Self {
            keep_visible: pending.clone(),
            pending,
            group: None,
            batch: names.len() > 1,
        }
    }

    pub fn for_group(
        group: Option<String>,
        names: &[String],
        keep_visible: HashSet<String>,
    ) -> Self {
        Self {
            pending: names.iter().cloned().collect(),
            keep_visible,
            group,
            batch: names.len() > 1,
        }
    }

    pub fn keeps_visible(&self, name: &str) -> bool {
        self.pending.contains(name) && self.keep_visible.contains(name)
    }

    pub fn testing_group(&self, group: &str) -> bool {
        !self.pending.is_empty() && self.group.as_deref() == Some(group)
    }

    pub fn sort_key(&self, name: &str, delay: Option<u32>) -> u32 {
        // Keep a single retest under the pointer until its result arrives.
        if self.batch && self.pending.contains(name) {
            u32::MAX - 1
        } else {
            delay.filter(|ms| *ms > 0).unwrap_or(u32::MAX)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum AddMode {
    #[default]
    Remote,
    Local,
    Mesl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConfirmTone {
    Primary,
    Destructive,
}

#[derive(Clone)]
pub(super) struct ConfirmSpec {
    pub title: String,
    pub message: String,
    pub confirm_label: String,
    pub cancel_label: &'static str,
    pub tone: ConfirmTone,
    pub action: Action,
}

#[derive(Clone)]
pub(super) enum Panel {
    Add(Kind, AddMode),
    Aggregate(Option<String>),
    Edit(Editor),
    RuleOverrides(Arc<crate::config::rule_edits::Book>, bool),
    Rename(Kind, String),
    Source(Kind, String),
    WireGuard,
    Local(Arc<crate::config::local::List>),
    Confirm(ConfirmSpec),
    Detail(String, String),
    Purity(Option<String>),
    PurityReport(String),
    NodePluginLoading {
        plugin_id: String,
        plugin_name: String,
        proxy: String,
    },
    NodePluginResult(Arc<crate::engine::plugins::NodePluginResult>),
    MeslLogin {
        profile_id: String,
        profile_name: String,
    },
    ConnectionDetail(Arc<activity::ConnectionDetail>),
    ConnectionRule(
        Arc<crate::config::rule_edits::Book>,
        Arc<activity::ConnectionDetail>,
    ),
    Services,
    CustomServiceEditor(Option<String>),
    FilterGroupEditor(Option<String>),
    AppUpdate,
    UwpLoopback,
    Provider(Provider),
    RuleTools,
    WebDav,
    McpConnection,
    UserAgent(Option<String>),
    MeshField(u64, crate::config::mesh::Field),
    MeshProxy(u64, Arc<[crate::config::mesh::Target]>),
    MitmField(u64, crate::config::mitm::Field),
    MitmModule(u64, Option<usize>),
}

pub(crate) type CustomServiceTestOutcome = Result<crate::engine::probe::Report, String>;
pub(crate) type CustomServiceTestState = (u64, Option<CustomServiceTestOutcome>);

#[derive(Clone, Copy)]
pub(crate) struct State {
    pub client: Stored<Option<Client>>,
    pub remote: Stored<Option<crate::ipc::IpcClient>>,
    pub page: Signal<Page>,
    card_path: Stored<Vec<Page>>,
    pub open: Signal<bool>,
    pub hidden: Signal<bool>,
    pub occluded: Signal<bool>,
    pub focus: Signal<bool>,
    pub pinned: Signal<bool>,
    pub counts: Signal<(Option<usize>, Option<usize>)>,
    pub(super) panel: Signal<Option<Panel>>,
    pub(super) feedback: feedback::Feedback,
    pub(super) themes: themes::Selection,
    pub palette: Signal<bool>,
    pub search: ElementRef,
    pub find_nodes: Signal<bool>,
    filters: Stored<HashMap<Page, String>>,
    pub connection_sort: Signal<u8>,
    pub(super) connection_owner: activity::owners::Selection,
    pub(super) rule_target: activity::targets::Selection,
    pub status: Signal<Option<Status>>,
    pub app_update: Signal<UpdateState>,
    pub uwp_loopback: Signal<Option<Arc<crate::engine::uwp::UwpSnapshot>>>,
    prompted_update: Signal<Option<String>>,
    pub approval: Signal<Option<(u64, String)>>,
    pub offline: Signal<bool>,
    pub busy: Signal<bool>,
    pub(super) quitting: Signal<bool>,
    pub notice: Signal<Option<(bool, String)>>,
    pub speed: Signal<Speed>,
    pub summary: Signal<Summary>,
    pub diagnostics: Signal<Vec<String>>,
    pub plugins: Signal<Arc<crate::engine::plugins::PluginSnapshot>>,
    pub plugins_tab: Signal<u8>,
    pub custom_services: Signal<Arc<Vec<crate::engine::probe::CustomServiceSpec>>>,
    pub custom_service_test: Signal<Option<CustomServiceTestState>>,
    pub filter_groups: Signal<Arc<crate::engine::filter::FilterGroupsSnapshot>>,
    pub services_tab: Signal<u8>,
    pub mesl_challenge: Signal<Option<crate::engine::plugins::mesl::MeslChallenge>>,
    pub node_menu: Signal<Option<(String, Point<Points>)>>,
    pub mesh: Signal<crate::engine::mesh::Status>,
    pub mitm_ca: Signal<crate::engine::mitm::CaStatus>,
    pub modules: Signal<Option<Arc<crate::engine::mitm::Modules>>>,
    pub http_test: Signal<Option<Arc<crate::engine::mitm::capture::Report>>>,
    pub preflight: Signal<String>,
    pub preview_serial: Signal<u64>,
    pub profile_preview: Signal<String>,
    pub dns_activity: Signal<DnsIndex>,
    pub history: Signal<VecDeque<Speed>>,
    pub groups: Signal<Arc<Proxies>>,
    pub(super) route_selection: Signal<Option<u64>>,
    pub routes: Signal<Option<crate::engine::api::RouteGroup>>,
    pub(super) probes: Signal<themes::Results>,
    pub(super) preview: library::Preview,
    pub delays: Signal<HashMap<String, u32>>,
    pub(super) delay_epoch: Signal<u64>,
    pub(super) purity: purity::Controls,
    pub expanded: Signal<Option<BTreeSet<String>>>,
    pub show_hidden: Signal<bool>,
    pub testing: Signal<bool>,
    pub(super) delay_serial: Signal<u64>,
    pub(super) testing_nodes: Signal<DelayProgress>,
    pub rules: Signal<Arc<Vec<Rule>>>,
    pub providers: Signal<Arc<Vec<Provider>>>,
    pub connections: Signal<Arc<Connections>>,
    pub logs: Signal<VecDeque<Log>>,
    pub insights: Signal<Option<Arc<crate::engine::usage::insights::Insights>>>,
    pub portrait: Signal<Arc<crate::engine::portrait::Portrait>>,
    pub report: Signal<Arc<Report>>,
    pub range: Signal<Range>,
    pub dimension: Signal<Dimension>,
    pub dns_result: Signal<String>,
    pub name: Signal<String>,
    pub draft: Signal<String>,
    pub global: Signal<bool>,
    pub attached: Signal<bool>,
    pub manual: Signal<bool>,
    pub filter: Signal<String>,
    pub paused: Signal<bool>,
    pub tray_speed: Signal<bool>,
}

pub(super) fn live<T: 'static>(value: T) -> Signal<T> {
    signal_with(value, SignalEquals::Never)
}

impl State {
    pub fn window_backdrop(self) -> Option<nsh_core::desktop::Backdrop> {
        self.themes.window_backdrop()
    }

    pub fn new() -> Self {
        Self {
            client: stored(None),
            remote: stored(None),
            page: signal(Page::Overview),
            card_path: stored(Vec::new()),
            open: signal(true),
            hidden: signal(false),
            occluded: signal(false),
            focus: signal(false),
            pinned: signal(false),
            counts: signal((None, None)),
            panel: live(None),
            feedback: feedback::Feedback::new(),
            themes: themes::Selection::new(),
            palette: signal(false),
            search: element_ref(),
            find_nodes: signal(false),
            filters: stored(HashMap::new()),
            connection_sort: signal(0),
            connection_owner: activity::owners::Selection::new(),
            rule_target: activity::targets::Selection::new(),
            status: live(None),
            app_update: signal(UpdateState::Idle),
            uwp_loopback: live(None),
            prompted_update: signal(None),
            approval: signal(None),
            offline: signal(false),
            busy: signal(false),
            quitting: signal(false),
            notice: signal(None),
            speed: signal(Speed::default()),
            summary: signal(Summary::default()),
            diagnostics: signal(vec![]),
            plugins: signal(Arc::new(crate::engine::plugins::PluginSnapshot {
                node_plugins: crate::engine::plugins::node::builtins(),
                mesl_enabled: true,
                dynamic_filter_enabled: true,
                ..Default::default()
            })),
            plugins_tab: signal(0),
            custom_services: signal(Arc::default()),
            custom_service_test: signal(None),
            filter_groups: signal(Arc::default()),
            services_tab: signal(0),
            mesl_challenge: signal(None),
            node_menu: signal(None),
            mesh: signal(Default::default()),
            mitm_ca: signal(Default::default()),
            modules: signal(None),
            http_test: signal(None),
            preflight: signal(String::new()),
            preview_serial: signal(0),
            profile_preview: signal(String::new()),
            dns_activity: live(DnsIndex::default()),
            history: live(VecDeque::new()),
            groups: live(Arc::default()),
            route_selection: signal(None),
            routes: signal(None),
            probes: signal(themes::Results::default()),
            preview: library::Preview::new(),
            delays: signal(HashMap::new()),
            delay_epoch: signal(0),
            purity: purity::Controls::new(),
            expanded: signal(None),
            show_hidden: signal(false),
            testing: signal(false),
            delay_serial: signal(0),
            testing_nodes: signal(DelayProgress::default()),
            rules: live(Arc::default()),
            providers: live(Arc::default()),
            connections: live(Arc::default()),
            logs: live(VecDeque::new()),
            insights: signal(Some(Arc::default())),
            portrait: signal(Arc::default()),
            report: live(Arc::default()),
            range: signal(Range::Day),
            dimension: signal(Dimension::Host),
            dns_result: signal(String::new()),
            name: signal(String::new()),
            draft: signal(String::new()),
            global: signal(false),
            attached: signal(false),
            manual: signal(false),
            filter: signal(String::new()),
            paused: signal(false),
            tray_speed: signal(false),
        }
    }
    pub fn is_remote(self) -> bool {
        self.remote.with(|r| r.is_some())
    }

    pub fn has_service(self) -> bool {
        self.remote.with(|r| r.is_some()) || self.client.with(|c| c.is_some())
    }

    pub fn service_link(self) -> Option<crate::ipc::ServiceLink> {
        if let Some(remote) = self.remote.get() {
            return Some(crate::ipc::ServiceLink::Remote(remote));
        }
        self.client.get().map(crate::ipc::ServiceLink::InProcess)
    }

    fn apply_bootstrap(self, snap: club_protocol::BootstrapSnapshot) {
        if let Some(themes) = snap.themes {
            self.receive(Event::Themes(themes));
        }
        if let Some(plugins) = snap.plugins {
            self.receive(Event::Plugins(plugins));
        }
        if !snap.profile_icons.is_empty() {
            self.receive(Event::ProfileIcons(snap.profile_icons));
        }
        if !snap.custom_services.is_empty() {
            self.receive(Event::CustomServices(snap.custom_services));
        }
        if let Some(groups) = snap.filter_groups {
            self.receive(Event::FilterGroups(groups));
        }
        if let Some(portrait) = snap.portrait {
            self.receive(Event::Portrait(portrait));
        }
        self.mitm_ca.set(snap.mitm_ca);
        if !snap.logs.is_empty() {
            self.receive(Event::LogHistory(snap.logs));
        }
        if !snap.history.is_empty() {
            self.history.update(|v| {
                v.clear();
                for down in snap.history.into_iter().rev().take(60).rev() {
                    v.push_back(Speed { up: 0, down });
                }
            });
        }
        self.speed.set(snap.speed);
        self.summary.set(snap.summary);
        self.diagnostics.set(snap.diagnostics);
        self.preflight.set(snap.preflight);
        if let Some(status) = snap.status {
            self.receive(Event::Ready(status));
        }
        if let Some((routes, selection)) = snap.routes {
            self.receive(Event::Routes(routes, selection));
        }
        if snap.app_update != UpdateState::Idle {
            self.receive(Event::AppUpdate(snap.app_update));
        }
        self.approval.set(snap.approval);
        self.busy.set(snap.busy);
        if let Some(page) = snap.initial_page {
            self.goto(page);
        }
    }

    pub(crate) fn connect_service(self) -> Option<Box<dyn FnOnce()>> {
        if self.has_service() {
            return None;
        }
        if let Some(cfg) = crate::ipc::config() {
            let page = self.visible().then(|| self.page.get_untracked());
            return match crate::ipc::IpcClient::connect(cfg, page) {
                Ok((ipc, snapshot, mut incoming)) => {
                    self.offline.set(false);
                    self.notice.set(None);
                    self.remote.replace(Some(ipc));
                    self.apply_bootstrap(snapshot);
                    self.focus.set(true);
                    let visible_page = self.visible().then(|| self.page.get_untracked());
                    self.send(self.view_subscription(visible_page));
                    let handle = spawn(async move {
                        while let Some(msg) = incoming.recv().await {
                            match msg {
                                crate::ipc::IpcIncoming::Event(event) => self.receive(*event),
                                crate::ipc::IpcIncoming::FocusWindow(page) => {
                                    if let Some(page) = page {
                                        self.goto(page);
                                    }
                                    self.show();
                                }
                                crate::ipc::IpcIncoming::ShutdownNow
                                | crate::ipc::IpcIncoming::Disconnected => {
                                    self.quitting.set(true);
                                    quit();
                                    break;
                                }
                            }
                        }
                    });
                    Some(Box::new(move || handle.cancel()))
                }
                Err(err) => {
                    self.offline.set(true);
                    self.error(format!("无法连接后台守护进程：{err:#}"));
                    None
                }
            };
        }
        let service = crate::storage::data_dir()
            .and_then(|root| Client::start(root, crate::storage::assets()?));
        match service {
            Ok((client, mut events)) => {
                // Only defer initial window presentation when launched at login
                // (so manual launches open with zero delay).
                if !self.offline.get_untracked() && crate::login::maybe_launched_at_login() {
                    self.open.set(false);
                }
                self.offline.set(false);
                self.notice.set(None);
                self.client.replace(Some(client));
                let page = self.visible().then(|| self.page.get_untracked());
                self.send(self.view_subscription(page));
                let handle = spawn(async move {
                    while let Some(event) = events.recv().await {
                        self.receive(event)
                    }
                });
                Some(Box::new(move || handle.cancel()))
            }
            Err(err) => {
                self.offline.set(true);
                self.error(format!("{err:#}"));
                None
            }
        }
    }
    pub(super) fn retry_service(self) {
        let _ = self.connect_service();
    }
    // Normal app quits must finish cleanup before NSH's short termination grace period.
    pub fn quit(self) {
        self.exit(false);
    }
    /// Exits only the ephemeral UI process while leaving `club-daemon`, Concord,
    /// networking, and the menu bar tray icon running in the background.
    #[cfg(target_os = "macos")]
    pub fn detach_ui(self) {
        if self.quitting.get_untracked() {
            return;
        }
        self.quitting.set(true);
        self.open.set(false);
        quit();
    }
    fn exit(self, restart: bool) {
        self.exit_with(
            restart,
            if restart {
                "更新已安装，正在重启…"
            } else {
                "正在停止内核并保存数据…"
            },
        );
    }
    fn exit_with(self, restart: bool, notice: &'static str) {
        if self.quitting.get_untracked() {
            return;
        }
        self.quitting.set(true);
        #[cfg(target_os = "macos")]
        self.open.set(false);
        self.busy.set(true);
        self.notify(notice);
        let link = self.service_link();
        spawn(async move {
            if let Some(link) = link {
                let remote = link.is_remote();
                link.quit_app().await;
                if remote {
                    quit();
                    return;
                }
            }
            if restart {
                nsh_core::element::desktop::restart()
            } else {
                quit()
            }
        });
    }
    pub fn show(self) {
        self.focus.set(true);
        self.open.set(true);
    }
    pub fn open_uwp_loopback(self) {
        self.uwp_loopback.set(None);
        self.panel.set(Some(Panel::UwpLoopback));
        self.send(Action::Uwp(crate::engine::uwp::UwpAction::Load));
    }

    pub fn goto(self, page: Page) {
        if self.page.get_untracked() == page {
            return;
        }
        self.card_path.with(Vec::clear);
        self.show_page(page);
    }

    pub(super) fn parent_page(self) -> Option<Page> {
        self.card_path.with(|path| path.last().copied())
    }

    pub(super) fn follow_card(self, page: Page) {
        let current = self.page.get_untracked();
        if current == page {
            return;
        }
        self.card_path.with(|path| {
            if let Some(i) = path.iter().position(|p| *p == page) {
                path.truncate(i);
            } else if matches!(current, Page::Custom(_) | Page::Settings)
                || matches!(
                    page,
                    Page::ThemeSettings | Page::TailscaleStatus | Page::MitmModules
                )
            {
                path.push(current);
            } else {
                path.clear();
            }
        });
        self.show_page(page);
    }

    fn show_page(self, page: Page) {
        let old = self.page.get_untracked();
        let current = self.filter.get_untracked();
        self.filters.with(|filters| {
            filters.insert(old, current);
            let query = filters.remove(&page).unwrap_or_default();
            self.find_nodes
                .set(page == Page::Proxies && !query.is_empty());
            self.filter.set(query);
        });
        // Paired subviews share the same watch and cached state.
        if !matches!(
            (old, page),
            (Page::Tailscale, Page::TailscaleStatus)
                | (Page::TailscaleStatus, Page::Tailscale)
                | (Page::Mitm, Page::MitmModules)
                | (Page::MitmModules, Page::Mitm)
        ) {
            self.discard_page_data();
        }
        self.feedback.load_error.set(None);
        self.page.set(page);
    }

    pub fn needs_routes(self) -> bool {
        self.themes.needs_routes()
    }

    // The plain overview feed provides totals and counts without fetching routes.
    // Speed charts alone only need the lightweight traffic stream.
    pub fn view_subscription(self, page: Option<Page>) -> Action {
        match page {
            Some(Page::MitmModules) => Action::View(Some(Page::Mitm)),
            Some(Page::TailscaleStatus) => Action::View(Some(Page::Tailscale)),
            Some(Page::Overview) if self.needs_routes() => Action::ViewRoutes,
            Some(Page::Custom(index)) if self.themes.current(|p| p.needs_summary(index)) => {
                Action::View(Some(Page::Overview))
            }
            _ => Action::View(page),
        }
    }

    pub fn discard_page_data(self) {
        self.paused.set(false);
        self.mesh.set(Default::default());
        self.modules.set(None);
        self.http_test.set(None);
        self.dns_activity.set(DnsIndex::default());
        self.diagnostics.set(vec![]);
        match self.page.get_untracked() {
            Page::Overview => {
                self.route_selection.set(None);
                self.routes.set(None);
                self.delays.set(HashMap::new());
                self.delay_epoch.set(0);
                self.probes.update(|v| v.pause());
            }
            Page::Connections => self.connections.set(Arc::default()),
            Page::Rules => self.rules.set(Arc::default()),
            Page::Logs => {
                self.feedback.cleared.replace(VecDeque::new());
                self.feedback.can_restore_logs.set(false);
            }
            Page::Proxies => {
                self.groups.set(Arc::default());
                self.delays.set(HashMap::new());
                self.delay_epoch.set(0);
            }
            Page::Providers => self.providers.set(Arc::default()),
            Page::Traffic => self.report.set(Arc::default()),
            _ => {}
        }
    }

    pub(super) fn end_test(self) {
        self.delay_serial.update(|n| *n = n.wrapping_add(1));
        self.testing_nodes.set(DelayProgress::default());
        self.testing.set(false);
    }

    pub(super) fn test_node_delay(self, group: Option<String>, name: String) {
        let keep_visible = HashSet::from([name.clone()]);
        self.dispatch_delay(vec![name], group, keep_visible);
    }

    pub(super) fn test_group_delays(
        self,
        group: String,
        names: Vec<String>,
        keep_visible: HashSet<String>,
    ) {
        self.dispatch_delay(names, Some(group), keep_visible);
    }

    fn dispatch_delay(
        self,
        names: Vec<String>,
        group: Option<String>,
        keep_visible: HashSet<String>,
    ) {
        let serial = self.delay_serial.get_untracked().wrapping_add(1);
        self.delay_serial.set(serial);
        let progress = DelayProgress::for_group(group.clone(), &names, keep_visible);
        self.send_with_delay_progress(
            Action::Delay {
                serial,
                names,
                group,
            },
            Some((serial, progress)),
        );
    }

    pub fn send(self, action: Action) {
        let testing = match &action {
            Action::Delay {
                serial,
                names,
                group,
            } => Some((
                *serial,
                DelayProgress::for_group(group.clone(), names, names.iter().cloned().collect()),
            )),
            _ => None,
        };
        self.send_with_delay_progress(action, testing);
    }

    fn send_with_delay_progress(self, action: Action, testing: Option<(u64, DelayProgress)>) {
        if self.quitting.get_untracked() {
            return;
        }
        if let Some(c) = self.service_link() {
            let intent = feedback::Intent::from_action(self, &action);
            if let Some(next) = &intent
                && self.feedback.duplicate(next)
            {
                match next {
                    feedback::Intent::Download | feedback::Intent::QuickDownload => {
                        self.error("上次添加的配置仍在下载，请等下载完成后再保存。".into())
                    }
                    feedback::Intent::Save(_) => {
                        self.error("上次修改仍在保存，请稍后重试。".into())
                    }
                    _ => {}
                }
                return;
            }
            let ticket = intent.as_ref().map(|_| self.feedback.next());
            match c.dispatch(action, ticket) {
                Err(e) => self.error(e.to_string()),
                Ok(()) => {
                    if let Some((serial, nodes)) = testing {
                        self.delay_serial.set(serial);
                        self.testing_nodes.set(nodes);
                        self.testing.set(true)
                    }
                    if let Some((id, intent)) = ticket.zip(intent) {
                        self.feedback.start(id, intent)
                    }
                }
            }
        } else {
            self.error("后台服务没有启动".into())
        }
    }
    pub(super) fn change(self, change: Change) {
        self.send(Action::Change(change))
    }
    pub(super) fn messages(self) -> Signal<Option<(bool, String)>> {
        if self.panel.with_untracked(Option::is_some) {
            self.feedback.form_notice
        } else {
            self.notice
        }
    }
    pub fn error(self, msg: String) {
        self.messages().set(Some((true, msg)))
    }
    pub fn notify(self, msg: impl Into<String>) {
        self.messages().set(Some((false, msg.into())))
    }
    pub fn running(self) -> bool {
        self.status
            .with(|s| s.as_ref().is_some_and(|s| s.pid.is_some()))
    }
    #[cfg(not(target_os = "macos"))]
    pub fn core_authorized(self) -> bool {
        self.status
            .with(|s| s.as_ref().is_some_and(|s| s.core_authorized))
    }
    pub fn has_profile(self) -> bool {
        self.config().is_some_and(|c| c.has_profile())
    }
    pub fn system_proxy(self) -> bool {
        self.status
            .with(|s| s.as_ref().is_some_and(|s| s.system_proxy))
    }
    pub fn config(self) -> Option<Arc<Catalog>> {
        self.status.with(|s| s.as_ref().map(|s| s.config.clone()))
    }
    pub fn listening(self) -> bool {
        self.status.with(|st| {
            st.as_ref()
                .is_some_and(|st| st.pid.is_some() && !st.standby)
        })
    }
    pub fn mixed_available(self) -> bool {
        self.status
            .with(|s| s.as_ref().is_some_and(|s| s.mixed_ready))
    }
    pub fn tun(self) -> bool {
        self.listening()
            && self
                .config()
                .is_some_and(|c| c.control["tun"]["enable"] == true)
    }
    pub fn mixed_port(self) -> Option<u16> {
        self.config()?.control["mixed-port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|port| *port != 0)
    }
    pub fn start_stop(self) {
        if !self.running() && !self.config().is_some_and(|c| c.has_profile()) {
            self.goto(Page::Profiles);
            self.show();
            self.notify("请先添加并选中订阅，再启动内核");
            return;
        }
        self.send(if self.running() {
            Action::Stop
        } else {
            Action::Start
        })
    }
    pub fn set_mode(self, mode: &str) {
        if !self.mode_is(mode) {
            self.change(Change::Set(json!({"mode":mode})))
        }
    }
    pub fn confirm_action(
        self,
        title: impl Into<String>,
        message: impl Into<String>,
        confirm_label: impl Into<String>,
        action: Action,
    ) {
        self.panel.set(Some(Panel::Confirm(ConfirmSpec {
            title: title.into(),
            message: message.into(),
            confirm_label: confirm_label.into(),
            cancel_label: "取消",
            tone: ConfirmTone::Primary,
            action,
        })));
    }
    pub fn confirm_destructive(
        self,
        title: impl Into<String>,
        message: impl Into<String>,
        confirm_label: impl Into<String>,
        action: Action,
    ) {
        self.panel.set(Some(Panel::Confirm(ConfirmSpec {
            title: title.into(),
            message: message.into(),
            confirm_label: confirm_label.into(),
            cancel_label: "取消",
            tone: ConfirmTone::Destructive,
            action,
        })));
    }
    pub fn reset_preview(self) {
        self.preview_serial.update(|v| *v = v.wrapping_add(1));
        self.profile_preview.set(String::new());
    }
    pub fn close(self) {
        self.reset_preview();
        self.mesl_challenge.set(None);
        self.custom_service_test.set(None);
        self.services_tab.set(0);
        self.feedback.submitting.set(None);
        self.feedback.form_notice.set(None);
        self.panel.set(None);
        self.name.set(String::new());
        self.draft.set(String::new());
        self.global.set(false);
        self.attached.set(false);
        self.manual.set(false);
    }
    pub fn add(self, kind: Kind) {
        self.close();
        let mode = if kind == Kind::Profile {
            AddMode::Remote
        } else {
            AddMode::Local
        };
        self.panel.set(Some(Panel::Add(kind, mode)));
    }
    pub fn add_mesl(self) {
        self.close();
        self.panel
            .set(Some(Panel::Add(Kind::Profile, AddMode::Mesl)));
    }
    pub fn wg(self) {
        self.close();
        self.attached.set(
            self.config()
                .is_some_and(|c| !c.current().is_empty() && c.current() != "default"),
        );
        self.panel.set(Some(Panel::WireGuard));
    }
    pub fn visible(self) -> bool {
        self.open.get() && !self.hidden.get() && !self.occluded.get()
    }

    pub(super) fn viewing(self, page: Page) -> bool {
        self.page.get_untracked() == page && untracked(|| self.visible())
    }

    fn receive_logs(self, entries: impl DoubleEndedIterator<Item = Log>) {
        if self.page.get_untracked() == Page::Logs && self.paused.get_untracked() {
            return;
        }
        self.logs.update(|list| {
            for entry in entries.rev() {
                if list.len() >= LOG_HISTORY {
                    list.pop_back();
                }
                list.push_front(entry);
            }
        });
    }

    pub fn receive(self, event: Event) {
        // A previous view may still have one snapshot in the service queue.
        let page = match &event {
            Event::Connections(_) => Some(Page::Connections),
            Event::Routes(..) => Some(Page::Overview),
            Event::Proxies(_) => Some(Page::Proxies),
            Event::Rules(_) => Some(Page::Rules),
            Event::Providers(_) => Some(Page::Providers),
            Event::Usage(_) => Some(Page::Traffic),
            Event::RefreshFailed(page, _) => Some(*page),
            _ => None,
        };
        if let Some(page) = page {
            if !self.viewing(page) {
                return;
            }
            if !matches!(event, Event::RefreshFailed(..))
                && self.feedback.load_error.with_untracked(Option::is_some)
            {
                self.feedback.load_error.set(None);
            }
        }
        match event {
            Event::Themes(store) => {
                if self.themes.current(|p| p != store.active())
                    && !(self.page.get_untracked() == Page::ThemeSettings
                        && store.active().builtin())
                {
                    self.leave_theme_pages();
                }
                self.themes.saved(store);
            }
            Event::ThemePreview(plugin) => themes::preview(self, plugin),
            Event::AppUpdate(state) => {
                if let UpdateState::Available { tag, .. } | UpdateState::Manual { tag, .. } = &state
                {
                    let skipped = self
                        .config()
                        .and_then(|c| c.app["skippedUpdateTag"].as_str().map(str::to_owned))
                        .is_some_and(|s| s == *tag);
                    let already = self
                        .prompted_update
                        .with_untracked(|last| last.as_deref() == Some(tag.as_str()));
                    if !skipped && !already {
                        self.prompted_update.set(Some(tag.clone()));
                        if self.panel.with_untracked(Option::is_none) {
                            self.panel.set(Some(Panel::AppUpdate));
                        } else if self.notice.with_untracked(Option::is_none) {
                            self.notify(format!(
                                "发现新版本 {tag}，请到「应用设置 → 软件更新」查看"
                            ));
                        }
                    }
                }
                self.app_update.set(state);
            }
            Event::UwpLoopback(snapshot) => {
                self.uwp_loopback.set(Some(snapshot));
            }
            Event::OpenWindow => self.open.set(true),
            Event::RestartApp => self.exit(!cfg!(target_os = "macos")),
            Event::QuitForElevation => self.exit_with(false, "正在以管理员身份重启…"),
            Event::Approval(request) => {
                if request.is_some() {
                    self.show();
                }
                self.approval.set(request)
            }
            Event::Ready(status) => {
                if self
                    .feedback
                    .removal
                    .with_untracked(|v| v.as_ref().is_some_and(|(rev, _)| *rev != status.revision))
                {
                    self.feedback.removal.set(None);
                }
                // Keep the setup view until the core is ready. A refresh or
                // a restart must not pull users away from another page.
                if status.pid.is_some()
                    && self
                        .status
                        .with_untracked(|v| v.as_ref().is_none_or(|old| old.pid.is_none()))
                    && self.page.get_untracked() == Page::Overview
                    && !self.themes.has_dashboard()
                    && self.panel.with_untracked(Option::is_none)
                {
                    self.goto(Page::Proxies);
                }
                let (profile_changed, pid_changed) = self.status.with_untracked(|v| {
                    v.as_ref().map_or((true, true), |old| {
                        (
                            old.config.current() != status.config.current(),
                            old.pid != status.pid,
                        )
                    })
                });
                let mode_changed = self.status.with_untracked(|old| {
                    old.as_ref().is_some_and(|old| {
                        old.config.control["mode"] != status.config.control["mode"]
                    })
                });
                if self.status.with_untracked(|old| {
                    old.as_ref().is_none_or(|old| {
                        old.config.control["mode"] != status.config.control["mode"]
                            || old.standby != status.standby
                            || old.mixed_ready != status.mixed_ready
                    })
                }) || profile_changed
                    || pid_changed
                {
                    self.probes.set(themes::Results::default());
                }
                if !profile_changed
                    && !pid_changed
                    && mode_changed
                    && self.counts.with_untracked(|c| c.0.is_some())
                {
                    let mode = string(&status.config.control, "mode");
                    let show = self.show_hidden.get_untracked();
                    let total = self
                        .groups
                        .with_untracked(|g| g.visible_groups_in_mode(show, mode).len());
                    self.counts.update(|counts| counts.0 = Some(total));
                }
                if self.preview.delays.with_untracked(|d| {
                    d.keys().any(|id| {
                        !status
                            .config
                            .items(Kind::Profile)
                            .iter()
                            .any(|p| p["id"] == *id)
                    })
                }) {
                    self.preview.delays.update(|d| {
                        d.retain(|id, _| {
                            status
                                .config
                                .items(Kind::Profile)
                                .iter()
                                .any(|p| p["id"] == *id)
                        });
                    });
                }
                if profile_changed || pid_changed {
                    self.end_test();
                    self.purity.reset();
                    self.counts.set((None, None));
                    self.route_selection.set(None);
                    self.routes.set(None);
                    self.delays.set(HashMap::new());
                    self.delay_epoch.set(0);
                    // A preview stays readable until the first live snapshot.
                    if profile_changed || !self.groups.with_untracked(|g| g.is_preview()) {
                        self.groups.set(Arc::default());
                    }
                }
                if profile_changed || pid_changed || status.pid.is_none() {
                    self.modules.set(None);
                }
                if profile_changed {
                    self.dns_activity.set(DnsIndex::default());
                    self.preflight.set(String::new());
                    self.expanded.set(None);
                    self.show_hidden.set(false);
                    self.rule_target.reset();
                }
                // Concord's totals and speed samples belong to one core process.
                if pid_changed || status.pid.is_none() {
                    self.mesh.set(Default::default());
                    self.speed.set(Speed::default());
                    self.summary.set(Summary::default());
                    self.dns_activity.set(DnsIndex::default());
                    self.diagnostics.set(vec![]);
                    self.history.set(VecDeque::new());
                }
                if status.pid.is_none() {
                    self.connections.set(Arc::default());
                    self.rules.set(Arc::default());
                    self.rule_target.reset();
                    self.providers.set(Arc::default());
                    self.end_test();
                }
                self.tray_speed.set(status.config.app["traySpeed"] == true);
                let theme = string(&status.config.app, "appTheme");
                set_color_scheme(match theme {
                    "dark" => Appearance::Dark,
                    "light" => Appearance::Light,
                    _ => Appearance::System,
                });
                self.status.set(Some(status));
            }
            Event::Insights(data) => self.insights.set(data),
            Event::Portrait(data) => self.portrait.set(data),
            Event::Speed(speed) => {
                if self.occluded.get_untracked() {
                    return;
                }
                self.speed.set(speed);
                self.history.update(|v| {
                    if v.len() >= 60 {
                        v.pop_front();
                    }
                    v.push_back(speed);
                })
            }
            Event::Preflight(report) => self.preflight.set(report),
            Event::ProfilePreview(serial, report) => {
                if self.preview_serial.get_untracked() == serial {
                    self.profile_preview.set(report);
                }
            }
            Event::Detail(title, text) => {
                if self
                    .panel
                    .with_untracked(|p| p.is_none() || matches!(p, Some(Panel::Detail(..))))
                {
                    self.panel.set(Some(Panel::Detail(title, text)));
                }
            }
            Event::Plugins(snapshot) => self.plugins.set(snapshot),
            Event::ProfileIcons(icons) => {
                self.plugins.update(|snap| {
                    let mut next = (**snap).clone();
                    next.profile_icons.extend(icons);
                    *snap = Arc::new(next);
                });
            }
            Event::NodePluginResult(result) => {
                if self
                    .panel
                    .with_untracked(|p| matches!(p, Some(Panel::NodePluginLoading { .. })))
                {
                    self.panel.set(Some(Panel::NodePluginResult(result)));
                }
            }
            Event::MeslChallenge(challenge) => {
                self.mesl_challenge.set(Some(challenge));
            }
            Event::MeslDone(_) => {
                self.mesl_challenge.set(None);
                if self.panel.with_untracked(|p| {
                    matches!(
                        p,
                        Some(Panel::MeslLogin { .. } | Panel::Add(Kind::Profile, _))
                    )
                }) {
                    self.close();
                }
            }
            Event::LocalHttp(report) => {
                if report.is_none() || self.viewing(Page::Mitm) {
                    self.http_test.set(report);
                }
            }
            Event::ReviewScript(review) => {
                if self.viewing(Page::Mitm)
                    && self.running()
                    && self.panel.with_untracked(Option::is_none)
                {
                    mitm::confirm_script(self, review);
                }
            }
            Event::MitmCa(status) => {
                self.mitm_ca.set(status);
            }
            Event::MitmModules(modules) => {
                if (self.viewing(Page::Mitm) || self.viewing(Page::MitmModules)) && self.running() {
                    self.modules.set(Some(modules));
                }
            }
            Event::Mesh(status) => {
                if (self.viewing(Page::Tailscale) || self.viewing(Page::TailscaleStatus))
                    && self.running()
                {
                    self.mesh.set(status);
                }
            }
            Event::MeshTargets(revision, targets) => {
                if self.viewing(Page::Tailscale)
                    && self.panel.with_untracked(Option::is_none)
                    && self
                        .status
                        .with_untracked(|v| v.as_ref().is_some_and(|st| st.revision == revision))
                {
                    self.panel.set(Some(Panel::MeshProxy(revision, targets)));
                }
            }
            Event::MeshLogin { url: raw, copy } => {
                if self.viewing(Page::TailscaleStatus)
                    && self.running()
                    && self.panel.with_untracked(Option::is_none)
                {
                    let trusted = self
                        .config()
                        .and_then(|c| crate::engine::mesh::login_url(&raw, &c.control));
                    if copy {
                        let Some(url) = crate::engine::mesh::parse_login_url(&raw) else {
                            self.error("登录链接不是有效的 HTTP 或 HTTPS 地址".into());
                            return;
                        };
                        spawn(async move {
                            use nsh_core::element::ClipboardWrite;
                            match set_clipboard_text(url.to_string()).await {
                                ClipboardWrite::Written if trusted.is_none() => {
                                    self.notify("已复制登录链接，请核对控制服务器地址")
                                }
                                ClipboardWrite::Written => self.notify("已复制登录链接"),
                                ClipboardWrite::Requested => {
                                    self.notify("已请求系统复制，请核对控制服务器地址")
                                }
                                ClipboardWrite::Failed => self.error("无法写入系统剪贴板".into()),
                            }
                        });
                        return;
                    }
                    let Some(url) = trusted else {
                        self.error("登录地址不属于已配置的控制服务器，可复制链接后核对地址".into());
                        return;
                    };
                    spawn(async move {
                        if !open_url(url).await {
                            self.error("无法打开登录页，请检查默认浏览器".into());
                        }
                    });
                }
            }
            Event::Diagnostics(lines) => {
                if self.viewing(Page::Core) {
                    self.diagnostics.set(lines);
                }
            }
            Event::DnsActivity(line) => {
                if self.viewing(Page::Dns) || self.viewing(Page::Connections) {
                    self.dns_activity.update(|idx| idx.extend(line));
                }
            }
            Event::Summary(summary) => {
                self.summary.set(summary);
                if self.dns_activity.with_untracked(DnsIndex::stale) {
                    self.dns_activity.update(DnsIndex::expire);
                }
                // Retry failed visible targets on the existing dashboard heartbeat.
                if self.viewing(Page::Overview) && self.needs_routes() {
                    untracked(|| self.check_services(false));
                }
            }
            Event::InvalidateProbes => {
                self.probes.set(themes::Results::default());
                if self.page.get_untracked() == Page::Overview {
                    self.delays.set(HashMap::new());
                }
            }
            Event::Routes(routes, selection) => {
                if self.running() && self.needs_routes() {
                    self.routes.set(routes);
                    self.route_selection.set(Some(selection));
                    untracked(|| self.check_services(false));
                }
            }
            Event::Probe(id, target, report) => {
                if self.viewing(Page::Overview) {
                    let mut country = None;
                    self.probes
                        .update(|v| country = v.accept(id, target, report));
                    if let Some(code) = country
                        && let Some(pid) = self.status.with_untracked(|st| st.as_ref()?.pid)
                    {
                        self.send(Action::Arrival(pid, code));
                    }
                }
            }
            Event::CustomServices(services) => {
                let prev = self.custom_services.get_untracked();
                self.probes
                    .update(|results| results.sync_custom_services(&prev, &services));
                self.custom_services.set(services);
                if self.viewing(Page::Overview) && self.needs_routes() {
                    untracked(|| self.check_services(false));
                }
            }
            Event::CustomServiceTestResult(ticket, result) => {
                self.custom_service_test.update(|state| {
                    if state.as_ref().is_some_and(|(id, _)| *id == ticket) {
                        *state = Some((ticket, Some(result)));
                    }
                });
            }
            Event::FilterGroups(snapshot) => self.filter_groups.set(snapshot),
            Event::Proxies(groups) => {
                if groups.snapshot_epoch != 0
                    && self.delay_epoch.get_untracked() != groups.snapshot_epoch
                {
                    self.delay_epoch.set(groups.snapshot_epoch);
                    self.delays.set(HashMap::new());
                } else if self
                    .delays
                    .with_untracked(|d| d.keys().any(|n| !groups.proxies.contains_key(n)))
                {
                    self.delays
                        .update(|d| d.retain(|n, _| groups.proxies.contains_key(n)));
                }
                let mode = self
                    .status
                    .with_untracked(|st| {
                        st.as_ref()
                            .map(|st| string(&st.config.control, "mode").to_owned())
                    })
                    .unwrap_or_default();
                let names = groups.visible_groups_in_mode(self.show_hidden.get_untracked(), &mode);
                self.counts.update(|counts| counts.0 = Some(names.len()));
                if self.expanded.with_untracked(Option::is_none)
                    && let Some(first) = names.first()
                {
                    self.expanded.set(Some(BTreeSet::from([first.clone()])));
                }
                self.groups.set(groups);
            }
            Event::Connections(snapshot) => {
                self.summary.set(Summary::from(snapshot.as_ref()));
                if !self.paused.get_untracked() {
                    self.connections.set(snapshot)
                }
            }
            Event::Log(log) => self.receive_logs(std::iter::once(log)),
            Event::LogHistory(logs) => self.receive_logs(logs.into_iter()),
            Event::Rules(rules) => {
                self.counts.update(|counts| counts.1 = Some(rules.len()));
                self.rules.set(rules);
            }
            Event::Providers(providers) => self.providers.set(providers),
            Event::ProfileNodes(serial, nodes, partial) => {
                if self.preview.serial.get_untracked() == serial {
                    self.preview.nodes.set(Arc::new(nodes));
                    self.preview.partial.set(partial);
                    self.preview.loaded_id.set(self.preview.id.get_untracked());
                    self.preview.loaded.set(true);
                    self.preview.finish_load(None);
                }
            }
            Event::ProfileDelay(serial, name, ms) => {
                if self.preview.delay_serial.get_untracked() == serial {
                    self.preview.progress.update(|v| {
                        v.pending.remove(&name);
                    });
                    let id = self.preview.delay_id.get_untracked();
                    if !id.is_empty() {
                        self.preview.delays.update(|v| {
                            v.entry(id).or_default().insert(name, ms);
                        });
                    }
                }
            }
            Event::ProfileDone(serial, error) => {
                if self.preview.delay_serial.get_untracked() == serial {
                    self.preview.finish_delay(error);
                } else if self.preview.serial.get_untracked() == serial {
                    self.preview.finish_load(error);
                }
            }
            Event::Purity(update) => self.purity.receive(update),
            Event::Delay(serial, name, ms) => {
                if self.delay_serial.get_untracked() != serial {
                    return;
                }
                self.testing_nodes.update(|nodes| {
                    nodes.pending.remove(&name);
                });
                if self.delays.with_untracked(|d| d.get(&name) != Some(&ms)) {
                    self.delays.update(|d| {
                        d.insert(name, ms);
                    });
                }
            }
            Event::DelayBatch(changes) => {
                if self
                    .delays
                    .with_untracked(|d| changes.iter().any(|(n, ms)| d.get(n) != Some(ms)))
                {
                    self.delays.update(|d| d.extend(changes));
                }
            }
            Event::DelaysDone(serial) => {
                if self.delay_serial.get_untracked() == serial {
                    self.end_test();
                }
            }
            Event::Usage(report) => self.report.set(report),
            Event::DnsResult(text) => self.dns_result.set(text),
            Event::RefreshFailed(page, message) => {
                if page != Page::Proxies
                    || !self.running()
                    || !self.groups.with_untracked(|g| g.is_preview())
                {
                    self.discard_page_data();
                }
                self.feedback.load_error.set(Some((page, message)));
            }
            Event::Failure(e) => {
                if self
                    .panel
                    .with_untracked(|p| matches!(p, Some(Panel::NodePluginLoading { .. })))
                {
                    self.panel.set(None);
                }
                self.error(e);
            }
            Event::CoreProgress(id, phase) => self.feedback.update_phase(id, phase),
            Event::Completed(id, result) => self.completed(id, result),
            Event::Notice(info) => self.notify(info),
            Event::Busy(flag) => self.busy.set(flag),
            // Only a matching submission ticket can dismiss an open editor.
            Event::Fetched(_) => {}
            Event::Saved => self.notice.set(Some((false, "已保存".into()))),
            Event::Qr(text) => {
                if self
                    .panel
                    .with_untracked(|p| matches!(p, Some(Panel::WireGuard)))
                {
                    self.manual.set(false);
                    self.draft.set(text);
                    self.notify("已识别二维码，请核对后导入");
                }
            }
            Event::Local(list) => {
                if !self.palette.get_untracked()
                    && self.panel.with_untracked(|p| match p {
                        Some(Panel::Local(previous)) => previous.target.id == list.target.id,
                        None => self.page.get_untracked() == Page::Profiles,
                        _ => false,
                    })
                {
                    self.panel.set(Some(Panel::Local(list)));
                }
            }
            Event::RuleOverrides(book, global) => {
                if self.panel.with_untracked(Option::is_none) && !self.palette.get_untracked() {
                    self.close();
                    self.panel.set(Some(Panel::RuleOverrides(book, global)));
                }
            }
            Event::ConnectionRules(book, connection) => {
                let detail = self.panel.with_untracked(|p| match p {
                    Some(Panel::ConnectionDetail(detail))
                        if detail.id == connection && detail.profile == book.profile =>
                    {
                        Some(detail.clone())
                    }
                    _ => None,
                });
                if let Some(detail) = detail {
                    self.feedback.form_notice.set(None);
                    self.panel.set(Some(Panel::ConnectionRule(book, detail)));
                }
            }
            Event::Editor(mut editor) => {
                if self.panel.with_untracked(Option::is_some) || self.palette.get_untracked() {
                    return;
                }
                self.close();
                self.draft.set(std::mem::take(&mut editor.text));
                self.panel.set(Some(Panel::Edit(editor)));
            }
            Event::Exited => {
                self.purity.reset();
                self.custom_service_test.set(None);
                self.client.replace(None);
                self.remote.replace(None);
                self.feedback.reset();
                self.palette.set(false);
                self.panel.set(None);
                if !self.quitting.get_untracked() {
                    if self.status.with_untracked(Option::is_none) {
                        self.open.set(true);
                    }
                    self.offline.set(true);
                    self.busy.set(false);
                }
            }
        }
    }

    pub(super) fn leave_theme_pages(self) {
        self.card_path.with(Vec::clear);
        if matches!(
            self.page.get_untracked(),
            Page::Custom(_) | Page::ThemeSettings
        ) {
            self.show_page(Page::Overview);
        }
    }
}
