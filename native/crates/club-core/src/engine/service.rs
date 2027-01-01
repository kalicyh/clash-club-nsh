mod preview;
use super::{
    api::{Api, Connections, Proxies, ProxyWatch, Rule, Summary},
    events::{
        Action, Change, CoreProgress, CustomServiceAction, Editor, Event, FilterGroupAction, Page,
        Status,
    },
    filter::{
        FilterGroupStore, FilterRunProgress, FilterStateStore, ProfileGroupMeta,
        extract_profile_meta,
    },
    probe::{
        CustomServiceSpec, CustomServiceStore, NodeProbeCache, ProbePool, ServiceId,
        ServiceRequest, is_internal_probe_group, purity,
    },
    process::{CoreFiles, Inspector, MixedPort, Process, RuntimeConfig, Signal},
    proxy::Lease,
    streams::{Sample, Streams},
    update::{State as UpdateState, Updater},
    usage::{Counters, Dimension, Range, Recorder},
};
use crate::{
    config::{
        CONTROL_FILE, Catalog, Document, Draft, Kind, array, backup,
        compile::CompileContext,
        core, local, now, string,
        subscription::{self, Download},
        wireguard, yaml,
    },
    storage::{self, Workspace},
};
use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

/// One writer for all mutations, including scheduled updates and MCP. UI
/// tasks only pass messages, so file IO and IPC never run on the NSH thread.
#[derive(Clone)]
pub struct Client {
    actions: mpsc::Sender<(Action, Option<u64>)>,
    views: watch::Sender<Option<Page>>,
    stop: watch::Sender<bool>,
    done: watch::Receiver<bool>,
}

impl Client {
    #[cfg(any(test, feature = "test-support"))]
    pub fn capture() -> (Self, mpsc::Receiver<(Action, Option<u64>)>) {
        let (actions, commands) = mpsc::channel(8);
        let (stop, done) = watch::channel(false);
        (
            Self {
                actions,
                views: watch::channel(None).0,
                stop,
                done,
            },
            commands,
        )
    }

    pub fn start(root: PathBuf, assets: PathBuf) -> Result<(Self, mpsc::Receiver<Event>)> {
        let (actions, commands) = mpsc::channel(32);
        let (views, visible) = watch::channel(None);
        let (events, rx) = mpsc::channel(48);
        let (stop, shutdown) = watch::channel(false);
        let (finished, done) = watch::channel(false);
        std::thread::Builder::new()
            .name("party-service".into())
            .spawn(move || {
                let run = || -> Result<()> {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(async {
                        let (attempts, delay) = if std::env::args().any(|arg| arg == "--enable-tun")
                        {
                            (25, Duration::from_millis(200))
                        } else {
                            (10, Duration::from_millis(150))
                        };
                        let ws = Workspace::open_with_retry(root, attempts, delay)?;
                        let mut service = Service::new(ws, assets, events.clone(), visible)?;
                        service.shutdown = Some(shutdown);
                        service.run(commands).await;
                        service.stop().await?;
                        Ok(())
                    })
                };
                if let Err(e) = run() {
                    let _ = events.try_send(Event::Failure(format!("{e:#}")));
                }
                let _ = finished.send(true);
                let _ = events.try_send(Event::Exited);
            })?;
        Ok((
            Self {
                actions,
                views,
                stop,
                done,
            },
            rx,
        ))
    }

    pub fn send(&self, cmd: Action) -> Result<()> {
        self.dispatch(cmd, None)
    }

    pub fn dispatch(&self, cmd: Action, ticket: Option<u64>) -> Result<()> {
        let permit = self
            .actions
            .try_reserve()
            .map_err(|_| anyhow::anyhow!("后台正在处理其他操作，请稍后重试"))?;
        // Suppress proxy-state requests queued for an already hidden page.
        match cmd {
            Action::ViewRoutes => self.views.send_replace(Some(Page::Overview)),
            Action::View(Some(Page::Proxies)) => self.views.send_replace(Some(Page::Proxies)),
            Action::View(_) => self.views.send_replace(None),
            _ => None,
        };
        permit.send((cmd, ticket));
        Ok(())
    }
    pub async fn shutdown(&self) {
        self.stop.send_replace(true);
        let mut done = self.done.clone();
        let _ = done.wait_for(|finished| *finished).await;
    }
}

fn effective_control(control: &Value, tun_override: Option<bool>) -> std::borrow::Cow<'_, Value> {
    let mut value = std::borrow::Cow::Borrowed(control);
    if let Some(enabled) = tun_override {
        value.to_mut()["tun"]["enable"] = json!(enabled);
    }
    value
}

fn match_rule_target(cfg: &Value) -> Option<String> {
    array(cfg, "rules").iter().find_map(|raw| {
        let text = raw.as_str()?;
        let mut fields = text.split(',');
        let kind = fields.next()?.trim();
        if !kind.eq_ignore_ascii_case("MATCH") {
            return None;
        }
        let target = fields.next()?.trim();
        (!target.is_empty()).then(|| target.to_owned())
    })
}

async fn shutdown_requested(mut signal: watch::Receiver<bool>) {
    let _ = signal.wait_for(|stopping| *stopping).await;
}

type Command = (Action, Option<u64>);

pub(super) struct Service {
    actions: mpsc::Receiver<Command>,
    barrier: Option<Command>,
    shutdown: Option<watch::Receiver<bool>>,
    network_refresh_at: Option<tokio::time::Instant>,
    last_network_refresh: Option<tokio::time::Instant>,
    #[cfg(all(target_os = "macos", not(test)))]
    network_offline_deferrals: u8,
    pending_proxy: Option<Arc<Lease>>,
    tun_override: Option<bool>,
    started_at_login: bool,
    pub ws: Workspace,
    pub catalog: Catalog,
    pub assets: PathBuf,
    pub process: Option<Process>,
    smart_groups: Arc<[Value]>,
    rule_preview: Arc<[Rule]>,
    route_match_target: Option<String>,
    profile_meta_key: Option<(String, u64)>,
    profile_groups: Vec<ProfileGroupMeta>,
    profile_providers: Vec<String>,
    has_mesh_dialer: bool,
    pub revision: u64,
    removal: Option<crate::config::Removal>,
    pub page: Option<Page>,
    show_routes: bool,
    proxy_watch: Option<ProxyWatch>,
    probes: super::probe::Worker,
    views: watch::Receiver<Option<Page>>,
    current_ticket: Option<u64>,
    pub events: mpsc::Sender<Event>,
    dns_guarded: bool,
    login_item: bool,
    pub(super) mcp: super::mcp::Bridge,
    pub(super) proxy: Option<Arc<Lease>>,
    pub(super) streams: Streams,
    live: Option<super::live::Live>,
    logs: super::logs::Logs,
    sample_tx: mpsc::Sender<Sample>,
    sample_rx: mpsc::Receiver<Sample>,
    pub(super) portrait: super::portrait::Logbook,
    plugins: super::plugins::PluginStore,
    custom_services: CustomServiceStore,
    probe_cache: NodeProbeCache,
    filter_groups: FilterGroupStore,
    filter_states: FilterStateStore,
    probe_pool: Arc<ProbePool>,
    filter_progress: BTreeMap<String, FilterRunProgress>,
    filter_tasks: HashMap<String, (u64, watch::Sender<bool>, JoinHandle<()>)>,
    next_filter_run_id: u64,
    filter_event_tx: mpsc::Sender<FilterEvent>,
    filter_event_rx: mpsc::Receiver<FilterEvent>,
    custom_test_task: Option<JoinHandle<()>>,
    ran_on_start_profile: Option<String>,
    usage: Option<Recorder>,
    last_insights: i64,
    record_from: i64,
    report: (Range, Dimension),
    delay: Option<JoinHandle<()>>,
    purity: Option<JoinHandle<()>>,
    pub(super) purity_store: purity::Store,
    purity_tx: mpsc::Sender<purity::Progress>,
    purity_rx: mpsc::Receiver<purity::Progress>,
    preview_job: Option<JoinHandle<()>>,
    preview_cache: Arc<tokio::sync::Mutex<Option<preview::WarmPreview>>>,
    last_inspected_theme: Option<(String, PathBuf)>,
    geo: Option<GeoJob>,
    tool: Option<super::tools::Job>,
    http_test: Option<super::mitm::capture::Recorder>,
    mitm_ca: super::mitm::CaStatus,
    app_update: Updater,
    pub(super) updating: HashSet<String>,
    retry_at: HashMap<String, i64>,
    download_tx: mpsc::Sender<Fetched>,
    download_rx: mpsc::Receiver<Fetched>,
}

struct GeoJob {
    ticket: Option<u64>,
    task: JoinHandle<Result<()>>,
}

struct Fetched {
    kind: Kind,
    item: Value,
    result: Result<Download>,
    automatic: bool,
    ticket: Option<u64>,
}

enum FilterEvent {
    Progress {
        run_id: u64,
        rule_id: String,
        progress: FilterRunProgress,
    },
    Finished {
        run_id: u64,
        rule_id: String,
        profile_id: String,
        manual: bool,
        result: Box<Result<super::filter::runner::FilterRunOutcome>>,
    },
}

// Keep the private controller and outbound groups alive without claiming any
// inbound traffic. Only project the runtime copy, never the saved catalogue.
fn isolate(cfg: &mut Value) {
    for key in [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
    ] {
        cfg[key] = json!(0);
    }
    cfg["tun"]["enable"] = json!(false);
    if let Some(ts) = cfg
        .pointer_mut("/mesh/tailscale")
        .and_then(Value::as_object_mut)
    {
        ts.shift_remove("inbound");
    }
    if let Some(dns) = cfg["dns"].as_object_mut() {
        crate::config::compile::strip_dns_listen(dns);
    }
    if let Some(map) = cfg.as_object_mut() {
        for key in [
            "listeners",
            "tunnels",
            "ss-config",
            "vmess-config",
            "tuic-server",
        ] {
            map.remove(key);
        }
    }
}

impl Service {
    fn new(
        ws: Workspace,
        assets: PathBuf,
        events: mpsc::Sender<Event>,
        views: watch::Receiver<Option<Page>>,
    ) -> Result<Self> {
        let catalog = Catalog::load_for_service(&ws)?;
        let (sample_tx, sample_rx) = mpsc::channel(6);
        let (download_tx, download_rx) = mpsc::channel(2);
        let (purity_tx, purity_rx) = mpsc::channel(16);
        let (filter_event_tx, filter_event_rx) = mpsc::channel(64);
        let custom_services = CustomServiceStore::load(&ws);
        let probe_cache = NodeProbeCache::load(&ws);
        let filter_groups = FilterGroupStore::load(&ws);
        let filter_states = FilterStateStore::load(&ws);
        let probe_pool = Arc::new(ProbePool::new()?);
        let mut purity_store = purity::Store::default();
        hydrate_purity_store(&probe_cache, catalog.current(), &mut purity_store);
        Ok(Self {
            actions: mpsc::channel(1).1,
            barrier: None,
            shutdown: None,
            network_refresh_at: None,
            last_network_refresh: None,
            #[cfg(all(target_os = "macos", not(test)))]
            network_offline_deferrals: 0,
            pending_proxy: None,
            tun_override: None,
            started_at_login: false,
            portrait: super::portrait::Logbook::load(&ws),
            plugins: super::plugins::PluginStore::load(&ws),
            custom_services,
            probe_cache,
            filter_groups,
            filter_states,
            probe_pool,
            filter_progress: BTreeMap::new(),
            filter_tasks: HashMap::new(),
            next_filter_run_id: 0,
            filter_event_tx,
            filter_event_rx,
            custom_test_task: None,
            ran_on_start_profile: None,
            app_update: Updater::new(&ws.root),
            ws,
            assets,
            catalog,
            revision: 1,
            removal: None,
            process: None,
            smart_groups: Arc::default(),
            rule_preview: Arc::default(),
            route_match_target: None,
            profile_meta_key: None,
            profile_groups: Vec::new(),
            profile_providers: Vec::new(),
            has_mesh_dialer: false,
            page: Some(Page::Overview),
            show_routes: false,
            proxy_watch: None,
            probes: Default::default(),
            views,
            current_ticket: None,
            events,
            dns_guarded: false,
            login_item: false,
            mcp: super::mcp::Bridge::new()?,
            proxy: None,
            streams: Streams::default(),
            live: None,
            logs: super::logs::Logs::default(),
            sample_tx,
            sample_rx,
            usage: None,
            last_insights: 0,
            record_from: now(),
            report: Default::default(),
            delay: None,
            purity: None,
            purity_store,
            purity_tx,
            purity_rx,
            preview_job: None,
            preview_cache: Arc::new(tokio::sync::Mutex::new(None)),
            last_inspected_theme: None,
            geo: None,
            tool: None,
            http_test: None,
            mitm_ca: super::mitm::CaStatus::default(),
            updating: HashSet::new(),
            retry_at: HashMap::new(),
            download_tx,
            download_rx,
        })
    }

    pub fn api(&self) -> Result<&Api> {
        Ok(&self.process.as_ref().context("请先启动内核")?.api)
    }

    async fn run(&mut self, actions: mpsc::Receiver<Command>) {
        self.actions = actions;
        self.login_item = crate::login::is_enabled().await;
        let login = crate::login::launched_at_login().await;
        let launch = crate::login::Launch::plan(&self.catalog.app, login);
        if launch.show_window {
            self.emit(Event::OpenWindow).await;
        }
        let themes = crate::themes::Store::load(&self.ws.root);
        let failed = themes.is_err();
        if let Ok(store) = themes
            && store != crate::themes::Store::default()
        {
            self.emit(Event::Themes(Arc::new(store))).await;
        }
        self.mcp_init().await;
        let _ = std::fs::remove_file(self.ws.root.join("plugin-keys").join("mesl-logo.png"));
        let initial_plugins = self
            .plugins
            .snapshot_with_filters(&self.ws, &self.filter_groups);
        let missing_mesl_icons: Vec<(String, PathBuf)> = if initial_plugins.mesl_logged_in {
            self.catalog
                .items(Kind::Profile)
                .iter()
                .filter(|item| {
                    item["type"] == "remote"
                        && super::plugins::mesl::matches_url(string(item, "url"))
                })
                .map(|item| string(item, "id").to_owned())
                .filter(|id| !initial_plugins.profile_icons.contains_key(id))
                .map(|id| {
                    let path = super::plugins::PluginStore::profile_icon_path(&self.ws, &id);
                    (id, path)
                })
                .collect()
        } else {
            Vec::new()
        };
        self.emit(Event::Plugins(Arc::new(initial_plugins))).await;
        self.emit_custom_services().await;
        self.refresh_profile_meta(true);
        self.emit_filter_groups().await;
        self.status().await;
        if !missing_mesl_icons.is_empty() {
            let events = self.events.clone();
            tokio::spawn(async move {
                let mut icons = HashMap::new();
                for (id, icon_path) in missing_mesl_icons {
                    super::plugins::mesl::ensure_logo(&icon_path).await;
                    if icon_path.is_file() {
                        icons.insert(id, icon_path);
                    }
                }
                if !icons.is_empty() {
                    let _ = events.send(Event::ProfileIcons(icons)).await;
                }
            });
        }
        if failed {
            self.emit(Event::Failure(
                "无法读取 themes.json，已临时使用经典橙。请检查主题库后重试。".into(),
            ))
            .await;
        }
        if launch.start_core && self.catalog.has_profile() {
            self.started_at_login = login;
            self.emit(Event::Busy(true)).await;
            let result = self
                .start_with_network(launch.system_proxy, launch.tun)
                .await;
            self.respond(result).await;
            self.emit(Event::Busy(false)).await;
        }
        #[cfg(target_os = "windows")]
        if std::env::args().any(|arg| arg == "--enable-tun")
            && self.catalog.has_profile()
            && self.core_authorized()
        {
            self.emit(Event::Busy(true)).await;
            let result = self.set_tun(true).await;
            self.respond(result).await;
            self.emit(Event::Busy(false)).await;
        }
        // Startup update check is always enabled in production (even if an older
        // config.yaml had `autoCheckUpdate: false`). Users can only skip a
        // specific release tag via `skippedUpdateTag`. Integration tests link
        // the library without `cfg(test)` and can opt out so a live release
        // notification never covers controls under test.
        #[cfg(not(test))]
        let check_update = std::env::var_os("PARTY_TEST_NO_UPDATE_CHECK").is_none();
        #[cfg(test)]
        let check_update = self.catalog.app["autoCheckUpdate"] == true;
        if check_update {
            let result = self.handle(Action::CheckAppUpdate).await;
            self.respond(result).await;
        }
        let mut last_recovery = None;
        let mut shutdown = self.shutdown.take();
        let mut audit = tokio::time::interval(Duration::from_secs(1));
        audit.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut schedule = tokio::time::interval(Duration::from_secs(60));
        schedule.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            self.streams.use_connections(self.page, self.live.as_ref());
            tokio::select! {
                biased;
                _ = async {
                    if let Some(rx) = shutdown.as_mut() {
                        shutdown_requested(rx.clone()).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                action=async {
                    match self.barrier.take() {
                        Some(command) => Some(command),
                        None => self.actions.recv().await,
                    }
                }=>{
                    let Some((action,ticket))=action else{break};
                    if let Action::McpDecision(id,accept)=action {
                        self.mcp_decide(id,accept).await;
                        continue
                    }
                    let busy=!action.quiet();
                    if busy{self.emit(Event::Busy(true)).await}
                    let restart = matches!(action, Action::InstallAppUpdate(_));
                    let deferred = matches!(
                        action,
                        Action::Fetch(..)
                            | Action::RefreshItem(..)
                            | Action::UpdateGeo
                            | Action::Tool(_)
                            | Action::Plugin(super::plugins::PluginAction::RunNodePlugin { .. })
                    );
                    self.current_ticket = ticket;
                    let result=self.handle_request(action,ticket).await;
                    self.current_ticket = None;
                    if restart && result.is_ok() {
                        self.emit(Event::RestartApp).await;
                        break;
                    }
                    // Queued downloads complete their ticket only after the final result.
                    if !deferred || result.is_err() {
                        self.complete(ticket,result).await;
                    }
                    if busy{self.emit(Event::Busy(false)).await}
                }
                signal=async{self.process.as_mut().unwrap().next_signal().await},if self.process.is_some()=>{
                    let result = self.core_signal(signal, &mut last_recovery).await;
                    self.respond(result).await;
                }
                result=async{(&mut self.geo.as_mut().unwrap().task).await},if self.geo.is_some()=>{
                    let job = self.geo.take().unwrap();
                    let result = result.context("地理数据更新任务中断").and_then(|r|r);
                    if result.is_ok() { self.emit(Event::Notice("地理数据已更新".into())).await; }
                    self.complete(job.ticket,result).await;
                }
                result=async{(&mut self.tool.as_mut().unwrap().task).await},if self.tool.is_some()=>{
                    let job=self.tool.take().unwrap();
                    let result=result.context("内核工具任务中断").and_then(|r|r);
                    let result=match result {
                        Ok(_) if job.selection.is_some_and(|seq| self.process.as_ref().is_none_or(|p| p.selection_seq!=seq))=>{
                            Err(anyhow::anyhow!("探测期间已切换代理，请重新探测"))
                        }
                        Ok(output)=>{
                            if let Some(exit_node) = output.mesh_exit_node
                                && let Err(err) = self
                                    .change(Change::Set(json!({
                                        "mesh": {"tailscale": {"exit-node": exit_node}}
                                    })))
                                    .await
                            {
                                Err(err)
                            } else {
                                if let Some((profile_id, probe_res)) = output.node_probe {
                                    self.probe_cache
                                        .record_probe_result(&profile_id, &probe_res, now());
                                    let _ = self.probe_cache.save(&self.ws);
                                }
                                let event = output.event;
                                if let Event::NodePluginResult(res) = &event
                                    && let Some(exit) = &res.exit
                                    && let Some(measured) = purity::Measurement::from_node_exit(exit)
                                {
                                    let boxed = Box::new(measured);
                                    self.purity_store
                                        .insert(res.proxy.clone(), Ok(boxed.clone()));
                                    self.emit(Event::Purity(purity::Update::Measured(
                                        res.proxy.clone(),
                                        Ok(boxed),
                                    )))
                                    .await;
                                }
                                let refresh_mitm_ca = output.refresh_mitm_ca;
                                if job.origin==self.page || matches!(event, Event::Notice(_) | Event::NodePluginResult(_)) {
                                    self.emit(event).await;
                                }
                                if refresh_mitm_ca {
                                    self.refresh_mitm_ca(false).await;
                                }
                                Ok(())
                            }
                        }
                        Err(e)=>Err(e)
                    };
                    self.complete(job.ticket,result).await;
                }
                report=async { self.http_test.as_mut().unwrap().next().await },if self.http_test.is_some()=>{
                    match report {
                        Some(Ok(report))=>self.emit(Event::LocalHttp(Some(report))).await,
                        Some(Err(e))=>self.respond(Err(e)).await,
                        None=>self.end_http_test().await,
                    }
                }
                Some(job)=self.download_rx.recv()=>{
                    let ticket=job.ticket;
                    let result=self.fetched(job).await;
                    self.complete(ticket,result).await;
                }
                state=self.app_update.next()=>self.emit(Event::AppUpdate(state)).await,
                next=self.mcp.next()=>match next{
                    Some(call)=>self.mcp_request(call).await,
                    None=>self.mcp_cancel(true).await,
                },
                Some(progress)=self.purity_rx.recv()=>{
                    match progress {
                        purity::Progress::Measured(name, result) => {
                            if self.purity.is_some() {
                                if let Ok(measured) = &result {
                                    self.probe_cache.sync_from_purity(
                                        self.catalog.current(),
                                        &name,
                                        measured,
                                        now(),
                                    );
                                }
                                self.purity_store.insert(name.clone(), result.clone());
                                self.emit(Event::Purity(purity::Update::Measured(name, result)))
                                    .await;
                            }
                        }
                        purity::Progress::Failed(error) => {
                            if self.purity.is_some() {
                                self.emit(Event::Failure(format!("纯净度检测失败：{error}")))
                                    .await;
                            }
                        }
                        purity::Progress::Done => {
                            self.purity = None;
                            let _ = self.probe_cache.save(&self.ws);
                            self.emit(Event::Purity(purity::Update::Done)).await;
                        }
                    }
                }
                Some(filter_ev)=self.filter_event_rx.recv()=>{
                    self.handle_filter_event(filter_ev).await;
                }
                _=schedule.tick()=> {
                    if let Some(process) = &mut self.process { process.pages.expire(); }
                    let expired = self.purity_store.prune_expired();
                    if !expired.is_empty() {
                        self.emit(Event::Purity(purity::Update::Expired(expired))).await;
                    }
                    if self.listening() { self.portrait.save(&self.ws); }
                    self.scheduled().await;
                },
                _=audit.tick(),if self.live.is_some() || self.process.is_some() || (cfg!(target_os = "macos") && self.proxy.is_some())=>{
                    #[cfg(target_os = "macos")]
                    if self.proxy.is_some() && super::network::disconnected() {
                        let result = self.reconnect_proxy().await;
                        self.respond(result).await;
                    }
                    if self.process.is_some() {
                        const NETWORK_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
                        let now = tokio::time::Instant::now();
                        if super::network::link_changed() {
                            #[cfg(all(target_os = "macos", not(test)))]
                            {
                                self.network_offline_deferrals = 0;
                            }
                            let earliest = self
                                .last_network_refresh
                                .map(|at| at + NETWORK_REFRESH_COOLDOWN)
                                .unwrap_or(now);
                            self.network_refresh_at =
                                Some((now + Duration::from_secs(2)).max(earliest));
                        }
                        if self.network_refresh_at.is_some_and(|at| now >= at) {
                            self.network_refresh_at = None;
                            if self.handle_network_change().await {
                                self.last_network_refresh = Some(now);
                                #[cfg(all(target_os = "macos", not(test)))]
                                {
                                    self.network_offline_deferrals = 0;
                                }
                            }
                        }
                    } else {
                        self.network_refresh_at = None;
                        #[cfg(all(target_os = "macos", not(test)))]
                        {
                            self.network_offline_deferrals = 0;
                        }
                    }
                    if let Some(live)=&self.live && live.routes.receiver_count()==0{
                        live.routes.send_if_modified(|routes|{routes.clear();false});
                        if self.page!=Some(Page::Connections) && !live.record{ self.live=None; }
                    }
                    if let Some(live)=&mut self.live
                        && let Err(e)=live.check(self.usage.as_mut()).await{
                            self.record_error(e).await;
                        }
                }
                batch=async{self.proxy_watch.as_mut().unwrap().next().await},if self.proxy_watch.is_some()=>{
                    let result=self.proxy_watch.as_mut().unwrap().apply(batch).await;
                    match result {
                        Ok(None)=>self.publish_proxies().await,
                        Ok(Some(changes)) if !changes.is_empty()=>self.emit(Event::DelayBatch(changes)).await,
                        Ok(Some(_))=>{},
                        Err(_)=>self.refresh_after_change("代理组订阅已中断").await,
                    }
                }
                Some(sample)=self.sample_rx.recv()=>self.sample(sample).await,
                batch=async{self.live.as_mut().unwrap().next().await},if self.live.is_some()=>{
                    let live=self.live.as_mut().unwrap();
                    let record = live.record;
                    match batch {
                        Ok(deltas)=>{
                            for delta in deltas{
                                if let Err(e)=live.apply(delta,self.usage.as_mut(),false){
                                    if record {
                                        self.record_error(e).await;
                                    } else {
                                        let _ = live.resync(None).await;
                                    }
                                    break
                                }
                            }
                        }
                        Err(_)=>{
                            self.streams.use_connections(self.page,None);
                            if live.resync(self.usage.as_mut()).await.is_err() {
                                let _ = self.events.try_send(Event::Failure("连接订阅中断，正在重试".into()));
                            }
                        }
                    }
                }
                logs=self.logs.next(), if self.page == Some(Page::Logs) => self.emit(logs).await,
            }
        }
        self.cancel_preview();
    }

    async fn core_signal(
        &mut self,
        signal: Signal,
        last: &mut Option<(tokio::time::Instant, u8)>,
    ) -> Result<()> {
        let process = self.process.as_mut().context("内核已停止")?;
        match signal {
            Signal::Exit => {
                self.emit(Event::Busy(true)).await;
                let result = self.unexpected_exit(last).await;
                self.emit(Event::Busy(false)).await;
                return result;
            }
            Signal::Health(state) => {
                if state["state"] != "running" {
                    process.mixed_ready = false;
                    self.status().await;
                    anyhow::bail!("内核监听已停止，请检查内核状态");
                }
                // A stopped listener can recover with the same empty fault list.
                if array(&state, "faults") != process.faults
                    || (!process.standby && !process.mixed_ready)
                {
                    let mut cfg =
                        effective_control(&self.catalog.control, self.tun_override).into_owned();
                    if process.standby {
                        isolate(&mut cfg);
                    }
                    let result = process.verify(&cfg, MixedPort::Optional).await;
                    self.probe_pool.mark_faulty_listeners(&process.faults);
                    self.status().await;
                    result?;
                }
            }
            Signal::Resync => {
                let mut cfg =
                    effective_control(&self.catalog.control, self.tun_override).into_owned();
                if process.standby {
                    isolate(&mut cfg);
                }
                process.resync(&cfg).await?;
                self.probe_pool.mark_faulty_listeners(&process.faults);
                self.status().await;
                self.refresh_after_change("已重新同步内核状态").await;
            }
            Signal::Events(batch) => {
                let mut changed = false;
                let mut missing = false;
                for (seq, group, name) in &batch.selections {
                    if *seq > process.selection_seq {
                        process.selection_seq = *seq;
                        if is_internal_probe_group(group) {
                            continue;
                        }
                        if !changed {
                            process.save_selections().await?;
                        }
                        changed = true;
                        if let Some(watch) = self.proxy_watch.as_mut() {
                            missing |= !watch.selected(group, name, false);
                        }
                    }
                }
                if self.page == Some(Page::Providers) && !batch.providers.is_empty() {
                    self.refresh_after_change("外部资源已变更").await;
                    let failures = batch.providers.values().filter(|failed| **failed).count();
                    ensure!(failures == 0, "{failures} 个外部资源更新失败");
                } else if missing {
                    self.refresh_after_change("选点已变更").await;
                } else if changed {
                    self.publish_proxies().await;
                }
            }
        }
        Ok(())
    }

    pub async fn emit(&self, event: Event) {
        let _ = self.events.send(event).await;
    }

    fn progress(&self, phase: CoreProgress) {
        if let Some(id) = self.current_ticket {
            let _ = self.events.try_send(Event::CoreProgress(id, phase));
        }
    }
    async fn respond(&self, result: Result<()>) {
        if let Err(e) = result {
            self.emit(Event::Failure(format!("{e:#}"))).await
        }
    }

    async fn complete(&self, ticket: Option<u64>, result: Result<()>) {
        if let Some(id) = ticket {
            self.emit(Event::Completed(id, result.map_err(|e| format!("{e:#}"))))
                .await
        } else {
            self.respond(result).await
        }
    }

    fn record_state(&mut self) {
        let pid = self
            .process
            .as_ref()
            .filter(|p| !p.standby)
            .and_then(Process::id);
        if self
            .portrait
            .observe(pid, self.proxy.is_some(), self.tun_enabled())
        {
            self.portrait.save(&self.ws);
        }
    }

    fn portrait_event(&self) -> Event {
        Event::Portrait(Arc::new(self.portrait.snapshot()))
    }

    pub async fn status(&mut self) {
        #[cfg(target_os = "macos")]
        super::network::set_background_active(self.process.is_some() || self.proxy.is_some());
        self.record_state();
        self.emit(self.portrait_event()).await;
        let mut config = self.catalog.clone();
        if let Some(enabled) = self.tun_override {
            config.control["tun"]["enable"] = json!(enabled);
        }
        self.emit(Event::Ready(Status {
            mesh_dialer_missing: self.process.is_some()
                && !self.has_mesh_dialer
                && config.control["mesh"]["tailscale"]["enable"] == true
                && !crate::config::mesh::dialer(&config).is_empty(),
            config: Arc::new(config),
            smart_groups: if self.process.is_some() {
                self.smart_groups.clone()
            } else {
                Arc::default()
            },
            rule_preview: if self.process.is_some() {
                self.rule_preview.clone()
            } else {
                Arc::default()
            },
            core_installed: core::binary(&self.assets).is_ok(),
            capabilities: self
                .process
                .as_ref()
                .map(|p| p.capabilities.clone())
                .unwrap_or_default(),
            version: self.process.as_ref().map(|p| p.version.clone()),
            pid: self.process.as_ref().and_then(Process::id),
            system_proxy: self.proxy.is_some(),
            standby: self.standby(),
            mixed_ready: self.mixed_available(),
            core_authorized: self.core_authorized(),
            dns_guarded: self.dns_guarded && self.process.is_some(),
            login_item: self.login_item,
            root: self.ws.root.clone(),
            revision: self.revision,
        }))
        .await;
    }

    async fn finish_live(
        live: Option<super::live::Live>,
        db: Option<&mut Recorder>,
        events: &mpsc::Sender<Event>,
    ) {
        if let (Some(mut live), Some(db)) = (live, db)
            && live.record
        {
            let result = tokio::time::timeout(Duration::from_secs(2), live.finish(db)).await;
            let stopped = live.stop_meter().await;
            if db.flush(now()).is_err() || !matches!(result, Ok(Ok(()))) || stopped.is_err() {
                let _ = events.try_send(Event::Failure("内核流量记录未能完成最后一次核对".into()));
            }
        }
    }

    pub(super) async fn sync(&mut self) {
        let record = self.catalog.app["enableTrafficLogger"] == true;
        let rpc = self
            .process
            .as_ref()
            .and_then(|p| p.api.rpc.clone())
            .filter(|rpc| {
                ["traffic.watch", "core.stats", "connection.watch"]
                    .iter()
                    .all(|m| rpc.supports(m))
            });
        let wanted = rpc.is_some()
            && (record
                || self.page == Some(Page::Connections)
                || (self.show_routes
                    && self
                        .live
                        .as_ref()
                        .is_some_and(|live| live.routes.receiver_count() > 0)));
        if self
            .live
            .as_ref()
            .is_some_and(|l| !wanted || l.record != record)
        {
            Self::finish_live(self.live.take(), self.usage.as_mut(), &self.events).await;
        }
        if !record && let Some(mut db) = self.usage.take() {
            let _ = db.flush(now());
        }
        let details = self.page == Some(Page::Connections);
        if wanted
            && self.live.is_none()
            && let Some(client) = rpc.clone()
        {
            let start = async {
                let db = if record { Some(self.recorder()?) } else { None };
                super::live::Live::start(client, db, details).await
            }
            .await;
            match start {
                Ok(live) => self.live = Some(live),
                Err(e) => {
                    let _ = self
                        .events
                        .try_send(Event::Failure(format!("内核订阅失败，已切回定时采样：{e}")));
                }
            }
        }
        if let Some(live) = &mut self.live
            && let Err(error) = live.view(details).await
        {
            let _ = self.events.try_send(Event::RefreshFailed(
                Page::Connections,
                format!("恢复连接详情失败：{error}"),
            ));
        }
        if let Some(p) = &self.process {
            self.streams.sync(
                &p.api,
                &self.sample_tx,
                self.page,
                record,
                self.catalog.app["traySpeed"] == true,
                rpc.is_some() && (!wanted || self.live.is_some()),
            );
            self.logs.sync(
                &p.api,
                &self.catalog,
                self.page == Some(Page::Logs),
                &self.ws.root,
                &self.events,
            );
        } else {
            self.streams.stop();
            self.logs.stop()
        }
    }

    fn recorder(&mut self) -> Result<&mut Recorder> {
        if self.usage.is_none() {
            self.usage = Some(Recorder::open(
                &storage::child(&self.ws.root, "traffic-usage.db")?,
                self.record_from,
            )?)
        }
        Ok(self.usage.as_mut().unwrap())
    }

    async fn record_error(&mut self, e: anyhow::Error) {
        self.catalog.app["enableTrafficLogger"] = json!(false);
        self.sync().await;
        self.status().await;
        self.emit(Event::Failure(format!("流量记录已暂停：{e}")))
            .await;
    }

    async fn sample(&mut self, sample: Sample) {
        let generation = self.streams.generation;
        let record = self.catalog.app["enableTrafficLogger"] == true;
        let (event, result) = match sample {
            Sample::Mesh(g, status) if g == generation && self.page == Some(Page::Tailscale) => {
                self.emit(Event::Mesh(status)).await;
                return;
            }
            Sample::Totals(g, mut summary, detail) if g == generation => {
                if !detail["connections"].is_object() {
                    // The page or subscription may have changed while the sample was queued.
                    let Some(count) = self.live.as_ref().and_then(super::live::Live::open_count)
                    else {
                        return;
                    };
                    summary.count = count;
                }
                if self.page == Some(Page::Core)
                    && detail["connections"].is_object()
                    && let Some(p) = &self.process
                {
                    let lines = super::diagnostics::core(
                        p,
                        &detail,
                        self.live.as_ref(),
                        self.usage.as_ref(),
                    );
                    let _ = self.events.try_send(Event::Diagnostics(lines));
                }
                self.portrait.sample(summary);
                if self.page == Some(Page::Connections)
                    && let Some(live) = &mut self.live
                    && live.dirty
                {
                    let snapshot = live.snapshot(summary);
                    if self
                        .events
                        .try_send(Event::Connections(Arc::new(snapshot)))
                        .is_err()
                    {
                        live.dirty = true;
                    }
                }
                (Some(Event::Summary(summary)), Ok(()))
            }
            Sample::Snapshot(g, frame) if g == generation => {
                // Only build the detailed rows for the visible connections page.
                // Discard stale frames before doing any JSON or database work.
                if self.page == Some(Page::Connections) {
                    let Ok(data) = serde_json::from_slice::<Connections>(&frame) else {
                        return;
                    };
                    self.portrait.sample(Summary::from(&data));
                    let result = if record {
                        self.recorder().and_then(|db| db.record(&data, now()))
                    } else {
                        Ok(())
                    };
                    (Some(Event::Connections(Arc::new(data))), result)
                } else if record {
                    let Ok(data) = Counters::decode(&frame) else {
                        return;
                    };
                    self.portrait.sample(data.summary());
                    let result = self
                        .recorder()
                        .and_then(|db| db.record_counters(&data, now()));
                    (self.page.map(|_| Event::Summary(data.summary())), result)
                } else if matches!(self.page, Some(Page::Overview | Page::Portrait)) {
                    let Ok(summary) = Summary::decode(&frame) else {
                        return;
                    };
                    self.portrait.sample(summary);
                    (Some(Event::Summary(summary)), Ok(()))
                } else {
                    return;
                }
            }
            other => (other.ui(generation), Ok(())),
        };
        if let Err(e) = result {
            self.record_error(e).await;
        }
        if let Some(event) = event {
            if self.show_routes
                && matches!(event, Event::Summary(_))
                && self.probes.network_changed()
            {
                self.emit(Event::InvalidateProbes).await;
            }
            if self.page == Some(Page::Portrait) && matches!(event, Event::Summary(_)) {
                let _ = self.events.try_send(self.portrait_event());
                if record && (now() - self.last_insights).abs() >= 10_000 {
                    self.insights().await;
                }
            }
            let _ = self.events.try_send(event);
        }
    }

    fn core_authorized(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            super::network::authorized()
        }
        #[cfg(not(target_os = "macos"))]
        {
            core::binary(&self.assets).is_ok_and(|bin| super::privilege::authorized(&bin))
        }
    }

    async fn prepare_core(
        &mut self,
        catalog: &Catalog,
        cfg: &mut Value,
    ) -> Result<(CoreFiles, String)> {
        let mut files = CoreFiles::locate(&self.ws, &self.assets, catalog)?;
        if cfg["mitm"]["enable"] == true {
            let mut gated = cfg.clone();
            let control = catalog.control.clone();
            let work_dir = files.dir.clone();
            let (updated, gate) = tokio::task::spawn_blocking(move || {
                let gate = super::mitm::apply_runtime_gate(&mut gated, &control, &work_dir);
                (gated, gate)
            })
            .await
            .context("检查 MITM CA 状态失败")?;
            *cfg = updated;
            files.mitm_trusted_ca = gate.trusted_ca;
            if self.mitm_ca != gate.ca_status {
                self.mitm_ca = gate.ca_status.clone();
                self.emit(Event::MitmCa(gate.ca_status)).await;
            }
        }
        #[cfg(target_os = "macos")]
        files.check_authorization(cfg)?;
        let text = files.check_with(cfg, self.process.as_ref()).await?;
        Ok((files, text))
    }

    async fn refresh_mitm_ca(&mut self, notify: bool) {
        let Ok(work_dir) = CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current())
        else {
            return;
        };
        let Ok(status) =
            tokio::task::spawn_blocking(move || super::mitm::inspect_ca_on_disk(&work_dir)).await
        else {
            return;
        };
        self.mitm_ca = status.clone();
        self.emit(Event::MitmCa(status.clone())).await;
        if notify {
            if let Some(problem) = status.problem {
                self.emit(Event::Failure(problem)).await;
            } else if !status.exists {
                self.emit(Event::Notice("当前工作目录尚未创建本机 CA".into()))
                    .await;
            } else if status.trusted {
                self.emit(Event::Notice("本机系统已信任该 CA".into())).await;
            } else {
                self.emit(Event::Notice("本机系统尚未信任该 CA".into()))
                    .await;
            }
        }
    }

    fn preview_config(&mut self, cfg: &Value) {
        self.rule_preview = Rule::preview(cfg);
        self.route_match_target = match_rule_target(cfg);
        self.has_mesh_dialer = !string(&cfg["mesh"]["tailscale"], "dialer-proxy").is_empty();
        self.smart_groups=array(cfg,"proxy-groups").iter().filter(|g|g["type"]=="smart").map(|g|json!({"name":g["name"],"policy-priority":g["policy-priority"],"tolerance":g["tolerance"]})).collect();
    }

    fn refresh_profile_meta(&mut self, force: bool) -> bool {
        let current = self.catalog.current().to_owned();
        let key = Some((current.clone(), self.revision));
        if !force && self.profile_meta_key == key {
            return false;
        }
        let (groups, providers) = if current.is_empty() || !self.catalog.has_profile() {
            (Vec::new(), Vec::new())
        } else {
            let mut ctx = self.compile_context();
            ctx.filter_groups = None;
            self.catalog
                .draft()
                .before_rules_with_context(&self.ws, &current, &ctx)
                .map(|(cfg, _)| extract_profile_meta(&cfg))
                .unwrap_or_default()
        };
        let changed = self.profile_groups != groups || self.profile_providers != providers;
        self.profile_meta_key = key;
        self.profile_groups = groups;
        self.profile_providers = providers;
        changed
    }

    fn standby(&self) -> bool {
        self.process.as_ref().is_some_and(|p| p.standby)
    }

    pub(super) fn listening(&self) -> bool {
        self.process.as_ref().is_some_and(|p| !p.standby)
    }

    pub(super) fn mixed_available(&self) -> bool {
        self.process
            .as_ref()
            .is_some_and(|p| !p.standby && p.mixed_ready)
    }

    async fn start(&mut self) -> Result<()> {
        self.start_with_network(self.catalog.app["sysProxy"]["enable"] == true, None)
            .await
    }

    fn tun_enabled(&self) -> bool {
        self.tun_override
            .unwrap_or(self.catalog.control["tun"]["enable"] == true)
    }

    async fn start_with_network(&mut self, proxy: bool, mut tun: Option<bool>) -> Result<()> {
        // Avoid starting a standby core only to reload it immediately when login
        // requested both TUN and system proxy before TUN authorization is granted.
        if tun == Some(true) && proxy && !self.core_authorized() {
            self.emit(Event::Failure("虚拟网卡尚未授权，已仅开启系统代理".into()))
                .await;
            tun = Some(false);
        }
        if let Err(error) = self.start_without_proxy(tun).await {
            if tun != Some(true) || !proxy || self.process.is_some() {
                return Err(error);
            }
            self.emit(Event::Failure(format!(
                "虚拟网卡启动失败，尝试仅开启系统代理：{error:#}"
            )))
            .await;
            self.start_without_proxy(Some(false)).await?;
        }
        if proxy {
            let result = self
                .enable_proxy(false)
                .await
                .context("内核已启动，但未能恢复系统代理");
            self.respond(result).await;
        }
        Ok(())
    }

    async fn start_without_proxy(&mut self, tun: Option<bool>) -> Result<()> {
        self.start_core(false, tun).await?;
        self.refresh_after_change("内核已启动").await;
        Ok(())
    }

    async fn start_core(&mut self, proxy_only: bool, tun: Option<bool>) -> Result<()> {
        ensure!(self.process.is_none(), "内核已启动");
        ensure!(self.catalog.has_profile(), "请先添加并选中订阅，再启动内核");
        let (mut cfg, guarded) = self.catalog.draft().compile_runtime_with_context(
            &self.ws,
            tun,
            &self.compile_context(),
        )?;
        // A stopped core may still have TUN saved. Keep it inactive until the
        // proxy-only configuration has passed validation and can be committed.
        let standby = proxy_only && cfg["tun"]["enable"] == true;
        #[cfg(target_os = "macos")]
        let standby = if !standby && cfg["tun"]["enable"] == true {
            if let Err(error) = super::network::ensure_service(false).await {
                self.emit(Event::Failure(format!(
                    "虚拟网卡未启动，请授权网络服务：{error:#}"
                )))
                .await;
                true
            } else {
                !self.core_authorized()
            }
        } else {
            standby
        };
        #[cfg(not(target_os = "macos"))]
        let standby = if !standby && cfg["tun"]["enable"] == true && !self.core_authorized() {
            self.emit(Event::Failure(
                "虚拟网卡未启动，请重新开启虚拟网卡以授予管理员权限".into(),
            ))
            .await;
            true
        } else {
            standby
        };
        if standby {
            isolate(&mut cfg);
        } else {
            self.probe_pool.inject_into_runtime(&mut cfg);
        }
        let (files, text) = self.prepare_core(&self.catalog.clone(), &mut cfg).await?;
        files.write_config(&text)?;
        drop(text);
        self.record_from = now();
        let started = Process::start_verified(
            files,
            RuntimeConfig::Compiled(&cfg),
            standby,
            MixedPort::Optional,
            #[cfg(target_os = "macos")]
            self.logs.output(&self.catalog, &self.ws.root, &self.events),
        )
        .await?;
        self.probe_pool.mark_faulty_listeners(&started.faults);
        self.process = Some(started);
        self.tun_override = tun;
        // Drain any stale link-change flag accumulated while the core was stopped.
        let _ = super::network::link_changed();
        self.network_refresh_at = None;
        self.preview_config(&cfg);
        drop(cfg);
        self.dns_guarded = guarded;
        self.sync().await;
        self.status().await;
        if !standby {
            self.maybe_run_on_start_filters().await;
        }
        Ok(())
    }

    // Only the child wait branch reaches here. Intentional stops take the child
    // out first, and a failed startup never installs it in self.process.
    async fn unexpected_exit(
        &mut self,
        last: &mut Option<(tokio::time::Instant, u8)>,
    ) -> Result<()> {
        let restore_proxy = self.proxy.is_some();
        let restore_tun = self.tun_override;
        let started_at_login = self.started_at_login;
        self.live = None;
        self.process.take();
        let stopped = self.stop().await;
        self.status().await;
        self.refresh_preview().await;
        stopped?;
        if !cfg!(target_os = "macos") {
            ensure!(
                self.catalog.app["autoStartCore"] == true || started_at_login,
                "内核意外退出，请检查配置或端口占用后重启"
            );
        }
        let max_restarts = if cfg!(target_os = "macos") { 3 } else { 1 };
        let (start, count) = match *last {
            Some((t, n)) if t.elapsed() < Duration::from_secs(60) => (t, n),
            _ => (tokio::time::Instant::now(), 0),
        };
        ensure!(
            count < max_restarts,
            "内核在一分钟内多次退出，已暂停自动重启。请检查配置。"
        );
        *last = Some((start, count + 1));
        let mut recovery = self.start_without_proxy(restore_tun).await;
        if cfg!(target_os = "macos") && recovery.is_err() {
            tokio::time::sleep(Duration::from_millis(750)).await;
            recovery = self.start_without_proxy(restore_tun).await;
        }
        recovery.context("内核意外退出，自动重启失败")?;
        self.started_at_login = started_at_login;
        if restore_proxy {
            self.enable_proxy(false)
                .await
                .context("已重新启动，但未能恢复系统代理")?;
        }
        Ok(())
    }

    async fn set_tun(&mut self, on: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        if on {
            super::network::ensure_service(true).await?;
        }
        #[cfg(target_os = "linux")]
        if on && !self.core_authorized() {
            let binary = core::binary(&self.assets)?;
            super::privilege::authorize(binary).await?;
            // An already-running child process does not inherit newly granted file capabilities.
            if self.process.is_some() {
                self.stop().await?;
            }
            self.status().await;
        }
        #[cfg(target_os = "windows")]
        if on && !self.core_authorized() {
            let was_running = self.process.is_some();
            let had_proxy = self.proxy.is_some();
            if was_running || had_proxy {
                let _ = self.stop().await;
            }
            if let Err(err) = super::privilege::relaunch_elevated().await {
                if was_running {
                    let _ = self.start().await;
                }
                if had_proxy {
                    let _ = self.enable_proxy(false).await;
                }
                return Err(err);
            }
            self.emit(Event::QuitForElevation).await;
            return Ok(());
        }
        if on && self.process.is_none() {
            self.start().await?;
        }
        let mut draft = self.catalog.draft();
        draft.catalog.control["tun"]["enable"] = json!(on);
        self.apply_runtime(draft, true, on, None).await?;
        self.refresh_after_change("配置已生效").await;
        Ok(())
    }

    async fn enable_proxy(&mut self, interactive: bool) -> Result<()> {
        if self.proxy.is_some() {
            return Ok(());
        }
        if self.pending_proxy.is_some() {
            self.release().await?;
        }
        Lease::preflight(&self.catalog, interactive).await?;
        // Reconnect first. A slow list read must not extend the offline window
        // between releasing the old listeners and applying the new OS settings.
        let stopped = self.process.is_none();
        let refresh = !self.listening();
        let was_ready = self.mixed_available();
        let result = self.connect_proxy(interactive).await;
        if result.is_err() && was_ready != self.mixed_available() {
            self.status().await;
        }
        if refresh && (self.listening() || (stopped && self.process.is_some())) {
            self.refresh_after_change("内核已启动").await;
        }
        result
    }

    async fn connect_proxy(&mut self, interactive: bool) -> Result<()> {
        let mut timing = super::timing::Timing::start();
        if self.process.is_none() {
            self.start_core(true, None).await?;
        }
        if self.standby() {
            ensure!(
                interactive
                    || self.catalog.app["sysProxy"]["enable"] == true
                    || (self.tun_override.is_some()
                        && self.catalog.app["loginSystemProxy"] == true),
                "内核处于待机状态，请手动开启系统代理"
            );
            // A proxy request must never change the saved TUN preference.
            let suspend = !self.core_authorized();
            let tun = if suspend {
                Some(false)
            } else {
                self.tun_override
            };
            if let Err(error) = self
                .apply_runtime(self.catalog.draft(), true, true, tun)
                .await
            {
                if !suspend && self.tun_enabled() && self.standby() {
                    self.apply_runtime(self.catalog.draft(), true, true, Some(false))
                        .await?;
                    self.emit(Event::Failure(format!(
                        "虚拟网卡未能启动，已仅开启系统代理：{error:#}"
                    )))
                    .await;
                } else {
                    return Err(error);
                }
            }
        }
        let mixed = if interactive {
            MixedPort::RetryOnce
        } else {
            MixedPort::Required
        };
        self.process
            .as_mut()
            .unwrap()
            .verify(
                &effective_control(&self.catalog.control, self.tun_override),
                mixed,
            )
            .await?;
        timing.mark("listener_verified");
        // Keep the lease during the asynchronous OS operation, including
        // an app quit while the network service is replying.
        self.progress(CoreProgress::ApplyingProxy);
        let lease = Arc::new(Lease::prepare(&self.catalog, interactive).await?);
        self.pending_proxy = Some(lease.clone());
        timing.mark("lease_prepared");
        if let Err(error) = self.with_proxy_views(lease.apply(&self.catalog)).await {
            let cleanup = lease.rollback().await;
            if cleanup.is_ok() {
                self.pending_proxy = None;
            }
            self.status().await;
            cleanup?;
            return Err(error);
        }
        timing.mark("proxy_applied");
        self.proxy = self.pending_proxy.take();
        let saved = if interactive {
            self.remember_proxy(true)
        } else {
            Ok(())
        };
        self.status().await;
        timing.mark("proxy_ready");
        saved
    }

    // Only explicit switches change the preference. Shutdown releases the OS
    // setting while keeping the user's choice for the next launch.
    fn remember_proxy(&mut self, on: bool) -> Result<()> {
        if self.catalog.app["sysProxy"]["enable"] == on {
            return Ok(());
        }
        let mut app = self.catalog.app.clone();
        app["sysProxy"]["enable"] = json!(on);
        storage::atomic_write(&self.ws.root.join("config.yaml"), yaml(&app)?.as_bytes())
            .context("系统代理已切换，但无法保存下次启动的偏好")?;
        self.catalog.app = app;
        Ok(())
    }

    async fn release(&mut self) -> Result<()> {
        if let Some(proxy) = self.pending_proxy.as_ref() {
            proxy.rollback().await?;
            self.pending_proxy = None;
        }
        if let Some(proxy) = self.proxy.as_ref() {
            proxy.release().await?;
        }
        self.proxy = None;
        Ok(())
    }

    // Cancel the waiter with its own ticket. Concord may still finish the download.
    async fn cancel_geo(&self, job: Option<GeoJob>) {
        if let Some(job) = job {
            job.task.abort();
            if let Some(id) = job.ticket {
                self.emit(Event::Completed(
                    id,
                    Err("内核配置已切换，已停止等待地理数据更新".into()),
                ))
                .await;
            }
        }
    }

    async fn end_http_test(&mut self) {
        if self.http_test.take().is_some() {
            self.emit(Event::LocalHttp(None)).await;
        }
    }

    async fn cancel_tool(&mut self) {
        self.end_http_test().await;
        if let Some(job) = self.tool.take() {
            let ticket = job.ticket;
            drop(job);
            self.complete(
                ticket,
                Err(anyhow::anyhow!("内核配置已切换，已停止等待工具结果")),
            )
            .await;
        }
    }

    async fn stop(&mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        super::network::set_background_active(false);
        self.network_refresh_at = None;
        self.cancel_preview();
        self.cancel_all_filter_tasks();
        if let Some(task) = self.custom_test_task.take() {
            task.abort();
        }
        self.ran_on_start_profile = None;
        self.emit_filter_groups().await;
        self.cancel_tool().await;
        let job = self.geo.take();
        self.cancel_geo(job).await;
        self.proxy_watch = None;
        self.probes.cancel();
        self.tun_override = None;
        self.started_at_login = false;
        self.reset_purity().await;
        let proxy = self.release().await;
        Self::finish_live(self.live.take(), self.usage.as_mut(), &self.events).await;
        self.streams.stop();
        self.logs.stop();
        if let Some(task) = self.delay.take() {
            task.abort();
        }
        let stop = if let Some(process) = self.process.take() {
            self.portrait.final_sample(&process.api).await;
            process.stop().await
        } else {
            Ok(())
        };
        self.record_state();
        if let Some(mut db) = self.usage.take() {
            db.flush(now())?;
        }
        proxy.and(stop)
    }

    async fn insights(&mut self) {
        let time = now();
        self.last_insights = time;
        let value = self.recorder().and_then(|db| db.insights(time));
        if self.process.is_none() || self.catalog.app["enableTrafficLogger"] != true {
            self.usage = None;
        }
        self.emit(Event::Insights(value.ok().map(Arc::new))).await;
    }

    async fn report(&mut self) -> Result<()> {
        let (range, dimension) = self.report;
        let value = self.recorder()?.report(range, dimension, now());
        if self.process.is_none() || self.catalog.app["enableTrafficLogger"] != true {
            self.usage = None;
        }
        self.emit(Event::Usage(Arc::new(value?))).await;
        Ok(())
    }

    async fn view(&mut self, page: Option<Page>, show_routes: bool) -> Result<()> {
        self.views.borrow_and_update();
        if !show_routes {
            self.probes.cancel();
        }
        if page != Some(Page::Mitm) {
            self.end_http_test().await;
        }
        if page != Some(Page::Profiles)
            && self.preview_job.is_none()
            && let Ok(mut guard) = self.preview_cache.try_lock()
        {
            *guard = None;
        }
        self.page = page;
        self.show_routes = show_routes;
        if show_routes && self.probes.network_changed() {
            self.emit(Event::InvalidateProbes).await;
        }
        if page == Some(Page::Portrait) {
            self.emit(self.portrait_event()).await;
        }
        if matches!(page, Some(Page::Mitm | Page::Custom(_))) {
            self.refresh_mitm_ca(false).await;
        }
        if page == Some(Page::Core) {
            if let Some(p) = self.process.as_mut() {
                p.refresh_warnings().await;
            }
            self.status().await;
        }
        self.sync().await;
        self.refresh().await
    }

    async fn refresh_preview(&mut self) {
        if self.page == Some(Page::Proxies) && self.process.is_none() {
            self.refresh_after_change("已停止").await;
        }
    }

    async fn proxy_view(&self, page: Page) -> Result<Event> {
        let api = self.api()?;
        if page == Page::Proxies {
            return Ok(Event::Proxies(Arc::new(api.proxies().await?)));
        }
        let mode = string(&self.catalog.control, "mode");
        if mode == "direct" {
            return Ok(Event::Routes(None, 0));
        }
        let preferred = self.route_match_target.as_deref();
        let groups = api.routes(mode, preferred).await?;
        Ok(Event::Routes(
            groups.routes_with_preferred(mode, preferred),
            groups.selection(),
        ))
    }

    // Keep one writer for network configuration. Stop consuming at the first
    // conflicting command, so a selection never jumps ahead of a profile swap.
    async fn with_proxy_views(
        &mut self,
        operation: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        tokio::pin!(operation);
        while self.barrier.is_none() {
            tokio::select! {
                biased;
                result = &mut operation => return result,
                command = self.actions.recv() => {
                    let Some((action,ticket)) = command else { break };
                    if !matches!(action, Action::View(_) | Action::ViewRoutes | Action::Refresh
                        | Action::Read(_) | Action::RuleOverrides { .. } | Action::ConnectionRules { .. } | Action::Probe(_) | Action::ProxyStates(_) | Action::SelectProxy(..)
                        | Action::Unfix(_) | Action::Delay { .. }
                        | Action::ProfileNodes(..))
                    {
                        self.barrier = Some((action,ticket));
                        break;
                    }
                    let result = Box::pin(self.handle_request(action,ticket)).await;
                    self.complete(ticket,result).await;
                }
            }
        }
        operation.await
    }

    async fn publish_proxies(&self) {
        let Some(watch) = &self.proxy_watch else {
            return;
        };
        let event = if self.page == Some(Page::Proxies) {
            Event::Proxies(watch.current.clone())
        } else {
            Event::Routes(
                watch.current.routes_with_preferred(
                    string(&self.catalog.control, "mode"),
                    self.route_match_target.as_deref(),
                ),
                watch.current.selection(),
            )
        };
        self.emit(event).await;
    }

    pub async fn refresh(&mut self) -> Result<()> {
        self.proxy_watch = None;
        if self.page == Some(Page::Portrait) {
            self.insights().await;
        } else if self.page == Some(Page::Traffic) {
            self.report().await?;
        }
        let Some(process) = self.process.as_ref() else {
            if self.page == Some(Page::Proxies) && self.catalog.has_profile() {
                let (config, _) = self
                    .catalog
                    .draft()
                    .compile_status_with_context(&self.ws, &self.compile_context())?;
                let work_dir =
                    CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current()).ok();
                let groups = Proxies::preview_in(&config, work_dir.as_deref())?;
                self.emit(Event::Proxies(Arc::new(groups))).await;
            }
            return Ok(());
        };
        let api = &process.api;
        match self.page {
            Some(page @ (Page::Overview | Page::Proxies))
                if self.show_routes || page == Page::Proxies =>
            {
                let route_mode =
                    (page == Page::Overview).then(|| string(&self.catalog.control, "mode"));
                if route_mode != Some("direct")
                    && let Some(rpc) = api
                        .rpc
                        .as_ref()
                        .filter(|r| r.supports("proxy.watch") && r.supports("proxy.states"))
                    && let Ok(watch) =
                        ProxyWatch::open(rpc, route_mode, self.route_match_target.as_deref()).await
                {
                    self.proxy_watch = Some(watch);
                    self.publish_proxies().await;
                } else {
                    self.emit(self.proxy_view(page).await?).await;
                }
            }
            Some(Page::Rules) => self.emit(Event::Rules(Arc::new(api.rules().await?))).await,
            Some(Page::Providers) => {
                self.emit(Event::Providers(Arc::new(api.providers(true).await?)))
                    .await
            }
            _ => {}
        }
        Ok(())
    }

    // A failed follow-up read cannot undo a change the core already accepted.
    async fn refresh_after_change(&mut self, applied: &str) {
        if let Some(page) = self.page
            && let Err(error) = self.refresh().await
        {
            self.emit(Event::RefreshFailed(
                page,
                format!("{applied}，但刷新列表失败。{error:#}"),
            ))
            .await;
        }
    }

    async fn select_proxy(&mut self, group: &str, name: &str) -> Result<()> {
        let selection = if name.is_empty() {
            self.api()?.unfix(group).await?
        } else {
            self.api()?.select(group, name).await?
        };
        // Pinning the current automatic choice changes intent even without a route change.
        let process = self.process.as_mut().unwrap();
        let saved = process.save_selections().await;
        if selection.seq == 0 {
            // Older replies omit seq. Never rewind the event cursor or reuse
            // a cached pin that cannot be tied to this selection.
            process.pages = Default::default();
        } else if saved.is_ok() {
            process.selection_seq = process.selection_seq.max(selection.seq);
        }
        if selection.changed
            && let Err(error) = self.close_previous(group).await
        {
            self.emit(Event::Failure(format!(
                "已切换节点，但无法关闭旧连接。{error:#}"
            )))
            .await;
        }
        if self
            .proxy_watch
            .as_mut()
            .is_some_and(|watch| watch.selected(group, name, selection.changed))
        {
            self.publish_proxies().await;
        } else if self.page == Some(Page::Proxies) || self.show_routes {
            self.refresh_after_change("选点已变更").await;
        }
        saved.context("选点已生效，但未能保存到本地")
    }

    async fn close_previous(&self, group: &str) -> Result<()> {
        if self.catalog.app["autoCloseConnection"] != true {
            return Ok(());
        }
        let api = self.api()?;
        if self.catalog.app["autoCloseConnectionOnlyGroup"] != true {
            return api.close(None).await;
        }
        api.close_group(group).await
    }

    async fn scheduled(&mut self) {
        let now_ms = now();
        if self.updating.len() < 2 {
            let due = [Kind::Profile, Kind::Override]
                .into_iter()
                .flat_map(|kind| {
                    self.catalog
                        .items(kind)
                        .iter()
                        .map(move |item| (kind, item))
                })
                .find(|(_, i)| {
                    let id = string(i, "id");
                    (i["useProxy"] != true || self.mixed_available())
                        && !self.updating.contains(id)
                        && self.retry_at.get(id).copied().unwrap_or_default() <= now_ms
                        && subscription::schedule(i).is_some_and(|t| t <= now_ms)
                })
                .map(|(k, i)| (k, i.clone()));
            if let Some((kind, item)) = due {
                let _ = self.fetch(kind, item, true, None);
            }
        }
        // Scheduled Dynamic Filter Proxy Groups:
        // 1) Flush any debounced membership updates whose min_apply_interval_secs has elapsed.
        // 2) Launch at most 1 due rule per 60s tick to avoid thundering-herd probe bursts.
        if self.listening()
            && self.plugins.dynamic_filter_enabled()
            && self.filter_groups.enabled
            && self.catalog.has_profile()
        {
            let profile_id = self.catalog.current().to_owned();
            let due_apply = self.filter_states.due_pending_apply_rules(
                &profile_id,
                &self.filter_groups,
                now_ms,
            );
            if !due_apply.is_empty() {
                match self.reload_managed_override().await {
                    Ok(()) => {
                        self.filter_states.mark_pending_applied(
                            &profile_id,
                            &self.filter_groups,
                            None,
                            now(),
                        );
                        let _ = self.filter_states.save(&self.ws);
                        self.emit_filter_groups().await;
                        self.emit_plugins().await;
                    }
                    Err(err) => {
                        self.emit(Event::Failure(format!("应用定时筛选代理组失败：{err:#}")))
                            .await;
                    }
                }
            }
            let due_rule_id = self
                .filter_groups
                .active_for_profile(&profile_id)
                .into_iter()
                .find(|rule| {
                    if rule.interval_minutes == 0 || self.filter_tasks.contains_key(&rule.id) {
                        return false;
                    }
                    let interval_ms = i64::from(rule.interval_minutes).saturating_mul(60_000);
                    let last_run = self
                        .filter_states
                        .get(&profile_id, &rule.id)
                        .map_or(0, |s| s.last_run_at);
                    now_ms.saturating_sub(last_run) >= interval_ms
                })
                .map(|r| r.id.clone());
            if let Some(rule_id) = due_rule_id {
                let _ = self.start_filter_run(&rule_id, false).await;
            }
        }
    }

    fn fetch(
        &mut self,
        kind: Kind,
        item: Value,
        automatic: bool,
        ticket: Option<u64>,
    ) -> Result<()> {
        let id = string(&item, "id").to_owned();
        ensure!(
            item["useProxy"] != true || self.mixed_available(),
            "本地代理端口尚未启用，请先开启代理"
        );
        ensure!(self.updating.len() < 4, "请等待正在下载的订阅");
        ensure!(!self.updating.contains(&id), "该订阅正在更新");
        ensure!(!item["pluginId"].is_string(), "不支持更新插件订阅");
        subscription::parse_url(string(&item, "url"))?;
        self.updating.insert(id);
        let tx = self.download_tx.clone();
        let c = self.catalog.clone();
        tokio::spawn(async move {
            let result = Download::fetch(&c, kind, item.clone()).await;
            let _ = tx
                .send(Fetched {
                    kind,
                    item,
                    result,
                    automatic,
                    ticket,
                })
                .await;
        });
        Ok(())
    }

    async fn fetched(&mut self, job: Fetched) -> Result<()> {
        let id = string(&job.item, "id").to_owned();
        self.updating.remove(&id);
        if !id.is_empty() {
            ensure!(
                self.catalog.item(job.kind, &id)? == &job.item,
                "下载期间配置已修改，请重新更新"
            );
            self.retry_at.insert(id.clone(), now() + 5 * 60_000);
        }
        let mut d = self.catalog.draft();
        let is_mesl = job.kind == Kind::Profile
            && super::plugins::mesl::matches_url(string(&job.item, "url"));
        let mesl_wrap = |err: anyhow::Error| {
            if is_mesl {
                anyhow::anyhow!(
                    "MESL 订阅需要专用客户端 UA 且临时链接仅 10 分钟有效，请通过「MESL 登录」添加或点击「登录更新」刷新：{err:#}"
                )
            } else {
                err
            }
        };
        let mut download = job.result.map_err(mesl_wrap)?;
        if job.kind == Kind::Profile {
            self.finalize_download(&mut download)
                .await
                .map_err(mesl_wrap)?;
        }
        let updated = download.apply(&mut d, job.kind)?;
        let active = match job.kind {
            Kind::Profile => d.catalog.current() == updated,
            Kind::Override => true,
        };
        self.apply(d, active).await?;
        self.retry_at.remove(&id);
        if !job.automatic && job.ticket.is_none() {
            if id.is_empty() {
                self.emit(Event::Fetched(job.kind)).await;
            }
            self.emit(Event::Notice("已更新配置".into())).await;
        }
        Ok(())
    }

    pub(super) async fn inspector(&self) -> Result<Inspector> {
        let files = match &self.process {
            Some(p) => p.files.clone(),
            None => CoreFiles::locate(&self.ws, &self.assets, &self.catalog)?,
        };
        files.inspector(self.process.as_ref()).await
    }

    async fn check_edits(&self, draft: &Draft) -> Result<Option<String>> {
        let mut inspector = None;
        let mut reports = Vec::new();
        for (path, text) in &draft.changes {
            let Some(id) = path
                .strip_prefix("profiles/")
                .and_then(|s| s.strip_suffix(".yaml"))
            else {
                continue;
            };
            let Some(text) = text else { continue };
            let cfg = subscription::profile(text, draft.catalog.item(Kind::Profile, id)?)?;
            if inspector.is_none() {
                inspector = Some(self.inspector().await?);
            }
            let report = inspector.as_ref().unwrap().preflight(&cfg).await?;
            if !report.is_empty() {
                reports.push(report);
            }
        }
        Ok(inspector.map(|_| reports.into_iter().take(3).collect::<Vec<_>>().join(" · ")))
    }

    pub async fn apply(&mut self, draft: Draft, reload: bool) -> Result<()> {
        // Editing must still work with a missing core. Only the full runtime
        // validation below decides whether the active profile can be applied.
        let report = self
            .check_edits(&draft)
            .await
            .unwrap_or_else(|_| Some("分项检查未完成，可在内核设置中重新检查".into()));
        let reload = (reload || draft.active_source_changed()) && draft.catalog.has_profile();
        self.apply_runtime(draft, reload, false, self.tun_override)
            .await?;
        if let Some(report) = report {
            self.emit(Event::Preflight(report)).await;
        }
        if reload {
            self.refresh_after_change("配置已生效").await;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn verify_proxy_listener(&mut self) -> Result<()> {
        self.process
            .as_mut()
            .context("内核未运行")?
            .verify(
                &effective_control(&self.catalog.control, self.tun_override),
                MixedPort::Required,
            )
            .await
    }

    pub(super) fn compile_context(&self) -> CompileContext<'_> {
        CompileContext {
            probe_cache: Some(&self.probe_cache),
            custom_services: Some(&self.custom_services),
            filter_groups: Some(&self.filter_groups),
            filter_states: Some(&self.filter_states),
            plugins: Some(&self.plugins),
        }
    }

    async fn emit_plugins(&self) {
        self.emit(Event::Plugins(Arc::new(
            self.plugins
                .snapshot_with_filters(&self.ws, &self.filter_groups),
        )))
        .await;
    }

    async fn emit_custom_services(&self) {
        self.emit(Event::CustomServices(Arc::new(
            self.custom_services.list().to_vec(),
        )))
        .await;
    }

    async fn emit_filter_groups(&self) {
        let mut snap = self.filter_states.snapshot(
            self.catalog.current(),
            &self.filter_groups,
            &self.filter_progress,
        );
        snap.profile_groups = self.profile_groups.clone();
        snap.profile_providers = self.profile_providers.clone();
        self.emit(Event::FilterGroups(Arc::new(snap))).await;
    }

    /// Hot-reloads only the runtime config after a managed override (Dynamic Filter
    /// Proxy Groups or Override Plugin) changes, keeping `invalidate_probes = false`
    /// so `NodeProbeCache`, `purity_store`, and Overview service cards stay intact.
    async fn reload_managed_override(&mut self) -> Result<()> {
        if self.refresh_profile_meta(true) {
            self.emit_filter_groups().await;
        }
        if self.process.is_none() || !self.catalog.has_profile() {
            self.refresh_preview().await;
            return Ok(());
        }
        let (mut cfg, guarded) = self.catalog.draft().compile_runtime_with_context(
            &self.ws,
            self.tun_override,
            &self.compile_context(),
        )?;
        let standby = self.standby();
        if standby {
            isolate(&mut cfg);
        } else {
            self.probe_pool.inject_into_runtime(&mut cfg);
        }
        let (files, text) = self.prepare_core(&self.catalog.clone(), &mut cfg).await?;
        let previous_yaml = std::fs::read(files.config()).ok();
        let mixed = if self.proxy.is_some() {
            MixedPort::Required
        } else {
            MixedPort::Optional
        };
        let process = self.process.as_mut().unwrap();
        process.save_selections().await?;
        files.write_config(&text)?;
        let previous_files = std::mem::replace(&mut process.files, files);
        if let Err(err) = process
            .reload_verified(RuntimeConfig::Compiled(&cfg), mixed)
            .await
        {
            process.files = previous_files;
            if let Some(bytes) = previous_yaml {
                let _ = storage::atomic_write(&process.files.config(), &bytes);
            }
            let mut old = effective_control(&self.catalog.control, self.tun_override).into_owned();
            if standby {
                isolate(&mut old);
            }
            if let Err(rb_err) = process
                .reload_verified(RuntimeConfig::Restored(&old), mixed)
                .await
            {
                process.mixed_ready = false;
                let _ = self.release().await;
                self.status().await;
                return Err(rb_err.context("托管覆写热重载失败且回滚异常，请重启内核"));
            }
            return Err(err.context("托管覆写热重载失败，已恢复旧配置"));
        }
        self.probe_pool.mark_faulty_listeners(&process.faults);
        self.preview_config(&cfg);
        self.dns_guarded = guarded;
        self.revision += 1;
        self.status().await;
        let _ = self.refresh().await;
        Ok(())
    }

    async fn apply_mesl_profile(
        &mut self,
        profile_id: Option<&str>,
        profile_name: &str,
        new_url: String,
        mut yaml_text: String,
    ) -> Result<String> {
        let mut draft = self.catalog.draft();
        let id = if let Some(pid) = profile_id {
            let mut item_copy = draft.catalog.item(Kind::Profile, pid)?.clone();
            self.convert_profile(&mut item_copy, &mut yaml_text).await?;
            draft.edit(&Document::Profile(pid.to_owned()), yaml_text)?;
            if let Ok(item) = draft.catalog.item_mut(Kind::Profile, pid) {
                item["url"] = json!(new_url);
                item["updated"] = json!(now());
                if let Some(summary) = item_copy.get("mergeSummary") {
                    item["mergeSummary"] = summary.clone();
                } else if let Some(obj) = item.as_object_mut() {
                    obj.remove("mergeSummary");
                }
            }
            pid.to_owned()
        } else {
            let name = if profile_name.trim().is_empty() {
                "MESL"
            } else {
                profile_name.trim()
            };
            draft.add(
                Kind::Profile,
                json!({
                    "name": name,
                    "type": "remote",
                    "url": new_url,
                    "updated": now(),
                    "interval": 0,
                    "autoUpdate": false,
                    "allowFixedInterval": true,
                    "useProxy": false,
                }),
                yaml_text,
            )?
        };
        let reload = draft.catalog.current() == id;
        self.apply(draft, reload).await?;
        Ok(id)
    }

    async fn complete_mesl_auth(
        &mut self,
        profile_id: Option<String>,
        profile_name: String,
        auth_data: &str,
    ) -> Result<()> {
        let priority = profile_id
            .as_deref()
            .and_then(|pid| self.catalog.item(Kind::Profile, pid).ok())
            .map(crate::config::subscription_merge::protocol_priority)
            .unwrap_or_default();
        let client_meta = self.plugins.mesl_anytls_client().to_owned();
        let (new_url, yaml) =
            super::plugins::mesl::open_and_fetch(auth_data, &priority, &client_meta).await?;
        let is_new = profile_id.is_none();
        let id = self
            .apply_mesl_profile(profile_id.as_deref(), &profile_name, new_url, yaml)
            .await?;
        super::plugins::mesl::ensure_logo(&super::plugins::PluginStore::profile_icon_path(
            &self.ws, &id,
        ))
        .await;
        self.emit_plugins().await;
        self.emit(Event::MeslDone(id)).await;
        let notice = if is_new {
            "已通过 MESL 登录添加订阅"
        } else {
            "MESL 订阅已重新开启并更新"
        };
        self.emit(Event::Notice(notice.into())).await;
        Ok(())
    }

    async fn apply_provider_yaml(
        &mut self,
        provider_id: &str,
        name: &str,
        yaml_text: String,
    ) -> Result<String> {
        let mut draft = self.catalog.draft();
        let existing_profile = self
            .plugins
            .provider(provider_id)
            .and_then(|p| p.profile_id.clone())
            .filter(|pid| draft.catalog.item(Kind::Profile, pid).is_ok());
        let profile_id = if let Some(pid) = existing_profile {
            draft.edit(&Document::Profile(pid.clone()), yaml_text)?;
            if let Ok(item) = draft.catalog.item_mut(Kind::Profile, &pid) {
                item["updated"] = json!(now());
            }
            pid
        } else {
            draft.add(
                Kind::Profile,
                json!({
                    "name": name,
                    "type": "remote",
                    "pluginId": provider_id,
                    "updated": now(),
                }),
                yaml_text,
            )?
        };
        let reload = draft.catalog.current() == profile_id;
        self.apply(draft, reload).await?;
        Ok(profile_id)
    }

    async fn refresh_provider_plugin(&mut self, provider_id: &str) -> Result<()> {
        let mut plugin = self
            .plugins
            .provider(provider_id)
            .cloned()
            .context("找不到该机场插件")?;
        let key_path = super::plugins::PluginStore::key_path(&self.ws, provider_id);
        match super::plugins::cpx::fetch_config(&mut plugin, &key_path).await {
            Ok(yaml_text) => {
                let profile_id = self
                    .apply_provider_yaml(provider_id, &plugin.name, yaml_text)
                    .await?;
                plugin.profile_id = Some(profile_id);
                if let Some(slot) = self.plugins.provider_mut(provider_id) {
                    *slot = plugin;
                }
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.emit(Event::Notice("已更新机场插件订阅".into())).await;
                Ok(())
            }
            Err(err) => {
                if super::plugins::cpx::is_revoked_error(&err) {
                    plugin.status = super::plugins::ProviderStatus::NeedsRelogin;
                }
                plugin.last_error = Some(format!("{err:#}"));
                if let Some(slot) = self.plugins.provider_mut(provider_id) {
                    *slot = plugin;
                }
                let _ = self.plugins.save(&self.ws);
                self.emit_plugins().await;
                Err(err)
            }
        }
    }

    async fn handle_plugin(
        &mut self,
        action: super::plugins::PluginAction,
        ticket: Option<u64>,
    ) -> Result<()> {
        use super::plugins::PluginAction::*;
        match action {
            ToggleNodePlugin(id, enabled) => {
                self.plugins.toggle_node_plugin(&id, enabled)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
            }
            ImportNodePlugin(path) => {
                let plugin = self.plugins.import_node_plugin(&path)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.emit(Event::Notice(format!("已导入节点插件「{}」", plugin.name)))
                    .await;
            }
            RemoveNodePlugin(id) => {
                self.plugins.remove_node_plugin(&id)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.emit(Event::Notice("已移除节点插件".into())).await;
            }
            RunNodePlugin { plugin_id, proxy } => {
                ensure!(self.tool.is_none(), "请等待上一次探测任务完成");
                let plugin = self
                    .plugins
                    .find_node_plugin(&plugin_id)
                    .context("找不到该节点插件")?;
                let work_dir = CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current())
                    .unwrap_or_else(|_| self.ws.root.join("work"));
                let session = super::tools::Session {
                    running: self
                        .process
                        .as_ref()
                        .map(|p| (p.api.clone(), p.files.clone())),
                    work_dir,
                    proxy_port: self.active_mixed_port(),
                    assets: self.assets.clone(),
                    current: self.catalog.current().to_owned(),
                    local_scripts: Value::Null,
                };
                let probe_pool = self.listening().then(|| Arc::clone(&self.probe_pool));
                let custom_services = self.custom_services.clone();
                let request = super::tools::Tool::NodePlugin { plugin, proxy };
                self.tool = Some(super::tools::Job {
                    origin: self.page,
                    ticket,
                    selection: None,
                    task: tokio::spawn(request.run(session, probe_pool, custom_services)),
                });
            }
            ImportOverridePlugin(path) => {
                let plugin = self.plugins.import_override_plugin(&path)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.reload_managed_override()
                    .await
                    .with_context(|| format!("已导入覆写插件「{}」，但热重载失败", plugin.name))?;
                self.emit(Event::Notice(format!("已导入覆写插件「{}」", plugin.name)))
                    .await;
            }
            ImportJsPlugin(path) => {
                let meta = std::fs::metadata(&path).context("无法读取插件脚本文件")?;
                ensure!(
                    meta.len() <= super::plugins::overrides::MAX_OVERRIDE_PLUGIN_BYTES as u64,
                    "插件脚本文件不能超过 512 KiB"
                );
                let source = std::fs::read_to_string(&path).context("无法读取插件脚本内容")?;
                match super::plugins::detect_js_plugin_kind(&source) {
                    super::plugins::JsPluginKind::Override => {
                        let plugin = self.plugins.import_override_source(&source)?;
                        self.plugins.save(&self.ws)?;
                        self.emit_plugins().await;
                        self.reload_managed_override().await.with_context(|| {
                            format!("已导入覆写插件「{}」，但热重载失败", plugin.name)
                        })?;
                        self.emit(Event::Notice(format!("已导入覆写插件「{}」", plugin.name)))
                            .await;
                    }
                    super::plugins::JsPluginKind::Node => {
                        let plugin = self.plugins.import_node_plugin(&path)?;
                        self.plugins.save(&self.ws)?;
                        self.emit_plugins().await;
                        self.emit(Event::Notice(format!("已导入节点插件「{}」", plugin.name)))
                            .await;
                    }
                    super::plugins::JsPluginKind::Unknown => {
                        anyhow::bail!(
                            "无法识别该 JS 插件类型，请使用 defineNodePlugin 或 defineOverridePlugin"
                        );
                    }
                }
            }
            RemoveOverridePlugin(id) => {
                self.plugins.remove_override_plugin(&id)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.reload_managed_override()
                    .await
                    .context("已移除覆写插件，但热重载失败")?;
                self.emit(Event::Notice("已移除覆写插件".into())).await;
            }
            ToggleOverridePlugin(id, enabled) => {
                self.plugins.toggle_override_plugin(&id, enabled)?;
                if id == super::plugins::BUILTIN_DYNAMIC_FILTER {
                    self.filter_groups.toggle_global(enabled);
                    self.filter_groups.save(&self.ws)?;
                    self.emit_filter_groups().await;
                }
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
            }
            SetOverridePluginScope { id, profile, scope } => {
                self.plugins
                    .set_override_plugin_scope(&id, &profile, scope)?;
                if id == super::plugins::BUILTIN_DYNAMIC_FILTER {
                    let enabled = self.plugins.dynamic_filter_enabled();
                    self.filter_groups.toggle_global(enabled);
                    self.filter_groups.save(&self.ws)?;
                    self.emit_filter_groups().await;
                }
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
            }
            ToggleDynamicFilter(enabled) => {
                self.plugins.toggle_dynamic_filter(enabled);
                self.filter_groups.toggle_global(enabled);
                self.plugins.save(&self.ws)?;
                self.filter_groups.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
            }
            PreviewManagedOverride(id) => {
                let title = if id == super::plugins::BUILTIN_DYNAMIC_FILTER {
                    "定时筛选代理组".to_owned()
                } else {
                    self.plugins
                        .find_override_plugin(&id)
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| id.clone())
                };
                let preview = self.catalog.draft().preview_managed_override(
                    &self.ws,
                    &id,
                    &self.compile_context(),
                )?;
                self.emit(Event::Detail(format!("插件托管覆写 · {title}"), preview))
                    .await;
            }
            ImportProvider(path) => {
                let plugin = self.plugins.import_provider(&path)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.emit(Event::Notice(format!("已导入机场插件「{}」", plugin.name)))
                    .await;
            }
            LoginProvider(id) => {
                let mut plugin = self
                    .plugins
                    .provider(&id)
                    .cloned()
                    .context("找不到该机场插件")?;
                let key_path = super::plugins::PluginStore::key_path(&self.ws, &id);
                match super::plugins::cpx::login_and_fetch(&mut plugin, &key_path).await {
                    Ok(yaml_text) => {
                        let profile_id = self
                            .apply_provider_yaml(&id, &plugin.name, yaml_text)
                            .await?;
                        plugin.profile_id = Some(profile_id);
                        if let Some(slot) = self.plugins.provider_mut(&id) {
                            *slot = plugin.clone();
                        }
                        self.plugins.save(&self.ws)?;
                        self.emit_plugins().await;
                        self.emit(Event::Notice(format!(
                            "「{}」已登录并同步订阅",
                            plugin.name
                        )))
                        .await;
                    }
                    Err(err) => {
                        plugin.last_error = Some(format!("{err:#}"));
                        if let Some(slot) = self.plugins.provider_mut(&id) {
                            *slot = plugin;
                        }
                        let _ = self.plugins.save(&self.ws);
                        self.emit_plugins().await;
                        return Err(err);
                    }
                }
            }
            RefreshProvider(id) => self.refresh_provider_plugin(&id).await?,
            RemoveProvider(id) => {
                let plugin = self
                    .plugins
                    .remove_provider(&id)
                    .context("找不到该机场插件")?;
                let key_path = super::plugins::PluginStore::key_path(&self.ws, &id);
                super::plugins::cpx::revoke(&plugin, &key_path).await;
                let _ = std::fs::remove_file(&key_path);
                if let Some(pid) = plugin.profile_id
                    && self.catalog.item(Kind::Profile, &pid).is_ok()
                {
                    let mut draft = self.catalog.draft();
                    let was_current = draft.catalog.current() == pid;
                    if draft.remove(Kind::Profile, &pid).is_ok() {
                        let reload = was_current && draft.catalog.has_profile();
                        let _ = self.apply(draft, reload).await;
                        let _ = std::fs::remove_file(
                            super::plugins::PluginStore::profile_icon_path(&self.ws, &pid),
                        );
                    }
                }
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                self.emit(Event::Notice(format!("已卸载机场插件「{}」", plugin.name)))
                    .await;
            }
            ToggleMesl(enabled) => {
                self.plugins.toggle_mesl(enabled);
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
            }
            SetMeslAnytlsClient(value) => {
                self.plugins.set_mesl_anytls_client(value)?;
                self.plugins.save(&self.ws)?;
                self.emit_plugins().await;
                let note = if self.plugins.mesl_anytls_client().is_empty() {
                    "已清空 MESL AnyTLS 客户端标识（下次更新生效）"
                } else {
                    "已保存 MESL AnyTLS 客户端标识（下次更新生效）"
                };
                self.emit(Event::Notice(note.into())).await;
            }
            LogoutMesl => {
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::load_session(&path);
                session.auth_data = None;
                super::plugins::mesl::save_session(&path, &session)?;
                self.emit_plugins().await;
                self.emit(Event::Notice("已退出 MESL 登录，已有订阅保留".into()))
                    .await;
            }
            MeslLogin {
                profile_id,
                profile_name,
                email,
                password,
            } => {
                if let Some(pid) = profile_id.as_deref() {
                    ensure!(
                        self.catalog.item(Kind::Profile, pid).is_ok(),
                        "找不到对应的订阅记录"
                    );
                } else if !profile_name.trim().is_empty() {
                    crate::config::valid_name(&profile_name)?;
                }
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::ensure_device_id(&path)?;
                session.email = email.trim().to_owned();
                super::plugins::mesl::save_session(&path, &session)?;
                match super::plugins::mesl::login_start(&email, &password, &session.device_id)
                    .await?
                {
                    super::plugins::mesl::MeslLoginOutcome::Done(auth_data) => {
                        session.auth_data = Some(auth_data.clone());
                        super::plugins::mesl::save_session(&path, &session)?;
                        self.complete_mesl_auth(profile_id, profile_name, &auth_data)
                            .await?;
                    }
                    super::plugins::mesl::MeslLoginOutcome::Challenge {
                        ticket,
                        kind,
                        prompt,
                    } => {
                        self.emit(Event::MeslChallenge(super::plugins::mesl::MeslChallenge {
                            profile_id,
                            ticket,
                            kind,
                            prompt,
                        }))
                        .await;
                    }
                }
            }
            MeslVerify {
                profile_id,
                profile_name,
                ticket,
                kind,
                code,
            } => {
                if let Some(pid) = profile_id.as_deref() {
                    ensure!(
                        self.catalog.item(Kind::Profile, pid).is_ok(),
                        "找不到对应的订阅记录"
                    );
                } else if !profile_name.trim().is_empty() {
                    crate::config::valid_name(&profile_name)?;
                }
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::ensure_device_id(&path)?;
                match super::plugins::mesl::login_verify(&ticket, kind, &code, &session.device_id)
                    .await?
                {
                    super::plugins::mesl::MeslLoginOutcome::Done(auth_data) => {
                        session.auth_data = Some(auth_data.clone());
                        super::plugins::mesl::save_session(&path, &session)?;
                        self.complete_mesl_auth(profile_id, profile_name, &auth_data)
                            .await?;
                    }
                    super::plugins::mesl::MeslLoginOutcome::Challenge {
                        ticket,
                        kind,
                        prompt,
                    } => {
                        self.emit(Event::MeslChallenge(super::plugins::mesl::MeslChallenge {
                            profile_id,
                            ticket,
                            kind,
                            prompt,
                        }))
                        .await;
                    }
                }
            }
            MeslAddFromSession { profile_name } => {
                if !profile_name.trim().is_empty() {
                    crate::config::valid_name(&profile_name)?;
                }
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::load_session(&path);
                let auth_data = session
                    .auth_data
                    .clone()
                    .context("尚未登录 MESL 账号，请输入邮箱和密码登录")?;
                if let Err(err) = self
                    .complete_mesl_auth(None, profile_name, &auth_data)
                    .await
                {
                    if super::plugins::mesl::is_auth_error(&err) {
                        session.auth_data = None;
                        let _ = super::plugins::mesl::save_session(&path, &session);
                        self.emit_plugins().await;
                        return Err(anyhow::anyhow!(
                            "MESL 登录状态已失效，请重新输入邮箱和密码登录：{err:#}"
                        ));
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    async fn handle_network_change(&mut self) -> bool {
        if !self.listening() {
            return false;
        }
        #[cfg(all(target_os = "macos", not(test)))]
        {
            const MAX_OFFLINE_DEFERRALS: u8 = 2;
            let has_interface = tokio::task::spawn_blocking(super::network::primary_interface)
                .await
                .ok()
                .flatten()
                .is_some();
            if !has_interface && self.network_offline_deferrals < MAX_OFFLINE_DEFERRALS {
                self.network_offline_deferrals += 1;
                self.network_refresh_at =
                    Some(tokio::time::Instant::now() + Duration::from_secs(2));
                return false;
            }
        }
        let Ok(api) = self.api() else {
            return false;
        };
        let Ok(rpc) = api.ipc() else {
            return false;
        };
        if rpc.supports("network.update") {
            let _ = rpc
                .call("network.update", json!({"interfaceChanged": true}))
                .await;
            self.reset_purity().await;
            self.emit(Event::InvalidateProbes).await;
            if self.page == Some(Page::Proxies) {
                let _ = self.refresh().await;
            }
            return true;
        }
        false
    }

    #[cfg(target_os = "macos")]
    async fn reconnect_proxy(&mut self) -> Result<()> {
        let lease = self.proxy.clone().context("系统代理未开启")?;
        let mut result = Err(anyhow::anyhow!("网络服务已断开"));
        for wait in [0, 300, 700] {
            if wait != 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            if self.process.is_none() {
                break;
            }
            result = match self.verify_proxy_listener().await {
                Ok(()) => self.with_proxy_views(lease.apply(&self.catalog)).await,
                Err(error) => Err(error),
            };
            if result.is_ok() {
                return Ok(());
            }
        }
        let Err(error) = result else {
            return Ok(());
        };
        // Do not advertise an unconfirmed lease. Keep its PAC server live
        // for a later cleanup attempt if the daemon is still unavailable.
        self.pending_proxy = self.proxy.take();
        self.status().await;
        self.release()
            .await
            .context("网络服务已断开，无法确认系统代理状态，请检查系统网络设置")?;
        Err(error.context("网络服务已断开，系统代理未能恢复，请重新开启"))
    }

    #[cfg(target_os = "macos")]
    async fn replace_proxy(&mut self, draft: &Draft) -> Result<()> {
        self.verify_proxy_listener().await?;
        let previous = self.proxy.clone().context("系统代理未开启")?;
        let candidate = Arc::new(Lease::prepare(&draft.catalog, true).await?);
        // Both PAC endpoints must stay live until the OS and disk agree.
        self.pending_proxy = Some(candidate.clone());
        let result = self
            .with_proxy_views(candidate.apply(&draft.catalog))
            .await
            .and_then(|()| self.ws.stage(&draft.changes)?.commit());
        if let Err(error) = result {
            if let Err(restore) = previous.apply(&self.catalog).await {
                let cleanup = self.release().await;
                self.status().await;
                cleanup.context("系统代理恢复及清理失败，请检查系统网络设置")?;
                return Err(error.context(format!("无法恢复旧配置，已关闭系统代理：{restore:#}")));
            }
            self.pending_proxy = None;
            return Err(error);
        }
        self.proxy = self.pending_proxy.take();
        Ok(())
    }

    async fn apply_runtime(
        &mut self,
        mut draft: Draft,
        reload: bool,
        activate: bool,
        tun_override: Option<bool>,
    ) -> Result<()> {
        draft.save_indices(&self.catalog)?;
        let runtime_only = activate && draft.changes.is_empty();
        let binding = self.mcp.prepare(&draft.catalog).await?;
        let changed_port =
            self.catalog.control["mixed-port"] != draft.catalog.control["mixed-port"];
        ensure!(
            self.proxy.is_none() || !changed_port,
            "请先关闭系统代理，再修改代理端口"
        );
        let replace =
            self.proxy.is_some() && self.catalog.app["sysProxy"] != draft.catalog.app["sysProxy"];
        ensure!(
            !replace
                || (cfg!(target_os = "macos")
                    && !reload
                    && self.catalog.app["sysProxy"]["enable"]
                        == draft.catalog.app["sysProxy"]["enable"]),
            "请先关闭系统代理，再修改代理配置"
        );
        let prev_profile = self.catalog.current().to_owned();
        if self.process.is_some() && reload {
            ensure!(
                draft.catalog.has_profile(),
                "请先停止内核，再移除最后一个订阅"
            );
            let (mut cfg, guarded) = draft.compile_runtime_with_context(
                &self.ws,
                tun_override,
                &self.compile_context(),
            )?;
            let was_standby = self.standby();
            let standby = was_standby && !activate;
            if standby {
                isolate(&mut cfg);
            } else {
                self.probe_pool.inject_into_runtime(&mut cfg);
            }
            let patch = if !(activate && was_standby)
                && draft.changes.len() == 1
                && draft.changes.contains_key(CONTROL_FILE)
                && draft.catalog.control["mitm"] == self.catalog.control["mitm"]
            {
                self.process.as_ref().unwrap().patch_for(&cfg)
            } else {
                None
            };
            let invalidate_probes = patch.as_ref().is_none_or(|fields| {
                ["mode", "ipv6", "tun", "findProcessMode"]
                    .iter()
                    .any(|key| fields.get(key).is_some())
            });
            let (files, text) = if patch.is_some() {
                let files = self.process.as_ref().unwrap().files.clone();
                #[cfg(target_os = "macos")]
                files.check_authorization(&cfg)?;
                (files, yaml(&cfg)?)
            } else {
                self.prepare_core(&draft.catalog, &mut cfg).await?
            };
            let prev = &self.process.as_ref().unwrap().files;
            let restart = prev.dir != files.dir;
            let path = files
                .config()
                .strip_prefix(&self.ws.root)?
                .to_str()
                .context("工作目录路径无效")?
                .replace('\\', "/");
            draft.changes.insert(path, Some(text));
            let mixed = if self.proxy.is_some() {
                MixedPort::Required
            } else {
                MixedPort::Optional
            };
            // Stage on disk before interrupting a working connection. A full
            // disk or invalid candidate must leave the existing client alone.
            self.process.as_mut().unwrap().save_selections().await?;
            self.cancel_tool().await;
            let tx = self.ws.stage(&draft.changes)?;
            // The journal now owns rollback. Drop the serialized profile and
            // runtime YAML before waiting for listeners or restarting the core.
            drop(draft.changes);
            if patch
                .as_ref()
                .is_none_or(|fields| fields.get("geoxUrl").is_some())
            {
                let job = self.geo.take();
                self.cancel_geo(job).await;
            }
            if activate && was_standby {
                self.progress(CoreProgress::Activating);
            }
            if restart {
                Self::finish_live(self.live.take(), self.usage.as_mut(), &self.events).await;
                self.usage = None;
                self.record_from = now();
                self.proxy_watch = None;
                self.streams.stop();
                self.logs.stop();
                let process = self.process.take().unwrap();
                self.portrait.final_sample(&process.api).await;
                self.portrait.observe(None, self.proxy.is_some(), false);
                self.portrait.save(&self.ws);
                let previous = process.files.clone();
                if let Err(err) = process.stop().await {
                    let _ = tx.rollback();
                    let _ = self.release().await;
                    self.status().await;
                    self.refresh_preview().await;
                    return Err(err);
                }
                match Process::start_verified(
                    files,
                    RuntimeConfig::Compiled(&cfg),
                    standby,
                    mixed,
                    #[cfg(target_os = "macos")]
                    self.logs
                        .output(&draft.catalog, &self.ws.root, &self.events),
                )
                .await
                {
                    Ok(core) => {
                        self.probe_pool.mark_faulty_listeners(&core.faults);
                        self.process = Some(core);
                    }
                    Err(e) => {
                        if let Err(rb) = tx.rollback() {
                            let _ = self.release().await;
                            self.status().await;
                            self.refresh_preview().await;
                            return Err(rb);
                        }
                        let mut old = effective_control(&self.catalog.control, self.tun_override)
                            .into_owned();
                        if was_standby {
                            isolate(&mut old);
                        }
                        self.process = Process::start_verified(
                            previous,
                            RuntimeConfig::Restored(&old),
                            was_standby,
                            mixed,
                            #[cfg(target_os = "macos")]
                            self.logs.output(&self.catalog, &self.ws.root, &self.events),
                        )
                        .await
                        .ok();
                        if self.process.is_none() {
                            let _ = self.release().await;
                        }
                        self.sync().await;
                        self.status().await;
                        self.refresh_preview().await;
                        let message = if self.process.is_some() {
                            "切换工作目录失败，配置已回滚"
                        } else {
                            "切换工作目录失败，配置已回滚，但内核未能在原目录重启"
                        };
                        return Err(e.context(message));
                    }
                }
            } else {
                let process = self.process.as_mut().unwrap();
                let previous = std::mem::replace(&mut process.files, files);
                let result = if let Some(patch) = patch {
                    process.patch_verified(patch, &cfg, mixed).await
                } else {
                    process
                        .reload_verified(RuntimeConfig::Compiled(&cfg), mixed)
                        .await
                };
                if let Err(e) = result {
                    process.files = previous;
                    tx.rollback()?;
                    let mut old =
                        effective_control(&self.catalog.control, self.tun_override).into_owned();
                    if was_standby {
                        isolate(&mut old);
                    }
                    if let Err(error) = process
                        .reload_verified(RuntimeConfig::Restored(&old), mixed)
                        .await
                    {
                        process.mixed_ready = false;
                        let _ = self.release().await;
                        self.status().await;
                        return Err(error.context("配置已回滚，请重启内核以恢复运行状态"));
                    }
                    return Err(e.context("热重载失败，已恢复旧配置"));
                }
                process.standby = standby;
                self.probe_pool.mark_faulty_listeners(&process.faults);
            }
            tx.commit()?;
            if invalidate_probes {
                self.reset_purity().await;
                self.emit(Event::InvalidateProbes).await;
            }
            self.tun_override = tun_override;
            self.preview_config(&cfg);
            self.dns_guarded = guarded;
        } else {
            if reload {
                draft.compile_status_with_context(&self.ws, &self.compile_context())?;
            }
            if replace {
                #[cfg(target_os = "macos")]
                self.replace_proxy(&draft).await?;
            } else if !draft.changes.is_empty() {
                self.ws.stage(&draft.changes)?.commit()?;
            }
        }
        if self.catalog.app["enableTrafficLogger"] != true
            && draft.catalog.app["enableTrafficLogger"] == true
        {
            self.record_from = now();
        }
        self.catalog = draft.catalog;
        let profile_switched = prev_profile != self.catalog.current();
        if !runtime_only {
            self.revision += 1;
            self.removal = None;
        }
        let meta_changed = self.refresh_profile_meta(profile_switched);
        if profile_switched {
            self.cancel_all_filter_tasks();
            self.ran_on_start_profile = None;
            hydrate_purity_store(
                &self.probe_cache,
                self.catalog.current(),
                &mut self.purity_store,
            );
            self.emit_filter_groups().await;
            self.emit_plugins().await;
        } else if meta_changed {
            self.emit_filter_groups().await;
        }
        self.mcp.activate(binding);
        if self.mcp.approval_invalid(self.revision) {
            self.mcp_cancel(false).await
        }
        self.sync().await;
        self.status().await;
        if profile_switched && self.listening() {
            self.maybe_run_on_start_filters().await;
        }
        Ok(())
    }

    pub async fn change(&mut self, change: Change) -> Result<()> {
        let mut d = self.catalog.draft();
        let mut reload = true;
        match change {
            Change::Set(patch) => {
                let mitm_only = patch
                    .as_object()
                    .is_some_and(|o| o.len() == 1 && o.contains_key("mitm"));
                let was_mitm = crate::config::mitm::enabled(&d.catalog.control);
                merge_settings(&mut d.catalog.control, patch)?;
                if mitm_only {
                    reload = was_mitm || crate::config::mitm::enabled(&d.catalog.control);
                }
            }
            Change::Tailscale(revision, field, value) => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重新打开 Tailscale 设置项"
                );
                field.save(&mut d.catalog, &value)?;
                reload = d.catalog.control["mesh"]["tailscale"]["enable"] == true;
            }
            Change::MitmField(revision, field, value) => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重新打开 MITM 设置项"
                );
                field.save(&mut d.catalog, &value)?;
                reload = crate::config::mitm::enabled(&d.catalog.control);
            }
            Change::MitmModule {
                revision,
                index,
                draft,
            } => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重新打开 MITM 模块编辑"
                );
                crate::config::mitm::save_module(&mut d.catalog, index, draft)?;
                reload = crate::config::mitm::enabled(&d.catalog.control);
            }
            Change::MitmToggleModule {
                revision,
                index,
                enabled,
            } => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重试切换 MITM 模块"
                );
                crate::config::mitm::toggle_module(&mut d.catalog, index, enabled)?;
                reload = crate::config::mitm::enabled(&d.catalog.control);
            }
            Change::MitmRemoveModule { revision, index } => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重试移除 MITM 模块"
                );
                crate::config::mitm::remove_module(&mut d.catalog, index)?;
                reload = crate::config::mitm::enabled(&d.catalog.control);
            }
            Change::MitmImportModule(path) => {
                ensure!(path.is_file(), "请选择普通模块文件");
                let bytes = storage::read_limited(&path, 2 * 1024 * 1024)?;
                let text = std::str::from_utf8(&bytes)
                    .context("请选择 UTF-8 编码的模块文本")?
                    .trim_start_matches('\u{feff}')
                    .to_owned();
                ensure!(!text.trim().is_empty(), "所选模块文件为空");
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("module");
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sgmodule");
                let inferred = crate::config::mitm::infer_module_name(&text, stem);
                let name = crate::config::mitm::unique_module_name(
                    crate::config::mitm::modules(&d.catalog.control),
                    &inferred,
                );
                let work_dir = CoreFiles::work_dir(&self.ws, &d.catalog, d.catalog.current())?;
                let modules_dir = storage::child(&work_dir, "mitm/modules")?;
                storage::private_dir(&modules_dir)?;
                let base_filename = crate::config::mitm::safe_module_filename(stem, ext);
                let (base_stem, base_ext) = base_filename
                    .rsplit_once('.')
                    .unwrap_or((&base_filename, "sgmodule"));
                let mut filename = base_filename.clone();
                let mut dest = storage::child(&modules_dir, &filename)?;
                let mut suffix = 2u32;
                while dest.try_exists()? {
                    filename = format!("{base_stem}-{suffix}.{base_ext}");
                    dest = storage::child(&modules_dir, &filename)?;
                    suffix += 1;
                }
                storage::atomic_write(&dest, text.as_bytes())?;
                let draft = crate::config::mitm::ModuleDraft {
                    name,
                    enabled: true,
                    source: crate::config::mitm::ModuleSource::Path(format!(
                        "{}/{filename}",
                        crate::config::mitm::MODULES_SUBDIR
                    )),
                    arguments: String::new(),
                    user_agent: String::new(),
                };
                if let Err(err) = crate::config::mitm::save_module(&mut d.catalog, None, draft) {
                    let _ = std::fs::remove_file(&dest);
                    return Err(err);
                }
                reload = crate::config::mitm::enabled(&d.catalog.control);
            }
            Change::Settings(patch) => {
                reload = [
                    "enableSmartOverride",
                    "smartPolicies",
                    "diffWorkDir",
                    "controlDns",
                    "lanDnsToSystem",
                    "controlSniff",
                    "useNameserverPolicy",
                    "disableDnsOverrideGuard",
                ]
                .iter()
                .any(|k| patch.get(k).is_some());
                merge_settings(&mut d.catalog.app, patch)?;
            }
            Change::UserAgentPreset { id, name, value } => {
                crate::config::user_agent::save(&mut d.catalog.app, id.as_deref(), &name, &value)?;
                reload = false;
            }
            Change::SelectProfile(id) => {
                d.catalog.item(Kind::Profile, &id)?;
                d.catalog.profiles["current"] = json!(id);
            }
            Change::Add(kind, mut item, mut text) => {
                if kind == Kind::Profile {
                    self.convert_profile(&mut item, &mut text).await?;
                }
                let id = d.add(kind, item, text)?;
                reload = if kind == Kind::Profile {
                    d.catalog.current() == id
                } else {
                    d.catalog.item(kind, &id)?["global"] == true
                };
            }
            Change::Aggregate {
                original,
                name,
                sources,
            } => {
                // A scheduled source refresh should not invalidate an open
                // aggregate editor. Only the name and sources are overwritten.
                let id = if let Some(before) = &original {
                    let id = string(before, "id");
                    let current = d.catalog.item(Kind::Profile, id).context("聚合已删除")?;
                    ensure!(
                        current["name"] == before["name"]
                            && current["sources"] == before["sources"],
                        "编辑期间聚合已更改，请重新打开聚合设置"
                    );
                    Some(id)
                } else {
                    None
                };
                let saved = d.save_aggregate(&self.ws, id, &name, &sources)?;
                reload = saved == d.catalog.current();
            }
            Change::Source(kind, id, revision, settings) => {
                ensure!(
                    self.revision == revision,
                    "该订阅在编辑期间已发生变化，请重新打开"
                );
                let item = d.catalog.item_mut(kind, &id)?;
                ensure!(
                    item["type"] == "remote" && !item["pluginId"].is_string(),
                    "请使用远程订阅"
                );
                if settings.get("url").is_some() {
                    subscription::parse_url(string(&settings, "url"))?;
                }
                for key in ["multiUserAgents", "protocolPriority"] {
                    if let Some(val) = settings.get(key) {
                        ensure!(
                            val.as_array()
                                .is_some_and(|list| list.iter().all(Value::is_string)),
                            "{key} 格式有误"
                        );
                    }
                }
                for k in [
                    "url",
                    "updateTimeout",
                    "ageSecretKey",
                    "authToken",
                    "interval",
                    "allowFixedInterval",
                    "autoUpdate",
                    "userAgent",
                    "userAgentPreset",
                    "multiUserAgents",
                    "protocolPriority",
                    "useProxy",
                ] {
                    if let Some(value) = settings.get(k) {
                        item[k] = value.clone()
                    }
                }
                self.retry_at.remove(&id);
                reload = false;
            }
            Change::Rename(kind, id, name) => {
                d.catalog.item_mut(kind, &id)?["name"] = json!(crate::config::valid_name(&name)?);
                reload = false
            }
            Change::Remove(kind, id) => {
                d.remove(kind, &id)?;
                let removal = crate::config::Removal::capture(&self.ws, &self.catalog, &d)?;
                let empty_profiles = kind == Kind::Profile && !d.catalog.has_profile();
                if empty_profiles && self.process.is_some() {
                    let stopped = self.stop().await;
                    self.status().await;
                    self.refresh_preview().await;
                    stopped?;
                }
                self.apply(d, !empty_profiles).await?;
                if kind == Kind::Profile {
                    let _ = std::fs::remove_file(super::plugins::PluginStore::profile_icon_path(
                        &self.ws, &id,
                    ));
                    self.emit_plugins().await;
                }
                self.removal = Some(removal);
                return Ok(());
            }
            Change::Move(kind, id, n) => {
                d.reorder(kind, &id, n)?;
                reload = kind == Kind::Override;
            }
            Change::OverrideScope { id, profile, scope } => {
                d.override_scope(&id, &profile, scope)?;
            }
            Change::RuleOverrides {
                revision,
                profile,
                global,
                local,
                binding,
                override_text,
            } => {
                ensure!(
                    self.revision == revision,
                    "编辑期间配置发生变化，请重新打开并核对"
                );
                reload = global.is_some()
                    || profile == d.catalog.current()
                    || (profile == "default" && !d.catalog.has_profile())
                    || binding.is_some()
                    || !crate::config::rule_edits::binding(&d.catalog, &profile).is_empty();
                if let Some(text) = global {
                    d.edit(&Document::GlobalRules, text)?;
                }
                if let Some(text) = override_text {
                    d.save_full_subscription_override(&profile, binding, text)?;
                    reload = true;
                } else if local.is_some() || binding.is_some() {
                    if profile != "default" {
                        d.catalog.item(Kind::Profile, &profile)?;
                    }
                    d.save_subscription_rules(&self.ws, &profile, local, binding)?;
                }
            }
            Change::Write(editor) => {
                ensure!(
                    self.revision == editor.revision,
                    "编辑期间配置发生变化，请重新打开并核对"
                );
                if let Document::Rules(profile) = &editor.document {
                    d.save_subscription_rules(&self.ws, profile, Some(editor.text), None)?;
                } else {
                    d.edit(&editor.document, editor.text)?;
                }
            }
            Change::WireGuard {
                fields,
                name,
                global,
                profile,
            } => {
                fields.import(&mut d, &name, global, profile.as_deref())?;
            }
        }
        self.apply(d, reload).await
    }

    pub(super) async fn handle(&mut self, action: Action) -> Result<()> {
        self.handle_request(action, None).await
    }

    async fn handle_request(&mut self, action: Action, ticket: Option<u64>) -> Result<()> {
        use Action::*;
        match action {
            ExportThemeExample(example, path) => {
                crate::themes::export_example(example, &path)?;
                self.emit(Event::Notice(
                    "示例已保存。修改 ID 和名称后，可重新导入预览。".into(),
                ))
                .await;
            }
            ExportThemeSkill(path) => {
                crate::themes::export_skill(&path)?;
                self.emit(Event::Notice(
                    "AI 主题开发 Skill 已保存，可直接提供给 AI 编写主题。".into(),
                ))
                .await;
            }
            InspectTheme(path) => {
                let target = path.clone();
                let plugin = tokio::task::spawn_blocking(move || crate::themes::inspect(&target))
                    .await
                    .context("主题预览任务中断")??;
                self.last_inspected_theme = Some((plugin.id.clone(), path));
                self.emit(Event::ThemePreview(Arc::new(plugin))).await;
            }
            ReloadTheme => {
                let store = crate::themes::Store::load(&self.ws.root)?;
                let path = store
                    .source_of(&store.active)
                    .cloned()
                    .or_else(|| {
                        self.last_inspected_theme
                            .as_ref()
                            .filter(|(id, _)| *id == store.active)
                            .map(|(_, p)| p.clone())
                    })
                    .context("当前主题未关联本地 .js 文件，请先点击「导入 JS 插件」")?;
                let target = path.clone();
                let plugin = tokio::task::spawn_blocking(move || crate::themes::inspect(&target))
                    .await
                    .context("主题热重载任务中断")??;
                let updated = Arc::new(store.select(&plugin).with_source(&plugin.id, path));
                updated.save(&self.ws.root)?;
                self.emit(Event::Themes(updated)).await;
                self.emit(Event::Notice(format!("已热重载「{}」", plugin.name)))
                    .await;
            }
            SaveThemes(store) => {
                let store = if let Some((id, path)) = &self.last_inspected_theme
                    && store.active == *id
                    && store.source_of(id).is_none()
                {
                    Arc::new(store.with_source(id, path.clone()))
                } else {
                    store
                };
                store.save(&self.ws.root)?;
                self.emit(Event::Themes(store)).await;
            }
            ForgetRemoval(revision) => {
                if self.revision == revision {
                    self.removal = None;
                }
            }
            UndoRemoval(revision) => {
                ensure!(self.revision == revision, "配置已更改，无法撤销这次删除");
                let previous = self.removal.as_mut().context("没有可以恢复的配置")?;
                let restored = previous.restore(&self.ws, &self.catalog)?;
                self.apply(restored, true).await?;
            }
            McpDecision(..) => anyhow::bail!("仅允许本机确认操作"),
            CheckAppUpdate => {
                let state = self
                    .app_update
                    .check(&self.ws.root, self.active_mixed_port())?;
                self.emit(Event::AppUpdate(state)).await;
            }
            DownloadAppUpdate => {
                let state = self.app_update.download(
                    &self.ws.root,
                    self.active_mixed_port(),
                    self.events.clone(),
                )?;
                self.emit(Event::AppUpdate(state)).await;
            }
            CancelAppUpdate => {
                self.app_update.cancel();
                self.emit(Event::AppUpdate(UpdateState::Idle)).await;
            }
            InstallAppUpdate(tag) => {
                ensure!(self.updating.is_empty(), "请等待订阅更新完成后再安装");
                self.app_update.validate(&tag, &self.ws.root)?;
                self.emit(Event::AppUpdate(UpdateState::Installing)).await;
                let result = self
                    .stop()
                    .await
                    .and_then(|()| self.app_update.install(&tag, &self.ws.root));
                if let Err(e) = result {
                    self.app_update.cancel();
                    self.status().await;
                    self.emit(Event::AppUpdate(UpdateState::Failed(format!("{e:#}"))))
                        .await;
                    return Err(e);
                }
            }
            Start => self.start().await?,
            Stop => {
                let result = self.stop().await;
                self.status().await;
                self.refresh_preview().await;
                result?;
            }
            Restart => {
                let result = self.stop().await;
                self.status().await;
                self.refresh_preview().await;
                result?;
                self.start().await?;
            }
            Reload => {
                self.api()?;
                self.apply(self.catalog.draft(), true).await?;
                self.emit(Event::Notice("已重新加载配置".into())).await;
            }
            Profile(request) => self.profile_request(request).await?,
            Plugin(action) => self.handle_plugin(action, ticket).await?,
            CustomService(action) => self.handle_custom_service(*action).await?,
            FilterGroup(action) => self.handle_filter_group(*action).await?,
            Uwp(action) => match action {
                super::uwp::UwpAction::Load => {
                    let snapshot = super::uwp::load().await?;
                    self.emit(Event::UwpLoopback(Arc::new(snapshot))).await;
                }
                super::uwp::UwpAction::Apply { selected, unknown } => {
                    let snapshot = super::uwp::apply(selected, unknown).await?;
                    let count = snapshot.apps.iter().filter(|a| a.exempted).count();
                    self.emit(Event::UwpLoopback(Arc::new(snapshot))).await;
                    self.emit(Event::Notice(format!(
                        "已保存 UWP 回环豁免设置（当前已豁免 {count} 个应用）"
                    )))
                    .await;
                }
                super::uwp::UwpAction::ExemptAll => {
                    let current = super::uwp::load().await?;
                    let all: Vec<String> = current.apps.iter().map(|a| a.sid.clone()).collect();
                    let snapshot = super::uwp::apply(all, current.unknown_exempt_sids).await?;
                    let count = snapshot.apps.iter().filter(|a| a.exempted).count();
                    self.emit(Event::UwpLoopback(Arc::new(snapshot))).await;
                    self.emit(Event::Notice(format!(
                        "已为全部 {count} 个 UWP 应用开启回环豁免"
                    )))
                    .await;
                }
            },
            Maintain(action) => self.maintain(action).await?,
            RefreshMitmCa => {
                self.refresh_mitm_ca(true).await;
                if self.process.is_some() && crate::config::mitm::enabled(&self.catalog.control) {
                    let _ = self.apply(self.catalog.draft(), true).await;
                }
            }
            InstallMitmCaTrust => {
                ensure!(
                    self.page == Some(Page::Mitm),
                    "请在 MITM 设置中安装 CA 信任"
                );
                let work_dir =
                    CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current())?;
                let status = super::mitm::install_ca_trust(work_dir).await?;
                self.mitm_ca = status.clone();
                self.emit(Event::MitmCa(status)).await;
                if self.process.is_some() && crate::config::mitm::enabled(&self.catalog.control) {
                    let _ = self.apply(self.catalog.draft(), true).await;
                }
                self.emit(Event::Notice("已安装并信任本机 MITM CA".into()))
                    .await;
            }
            UninstallMitmCaTrust => {
                ensure!(
                    self.page == Some(Page::Mitm),
                    "请在 MITM 设置中移除 CA 信任"
                );
                let work_dir =
                    CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current())?;
                let status = super::mitm::uninstall_ca_trust(work_dir).await?;
                self.mitm_ca = status.clone();
                self.emit(Event::MitmCa(status)).await;
                if self.process.is_some() && crate::config::mitm::enabled(&self.catalog.control) {
                    let _ = self.apply(self.catalog.draft(), true).await;
                }
                self.emit(Event::Notice("已从系统移除本机 MITM CA 信任".into()))
                    .await;
            }
            LocalHttp(command) => {
                use super::mitm::capture::{Command, Recorder};
                match command {
                    Command::Start(port) => {
                        ensure!(self.page == Some(Page::Mitm), "请在 MITM 设置中开始测试");
                        ensure!(self.http_test.is_none(), "已存在测试会话，请先结束");
                        self.http_test = Some(Recorder::start(self.assets.clone(), port)?);
                    }
                    Command::Read(id, query) => self
                        .http_test
                        .as_ref()
                        .context("会话已结束")?
                        .request(id, query)?,
                    Command::Stop => self.end_http_test().await,
                }
            }
            Tool(request) => {
                ensure!(self.tool.is_none(), "请等待上一次内核工具操作完成");
                let selection = self
                    .process
                    .as_ref()
                    .filter(|_| matches!(request, super::tools::Tool::Probe { .. }))
                    .map(|p| p.selection_seq);
                use super::mitm::Request::{ReviewScript, RunScript};
                let local_scripts = match &request {
                    super::tools::Tool::Mitm(ReviewScript(_) | RunScript(_)) => {
                        ensure!(self.page == Some(Page::Mitm), "请在 MITM 设置中检查脚本");
                        self.catalog.control["mitm"]["script"].clone()
                    }
                    _ => Value::Null,
                };
                let work_dir = CoreFiles::work_dir(&self.ws, &self.catalog, self.catalog.current())
                    .unwrap_or_else(|_| self.ws.root.join("work"));
                let session = super::tools::Session {
                    local_scripts,
                    running: self
                        .process
                        .as_ref()
                        .map(|p| (p.api.clone(), p.files.clone())),
                    work_dir,
                    proxy_port: self.active_mixed_port(),
                    assets: self.assets.clone(),
                    current: self.catalog.current().to_owned(),
                };
                let probe_pool = self.listening().then(|| Arc::clone(&self.probe_pool));
                let custom_services = self.custom_services.clone();
                self.tool = Some(super::tools::Job {
                    origin: self.page,
                    ticket,
                    selection,
                    task: tokio::spawn(request.run(session, probe_pool, custom_services)),
                });
            }
            Check => {
                ensure!(self.catalog.has_profile(), "请先添加并选中订阅，再检查配置");
                let (cfg, _) = self
                    .catalog
                    .draft()
                    .compile_status_with_context(&self.ws, &self.compile_context())?;
                let files = CoreFiles::locate(&self.ws, &self.assets, &self.catalog)?;
                let inspector = files.inspector(self.process.as_ref()).await?;
                let report = inspector.preflight(&cfg).await?;
                self.emit(Event::Preflight(report.clone())).await;
                inspector.validate(&yaml(&cfg)?).await?;
                self.emit(Event::Notice(if report.is_empty() {
                    "配置已通过内核检查".into()
                } else {
                    "配置可加载，部分条目需核对，请查看内核设置".into()
                }))
                .await;
            }
            SystemProxy(true) => self.enable_proxy(true).await?,
            SystemProxy(false) => {
                if let Some(proxy) = self.proxy.clone() {
                    self.with_proxy_views(proxy.release()).await?;
                    self.proxy = None;
                } else {
                    self.release().await?;
                }
                let saved = self.remember_proxy(false);
                self.status().await;
                saved?;
            }
            Tun(on) => self.set_tun(on).await?,
            SetLoginItem(enabled) => {
                let result = crate::login::set_enabled(enabled).await;
                self.login_item = crate::login::is_enabled().await;
                self.status().await;
                result?;
            }
            Change(action) => {
                use super::events::Change as Edit;
                let submitted = matches!(
                    &action,
                    Edit::Write(_)
                        | Edit::Add(..)
                        | Edit::Aggregate { .. }
                        | Edit::WireGuard { .. }
                        | Edit::Source(..)
                        | Edit::Rename(..)
                ) || matches!(&action,Edit::Settings(p) if p.get("webdavUrl").is_some());
                self.change(action).await?;
                if ticket.is_some() {
                    return Ok(());
                } else if submitted {
                    self.emit(Event::Saved).await;
                }
            }
            View(page) => self.view(page, false).await?,
            ViewRoutes => self.view(Some(Page::Overview), true).await?,
            ProxyStates(names) => {
                if self.page == Some(Page::Proxies)
                    && *self.views.borrow() == Some(Page::Proxies)
                    && let Some(watch) = &mut self.proxy_watch
                    && watch.load(names).await?
                {
                    self.publish_proxies().await;
                }
            }
            Arrival(pid, code) => {
                if self.portrait.arrive(pid, code) {
                    self.portrait.save(&self.ws);
                    self.emit(self.portrait_event()).await;
                }
            }
            Probe(request) => self.start_service_probes(request).await,
            Refresh => {
                self.login_item = crate::login::is_enabled().await;
                self.refresh().await?;
            }
            BrowseLocal(id, section) => {
                let list = local::List::read(&self.catalog, &self.ws, id, section)?;
                self.emit(Event::Local(Arc::new(list))).await;
            }
            EditLocal(target, operation) => {
                let mut d = self.catalog.draft();
                target.apply(&mut d, &self.ws, &operation)?;
                self.apply(d, self.catalog.current() == target.id).await?;
                let list = local::List::read(&self.catalog, &self.ws, target.id, target.section)?;
                self.emit(Event::Local(Arc::new(list))).await;
                self.emit(Event::Notice("已保存本地订阅".into())).await;
            }
            MeshTargets => {
                let (cfg, _) = self
                    .catalog
                    .draft()
                    .compile_status_with_context(&self.ws, &self.compile_context())?;
                let targets = crate::config::mesh::targets(&cfg);
                self.emit(Event::MeshTargets(self.revision, targets.into()))
                    .await;
            }
            RuleOverrides { profile, global } => {
                let book = crate::config::rule_edits::Book::read(
                    &self.catalog,
                    &self.ws,
                    profile,
                    self.revision,
                )?;
                self.emit(Event::RuleOverrides(Arc::new(book), global))
                    .await;
            }
            ConnectionRules {
                profile,
                connection,
            } => {
                let book = crate::config::rule_edits::Book::read(
                    &self.catalog,
                    &self.ws,
                    profile,
                    self.revision,
                )?;
                self.emit(Event::ConnectionRules(Arc::new(book), connection))
                    .await;
            }
            Read(document) => {
                let text = if document == Document::Runtime {
                    let (cfg, _) = self
                        .catalog
                        .draft()
                        .compile_status_with_context(&self.ws, &self.compile_context())?;
                    yaml(&cfg)?
                } else {
                    self.catalog.read(&self.ws, &document)?
                };
                self.emit(Event::Editor(Editor {
                    document,
                    text,
                    revision: self.revision,
                }))
                .await;
            }
            Fetch(kind, item) => self.fetch(kind, item, false, ticket)?,
            RefreshItem(kind, id) => {
                let item = self.catalog.item(kind, &id)?.clone();
                if kind == Kind::Profile
                    && let Some(pid) = item["pluginId"].as_str().map(str::to_owned)
                {
                    let res = self.refresh_provider_plugin(&pid).await;
                    self.complete(ticket, res).await;
                } else if kind == Kind::Profile
                    && self.plugins.mesl_enabled()
                    && super::plugins::mesl::matches_url(string(&item, "url"))
                {
                    let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                    let mut session = super::plugins::mesl::load_session(&path);
                    if let Some(auth_data) = session.auth_data.clone().filter(|s| !s.is_empty()) {
                        let priority = crate::config::subscription_merge::protocol_priority(&item);
                        let client_meta = self.plugins.mesl_anytls_client().to_owned();
                        let res = match super::plugins::mesl::open_and_fetch(
                            &auth_data,
                            &priority,
                            &client_meta,
                        )
                        .await
                        {
                            Ok((new_url, yaml)) => {
                                super::plugins::mesl::ensure_logo(
                                    &super::plugins::PluginStore::profile_icon_path(&self.ws, &id),
                                )
                                .await;
                                self.apply_mesl_profile(Some(&id), "", new_url, yaml)
                                    .await
                                    .map(|_| ())
                            }
                            Err(err) => {
                                if super::plugins::mesl::is_auth_error(&err) {
                                    session.auth_data = None;
                                    let _ = super::plugins::mesl::save_session(&path, &session);
                                    self.emit_plugins().await;
                                    Err(anyhow::anyhow!(
                                        "MESL 登录状态已失效，请点击该订阅的「登录更新」重新登录：{err:#}"
                                    ))
                                } else {
                                    Err(anyhow::anyhow!("MESL 订阅刷新失败，请稍后重试：{err:#}"))
                                }
                            }
                        };
                        match res {
                            Ok(()) => {
                                self.emit_plugins().await;
                                self.emit(Event::Notice("MESL 订阅已重新开启并更新".into()))
                                    .await;
                                self.complete(ticket, Ok(())).await;
                            }
                            Err(err) => {
                                self.complete(ticket, Err(err)).await;
                            }
                        }
                    } else {
                        self.fetch(kind, item, false, ticket)?;
                    }
                } else {
                    self.fetch(kind, item, false, ticket)?;
                }
            }
            SelectProxy(group, name) => self.select_proxy(&group, &name).await?,
            Unfix(group) => self.select_proxy(&group, "").await?,
            ProfileNodes(serial, id, names) => self.profile_nodes(serial, id, names).await,
            Delay {
                serial,
                names,
                group,
            } => self.delay(serial, names, group)?,
            Purity { names, force } => self.start_purity(names, force).await?,
            CancelPurity => {
                self.cancel_purity();
                self.emit(Event::Purity(purity::Update::Done)).await;
            }
            ClearPurityCache => {
                self.reset_purity().await;
            }
            Close(id) => self.api()?.close(id.as_deref()).await?,
            ToggleRule(i, disabled) => {
                self.api()?.toggle_rule(i, disabled).await?;
                self.refresh_after_change("已更新规则").await;
            }
            UpdateProvider(kind, name) => {
                self.api()?.refresh_provider(&kind, &name).await?;
                self.reset_purity().await;
                self.refresh_after_change("已更新外部资源").await;
            }
            UpdateGeo => {
                ensure!(self.geo.is_none(), "地理数据正在更新");
                let api = self.api()?.clone();
                self.geo = Some(GeoJob {
                    ticket,
                    task: tokio::spawn(async move { api.update_geo().await }),
                });
            }
            Usage(range, dimension) => {
                self.report = (range, dimension);
                self.report().await?;
            }
            DecodeQr(bytes) => {
                let decoded = tokio::task::spawn_blocking(move || wireguard::decode_qr(&bytes))
                    .await
                    .context("二维码解析任务异常")??;
                self.emit(Event::Qr(decoded)).await;
            }
            Import(path) => {
                ensure!(self.process.is_none(), "请先停止内核再导入备份");
                let catalog = self.catalog.clone();
                let d = tokio::task::spawn_blocking(move || {
                    if path.is_dir() {
                        backup::import_dir(&path, &catalog)
                    } else {
                        backup::import_zip(
                            &storage::read_limited(&path, storage::ARCHIVE_LIMIT)?,
                            &catalog,
                        )
                    }
                })
                .await
                .context("导入备份任务异常")??;
                self.restore(d).await?;
            }
            ExportOverride(id, path) => {
                let text = self.catalog.read(&self.ws, &Document::Override(id))?;
                tokio::task::spawn_blocking(move || storage::export_new(&path, text.as_bytes()))
                    .await
                    .context("导出覆写任务异常")??;
                self.emit(Event::Notice("已导出覆写".into())).await;
            }
            Backup(path) => {
                let root = self.ws.root.clone();
                let catalog = self.catalog.clone();
                tokio::task::spawn_blocking(move || {
                    let bytes = backup::export_root(&root, &catalog)?;
                    storage::export_new(&path, &bytes)
                })
                .await
                .context("导出备份任务异常")??;
                self.emit(Event::Notice("已导出备份".into())).await;
            }
            Upload => {
                let root = self.ws.root.clone();
                let catalog = self.catalog.clone();
                let bytes =
                    tokio::task::spawn_blocking(move || backup::export_root(&root, &catalog))
                        .await
                        .context("打包备份任务异常")??;
                backup::upload(&self.catalog, bytes).await?;
                self.emit(Event::Notice("已上传 WebDAV 备份".into())).await;
            }
            Restore => {
                ensure!(self.process.is_none(), "请先停止内核再恢复");
                let zip = backup::download(&self.catalog).await?;
                let catalog = self.catalog.clone();
                let d = tokio::task::spawn_blocking(move || backup::import_zip(&zip, &catalog))
                    .await
                    .context("解析备份任务异常")??;
                self.restore(d).await?;
            }
            DnsQuery(host, kind) => {
                ensure!(
                    matches!(kind.as_str(), "A" | "AAAA" | "CNAME" | "TXT"),
                    "记录类型无效"
                );
                let text = self.api()?.dns_query(host.trim(), &kind).await?;
                self.emit(Event::DnsResult(if text.is_empty() {
                    "未返回 DNS 记录".into()
                } else {
                    text
                }))
                .await;
            }
        }
        Ok(())
    }

    async fn restore(&mut self, mut draft: Draft) -> Result<()> {
        ensure!(self.updating.is_empty(), "请等待订阅下载完成");
        draft.migrate_subscription_rules(&self.ws)?;
        draft.refresh_override_kinds(&self.ws);
        draft.compile_status_with_context(&self.ws, &self.compile_context())?;
        let saved = backup::export(&self.ws, &self.catalog)?;
        storage::atomic_write(
            &self
                .ws
                .root
                .join("backups")
                .join(format!("before-{}.zip", now())),
            &saved,
        )?;
        self.apply(draft, false).await?;
        self.emit(Event::Saved).await;
        self.emit(Event::Notice("已导入，原配置保存在 backups 目录".into()))
            .await;
        Ok(())
    }

    fn delay_settings(&self) -> (String, u64) {
        let url = self.catalog.app["delayTestUrl"]
            .as_str()
            .unwrap_or(DEFAULT_DELAY_TEST_URL)
            .to_owned();
        let ms = self.catalog.app["delayTestTimeout"]
            .as_u64()
            .unwrap_or(DEFAULT_DELAY_TEST_TIMEOUT);
        (url, ms)
    }

    fn cancel_purity(&mut self) {
        if let Some(task) = self.purity.take() {
            task.abort();
        }
        while self.purity_rx.try_recv().is_ok() {}
    }

    async fn reset_purity(&mut self) {
        self.cancel_purity();
        self.purity_store.clear();
        self.emit(Event::Purity(purity::Update::Reset)).await;
    }

    fn active_mixed_port(&self) -> Option<u16> {
        self.mixed_available()
            .then(|| {
                self.catalog.control["mixed-port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|&port| port > 0)
            })
            .flatten()
    }

    async fn start_purity(&mut self, mut names: Vec<String>, force: bool) -> Result<()> {
        ensure!(
            self.purity.as_ref().is_none_or(JoinHandle::is_finished),
            "已有纯净度检测正在运行"
        );
        let api = self.api()?.clone();
        let rpc = api.ipc()?.clone();
        ensure!(
            rpc.supports("probe.outboundIp") && rpc.supports("route.watch"),
            "当前内核不支持指定节点探测"
        );
        let model = api.topology().await?;
        names.sort_unstable();
        names.dedup();
        names.retain(|name| purity::eligible(&model, name));
        ensure!(!names.is_empty(), "没有可检测的节点，请刷新代理组");
        if !force {
            names.retain(|name| !self.purity_store.has_fresh_score(name));
            if names.is_empty() {
                self.emit(Event::Notice(
                    "全部节点已有近期结果，可点击分数重新检测".into(),
                ))
                .await;
                return Ok(());
            }
        }
        let enrich_details = force || names.len() == 1;
        self.emit(Event::Purity(purity::Update::Started(names.clone())))
            .await;
        let tx = self.purity_tx.clone();
        self.purity = Some(tokio::spawn(purity::run(rpc, names, enrich_details, tx)));
        Ok(())
    }

    fn delay(&mut self, serial: u64, names: Vec<String>, group: Option<String>) -> Result<()> {
        let api = self.api()?.clone();
        if let Some(task) = self.delay.take() {
            task.abort()
        }
        let tx = self.events.clone();
        let (default_url, ms) = self.delay_settings();
        let watch_proxies = self.proxy_watch.as_ref().map(|w| Arc::clone(&w.current));
        self.delay = Some(tokio::spawn(async move {
            if !names.is_empty() {
                let fetched = if watch_proxies.is_none() && group.is_some() {
                    api.topology().await.ok()
                } else {
                    None
                };
                let topology = watch_proxies.as_deref().or(fetched.as_ref());
                let plan = resolve_delay_plan(topology, group.as_deref(), &names, &default_url);
                if !plan.warmup_members.is_empty() {
                    dispatch_delays(&api, &plan.warmup_members, &plan.url, ms, serial, &tx).await;
                }
                dispatch_delays(&api, &names, &plan.url, ms, serial, &tx).await;
            }
            let _ = tx.send(Event::DelaysDone(serial)).await;
        }));
        Ok(())
    }

    pub(super) fn custom_service_map(&self) -> Arc<BTreeMap<ServiceId, CustomServiceSpec>> {
        Arc::new(
            self.custom_services
                .list()
                .iter()
                .map(|spec| (spec.service_id(), spec.clone()))
                .collect(),
        )
    }

    /// Unified `ServiceId`-based Overview probe entrypoint supporting both the
    /// 14 built-in services and user-defined custom services.
    pub(super) async fn start_service_probes(&mut self, request: ServiceRequest) {
        let runtime = self.process.as_ref().and_then(|process| {
            let port = u16::try_from(self.catalog.control["mixed-port"].as_u64()?).ok()?;
            (port != 0
                && self.show_routes
                && self.mixed_available()
                && *self.views.borrow() == Some(Page::Overview)
                && process.id() == Some(request.pid)
                && self.revision == request.revision)
                .then(|| (process.api.clone(), port))
        });
        if self.live.is_none()
            && let Some(rpc) = runtime
                .as_ref()
                .and_then(|(api, _)| api.rpc.clone())
                .filter(|r| r.supports("connection.watch"))
            && self.catalog.app["enableTrafficLogger"] != true
        {
            self.live = super::live::Live::start(rpc, None, false).await.ok();
        }
        let routes = self.live.as_ref().map(|live| {
            if live.routes.receiver_count() == 0 {
                live.routes.send_replace(Default::default());
            }
            live.routes.subscribe()
        });
        let custom_map = self.custom_service_map();
        self.probes
            .start_services(request, runtime, custom_map, self.events.clone(), routes);
    }

    async fn handle_custom_service(&mut self, action: CustomServiceAction) -> Result<()> {
        match action {
            CustomServiceAction::Save(spec) => {
                let saved = self.custom_services.upsert(spec)?;
                self.custom_services.save(&self.ws)?;
                self.emit_custom_services().await;
                self.emit(Event::Notice(format!("已保存自定义服务「{}」", saved.name)))
                    .await;
            }
            CustomServiceAction::Remove(slug) => {
                let removed = self.custom_services.remove(&slug)?;
                self.custom_services.save(&self.ws)?;
                self.emit_custom_services().await;
                self.emit(Event::Notice(format!(
                    "已移除自定义服务「{}」",
                    removed.name
                )))
                .await;
            }
            CustomServiceAction::Toggle(slug, enabled) => {
                self.custom_services.toggle(&slug, enabled)?;
                self.custom_services.save(&self.ws)?;
                self.emit_custom_services().await;
            }
            CustomServiceAction::Test {
                ticket,
                spec,
                proxy,
            } => {
                if let Some(prev) = self.custom_test_task.take() {
                    prev.abort();
                }
                let normalized = spec.normalize();
                if let Err(err) = normalized.validate() {
                    self.emit(Event::CustomServiceTestResult(
                        ticket,
                        Err(format!("{err:#}")),
                    ))
                    .await;
                    return Ok(());
                }
                if !self.listening() {
                    self.emit(Event::CustomServiceTestResult(
                        ticket,
                        Err("请先启动内核后再测试自定义服务".into()),
                    ))
                    .await;
                    return Ok(());
                }
                let target_proxy = proxy.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty());
                let rpc = self.process.as_ref().and_then(|p| p.api.rpc.clone());
                let pool = Arc::clone(&self.probe_pool);
                let mixed_port = self.active_mixed_port();
                let events = self.events.clone();
                self.custom_test_task = Some(tokio::spawn(async move {
                    let result = async move {
                        if let Some(node) = target_proxy {
                            let rpc = rpc.context("内核私有接口不可用")?;
                            let lease = pool.acquire_for_node(&rpc, &node).await?;
                            let client =
                                if !normalized.follow_redirects || !normalized.headers.is_empty() {
                                    lease.no_redirect_client()
                                } else {
                                    lease.client()
                                };
                            Ok::<_, anyhow::Error>(
                                super::probe::executor::probe_custom_service(client, &normalized)
                                    .await,
                            )
                        } else {
                            let port = mixed_port.context("本地代理端口未就绪，请检查混合端口")?;
                            let proxy_url = format!("http://127.0.0.1:{port}");
                            let timeout = Duration::from_millis(
                                u64::from(normalized.timeout_ms).saturating_add(2_000),
                            );
                            let follow =
                                normalized.follow_redirects && normalized.headers.is_empty();
                            let client = tokio::task::spawn_blocking(move || {
                                super::probe::executor::build_proxy_client(
                                    &proxy_url, timeout, follow,
                                )
                            })
                            .await
                            .context("探测客户端初始化中断")??;
                            Ok(
                                super::probe::executor::probe_custom_service(&client, &normalized)
                                    .await,
                            )
                        }
                    }
                    .await
                    .map_err(|e| format!("{e:#}"));
                    let _ = events
                        .send(Event::CustomServiceTestResult(ticket, result))
                        .await;
                }));
            }
        }
        Ok(())
    }

    async fn handle_filter_group(&mut self, action: FilterGroupAction) -> Result<()> {
        match action {
            FilterGroupAction::Save(rule) => {
                let saved = self.filter_groups.upsert(rule)?;
                self.filter_groups.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
                self.emit(Event::Notice(format!(
                    "已保存定时筛选代理组「{}」",
                    saved.name
                )))
                .await;
            }
            FilterGroupAction::SaveAndRun(rule) => {
                let saved = self.filter_groups.upsert(rule)?;
                self.filter_groups.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
                if self.listening() {
                    self.start_filter_run(&saved.id, true).await?;
                }
                self.emit(Event::Notice(format!(
                    "已保存定时筛选代理组「{}」并开始筛选",
                    saved.name
                )))
                .await;
            }
            FilterGroupAction::Remove(id) => {
                self.cancel_filter_task(&id);
                let removed = self.filter_groups.remove(&id)?;
                self.filter_states.remove_rule(&id);
                self.filter_groups.save(&self.ws)?;
                self.filter_states.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
                self.emit(Event::Notice(format!(
                    "已删除定时筛选代理组「{}」",
                    removed.name
                )))
                .await;
            }
            FilterGroupAction::Toggle(id, enabled) => {
                if !enabled {
                    self.cancel_filter_task(&id);
                }
                self.filter_groups.toggle_rule(&id, enabled)?;
                self.filter_groups.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
            }
            FilterGroupAction::ToggleGlobal(enabled) => {
                if !enabled {
                    self.cancel_all_filter_tasks();
                }
                self.filter_groups.toggle_global(enabled);
                self.plugins.toggle_dynamic_filter(enabled);
                self.filter_groups.save(&self.ws)?;
                self.plugins.save(&self.ws)?;
                self.emit_filter_groups().await;
                self.emit_plugins().await;
                self.reload_managed_override().await?;
            }
            FilterGroupAction::Run(id) => {
                self.start_filter_run(&id, true).await?;
            }
            FilterGroupAction::RunAll => {
                ensure!(self.listening(), "请先启动内核后再执行筛选");
                let ids: Vec<String> = self
                    .filter_groups
                    .active_for_profile(self.catalog.current())
                    .into_iter()
                    .map(|r| r.id.clone())
                    .collect();
                ensure!(!ids.is_empty(), "当前订阅没有已启用的定时筛选代理组");
                for id in ids {
                    self.start_filter_run(&id, true).await?;
                }
            }
            FilterGroupAction::Cancel(opt_id) => {
                match opt_id {
                    Some(id) => self.cancel_filter_task(&id),
                    None => self.cancel_all_filter_tasks(),
                }
                self.emit_filter_groups().await;
            }
        }
        Ok(())
    }

    fn cancel_filter_task(&mut self, rule_id: &str) {
        if let Some((_, cancel_tx, handle)) = self.filter_tasks.remove(rule_id) {
            let _ = cancel_tx.send(true);
            handle.abort();
        }
        self.filter_progress.remove(rule_id);
    }

    fn cancel_all_filter_tasks(&mut self) {
        for (_, (_, cancel_tx, handle)) in self.filter_tasks.drain() {
            let _ = cancel_tx.send(true);
            handle.abort();
        }
        self.filter_progress.clear();
    }

    async fn maybe_run_on_start_filters(&mut self) {
        if !self.listening()
            || !self.plugins.dynamic_filter_enabled()
            || !self.filter_groups.enabled
            || !self.catalog.has_profile()
        {
            return;
        }
        let profile_id = self.catalog.current().to_owned();
        if self.ran_on_start_profile.as_deref() == Some(profile_id.as_str()) {
            return;
        }
        self.ran_on_start_profile = Some(profile_id.clone());
        let ids: Vec<String> = self
            .filter_groups
            .active_for_profile(&profile_id)
            .into_iter()
            .filter(|r| r.run_on_start)
            .map(|r| r.id.clone())
            .collect();
        for id in ids {
            let _ = self.start_filter_run(&id, false).await;
        }
    }

    async fn start_filter_run(&mut self, rule_id: &str, manual: bool) -> Result<()> {
        ensure!(self.listening(), "请先启动内核后再执行节点筛选");
        ensure!(self.catalog.has_profile(), "请先选择订阅");
        let process = self.process.as_ref().context("内核未运行")?;
        let api = process.api.clone();
        let rpc = api.ipc()?.clone();
        let rule = self
            .filter_groups
            .rule(rule_id)
            .context("找不到该定时筛选规则")?
            .clone();
        self.cancel_filter_task(rule_id);
        self.next_filter_run_id = self.next_filter_run_id.wrapping_add(1).max(1);
        let run_id = self.next_filter_run_id;

        let profile_id = self.catalog.current().to_owned();
        let pool = Arc::clone(&self.probe_pool);
        let custom_services = self.custom_services.clone();
        let cache_snapshot = self.probe_cache.clone();
        let prev_state = self.filter_states.get(&profile_id, rule_id).cloned();
        let event_tx = self.filter_event_tx.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let rule_id_owned = rule.id.clone();

        self.filter_progress.insert(
            rule_id_owned.clone(),
            FilterRunProgress {
                running: true,
                completed: 0,
                total: 0,
            },
        );
        self.emit_filter_groups().await;

        let handle = tokio::spawn(async move {
            let result = async {
                let groups_raw = rpc.call("proxy.groups", json!({})).await?;
                let mut provider_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for node in array(&groups_raw, "nodes") {
                    if let Some(prov) = node["provider"].as_str().filter(|s| !s.is_empty()) {
                        let name = string(node, "name");
                        if !name.is_empty() && !is_internal_probe_group(name) {
                            provider_members
                                .entry(prov.to_owned())
                                .or_default()
                                .push(name.to_owned());
                        }
                    }
                }
                let topology = api.topology().await?;
                let (candidates, total_scope_count) =
                    super::filter::runner::collect_candidates_with_total(
                        &rule,
                        &topology,
                        &provider_members,
                    );
                let (prog_tx, mut prog_rx) = mpsc::channel(32);
                let bridge_tx = event_tx.clone();
                let bridge_rule_id = rule.id.clone();
                let bridge = tokio::spawn(async move {
                    while let Some(progress) = prog_rx.recv().await {
                        let _ = bridge_tx
                            .send(FilterEvent::Progress {
                                run_id,
                                rule_id: bridge_rule_id.clone(),
                                progress,
                            })
                            .await;
                    }
                });
                let outcome = super::filter::runner::run_filter_rule(
                    &rpc,
                    &pool,
                    &rule,
                    &profile_id,
                    candidates,
                    total_scope_count,
                    &custom_services,
                    &cache_snapshot,
                    prev_state.as_ref(),
                    manual,
                    Some(prog_tx),
                    Some(cancel_rx),
                )
                .await;
                let _ = bridge.await;
                outcome
            }
            .await;

            let _ = event_tx
                .send(FilterEvent::Finished {
                    run_id,
                    rule_id: rule_id_owned,
                    profile_id,
                    manual,
                    result: Box::new(result),
                })
                .await;
        });

        self.filter_tasks
            .insert(rule_id.to_owned(), (run_id, cancel_tx, handle));
        Ok(())
    }

    async fn handle_filter_event(&mut self, event: FilterEvent) {
        match event {
            FilterEvent::Progress {
                run_id,
                rule_id,
                progress,
            } => {
                if self
                    .filter_tasks
                    .get(&rule_id)
                    .is_some_and(|(active_id, _, _)| *active_id == run_id)
                {
                    self.filter_progress.insert(rule_id, progress);
                    self.emit_filter_groups().await;
                }
            }
            FilterEvent::Finished {
                run_id,
                rule_id,
                profile_id,
                manual,
                result,
            } => {
                if !self
                    .filter_tasks
                    .get(&rule_id)
                    .is_some_and(|(active_id, _, _)| *active_id == run_id)
                {
                    return;
                }
                self.filter_tasks.remove(&rule_id);
                self.filter_progress.remove(&rule_id);
                match *result {
                    Ok(outcome) => {
                        let ts = now();
                        for (node, ms) in &outcome.delays {
                            self.probe_cache
                                .record_delay(&outcome.profile_id, node, *ms, ts);
                        }
                        let current_matches = outcome.profile_id == self.catalog.current();
                        for res in &outcome.probe_results {
                            self.probe_cache
                                .record_probe_result(&outcome.profile_id, res, ts);
                            if current_matches
                                && let Some(exit) = &res.exit
                                && exit.ip.is_some()
                            {
                                let measured =
                                    Box::new(purity::Measurement::from_report(exit.clone()));
                                self.purity_store
                                    .insert(res.node.clone(), Ok(measured.clone()));
                                self.emit(Event::Purity(purity::Update::Measured(
                                    res.node.clone(),
                                    Ok(measured),
                                )))
                                .await;
                            }
                        }
                        let _ = self.probe_cache.save(&self.ws);

                        let matched_count = outcome.next_state.matched_count();
                        let total_candidates = outcome.next_state.last_candidate_count;
                        let live_prev = self
                            .filter_states
                            .get(&outcome.profile_id, &outcome.rule_id);
                        let last_applied = live_prev
                            .map_or(0, |s| s.last_applied_at)
                            .max(outcome.next_state.last_applied_at);
                        let had_pending = live_prev.is_some_and(|s| s.pending_apply);
                        let mut next_state = outcome.next_state;
                        next_state.last_applied_at = last_applied;
                        next_state.pending_apply = had_pending || outcome.membership_changed;
                        let needs_apply = next_state.pending_apply;
                        self.filter_states
                            .set(&outcome.profile_id, &outcome.rule_id, next_state);
                        let _ = self.filter_states.save(&self.ws);

                        let active_rule = self
                            .filter_groups
                            .rule(&rule_id)
                            .filter(|r| {
                                self.plugins.dynamic_filter_enabled()
                                    && self.filter_groups.enabled
                                    && r.enabled
                                    && r.applies_to_profile(&outcome.profile_id)
                            })
                            .cloned();

                        if let Some(rule) = active_rule {
                            let debounce_ms =
                                i64::from(rule.min_apply_interval_secs).saturating_mul(1000);
                            let debounce_ok =
                                manual || ts.saturating_sub(last_applied) >= debounce_ms;
                            if current_matches && self.listening() && needs_apply && debounce_ok {
                                match self.reload_managed_override().await {
                                    Ok(()) => {
                                        self.filter_states.mark_pending_applied(
                                            &outcome.profile_id,
                                            &self.filter_groups,
                                            Some(&rule_id),
                                            now(),
                                        );
                                        let _ = self.filter_states.save(&self.ws);
                                    }
                                    Err(err) => {
                                        self.emit(Event::Failure(format!(
                                            "应用定时筛选代理组失败：{err:#}"
                                        )))
                                        .await;
                                    }
                                }
                            }
                            if manual {
                                self.emit(Event::Notice(format!(
                                    "「{}」筛选完成，匹配 {matched_count} / {total_candidates} 个节点",
                                    rule.name
                                )))
                                .await;
                            }
                        }
                        self.emit_filter_groups().await;
                        self.emit_plugins().await;
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if !msg.contains("已取消") {
                            let mut state = self
                                .filter_states
                                .get(&profile_id, &rule_id)
                                .cloned()
                                .unwrap_or_default();
                            state.last_run_at = now();
                            state.last_error = Some(msg.clone());
                            self.filter_states.set(&profile_id, &rule_id, state);
                            let _ = self.filter_states.save(&self.ws);
                            if manual {
                                self.emit(Event::Failure(format!("定时筛选失败：{msg}")))
                                    .await;
                            }
                        }
                        self.emit_filter_groups().await;
                    }
                }
            }
        }
    }
}

fn hydrate_purity_store(cache: &NodeProbeCache, profile_id: &str, store: &mut purity::Store) {
    store.clear();
    let Some(records) = cache.profile_records(profile_id) else {
        return;
    };
    let now_ms = now();
    const PURITY_TTL_MS: i64 = 30 * 60 * 1000;
    for name in records.keys() {
        if let Some(m) = cache.to_purity_measurement(profile_id, name, PURITY_TTL_MS, now_ms) {
            store.insert(name.clone(), Ok(Box::new(m)));
        }
    }
}

const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_DELAY_TEST_TIMEOUT: u64 = 8000;
const DELAY_CONCURRENCY: usize = 32;

#[derive(Debug, PartialEq, Eq)]
struct DelayPlan {
    warmup_members: Vec<String>,
    url: String,
}

fn resolve_delay_plan(
    proxies: Option<&Proxies>,
    group: Option<&str>,
    names: &[String],
    default_url: &str,
) -> DelayPlan {
    if names.len() == 1
        && let Some(target) = names.first()
        && let Some(proxy) = proxies.and_then(|p| p.proxies.get(target))
        && proxy.is_auto_group()
        && !proxy.all.is_empty()
    {
        let mut seen = HashSet::new();
        let warmup_members = proxy
            .all
            .iter()
            .filter(|member| {
                member.as_str() != target.as_str()
                    && !is_internal_probe_group(member)
                    && seen.insert(member.as_str())
            })
            .cloned()
            .collect();
        return DelayPlan {
            warmup_members,
            url: proxy.effective_test_url(default_url).to_owned(),
        };
    }
    let url = group
        .and_then(|g| proxies?.proxies.get(g))
        .map_or(default_url, |proxy| proxy.effective_test_url(default_url))
        .to_owned();
    DelayPlan {
        warmup_members: Vec::new(),
        url,
    }
}

async fn dispatch_delays(
    api: &Api,
    names: &[String],
    url: &str,
    ms: u64,
    serial: u64,
    tx: &mpsc::Sender<Event>,
) {
    if names.is_empty() {
        return;
    }
    if let Some(rpc) = api.rpc.as_ref().filter(|r| r.supports("delay.run")) {
        let mut pending = names.iter().cloned().collect::<HashSet<_>>();
        let _ = run_delays(rpc, names, url, ms, &mut pending, tx, |name, ms| {
            Event::Delay(serial, name, ms)
        })
        .await;
    } else {
        stream::iter(names.iter().cloned())
            .for_each_concurrent(DELAY_CONCURRENCY, |name| {
                let tx = tx.clone();
                async move {
                    let result = api.test_delay(&name, url, ms).await.unwrap_or_default();
                    let _ = tx.send(Event::Delay(serial, name, result)).await;
                }
            })
            .await;
    }
}

async fn run_delays(
    rpc: &super::process::rpc::Rpc,
    names: &[String],
    url: &str,
    ms: u64,
    pending: &mut HashSet<String>,
    tx: &mpsc::Sender<Event>,
    event: impl Fn(String, u32) -> Event,
) -> Result<()> {
    let ms = ms.clamp(500, 20000);
    if rpc.supports("delay.run") {
        let mut feed = rpc
            .subscribe(
                "delay.run",
                json!({"proxies":names,"url":url,"timeout":ms,"concurrency":DELAY_CONCURRENCY}),
            )
            .await?;
        while !pending.is_empty() {
            for item in
                tokio::time::timeout(Duration::from_millis(ms + 3000), feed.next()).await??
            {
                match string(&item, "type") {
                    "result" => {
                        let name = string(&item, "name");
                        let value = item["value"].as_i64().context("测速结果缺失")?;
                        if pending.remove(name) {
                            tx.send(event(name.into(), u32::try_from(value).unwrap_or_default()))
                                .await
                                .map_err(|_| anyhow::anyhow!("测速已取消"))?;
                        }
                    }
                    "done" => return Ok(()),
                    _ => anyhow::bail!("未知测速事件"),
                }
            }
        }
        return Ok(());
    }
    let mut results = stream::iter(names.iter().cloned())
        .map(|name| async move {
            let value = rpc
                .call(
                    "delay.test",
                    json!({"proxy": &name, "url": url, "timeout": ms}),
                )
                .await
                .ok()
                .and_then(|reply| reply["value"].as_i64())
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            (name, value)
        })
        .buffer_unordered(DELAY_CONCURRENCY);
    while let Some((name, value)) = results.next().await {
        if pending.remove(&name) {
            tx.send(event(name, value))
                .await
                .map_err(|_| anyhow::anyhow!("测速已取消"))?;
        }
    }
    Ok(())
}

fn merge_settings(to: &mut Value, patch: Value) -> Result<()> {
    crate::config::compile::merge(to, patch, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rule_edits_save_both_scopes_atomically_and_reject_stale_changes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, mut events) = mpsc::channel(128);
        let (client, _commands) = Client::capture();
        let mut service = Service::new(ws, tmp.path().into(), tx, client.views.subscribe())?;
        service
            .change(Change::Add(
                Kind::Profile,
                json!({"name":"demo"}),
                "rules: ['MATCH,DIRECT']".into(),
            ))
            .await?;
        let profile = service.catalog.current().to_owned();
        service
            .handle(Action::RuleOverrides {
                profile: profile.clone(),
                global: true,
            })
            .await?;
        let mut opened = false;
        while let Ok(event) = events.try_recv() {
            if let Event::RuleOverrides(book, true) = event {
                assert_eq!(book.profile, profile);
                assert_eq!(book.revision, service.revision);
                assert_eq!(&*book.base[0], "MATCH,DIRECT");
                opened = true;
            }
        }
        assert!(opened);
        let revision = service.revision;
        let update = |local: &str| Change::RuleOverrides {
            profile: profile.clone(),
            revision,
            global: Some("prepend: ['DOMAIN,global,DIRECT']".into()),
            local: Some(local.into()),
            binding: None,
            override_text: None,
        };
        assert!(service.change(update("append: 42")).await.is_err());
        assert!(
            service
                .ws
                .read(&service.catalog.path(&Document::GlobalRules)?)?
                .is_none()
        );
        service
            .change(update("prepend: ['DOMAIN,local,REJECT']"))
            .await?;
        assert!(service.change(update("{}")).await.is_err());
        assert_eq!(
            service.catalog.draft().compile(&service.ws)?["rules"],
            json!([
                "DOMAIN,local,REJECT",
                "DOMAIN,global,DIRECT",
                "MATCH,DIRECT"
            ])
        );
        Ok(())
    }

    #[tokio::test]
    async fn mesh_changes_validate_and_guard_the_selected_profile() -> Result<()> {
        use crate::config::mesh::Field;
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, mut events) = mpsc::channel(128);
        let (client, _commands) = Client::capture();
        let mut service = Service::new(ws, tmp.path().into(), tx, client.views.subscribe())?;
        let save = |rev, field, text: &str| Change::Tailscale(rev, field, text.into());
        for (field, value) in [
            (Field::ControlUrl, "ftp://server"),
            (Field::ControlUrl, "http://user:password@server"),
            (Field::ControlUrl, "http://"),
            (Field::ControlUrl, "https:///server"),
            (Field::Hostname, "-not-a-name"),
            (Field::AuthKey, "bad secret"),
            (Field::Tcp, "1"),
            (Field::Udp, "0"),
            (Field::Tcp, "80,65536"),
            (Field::Udp, "53,abc"),
            (Field::Proxy, "no profile"),
        ] {
            assert!(
                service
                    .change(save(service.revision, field, value))
                    .await
                    .is_err()
            );
        }
        service
            .change(Change::Add(
                Kind::Profile,
                json!({"name":"local"}),
                "rules: []\nproxies: [{name: hop, type: http}]".into(),
            ))
            .await?;
        service.handle(Action::MeshTargets).await?;
        let mut loaded = false;
        while let Ok(event) = events.try_recv() {
            if let Event::MeshTargets(revision, targets) = event {
                assert_eq!(revision, service.revision);
                assert_eq!(targets[0].name, "hop");
                loaded = true;
            }
        }
        assert!(loaded);
        let old = service.revision;
        for (field, value) in [
            (Field::Hostname, " laptop "),
            (Field::ControlUrl, "http://127.0.0.1:8000"),
            (Field::AuthKey, "test-only"),
            (Field::Tcp, "443，80, 443"),
            (Field::Udp, "1 65535"),
            (Field::Proxy, "hop"),
        ] {
            service.change(save(service.revision, field, value)).await?;
        }
        assert!(service.change(save(old, Field::Proxy, "")).await.is_err());
        let local = Catalog::load(&service.ws)?;
        let ts = &local.control["mesh"]["tailscale"];
        assert_ne!(ts["enable"], true);
        assert_eq!(ts["hostname"], "laptop");
        assert_eq!(ts["control-url"], "http://127.0.0.1:8000");
        assert_eq!(ts["auth-key"], "test-only");
        assert_eq!(ts["inbound"], json!({"tcp":[80,443],"udp":[1,65535]}));
        service
            .change(save(service.revision, Field::Tcp, ""))
            .await?;
        assert_eq!(
            service.catalog.control["mesh"]["tailscale"]["inbound"],
            json!({"tcp":[],"udp":[1,65535]})
        );
        assert_eq!(crate::config::mesh::dialer(&local), "hop");
        Ok(())
    }

    #[test]
    fn delay_defaults_match_flclash() {
        assert_eq!(
            DEFAULT_DELAY_TEST_URL,
            "https://www.gstatic.com/generate_204"
        );
        assert_eq!(DEFAULT_DELAY_TEST_TIMEOUT, 8000);
        assert_eq!(DELAY_CONCURRENCY, 32);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar and GNOME settings schemas"]
    async fn loopback_login_resumes_matching_system_proxy() -> Result<()> {
        use super::super::proxy::with_test_proxy;
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, mut events) = mpsc::channel(128);
        let (client, _commands) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.change(Change::Add(
            Kind::Profile,
            json!({"name":"isolated"}),
            "rules: ['MATCH,DIRECT']".into(),
        ))
        .await?;
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
            .local_addr()?
            .port();
        s.catalog.control["mixed-port"] = json!(port);
        s.catalog.app["loginSystemProxy"] = json!(true);
        let launch = crate::login::Launch::plan(&s.catalog.app, true);
        with_test_proxy(port, async {
            let mut other = s.catalog.clone();
            other.control["mixed-port"] = json!(if port == 7890 { 7891 } else { 7890 });
            assert!(Lease::preflight(&other, false).await.is_err());
            other.control["mixed-port"] = json!(port);
            other.app["sysProxy"]["mode"] = json!("auto");
            assert!(Lease::preflight(&other, false).await.is_err());
            s.start_with_network(launch.system_proxy, launch.tun)
                .await?;
            let mut ready = None;
            while let Ok(event) = events.try_recv() {
                if let Event::Ready(status) = event {
                    ready = Some(status);
                }
            }
            assert!(ready.is_some_and(|status| status.system_proxy && status.mixed_ready));
            assert_eq!(s.catalog.app["sysProxy"]["enable"], false);
            s.handle(Action::SystemProxy(false)).await?;
            assert!(s.proxy.is_none());
            s.stop().await
        })
        .await
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar, isolated system proxy"]
    async fn loopback_proxy_choice_survives_app_restart() -> Result<()> {
        use super::super::proxy::with_test_proxy;
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let before = Catalog::load(&ws)?;
        let mut draft = before.draft();
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
            .local_addr()?
            .port();
        draft.catalog.control["mixed-port"] = json!(port);
        draft.catalog.app["autoCheckUpdate"] = json!(false);
        draft.catalog.app["autoStartCore"] = json!(true);
        draft.add(
            Kind::Profile,
            json!({"name":"isolated"}),
            "rules: ['MATCH,DIRECT']\n".into(),
        )?;
        draft.save_indices(&before)?;
        ws.stage(&draft.changes)?.commit()?;
        let (tx, _events) = mpsc::channel(256);
        let (client, commands) = Client::capture();
        let views = client.views.subscribe();
        drop(client);
        let open = |ws| Service::new(ws, storage::assets()?, tx.clone(), views.clone());
        with_test_proxy(async {
            let mut s = open(ws)?;
            s.start().await?;
            assert!(s.proxy.is_none());
            s.handle(Action::SystemProxy(true)).await?;
            assert!(s.proxy.is_some());
            let pid = s.process.as_ref().unwrap().id();
            s.reconnect_proxy().await?;
            assert!(s.proxy.is_some());
            let settings = |patch: Value| Change::Settings(json!({"sysProxy":patch}));
            s.change(settings(json!({"mode":"auto"}))).await?;
            assert_eq!(Catalog::load(&s.ws)?.app["sysProxy"]["mode"], "auto");
            let original = Arc::downgrade(s.proxy.as_ref().unwrap());
            s.change(settings(
                json!({"pacScript":"function FindProxyForURL(){return 'DIRECT'}"}),
            ))
            .await?;
            assert!(original.upgrade().is_none());
            let pac = s.proxy.clone().unwrap();
            let journal = tmp.path().join(".pending");
            std::fs::create_dir(&journal)?;
            let error = s
                .change(settings(json!({"mode":"manual"})))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("尚未回滚"));
            std::fs::remove_dir(&journal)?;
            assert!(Arc::ptr_eq(&pac, s.proxy.as_ref().unwrap()));
            assert!(s.pending_proxy.is_none());
            assert_eq!(s.catalog.app["sysProxy"]["mode"], "auto");
            drop(pac);
            s.change(settings(json!({"mode":"manual"}))).await?;
            s.change(settings(json!({"bypass":["localhost"]}))).await?;
            assert_eq!(
                Catalog::load(&s.ws)?.app["sysProxy"]["bypass"],
                json!(["localhost"])
            );
            assert!(
                s.change(Change::Set(json!({"mixed-port":0})))
                    .await
                    .is_err()
            );
            assert_eq!(pid, s.process.as_ref().unwrap().id());
            s.stop().await?;
            assert!(s.proxy.is_none());
            assert_eq!(Catalog::load(&s.ws)?.app["sysProxy"]["enable"], true);
            drop(s);

            let mut s = open(Workspace::open(tmp.path().to_owned())?)?;
            s.run(commands).await;
            assert!(s.listening() && s.proxy.is_some());
            s.handle(Action::Restart).await?;
            assert!(s.proxy.is_some());
            s.stop().await?;
            // The nested mock starts with a different app's proxy in place.
            with_test_proxy(s.start()).await?;
            assert!(s.listening() && s.proxy.is_none());
            s.stop().await?;
            s.start().await?;
            assert!(s.proxy.is_some());
            s.handle(Action::SystemProxy(false)).await?;
            assert_eq!(Catalog::load(&s.ws)?.app["sysProxy"]["enable"], false);
            s.handle(Action::Restart).await?;
            assert!(s.listening() && s.proxy.is_none());
            s.stop().await
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_explicit_network_maintenance_and_traffic_reset() -> Result<()> {
        use super::super::{loopback, maintenance::Maintenance::*};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::timeout,
        };
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().to_owned())?;
        let (core, port) = loopback::start_in(&ws, json!({"rules":["MATCH,DIRECT"]})).await?;
        let (client, _) = Client::capture();
        let (tx, _rx) = mpsc::channel(32);
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.record_state();
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let (mut a, mut b) = loopback::pair(port, &server).await?;
        for action in [
            ClearDns,
            FlushFakeIp,
            ResetResolvers,
            Network {
                servers: "127.0.0.1:53".into(),
                interface: false,
            },
        ] {
            s.handle(Action::Maintain(action)).await?;
        }
        // TCP receipt can precede the relay publishing its counters.
        async fn wait_for_upload(s: &Service, bytes: u64) -> Result<()> {
            let mut feed = s
                .api()?
                .ipc()?
                .subscribe("traffic.watch", json!({"intervalMs":100}))
                .await?;
            timeout(Duration::from_secs(3), async {
                let mut totals = feed.snapshot.take();
                while totals["totalUp"].as_u64().unwrap_or_default() < bytes {
                    totals = feed.next().await?.pop().context("缺少流量样本")?;
                }
                anyhow::Ok(())
            })
            .await??;
            Ok(())
        }
        a.write_all(&[9; 4096]).await?;
        timeout(Duration::from_secs(2), b.read_exact(&mut [0; 4096])).await??;
        wait_for_upload(&s, 4096).await?;
        s.handle(Action::Maintain(ResetTraffic)).await?;
        let before = s.portrait.snapshot();
        assert!(before.upload >= 4096);
        let totals = s
            .api()?
            .ipc()?
            .subscribe("traffic.watch", json!({}))
            .await?;
        assert_eq!(totals.snapshot["totalUp"], 0);
        a.write_all(&[9; 128]).await?;
        timeout(Duration::from_secs(2), b.read_exact(&mut [0; 128])).await??;
        wait_for_upload(&s, 128).await?;
        s.handle(Action::Maintain(ResetTraffic)).await?;
        assert!(s.portrait.snapshot().upload >= before.upload + 128);
        s.handle(Action::Maintain(Network {
            servers: String::new(),
            interface: true,
        }))
        .await?;
        assert_eq!(
            timeout(Duration::from_secs(2), b.read(&mut [0; 1])).await??,
            0
        );
        for action in [
            ReleaseMemory,
            Pressure { critical: false },
            Pressure { critical: true },
        ] {
            s.handle(Action::Maintain(action)).await?;
        }
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_profile_import_preview_and_private_exports() -> Result<()> {
        use crate::engine::profiles::Request;
        use age::secrecy::ExposeSecret;
        use base64::{Engine, engine::general_purpose::STANDARD};
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (tx, mut events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        let text = STANDARD
            .encode("trojan://private@127.0.0.1:1234#one\nsocks5://127.0.0.1:2345#one\ninvalid\n");
        s.handle(Action::Profile(Request::Preview {
            serial: 42,
            text: text.clone(),
            key: String::new(),
        }))
        .await?;
        let Some(Event::ProfilePreview(42, note)) = events.recv().await else {
            anyhow::bail!("missing preview")
        };
        assert!(
            note.contains("节点 2 个") && note.contains("第 3 行") && !note.contains("private"),
            "{note}"
        );
        s.change(Change::Add(Kind::Profile, json!({"name":"example"}), text))
            .await?;
        let id = s.catalog.current().to_owned();
        let doc = crate::config::Document::Profile(id.clone());
        let stored = s.catalog.read(&s.ws, &doc)?;
        let parsed = crate::config::parse(&stored)?;
        assert_ne!(parsed["proxies"][0]["name"], parsed["proxies"][1]["name"]);
        assert!(
            s.change(Change::Write(Editor {
                document: doc.clone(),
                text: "<html>".into(),
                revision: s.revision
            }))
            .await
            .is_err()
        );
        assert_eq!(stored, s.catalog.read(&s.ws, &doc)?);
        for (file_name, format) in [
            (
                "links.txt",
                crate::engine::profiles::ExportFormat::ShareLinks,
            ),
            (
                "expanded.yaml",
                crate::engine::profiles::ExportFormat::SubscriptionYaml,
            ),
            (
                "compiled.yaml",
                crate::engine::profiles::ExportFormat::CompiledYaml,
            ),
        ] {
            let path = tmp.path().join(file_name);
            let req = Request::Export {
                id: id.clone(),
                path: path.clone(),
                format,
            };
            s.handle(Action::Profile(req.clone())).await?;
            let file = std::fs::read_to_string(path)?;
            match format {
                crate::engine::profiles::ExportFormat::ShareLinks => {
                    assert!(file.contains("trojan://") && file.lines().count() == 2);
                }
                crate::engine::profiles::ExportFormat::SubscriptionYaml => {
                    assert_eq!(crate::config::parse(&file)?["rules"], parsed["rules"]);
                }
                crate::engine::profiles::ExportFormat::CompiledYaml => {
                    let compiled = crate::config::parse(&file)?;
                    assert_eq!(compiled["rules"], parsed["rules"]);
                    assert!(compiled.get("mesh").is_none());
                    assert!(compiled.get("mitm").is_none());
                }
            }
            assert!(s.handle(Action::Profile(req)).await.is_err());
        }
        let inspector = s.inspector().await?;
        #[allow(deprecated)]
        let sk = age::x25519::Identity::generate();
        let ciphertext = age::encrypt_and_armor(&sk.to_public(), stored.as_bytes())?;
        let item = json!({"ageSecretKey":sk.to_string().expose_secret()});
        assert_eq!(inspector.plain(&ciphertext, &item).await?, stored);
        assert!(inspector.plain(&ciphertext, &json!({})).await.is_err());
        let sk = age::pq::Identity::generate();
        let ciphertext = age::encrypt_and_armor(&sk.to_public(), stored.as_bytes())?;
        let item = json!({"ageSecretKey":sk.to_string().expose_secret()});
        assert_eq!(
            crate::config::parse(&inspector.plain(&ciphertext, &item).await?)?,
            parsed
        );
        let core_files = CoreFiles::locate(&s.ws, &s.assets, &s.catalog)?;
        let mut cfg = parsed;
        isolate(&mut cfg);
        cfg["dns"] = json!({"enable":false});
        core_files.write_config(&yaml(&cfg)?)?;
        s.process = Some(Process::start(core_files).await?);
        s.handle(Action::Profile(Request::Definition("one".into())))
            .await?;
        let mut found = false;
        while let Ok(e) = events.try_recv() {
            if let Event::Detail(_, body) = e {
                found = body.contains("private");
            }
        }
        assert!(found);
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_mitm_leaving_core_settings_stops_the_test_proxy() -> Result<()> {
        use super::super::mitm::capture::Command;
        use tokio::net::{TcpListener, TcpStream};
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let target = server.local_addr()?.port();
        let (tx, mut events) = mpsc::channel(48);
        let (client, rx) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.catalog.app["autoCheckUpdate"] = json!(false);
        s.catalog.app["autoStartCore"] = json!(false);
        let exercise = async move {
            for page in [Some(Page::Proxies), None] {
                client.send(Action::View(Some(Page::Mitm)))?;
                client.send(Action::LocalHttp(Command::Start(target)))?;
                let port = loop {
                    match events.recv().await.unwrap() {
                        Event::LocalHttp(Some(report)) => break report.port,
                        Event::Failure(message) => anyhow::bail!(message),
                        _ => {}
                    }
                };
                let address = ("127.0.0.1", port);
                drop(TcpStream::connect(address).await?);
                client.send(Action::View(page))?;
                while !matches!(events.recv().await.unwrap(), Event::LocalHttp(None)) {}
                while TcpStream::connect(address).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            let ((), result) = tokio::join!(s.run(rx), exercise);
            result
        })
        .await??;
        assert!(s.http_test.is_none());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_geo_pending_allows_refresh_and_stop() -> Result<()> {
        use crate::engine::loopback::start_in;
        let tmp = tempfile::tempdir()?;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", server.local_addr()?);
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (core, _) = start_in(&ws,json!({
            "geox-url":{"mmdb":format!("{url}/mmdb"),"asn":format!("{url}/asn"),"geosite":format!("{url}/site")},
            "rules":["MATCH,DIRECT"]
        })).await?;
        let (tx, mut events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.catalog.app["autoCheckUpdate"] = json!(false);
        s.catalog.app["autoStartCore"] = json!(false);
        let (commands, rx) = mpsc::channel(8);
        let exercise = async {
            commands.send((Action::UpdateGeo, Some(1))).await.unwrap();
            let _pending = server.accept().await?;
            commands.send((Action::UpdateGeo, Some(2))).await.unwrap();
            commands.send((Action::Refresh, Some(3))).await.unwrap();
            commands.send((Action::Stop, Some(4))).await.unwrap();
            for (ticket, ok) in [(2, false), (3, true), (1, false), (4, true)] {
                loop {
                    if let Event::Completed(id, result) = events.recv().await.unwrap() {
                        assert_eq!((id, result.is_ok()), (ticket, ok));
                        break;
                    }
                }
            }
            drop(commands);
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            let ((), result) = tokio::join!(s.run(rx), exercise);
            result
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_listener_recovers_without_a_change_in_faults() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().to_owned())?;
        let (mut core, port) =
            crate::engine::loopback::start_in(&ws, json!({"rules":["MATCH,REJECT"]})).await?;
        let (tx, _events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.catalog.control["mixed-port"] = json!(port);
        core.verify(&s.catalog.control, MixedPort::Required).await?;
        s.process = Some(core);
        assert!(s.mixed_available());
        let rpc = s.api()?.ipc()?.clone();
        tokio::time::timeout(Duration::from_secs(5), async {
            for (method, ready) in [("engine.stop",false),("engine.start",true)] {
                rpc.call(method, json!({})).await?;
                loop {
                    let signal = s.process.as_mut().unwrap().next_signal().await;
                    let health = matches!(&signal, Signal::Health(state) if (state["state"] == "running") == ready);
                    let result = s.core_signal(signal, &mut None).await;
                    if health {
                        assert_eq!(result.is_ok(), ready);
                        break;
                    }
                }
                assert!(s.process.as_ref().unwrap().faults.is_empty());
                assert_eq!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok(), ready);
                assert_eq!(s.mixed_available(), ready);
            }
            anyhow::Ok(())
        }).await??;
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_selection_keeps_watch_and_pins_without_delta() -> Result<()> {
        use crate::engine::loopback::start_in;
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (core, _) = start_in(
            &ws,
            json!({
                "proxy-groups":[{"name":"A","type":"select","proxies":["DIRECT","REJECT"]},
                                {"name":"Smart","type":"smart","proxies":["DIRECT","REJECT"],
                                 "url":"http://127.0.0.1:1","interval":0}],
                "rules":["MATCH,DIRECT"]
            }),
        )
        .await?;
        let (tx, _events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.view(Some(Page::Proxies), false).await?;
        let id = s.proxy_watch.as_ref().unwrap().subscription_id();
        for name in ["DIRECT", "DIRECT", "", ""] {
            s.select_proxy("Smart", name).await?;
            let watch = s.proxy_watch.as_ref().unwrap();
            assert_eq!(watch.subscription_id(), id);
            assert_eq!(watch.current.proxies["Smart"].fixed.as_deref(), Some(name));
        }
        s.select_proxy("A", "REJECT").await?;
        let watch = s.proxy_watch.as_mut().unwrap();
        assert_eq!(watch.subscription_id(), id);
        assert_eq!(watch.current.proxies["A"].now, "REJECT");
        let rows = watch.next().await;
        watch.apply(rows).await?;
        assert_eq!(watch.current.proxies["A"].now, "REJECT");
        // A controller selection is delivered independently of the UI request path.
        s.api()?.select("Smart", "DIRECT").await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while s.proxy_watch.as_ref().unwrap().current.proxies["Smart"]
                .fixed
                .as_deref()
                != Some("DIRECT")
            {
                let signal = s.process.as_mut().unwrap().next_signal().await;
                s.core_signal(signal, &mut None).await?;
            }
            anyhow::Ok(())
        })
        .await??;
        assert_eq!(s.proxy_watch.as_ref().unwrap().subscription_id(), id);
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_provider_view_follows_initial_load_and_updates() -> Result<()> {
        use crate::engine::loopback::start_in;
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("work/nodes.yaml");
        std::fs::create_dir_all(file.parent().unwrap())?;
        std::fs::write(
            &file,
            "proxies: [{name: a, type: http, server: 127.0.0.1, port: 1}]",
        )?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (core, _) = start_in(
            &ws,
            json!({
                "proxy-providers":{"P":{"type":"file","path":"./nodes.yaml"}},
                "proxy-groups":[{"name":"A","type":"select","use":["P"]}],
                "rules":["MATCH,DIRECT"]
            }),
        )
        .await?;
        let (tx, mut events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.page = Some(Page::Providers);
        tokio::time::timeout(Duration::from_secs(5), async {
            for expected in [1, 2] {
                if expected == 2 {
                    std::fs::write(
                        &file,
                        concat!(
                            "proxies: [{name: a, type: http, server: 127.0.0.1, port: 1},",
                            "{name: b, type: http, server: 127.0.0.1, port: 2}]"
                        ),
                    )?;
                    s.api()?.refresh_provider("proxies", "P").await?;
                }
                loop {
                    let signal = s.process.as_mut().unwrap().next_signal().await;
                    s.core_signal(signal, &mut None).await?;
                    if let Ok(Event::Providers(rows)) = events.try_recv() {
                        assert_eq!(rows.iter().find(|p| p.name == "P").unwrap().count, expected);
                        break;
                    }
                }
            }
            anyhow::Ok(())
        })
        .await??;
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_reselect_preserves_unrelated_connections() -> Result<()> {
        use crate::engine::loopback::{pair, start_in};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (core, port) = start_in(
            &ws,
            json!({
                "proxy-groups":[{"name":"A","type":"select","proxies":["DIRECT","REJECT"]},
                                {"name":"B","type":"select","proxies":["DIRECT","REJECT"]}],
                "rules":["MATCH,B"]
            }),
        )
        .await?;
        let (tx, _events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.page = None;
        let select = |name: &str| Action::SelectProxy("A".into(), name.to_owned());
        s.handle(select("DIRECT")).await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, mut peer) = pair(port, &listener).await?;
            client.write_all(b"x").await?;
            assert_eq!(peer.read_u8().await?, b'x');
            s.handle(select("DIRECT")).await?;
            peer.write_all(b"y").await?;
            assert_eq!(client.read_u8().await?, b'y');
            s.handle(select("REJECT")).await?;
            assert_eq!(client.read(&mut [0]).await.unwrap_or_default(), 0);
            anyhow::Ok(())
        })
        .await??;
        s.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_recording_survives_view_changes_and_resync() -> Result<()> {
        use crate::engine::loopback::{pair, start_in};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (core, port) = start_in(&ws, json!({"rules":["MATCH,DIRECT"]})).await?;
        let (tx, mut events) = mpsc::channel(48);
        let (client, _) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.process = Some(core);
        s.catalog.app["enableTrafficLogger"] = json!(true);
        s.view(Some(Page::Connections), false).await?;
        let channel = s.live.as_ref().unwrap().routes.clone();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        tokio::time::timeout(Duration::from_secs(8), async {
            let (mut a, mut b) = pair(port, &target).await?;
            for i in 1..=3 {
                s.view(None, false).await?;
                a.write_all(&[1; 1024]).await?;
                b.read_exact(&mut [0; 1024]).await?;
                s.view(Some(Page::Connections), false).await?;
                let live = s.live.as_mut().unwrap();
                assert!(live.routes.same_channel(&channel));
                // Reading the payload can precede publication of its running counter.
                while s.usage.as_ref().unwrap().detail[0] < 1024 * i {
                    for delta in live.next().await? {
                        live.apply(delta, s.usage.as_mut(), false)?;
                    }
                }
                live.resync(s.usage.as_mut()).await?;
                assert_eq!(s.usage.as_ref().unwrap().detail, [1024 * i, 0]);
            }
            b.write_all(&[2; 512]).await?;
            a.read_exact(&mut [0; 512]).await?;
            drop((a, b));
            let live = s.live.as_mut().unwrap();
            while s.usage.as_ref().unwrap().detail[1] == 0 {
                for delta in live.next().await? {
                    live.apply(delta, s.usage.as_mut(), false)?;
                }
            }
            anyhow::Ok(())
        })
        .await??;
        s.stop().await?;
        while let Ok(event) = events.try_recv() {
            if let Event::Failure(reason) = event {
                anyhow::bail!("{reason}")
            }
        }
        let report = s
            .recorder()?
            .report(Range::Hour, Dimension::Source, now())?;
        assert_eq!(report.rows, vec![("127.0.0.1".into(), 3072, 512)]);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn batch_loopback_delay_and_selective_disconnect() -> Result<()> {
        use crate::engine::loopback::{pair, start};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::timeout,
        };
        let tmp = tempfile::tempdir()?;
        let a = TcpListener::bind("127.0.0.1:0").await?;
        let b = TcpListener::bind("127.0.0.1:0").await?;
        let (core,port)=start(tmp.path(),json!({
            "proxy-groups":[{"name":"A","type":"select","proxies":["DIRECT","REJECT"]},{"name":"B","type":"select","proxies":["DIRECT","REJECT"]}],
            "rules":[format!("DST-PORT,{},A",a.local_addr()?.port()),"MATCH,B"]
        })).await?;
        timeout(Duration::from_secs(8), async {
            let (mut first, _one) = pair(port, &a).await?;
            let (mut second, _two) = pair(port, &a).await?;
            let (mut third, mut peer) = pair(port, &b).await?;
            core.api.close_group("absent").await?;
            assert_eq!(
                core.api
                    .get::<Connections>("/connections")
                    .await?
                    .connections
                    .len(),
                3
            );
            core.api.close_group("A").await?;
            for socket in [&mut first, &mut second] {
                assert_eq!(socket.read(&mut [0]).await.unwrap_or_default(), 0);
            }
            third.write_all(b"ok").await?;
            let mut buf = [0; 2];
            peer.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"ok");
            let (tx, mut rx) = mpsc::channel(4);
            let url = format!("http://{}/test", b.local_addr()?);
            let serve = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut conn, _) = b.accept().await?;
                    let _ = conn.read(&mut [0; 1024]).await?;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await?;
                }
                anyhow::Ok(())
            });
            assert!(core.api.test_delay("A", &url, 2000).await? > 0);
            let names = vec!["A".to_owned(), "B".to_owned()];
            let mut pending = names.iter().cloned().collect();
            run_delays(
                core.api.rpc.as_ref().unwrap(),
                &names,
                &url,
                2000,
                &mut pending,
                &tx,
                |name, ms| Event::Delay(1, name, ms),
            )
            .await?;
            assert!(pending.is_empty());
            let mut seen = HashSet::new();
            while let Ok(Event::Delay(1, name, ms)) = rx.try_recv() {
                assert!(ms > 0);
                seen.insert(name);
            }
            assert_eq!(seen, names.into_iter().collect());
            serve.await??;
            anyhow::Ok(())
        })
        .await??;
        core.stop().await
    }

    #[test]
    fn suspending_tun_only_projects_the_runtime_configuration() {
        let saved = json!({"tun":{"enable":true, "stack":"mixed"}});
        let disabled = effective_control(&saved, Some(false));
        assert_eq!(disabled["tun"]["enable"], false);
        assert_eq!(disabled["tun"]["stack"], "mixed");
        assert_eq!(effective_control(&saved, None)["tun"]["enable"], true);
        assert_eq!(saved["tun"]["enable"], true);
    }

    #[test]
    fn standby_keeps_outbound_settings_only() {
        let mut cfg = json!({
            "port":8080, "mixed-port":7890, "socks-port":7891, "redir-port":7893,
            "tproxy-port":7895, "tun":{"enable":true,"stack":"mixed"},
            "dns":{"enable":true,"listen":"127.0.0.1:1053"},
            "mesh":{"tailscale":{"enable":true,"inbound":{"tcp":[443],"udp":[53]}}},
            "listeners":[{}], "tunnels":[{}], "tuic-server":{"enable":true},
            "ss-config":"ss", "vmess-config":"vmess", "proxy-groups":[{"type":"smart"}]
        });
        isolate(&mut cfg);
        assert_eq!(
            cfg,
            json!({
                "port":0, "mixed-port":0, "socks-port":0, "redir-port":0, "tproxy-port":0,
                "tun":{"enable":false,"stack":"mixed"}, "dns":{"enable":true},
                "mesh":{"tailscale":{"enable":true}},
                "proxy-groups":[{"type":"smart"}]
            })
        );
    }

    #[test]
    fn standby_strips_self_referenced_dns_upstreams_with_dns_listen() {
        let mut cfg = json!({
            "mixed-port": 7890,
            "tun": {"enable": true},
            "dns": {
                "enable": true,
                "listen": "127.0.0.1:7874",
                "nameserver": ["tls://119.29.29.29"],
                "proxy-server-nameserver": ["udp://127.0.0.1:7874"],
                "direct-nameserver": ["udp://127.0.0.1:7874", "127.0.0.1:5353"]
            }
        });
        isolate(&mut cfg);
        assert!(cfg["dns"].get("listen").is_none());
        assert!(cfg["dns"].get("proxy-server-nameserver").is_none());
        assert_eq!(cfg["dns"]["nameserver"], json!(["tls://119.29.29.29"]));
        assert_eq!(cfg["dns"]["direct-nameserver"], json!(["127.0.0.1:5353"]));
    }

    #[tokio::test]
    #[ignore = "requires the prepared Concord sidecar, only uses ephemeral loopback ports"]
    async fn mixed_port_conflict_keeps_other_listeners_and_selected_node() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let other = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let addr = other.local_addr()?;
        let udp = std::net::UdpSocket::bind(addr)?;
        // Leave SOCKS occupied even after the mixed port becomes available.
        let socks = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let http = std::net::TcpListener::bind(("127.0.0.1", 0))?.local_addr()?;
        let before = Catalog::load(&ws)?;
        let mut draft = before.draft();
        draft.catalog.app["enableTrafficLogger"] = json!(false);
        draft.catalog.control["mixed-port"] = json!(addr.port());
        draft.catalog.control["port"] = json!(http.port());
        draft.catalog.control["socks-port"] = json!(socks.local_addr()?.port());
        draft.add(Kind::Profile, json!({"name":"isolated"}),
            "proxy-groups: [{name: Local, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,DIRECT']\n".into())?;
        draft.save_indices(&before)?;
        ws.stage(&draft.changes)?.commit()?;
        let (tx, mut events) = mpsc::channel(48);
        let (client, mut queued) = Client::capture();
        let mut s = Service::new(ws, storage::assets()?, tx, client.views.subscribe())?;
        s.page = Some(Page::Proxies);
        s.start().await?;
        let pid = s.process.as_ref().unwrap().id();
        let api = s.api()?.clone();
        assert!(s.listening());
        assert!(!s.mixed_available() && s.proxy.is_none());
        assert_eq!(
            s.process.as_ref().unwrap().files.binary,
            core::binary(&s.assets)?
        );
        assert_eq!(s.catalog.core(), core::ID);
        let live: Value = api.get("/configs").await?;
        assert_eq!(live["mixed-port"], addr.port());
        assert!(s.process.as_ref().unwrap().faulty("mixed"));
        assert_eq!(live["port"], http.port());
        tokio::net::TcpStream::connect(http).await?;
        assert!(api.proxies().await?.groups().contains(&"Local".to_owned()));
        api.select("Local", "REJECT").await?;
        let mut candidate = s.catalog.draft().compile(&s.ws)?;
        candidate["mode"] = json!("global");
        assert_eq!(
            s.process.as_ref().unwrap().patch_for(&candidate),
            Some(json!({"mode":"global"}))
        );
        s.change(Change::Set(json!({"mode":"global"}))).await?;
        assert!(s.listening());
        assert!(!s.mixed_available());
        let live: Value = api.get("/configs").await?;
        assert_eq!(live["mixed-port"], addr.port());
        assert!(s.process.as_ref().unwrap().faulty("mixed"));
        assert_eq!(live["port"], http.port());
        assert_eq!(live["mode"], "global");
        assert_eq!(Catalog::load(&s.ws)?.control["mode"], "global");
        assert_eq!(
            crate::config::parse(&std::fs::read_to_string(
                s.process.as_ref().unwrap().files.config()
            )?)?["mode"],
            "global"
        );
        assert_eq!(live["tun"]["enable"], false);
        assert_eq!(s.catalog.control["mixed-port"], addr.port());
        assert_eq!(Catalog::load(&s.ws)?.control["mixed-port"], addr.port());
        assert!(
            s.fetch(
                Kind::Profile,
                json!({"useProxy":true,"url":"https://example.invalid"}),
                false,
                None
            )
            .is_err()
        );
        while let Ok(event) = events.try_recv() {
            assert!(!matches!(event, Event::Notice(_) | Event::Failure(_)));
        }
        // Reopening from the tray must not wait for the occupied public port.
        client.dispatch(Action::View(None), None)?;
        let (hide, _) = queued.try_recv()?;
        s.handle(hide).await?;
        s.actions = queued;
        client.dispatch(Action::ViewRoutes, Some(1))?;
        tokio::time::timeout(
            Duration::from_secs(3),
            s.with_proxy_views(async {
                while let Some(event) = events.recv().await {
                    match event {
                        Event::Routes(Some(route), _) => assert_eq!(route.name, "GLOBAL"),
                        Event::Completed(1, Ok(())) => {
                            client.dispatch(Action::View(Some(Page::Proxies)), Some(2))?;
                        }
                        Event::Proxies(groups) => assert_eq!(groups.proxies["Local"].now, "REJECT"),
                        Event::Completed(2, Ok(())) => {
                            client.dispatch(Action::Tun(false), Some(3))?;
                            client.dispatch(
                                Action::Delay {
                                    serial: 1,
                                    names: vec![],
                                    group: None,
                                },
                                Some(4),
                            )?;
                            let _room = client.actions.reserve_many(7).await?;
                            return Ok(());
                        }
                        Event::Completed(_, Err(error)) => anyhow::bail!(error),
                        _ => {}
                    }
                }
                anyhow::bail!("event channel closed during proxy change")
            }),
        )
        .await??;
        assert!(matches!(
            s.barrier.take(),
            Some((Action::Tun(false), Some(3)))
        ));
        assert!(matches!(
            s.actions.try_recv(),
            Ok((Action::Delay { serial: 1, .. }, Some(4)))
        ));
        assert!(!s.views.has_changed()?);
        let revision = s.revision;
        #[cfg(target_os = "macos")]
        let error = super::super::proxy::with_test_proxy(s.handle(Action::SystemProxy(true)))
            .await
            .unwrap_err();
        #[cfg(not(target_os = "macos"))]
        let error = s
            .process
            .as_mut()
            .unwrap()
            .verify(&s.catalog.control, MixedPort::RetryOnce)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains(&addr.port().to_string()) && !s.standby(),
            "{error:#}"
        );
        assert!(!s.mixed_available() && s.proxy.is_none());
        assert_eq!(
            api.get::<Value>("/configs").await?["mixed-port"],
            addr.port()
        );
        assert_eq!(api.proxies().await?.proxies["Local"].now, "REJECT");
        other.set_nonblocking(true)?;
        assert_eq!(
            other.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop((other, udp));
        // Automatic recovery must not reclaim the port after the other app exits.
        assert!(
            s.process
                .as_mut()
                .unwrap()
                .verify(&s.catalog.control, MixedPort::Required)
                .await
                .is_err()
        );
        assert_eq!(
            api.get::<Value>("/configs").await?["mixed-port"],
            addr.port()
        );
        #[cfg(target_os = "macos")]
        super::super::proxy::with_test_proxy(async {
            assert!(s.enable_proxy(false).await.is_err());
            assert!(!s.mixed_available() && s.proxy.is_none());
            while events.try_recv().is_ok() {}
            s.catalog.app["autoStartCore"] = json!(false);
            s.catalog.app["autoCheckUpdate"] = json!(false);
            client.dispatch(Action::SystemProxy(true), Some(3))?;
            drop(client);
            let queued = std::mem::replace(&mut s.actions, mpsc::channel(1).1);
            s.run(queued).await;
            assert!(s.current_ticket.is_none());
            let mut steps = vec![];
            while let Ok(event) = events.try_recv() {
                match event {
                    Event::CoreProgress(3, CoreProgress::Activating) => steps.push("activate"),
                    Event::CoreProgress(3, CoreProgress::ApplyingProxy) => steps.push("apply"),
                    Event::Ready(status) if status.system_proxy => steps.push("online"),
                    Event::Proxies(_) => steps.push("refresh"),
                    Event::Completed(3, Ok(())) => steps.push("done"),
                    _ => {}
                }
            }
            assert_eq!(steps, ["apply", "online", "done"]);
            assert!(s.proxy.is_some());
            // An incompatible bind address must roll back to the working
            // loopback listener, including the state used by service probes.
            let error = s
                .change(Change::Set(json!({
                    "allow-lan": true, "bind-address": "127.0.0.2"
                })))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("已恢复旧配置"), "{error:#}");
            assert!(s.mixed_available() && s.proxy.is_some());
            s.handle(Action::SystemProxy(false)).await?;
            assert!(s.proxy.is_none());
            Ok::<_, anyhow::Error>(())
        })
        .await?;
        #[cfg(not(target_os = "macos"))]
        s.process
            .as_mut()
            .unwrap()
            .verify(&s.catalog.control, MixedPort::RetryOnce)
            .await?;
        assert_eq!(s.revision, revision);
        assert_eq!(s.portrait.snapshot().flights(), 1);
        assert!(s.listening() && s.mixed_available() && !s.standby());
        assert_eq!(s.process.as_ref().unwrap().id(), pid);
        let live: Value = api.get("/configs").await?;
        assert_eq!(live["mixed-port"], addr.port());
        assert_eq!(live["port"], http.port());
        assert_eq!(live["socks-port"], socks.local_addr()?.port());
        assert!(s.process.as_ref().unwrap().faulty("socks"));
        assert_eq!(api.proxies().await?.proxies["Local"].now, "REJECT");
        // A listening socket alone does not prove Smart is serving the mixed port.
        tokio::time::timeout(Duration::from_secs(2), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(addr).await?;
            stream.write_all(&[5, 1, 0]).await?;
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await?;
            assert_eq!(reply, [5, 0]);
            Ok::<_, std::io::Error>(())
        })
        .await??;
        // A real local connection produces a log while the window is hidden.
        // No external request, OS proxy or TUN is required.
        s.handle(Action::View(None)).await?;
        api.patch(json!({"mode":"rule"})).await?;
        let local = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let destination = local.local_addr()?.to_string();
        let log_file = tmp.path().join("logs/core.log");
        tokio::time::timeout(Duration::from_secs(5), async {
            use tokio::io::AsyncWriteExt;
            let mut stream = tokio::net::TcpStream::connect(addr).await?;
            stream
                .write_all(
                    format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            let (mut connection, _) = local.accept().await?;
            use tokio::io::AsyncReadExt;
            stream.write_all(&[1; 512]).await?;
            connection.read_exact(&mut [0; 512]).await?;
            while !std::fs::read_to_string(&log_file)
                .unwrap_or_default()
                .contains(&destination)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, std::io::Error>(())
        })
        .await
        .with_context(|| {
            format!(
                "hidden Concord log did not reach disk {:?}",
                std::fs::read_to_string(&log_file)
            )
        })??;
        #[cfg(target_os = "macos")]
        {
            let log = std::fs::read_to_string(&log_file)?;
            assert!(log.contains("[listener] mixed address_in_use"), "{log}");
        }
        s.handle(Action::View(Some(Page::Logs))).await?;
        let history = tokio::time::timeout(Duration::from_secs(1), s.logs.next()).await?;
        assert!(match history {
            Event::Log(log) => log.text.contains(&destination),
            Event::LogHistory(logs) => logs.iter().any(|log| log.text.contains(&destination)),
            _ => false,
        });
        s.stop().await?;
        assert!(api.version().await.is_err());
        let saved = super::super::portrait::Logbook::load(&s.ws).snapshot();
        assert_eq!(saved.flights(), 1);
        assert!(saved.upload >= 512);
        #[cfg(target_os = "macos")]
        super::super::proxy::with_test_proxy(async {
            ensure!(
                !s.core_authorized(),
                "test requires an unprivileged sidecar"
            );
            let mut saved = s.catalog.draft();
            saved.catalog.control["tun"]["enable"] = json!(true);
            saved.catalog.control["tun"]["auto-route"] = json!(false);
            s.apply(saved, false).await?;
            s.handle(Action::SystemProxy(true)).await?;
            assert!(s.listening() && s.proxy.is_some());
            assert_eq!(
                s.api()?.get::<Value>("/configs").await?["tun"]["enable"],
                false
            );
            assert_eq!(Catalog::load(&s.ws)?.control["tun"]["enable"], true);
            s.stop().await?;
            assert!(s.process.is_none() && s.proxy.is_none());
            let saved = super::super::portrait::Logbook::load(&s.ws).snapshot();
            assert_eq!(saved.flights(), 2);
            assert_eq!((saved.proxy.on, saved.proxy.off), (2, 2));
            assert_eq!((saved.tun.on, saved.tun.off), (0, 0));
            Ok::<_, anyhow::Error>(())
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn apply_mesl_profile_creates_first_subscription_and_updates_existing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, _events) = mpsc::channel(128);
        let (client, _commands) = Client::capture();
        let mut service = Service::new(ws, tmp.path().into(), tx, client.views.subscribe())?;
        assert!(!service.catalog.has_profile());

        let first_url = "https://em.mesl.cloud/sub/first?flag=tags".to_owned();
        let first_yaml = "proxies:\n  - name: HK-1\n    type: ss\n    server: 1.1.1.1\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\nrules:\n  - MATCH,DIRECT\n".to_owned();
        let created_id = service
            .apply_mesl_profile(None, "", first_url.clone(), first_yaml)
            .await?;
        assert!(service.catalog.has_profile());
        assert_eq!(service.catalog.current(), created_id);
        let item = service.catalog.item(Kind::Profile, &created_id)?;
        assert_eq!(item["name"], "MESL");
        assert_eq!(item["type"], "remote");
        assert_eq!(item["url"], first_url);

        let updated_url = "https://em.mesl.cloud/sub/second?flag=tags".to_owned();
        let updated_yaml = "proxies:\n  - name: JP-1\n    type: ss\n    server: 2.2.2.2\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\nrules:\n  - MATCH,DIRECT\n".to_owned();
        let same_id = service
            .apply_mesl_profile(
                Some(&created_id),
                "Ignored",
                updated_url.clone(),
                updated_yaml,
            )
            .await?;
        assert_eq!(same_id, created_id);
        let item = service.catalog.item(Kind::Profile, &created_id)?;
        assert_eq!(item["name"], "MESL");
        assert_eq!(item["url"], updated_url);
        Ok(())
    }

    #[tokio::test]
    async fn custom_service_filter_group_and_override_plugin_actions_round_trip() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, mut events) = mpsc::channel(128);
        let (client, _commands) = Client::capture();
        let mut service = Service::new(ws, tmp.path().into(), tx, client.views.subscribe())?;

        // 1. Add a profile
        service
            .change(Change::Add(
                Kind::Profile,
                json!({"name": "Sub1"}),
                r#"
proxies:
  - { name: "JP-01", type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["JP-01"] }
rules:
  - "MATCH,Proxy"
"#
                .into(),
            ))
            .await?;
        let prof_id = service.catalog.current().to_owned();

        // 2. Custom service CRUD
        let spec = super::super::probe::starter_presets().remove(0);
        let slug = spec.id.clone();
        service
            .handle(Action::custom_service(CustomServiceAction::Save(spec)))
            .await?;
        assert_eq!(CustomServiceStore::load(&service.ws).list().len(), 1);
        service
            .handle(Action::custom_service(CustomServiceAction::Toggle(
                slug.clone(),
                false,
            )))
            .await?;
        assert!(CustomServiceStore::load(&service.ws).enabled().is_empty());

        // 3. Filter group CRUD + global toggle sync with PluginStore
        let rule = super::super::filter::FilterGroupRule::ai_clean_preset();
        let rule_id = rule.id.clone();
        service
            .handle(Action::filter_group(FilterGroupAction::Save(rule)))
            .await?;
        assert_eq!(FilterGroupStore::load(&service.ws).rules.len(), 1);

        // Read(Document::Runtime) includes generated dynamic filter group and NEVER leaks probe slots.
        while events.try_recv().is_ok() {}
        service.handle(Action::Read(Document::Runtime)).await?;
        let mut saw_runtime = false;
        while let Ok(ev) = events.try_recv() {
            if let Event::Editor(ed) = ev {
                assert_eq!(ed.document, Document::Runtime);
                assert!(ed.text.contains("AI 严选"));
                assert!(!ed.text.contains("__club_probe_slot_"));
                assert!(!ed.text.contains("__club_probe_in_"));
                saw_runtime = true;
            }
        }
        assert!(saw_runtime);

        // Preview managed override emits Event::Detail
        service
            .handle(Action::Plugin(
                super::super::plugins::PluginAction::PreviewManagedOverride(
                    super::super::plugins::BUILTIN_DYNAMIC_FILTER.into(),
                ),
            ))
            .await?;
        let mut saw_detail = false;
        while let Ok(ev) = events.try_recv() {
            if let Event::Detail(title, text) = ev {
                assert!(title.contains("定时筛选代理组"));
                assert!(text.contains("AI 严选"));
                saw_detail = true;
            }
        }
        assert!(saw_detail);

        // 4. ImportJsPlugin auto-detects override plugin vs node plugin
        let ov_path = tmp.path().join("my-override.js");
        std::fs::write(&ov_path, super::super::plugins::OVERRIDE_PLUGIN_TEMPLATE)?;
        service
            .handle(Action::Plugin(
                super::super::plugins::PluginAction::ImportJsPlugin(ov_path),
            ))
            .await?;
        assert_eq!(service.plugins.override_plugins().len(), 1);
        let ov_id = service.plugins.override_plugins()[0].id.clone();

        service
            .handle(Action::Plugin(
                super::super::plugins::PluginAction::SetOverridePluginScope {
                    id: ov_id.clone(),
                    profile: prof_id.clone(),
                    scope: crate::config::OverrideScope::Subscription,
                },
            ))
            .await?;
        assert_eq!(
            service
                .plugins
                .find_override_plugin(&ov_id)
                .unwrap()
                .profile_ids,
            vec![prof_id]
        );

        service
            .handle(Action::Plugin(
                super::super::plugins::PluginAction::ToggleDynamicFilter(false),
            ))
            .await?;
        assert!(!service.plugins.dynamic_filter_enabled());
        assert!(!service.filter_groups.enabled);

        service
            .handle(Action::Plugin(
                super::super::plugins::PluginAction::RemoveOverridePlugin(ov_id),
            ))
            .await?;
        assert!(service.plugins.override_plugins().is_empty());

        service
            .handle(Action::filter_group(FilterGroupAction::Remove(rule_id)))
            .await?;
        assert!(service.filter_groups.rules.is_empty());

        service
            .handle(Action::custom_service(CustomServiceAction::Remove(slug)))
            .await?;
        assert!(service.custom_services.list().is_empty());
        Ok(())
    }

    #[test]
    fn internal_probe_groups_are_hidden_from_proxies_views_and_selection_hash() {
        let mut proxies = Proxies::default();
        proxies.proxies.insert(
            "GLOBAL".into(),
            super::super::api::Proxy {
                kind: "Selector".into(),
                now: "Proxy".into(),
                all: vec!["Proxy".into(), "__club_probe_slot_0".into()],
                ..Default::default()
            },
        );
        proxies.proxies.insert(
            "Proxy".into(),
            super::super::api::Proxy {
                kind: "Selector".into(),
                now: "JP-01".into(),
                all: vec!["JP-01".into(), "__club_probe_slot_0".into()],
                ..Default::default()
            },
        );
        proxies.proxies.insert(
            "__club_probe_slot_0".into(),
            super::super::api::Proxy {
                kind: "Selector".into(),
                now: "JP-01".into(),
                all: vec!["JP-01".into(), "US-01".into()],
                hidden: true,
                ..Default::default()
            },
        );
        let visible = proxies.visible_groups(true);
        assert!(visible.contains(&"Proxy".to_owned()));
        assert!(!visible.contains(&"__club_probe_slot_0".to_owned()));
        let in_mode = proxies.visible_groups_in_mode(true, "rule");
        assert!(in_mode.contains(&"Proxy".to_owned()));
        assert!(!in_mode.contains(&"__club_probe_slot_0".to_owned()));
        let sel1 = proxies.selection();
        proxies.proxies.get_mut("__club_probe_slot_0").unwrap().now = "US-01".into();
        assert_eq!(proxies.selection(), sel1);
    }

    #[tokio::test]
    async fn filter_event_run_id_ignores_stale_events_from_aborted_run() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let (tx, _events) = mpsc::channel(64);
        let (client, _commands) = Client::capture();
        let mut service = Service::new(ws, tmp.path().into(), tx, client.views.subscribe())?;

        service
            .change(Change::Add(
                Kind::Profile,
                json!({"name": "Sub1"}),
                "proxies:\n  - { name: \"JP-01\", type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nrules:\n  - \"MATCH,DIRECT\"\n".into(),
            ))
            .await?;
        let prof_id = service.catalog.current().to_owned();
        let rule = super::super::filter::FilterGroupRule::ai_clean_preset();
        let rule_id = rule.id.clone();
        service
            .handle(Action::filter_group(FilterGroupAction::Save(rule)))
            .await?;

        // Simulate run_id=2 currently active for rule_id (after run_id=1 was cancelled/restarted).
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let handle = tokio::spawn(async {});
        service
            .filter_tasks
            .insert(rule_id.clone(), (2, cancel_tx, handle));
        service.filter_progress.insert(
            rule_id.clone(),
            FilterRunProgress {
                running: true,
                completed: 3,
                total: 10,
            },
        );

        // Stale Progress from run_id=1 must be ignored.
        service
            .handle_filter_event(FilterEvent::Progress {
                run_id: 1,
                rule_id: rule_id.clone(),
                progress: FilterRunProgress {
                    running: true,
                    completed: 9,
                    total: 10,
                },
            })
            .await;
        assert_eq!(service.filter_progress.get(&rule_id).unwrap().completed, 3);

        // Stale Finished from run_id=1 must NOT detach run_id=2 or overwrite state.
        service
            .handle_filter_event(FilterEvent::Finished {
                run_id: 1,
                rule_id: rule_id.clone(),
                profile_id: prof_id.clone(),
                manual: false,
                result: Box::new(Ok(super::super::filter::runner::FilterRunOutcome {
                    rule_id: rule_id.clone(),
                    profile_id: prof_id.clone(),
                    delays: BTreeMap::new(),
                    probe_results: Vec::new(),
                    next_state: super::super::filter::FilterGroupRuntimeState {
                        matched_static: vec!["STALE-NODE".into()],
                        last_candidate_count: 1,
                        ..Default::default()
                    },
                    membership_changed: true,
                })),
            })
            .await;
        assert!(
            service
                .filter_tasks
                .get(&rule_id)
                .is_some_and(|(id, _, _)| *id == 2)
        );
        assert!(service.filter_states.get(&prof_id, &rule_id).is_none());

        // Matching Finished for run_id=2 completes and persists state cleanly.
        service
            .handle_filter_event(FilterEvent::Finished {
                run_id: 2,
                rule_id: rule_id.clone(),
                profile_id: prof_id.clone(),
                manual: false,
                result: Box::new(Ok(super::super::filter::runner::FilterRunOutcome {
                    rule_id: rule_id.clone(),
                    profile_id: prof_id.clone(),
                    delays: BTreeMap::new(),
                    probe_results: Vec::new(),
                    next_state: super::super::filter::FilterGroupRuntimeState {
                        matched_static: vec!["JP-01".into()],
                        last_candidate_count: 1,
                        ..Default::default()
                    },
                    membership_changed: true,
                })),
            })
            .await;
        assert!(!service.filter_tasks.contains_key(&rule_id));
        assert!(!service.filter_progress.contains_key(&rule_id));
        let st = service.filter_states.get(&prof_id, &rule_id).unwrap();
        assert_eq!(st.matched_static, vec!["JP-01"]);
        assert!(st.pending_apply);

        // A subsequent run with membership_changed=false must keep pending_apply=true
        // because the previous change was never applied (e.g. debounced or offline).
        let (cancel_tx3, _cancel_rx3) = watch::channel(false);
        let handle3 = tokio::spawn(async {});
        service
            .filter_tasks
            .insert(rule_id.clone(), (3, cancel_tx3, handle3));
        service
            .handle_filter_event(FilterEvent::Finished {
                run_id: 3,
                rule_id: rule_id.clone(),
                profile_id: prof_id.clone(),
                manual: false,
                result: Box::new(Ok(super::super::filter::runner::FilterRunOutcome {
                    rule_id: rule_id.clone(),
                    profile_id: prof_id.clone(),
                    delays: BTreeMap::new(),
                    probe_results: Vec::new(),
                    next_state: super::super::filter::FilterGroupRuntimeState {
                        matched_static: vec!["JP-01".into()],
                        last_candidate_count: 1,
                        pending_apply: false,
                        ..Default::default()
                    },
                    membership_changed: false,
                })),
            })
            .await;
        let st2 = service.filter_states.get(&prof_id, &rule_id).unwrap();
        assert!(st2.pending_apply);
        Ok(())
    }

    #[test]
    fn match_rule_target_extracts_first_catch_all_group() {
        let cfg = json!({
            "rules": [
                "DOMAIN-SUFFIX,openai.com,AI 严选",
                "GEOIP,CN,DIRECT",
                "MATCH, MESL"
            ]
        });
        assert_eq!(match_rule_target(&cfg).as_deref(), Some("MESL"));

        let multi = json!({
            "rules": [
                "MATCH,🐟 漏网之鱼",
                "MATCH,DIRECT"
            ]
        });
        assert_eq!(match_rule_target(&multi).as_deref(), Some("🐟 漏网之鱼"));

        let none = json!({"rules": ["DOMAIN,example.com,DIRECT"]});
        assert_eq!(match_rule_target(&none), None);
    }

    #[test]
    fn delay_plan_uses_group_test_url_and_warms_up_single_auto_group_target() {
        let proxies: Proxies = serde_json::from_value(json!({"proxies": {
            "Select": {
                "type": "Selector",
                "all": ["Auto", "HK-01", "JP-01"],
                "now": "Auto",
                "testUrl": "http://provider.example/health"
            },
            "Auto": {
                "type": "URLTest",
                "all": ["Dead", "HK-01", "HK-01", "__club_probe_slot_0", "JP-01"],
                "now": "Dead",
                "testUrl": "http://cp.cloudflare.com/generate_204"
            },
            "FallbackDefault": {
                "type": "Fallback",
                "all": ["HK-01"],
                "now": "HK-01",
                "testUrl": ""
            },
            "Dead": {"type": "Shadowsocks"},
            "HK-01": {"type": "Shadowsocks"},
            "JP-01": {"type": "Shadowsocks"}
        }}))
        .unwrap();
        let default_url = "https://www.gstatic.com/generate_204";

        // Group batch test on Auto uses Auto's custom testUrl without warmup expansion.
        assert_eq!(
            resolve_delay_plan(
                Some(&proxies),
                Some("Auto"),
                &["Dead".into(), "HK-01".into()],
                default_url
            ),
            DelayPlan {
                warmup_members: vec![],
                url: "http://cp.cloudflare.com/generate_204".into(),
            }
        );

        // Single leaf test inside Auto also uses Auto's custom testUrl.
        assert_eq!(
            resolve_delay_plan(Some(&proxies), Some("Auto"), &["HK-01".into()], default_url),
            DelayPlan {
                warmup_members: vec![],
                url: "http://cp.cloudflare.com/generate_204".into(),
            }
        );

        // Batch test on Selector uses global default_url and does NOT recursively fan out Auto.
        assert_eq!(
            resolve_delay_plan(
                Some(&proxies),
                Some("Select"),
                &["Auto".into(), "HK-01".into()],
                default_url
            ),
            DelayPlan {
                warmup_members: vec![],
                url: default_url.into(),
            }
        );

        // Single test targeting nested Auto card inside Select warms up Auto's unique non-internal
        // members using Auto's testUrl before measuring Auto itself.
        assert_eq!(
            resolve_delay_plan(
                Some(&proxies),
                Some("Select"),
                &["Auto".into()],
                default_url
            ),
            DelayPlan {
                warmup_members: vec!["Dead".into(), "HK-01".into(), "JP-01".into()],
                url: "http://cp.cloudflare.com/generate_204".into(),
            }
        );

        // Auto group with empty testUrl falls back to global default_url.
        assert_eq!(
            resolve_delay_plan(
                Some(&proxies),
                Some("FallbackDefault"),
                &["HK-01".into()],
                default_url
            ),
            DelayPlan {
                warmup_members: vec![],
                url: default_url.into(),
            }
        );
    }
}
