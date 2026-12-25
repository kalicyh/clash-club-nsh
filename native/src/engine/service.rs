mod preview;
use super::{
    api::{Api, Connections, Proxies, ProxyWatch, Rule, Summary},
    events::{Action, Change, CoreProgress, Editor, Event, Page, Status},
    process::{CoreFiles, Inspector, MixedPort, Process, RuntimeConfig, Signal},
    proxy::Lease,
    streams::{Sample, Streams},
    update::{State as UpdateState, Updater},
    usage::{Counters, Dimension, Range, Recorder},
};
use crate::{
    config::{
        CONTROL_FILE, Catalog, Document, Draft, Kind, array, backup, core, local, now, string,
        subscription::{self, Download},
        wireguard, yaml,
    },
    storage::{self, Workspace},
};
use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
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
    #[cfg(test)]
    pub(crate) fn capture() -> (Self, mpsc::Receiver<(Action, Option<u64>)>) {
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
                        let ws = Workspace::open(root)?;
                        let mut service = Service::new(ws, assets, events.clone(), visible)?;
                        tokio::select! {
                            biased;
                            _ = shutdown_requested(shutdown) => {},
                            _ = service.run(commands) => {},
                        }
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

    pub(crate) fn dispatch(&self, cmd: Action, ticket: Option<u64>) -> Result<()> {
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

fn effective_control(control: &Value, suspended: bool) -> std::borrow::Cow<'_, Value> {
    let mut value = std::borrow::Cow::Borrowed(control);
    if suspended {
        value.to_mut()["tun"]["enable"] = json!(false);
    }
    value
}

async fn shutdown_requested(mut signal: watch::Receiver<bool>) {
    let _ = signal.wait_for(|stopping| *stopping).await;
}

type Command = (Action, Option<u64>);

pub(super) struct Service {
    actions: mpsc::Receiver<Command>,
    barrier: Option<Command>,
    pending_proxy: Option<Arc<Lease>>,
    tun_suspended: bool,
    pub ws: Workspace,
    pub catalog: Catalog,
    pub assets: PathBuf,
    pub process: Option<Process>,
    smart_groups: Arc<[Value]>,
    rule_preview: Arc<[Rule]>,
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
    pub(super) mcp: super::mcp::Bridge,
    pub(super) proxy: Option<Arc<Lease>>,
    pub(super) streams: Streams,
    live: Option<super::live::Live>,
    logs: super::logs::Logs,
    sample_tx: mpsc::Sender<Sample>,
    sample_rx: mpsc::Receiver<Sample>,
    pub(super) portrait: super::portrait::Logbook,
    plugins: super::plugins::PluginStore,
    usage: Option<Recorder>,
    last_insights: i64,
    record_from: i64,
    report: (Range, Dimension),
    delay: Option<JoinHandle<()>>,
    preview_job: Option<JoinHandle<()>>,
    preview_cache: Arc<tokio::sync::Mutex<Option<preview::WarmPreview>>>,
    last_inspected_theme: Option<(String, PathBuf)>,
    geo: Option<GeoJob>,
    tool: Option<super::tools::Job>,
    http_test: Option<super::mitm::capture::Recorder>,
    app_update: Updater,
    updating: HashSet<String>,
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
        dns.remove("listen");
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
        Ok(Self {
            actions: mpsc::channel(1).1,
            barrier: None,
            pending_proxy: None,
            tun_suspended: false,
            portrait: super::portrait::Logbook::load(&ws),
            plugins: super::plugins::PluginStore::load(&ws),
            app_update: Updater::new(&ws.root),
            ws,
            assets,
            catalog,
            revision: 1,
            removal: None,
            process: None,
            smart_groups: Arc::default(),
            rule_preview: Arc::default(),
            has_mesh_dialer: false,
            page: Some(Page::Overview),
            show_routes: false,
            proxy_watch: None,
            probes: Default::default(),
            views,
            current_ticket: None,
            events,
            dns_guarded: false,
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
            preview_job: None,
            preview_cache: Arc::new(tokio::sync::Mutex::new(None)),
            last_inspected_theme: None,
            geo: None,
            tool: None,
            http_test: None,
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
        let themes = crate::themes::Store::load(&self.ws.root);
        let failed = themes.is_err();
        if let Ok(store) = themes
            && store != crate::themes::Store::default()
        {
            self.emit(Event::Themes(Arc::new(store))).await;
        }
        self.mcp_init().await;
        let _ = std::fs::remove_file(self.ws.root.join("plugin-keys").join("mesl-logo.png"));
        let initial_plugins = self.plugins.snapshot(&self.ws);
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
        self.status().await;
        if !missing_mesl_icons.is_empty() {
            let mut snap = self.plugins.snapshot(&self.ws);
            let events = self.events.clone();
            tokio::spawn(async move {
                let mut changed = false;
                for (id, icon_path) in missing_mesl_icons {
                    super::plugins::mesl::ensure_logo(&icon_path).await;
                    if icon_path.is_file() {
                        snap.profile_icons.insert(id, icon_path);
                        changed = true;
                    }
                }
                if changed {
                    let _ = events.send(Event::Plugins(Arc::new(snap))).await;
                }
            });
        }
        if failed {
            self.emit(Event::Failure(
                "无法读取 themes.json，已临时使用经典橙。请检查主题库后重试。".into(),
            ))
            .await;
        }
        if self.catalog.app["autoStartCore"] == true && self.catalog.has_profile() {
            self.emit(Event::Busy(true)).await;
            let result = self.start().await;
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
        // specific release tag via `skippedUpdateTag`.
        #[cfg(not(test))]
        let check_update = true;
        #[cfg(test)]
        let check_update = self.catalog.app["autoCheckUpdate"] == true;
        if check_update {
            let result = self.handle(Action::CheckAppUpdate).await;
            self.respond(result).await;
        }
        let mut last_recovery = None;
        #[cfg(target_os = "macos")]
        let mut network_refresh_at: Option<tokio::time::Instant> = None;
        let mut audit = tokio::time::interval(Duration::from_secs(1));
        audit.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut schedule = tokio::time::interval(Duration::from_secs(60));
        schedule.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            self.streams.use_connections(self.page, self.live.as_ref());
            tokio::select! {
                biased;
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
                        Ok(event)=>{
                            if job.origin==self.page || matches!(event, Event::Notice(_) | Event::NodePluginResult(_)) {
                                self.emit(event).await;
                            }
                            Ok(())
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
                _=schedule.tick()=> {
                    if let Some(process) = &mut self.process { process.pages.expire(); }
                    if self.listening() { self.portrait.save(&self.ws); }
                    self.scheduled();
                },
                _=audit.tick(),if self.live.is_some() || (cfg!(target_os = "macos") && (self.proxy.is_some() || self.process.is_some()))=>{
                    #[cfg(target_os = "macos")]
                    if self.proxy.is_some() && super::network::disconnected() {
                        let result = self.reconnect_proxy().await;
                        self.respond(result).await;
                    }
                    #[cfg(target_os = "macos")]
                    if self.process.is_some() {
                        if super::network::link_changed() {
                            network_refresh_at =
                                Some(tokio::time::Instant::now() + Duration::from_secs(2));
                        }
                        if network_refresh_at
                            .is_some_and(|at| tokio::time::Instant::now() >= at)
                        {
                            network_refresh_at = None;
                            self.handle_network_change().await;
                        }
                    } else {
                        network_refresh_at = None;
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
                    match batch {
                        Ok(deltas)=>{
                            for delta in deltas{
                                if let Err(e)=live.apply(delta,self.usage.as_mut(),false){
                                    self.record_error(e).await;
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
                    let result = process
                        .verify(
                            &effective_control(&self.catalog.control, self.tun_suspended),
                            MixedPort::Optional,
                        )
                        .await;
                    self.status().await;
                    result?;
                }
            }
            Signal::Resync => {
                process
                    .resync(&effective_control(
                        &self.catalog.control,
                        self.tun_suspended,
                    ))
                    .await?;
                self.status().await;
                self.refresh_after_change("已重新同步内核状态").await;
            }
            Signal::Events(batch) => {
                let mut changed = false;
                let mut missing = false;
                for (seq, group, name) in &batch.selections {
                    if *seq > process.selection_seq {
                        if !changed {
                            process.save_selections().await?;
                        }
                        process.selection_seq = *seq;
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
        if self.portrait.observe(
            pid,
            self.proxy.is_some(),
            !self.tun_suspended && self.catalog.control["tun"]["enable"] == true,
        ) {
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
        if self.tun_suspended {
            config.control["tun"]["enable"] = json!(false);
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

    async fn prepare_core(&self, catalog: &Catalog, cfg: &Value) -> Result<(CoreFiles, String)> {
        let files = CoreFiles::locate(&self.ws, &self.assets, catalog)?;
        #[cfg(target_os = "macos")]
        files.check_authorization(cfg)?;
        let text = files.check_with(cfg, self.process.as_ref()).await?;
        Ok((files, text))
    }

    fn preview_config(&mut self, cfg: &Value) {
        self.rule_preview = Rule::preview(cfg);
        self.has_mesh_dialer = !string(&cfg["mesh"]["tailscale"], "dialer-proxy").is_empty();
        self.smart_groups=array(cfg,"proxy-groups").iter().filter(|g|g["type"]=="smart").map(|g|json!({"name":g["name"],"policy-priority":g["policy-priority"],"tolerance":g["tolerance"]})).collect();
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
        self.start_without_proxy().await?;
        if self.catalog.app["sysProxy"]["enable"] == true {
            let result = self
                .enable_proxy(false)
                .await
                .context("内核已启动，但未能恢复系统代理");
            self.respond(result).await;
        }
        Ok(())
    }

    async fn start_without_proxy(&mut self) -> Result<()> {
        self.start_core(false).await?;
        self.refresh_after_change("内核已启动").await;
        Ok(())
    }

    async fn start_core(&mut self, proxy_only: bool) -> Result<()> {
        ensure!(self.process.is_none(), "内核已启动");
        ensure!(self.catalog.has_profile(), "请先添加并选中订阅，再启动内核");
        let (mut cfg, guarded) = self.catalog.draft().compile_status(&self.ws)?;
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
        }
        let (files, text) = self.prepare_core(&self.catalog, &cfg).await?;
        files.write_config(&text)?;
        drop(text);
        self.record_from = now();
        self.process = Some(
            Process::start_verified(
                files,
                RuntimeConfig::Compiled(&cfg),
                standby,
                MixedPort::Optional,
                #[cfg(target_os = "macos")]
                self.logs.output(&self.catalog, &self.ws.root, &self.events),
            )
            .await?,
        );
        self.preview_config(&cfg);
        drop(cfg);
        self.dns_guarded = guarded;
        self.sync().await;
        self.status().await;
        Ok(())
    }

    // Only the child wait branch reaches here. Intentional stops take the child
    // out first, and a failed startup never installs it in self.process.
    async fn unexpected_exit(
        &mut self,
        last: &mut Option<(tokio::time::Instant, u8)>,
    ) -> Result<()> {
        let restore_proxy = self.proxy.is_some();
        self.live = None;
        self.process.take();
        let stopped = self.stop().await;
        self.status().await;
        self.refresh_preview().await;
        stopped?;
        if !cfg!(target_os = "macos") {
            ensure!(
                self.catalog.app["autoStartCore"] == true,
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
        let mut recovery = self.start_without_proxy().await;
        if cfg!(target_os = "macos") && recovery.is_err() {
            tokio::time::sleep(Duration::from_millis(750)).await;
            recovery = self.start_without_proxy().await;
        }
        recovery.context("内核意外退出，自动重启失败")?;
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
            super::privilege::relaunch_elevated()?;
            let _ = self.stop().await;
            self.emit(Event::QuitForElevation).await;
            return Ok(());
        }
        if on && self.process.is_none() {
            self.start().await?;
        }
        let mut draft = self.catalog.draft();
        draft.catalog.control["tun"]["enable"] = json!(on);
        self.apply_runtime(draft, true, on, false).await?;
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
            self.start_core(true).await?;
        }
        if self.standby() {
            ensure!(
                interactive || self.catalog.app["sysProxy"]["enable"] == true,
                "内核处于待机状态，请手动开启系统代理"
            );
            // A proxy request must never change the saved TUN preference.
            let suspend = !self.core_authorized();
            if let Err(error) = self
                .apply_runtime(self.catalog.draft(), true, true, suspend)
                .await
            {
                if !suspend && self.catalog.control["tun"]["enable"] == true && self.standby() {
                    self.apply_runtime(self.catalog.draft(), true, true, true)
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
                &effective_control(&self.catalog.control, self.tun_suspended),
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
        self.cancel_tool().await;
        let job = self.geo.take();
        self.cancel_geo(job).await;
        self.proxy_watch = None;
        self.probes.cancel();
        self.tun_suspended = false;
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
        if page != Some(Page::Core) {
            self.end_http_test().await;
        }
        self.page = page;
        self.show_routes = show_routes;
        if show_routes && self.probes.network_changed() {
            self.emit(Event::InvalidateProbes).await;
        }
        if page == Some(Page::Portrait) {
            self.emit(self.portrait_event()).await;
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
        let groups = api.routes(mode).await?;
        Ok(Event::Routes(groups.routes(mode), groups.selection()))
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
                        | Action::Unfix(_) | Action::Delay(_)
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
                watch.current.routes(string(&self.catalog.control, "mode")),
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
                let config = self.catalog.draft().compile(&self.ws)?;
                let groups = Proxies::preview(&config)?;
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
                    && let Ok(watch) = ProxyWatch::open(rpc, route_mode).await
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
            && !name.is_empty()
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

    fn scheduled(&mut self) {
        if self.updating.len() >= 2 {
            return;
        }
        let now = now();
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
                    && self.retry_at.get(id).copied().unwrap_or_default() <= now
                    && subscription::schedule(i).is_some_and(|t| t <= now)
            })
            .map(|(k, i)| (k, i.clone()));
        if let Some((kind, item)) = due {
            let _ = self.fetch(kind, item, true, None);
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
        let mut download = match job.result {
            Ok(download) => download,
            Err(err) => {
                if job.kind == Kind::Profile
                    && self.plugins.mesl_enabled()
                    && super::plugins::mesl::matches_url(string(&job.item, "url"))
                {
                    return Err(anyhow::anyhow!(
                        "MESL 临时订阅链接可能已过期（仅 10 分钟有效），请点击该订阅的「登录更新」重新获取订阅地址：{err:#}"
                    ));
                }
                return Err(err);
            }
        };
        if job.kind == Kind::Profile {
            self.convert_profile(&mut download.item, &mut download.text)
                .await?;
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
        self.apply_runtime(draft, reload, false, self.tun_suspended)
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
                &effective_control(&self.catalog.control, self.tun_suspended),
                MixedPort::Required,
            )
            .await
    }

    async fn emit_plugins(&self) {
        self.emit(Event::Plugins(Arc::new(self.plugins.snapshot(&self.ws))))
            .await;
    }

    async fn apply_mesl_profile(
        &mut self,
        profile_id: &str,
        new_url: String,
        yaml_text: String,
    ) -> Result<()> {
        let mut draft = self.catalog.draft();
        draft.edit(&Document::Profile(profile_id.to_owned()), yaml_text)?;
        if let Ok(item) = draft.catalog.item_mut(Kind::Profile, profile_id) {
            item["url"] = json!(new_url);
            item["updated"] = json!(now());
        }
        let reload = draft.catalog.current() == profile_id;
        self.apply(draft, reload).await?;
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
                let session = super::tools::Session {
                    running: self
                        .process
                        .as_ref()
                        .map(|p| (p.api.clone(), p.files.clone())),
                    assets: self.assets.clone(),
                    current: self.catalog.current().to_owned(),
                    local_scripts: Value::Null,
                };
                let request = super::tools::Tool::NodePlugin { plugin, proxy };
                self.tool = Some(super::tools::Job {
                    origin: self.page,
                    ticket,
                    selection: None,
                    task: tokio::spawn(request.run(session)),
                });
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
            LogoutMesl => {
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::load_session(&path);
                session.auth_data = None;
                super::plugins::mesl::save_session(&path, &session)?;
                self.emit_plugins().await;
                self.emit(Event::Notice("已清除 MESL 登录状态".into()))
                    .await;
            }
            MeslLogin {
                profile_id,
                email,
                password,
            } => {
                ensure!(
                    self.catalog.item(Kind::Profile, &profile_id).is_ok(),
                    "找不到对应的订阅记录"
                );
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
                        let (new_url, yaml) =
                            super::plugins::mesl::open_and_fetch(&auth_data).await?;
                        super::plugins::mesl::ensure_logo(
                            &super::plugins::PluginStore::profile_icon_path(&self.ws, &profile_id),
                        )
                        .await;
                        self.apply_mesl_profile(&profile_id, new_url, yaml).await?;
                        self.emit_plugins().await;
                        self.emit(Event::MeslDone(profile_id)).await;
                        self.emit(Event::Notice("MESL 订阅已重新开启并更新".into()))
                            .await;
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
                ticket,
                kind,
                code,
            } => {
                ensure!(
                    self.catalog.item(Kind::Profile, &profile_id).is_ok(),
                    "找不到对应的订阅记录"
                );
                let path = super::plugins::PluginStore::mesl_session_path(&self.ws);
                let mut session = super::plugins::mesl::ensure_device_id(&path)?;
                match super::plugins::mesl::login_verify(&ticket, kind, &code, &session.device_id)
                    .await?
                {
                    super::plugins::mesl::MeslLoginOutcome::Done(auth_data) => {
                        session.auth_data = Some(auth_data.clone());
                        super::plugins::mesl::save_session(&path, &session)?;
                        let (new_url, yaml) =
                            super::plugins::mesl::open_and_fetch(&auth_data).await?;
                        super::plugins::mesl::ensure_logo(
                            &super::plugins::PluginStore::profile_icon_path(&self.ws, &profile_id),
                        )
                        .await;
                        self.apply_mesl_profile(&profile_id, new_url, yaml).await?;
                        self.emit_plugins().await;
                        self.emit(Event::MeslDone(profile_id)).await;
                        self.emit(Event::Notice("MESL 订阅已重新开启并更新".into()))
                            .await;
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
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn handle_network_change(&mut self) {
        if !self.listening() {
            return;
        }
        let Ok(api) = self.api() else {
            return;
        };
        let Ok(rpc) = api.ipc() else {
            return;
        };
        if rpc.supports("network.update") {
            let _ = rpc
                .call("network.update", json!({"interfaceChanged": true}))
                .await;
            self.emit(Event::InvalidateProbes).await;
        }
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
        suspend_tun: bool,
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
        if self.process.is_some() && reload {
            ensure!(
                draft.catalog.has_profile(),
                "请先停止内核，再移除最后一个订阅"
            );
            let (mut cfg, guarded) = draft.compile_status(&self.ws)?;
            let suspend_tun = suspend_tun && cfg["tun"]["enable"] == true;
            if suspend_tun {
                cfg["tun"]["enable"] = json!(false);
            }
            let was_standby = self.standby();
            let standby = was_standby && !activate;
            if standby {
                isolate(&mut cfg);
            }
            let patch = if !(activate && was_standby)
                && draft.changes.len() == 1
                && draft.changes.contains_key(CONTROL_FILE)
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
                self.prepare_core(&draft.catalog, &cfg).await?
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
                process.stop().await?;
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
                    Ok(core) => self.process = Some(core),
                    Err(e) => {
                        tx.rollback()?;
                        let mut old = effective_control(&self.catalog.control, self.tun_suspended)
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
                        effective_control(&self.catalog.control, self.tun_suspended).into_owned();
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
            }
            tx.commit()?;
            if invalidate_probes {
                self.emit(Event::InvalidateProbes).await;
            }
            self.tun_suspended = suspend_tun;
            self.preview_config(&cfg);
            self.dns_guarded = guarded;
        } else {
            if reload {
                draft.compile(&self.ws)?;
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
        if !runtime_only {
            self.revision += 1;
            self.removal = None;
        }
        self.mcp.activate(binding);
        if self.mcp.approval_invalid(self.revision) {
            self.mcp_cancel(false).await
        }
        self.sync().await;
        self.status().await;
        Ok(())
    }

    pub async fn change(&mut self, change: Change) -> Result<()> {
        let mut d = self.catalog.draft();
        let mut reload = true;
        match change {
            Change::Set(patch) => {
                merge_settings(&mut d.catalog.control, patch)?;
            }
            Change::Tailscale(revision, field, value) => {
                ensure!(
                    self.revision == revision,
                    "配置已更改，请重新打开 Tailscale 设置项"
                );
                field.save(&mut d.catalog, &value)?;
                reload = d.catalog.control["mesh"]["tailscale"]["enable"] == true;
            }
            Change::Settings(patch) => {
                reload = [
                    "enableSmartOverride",
                    "smartPolicies",
                    "diffWorkDir",
                    "controlDns",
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
                subscription::parse_url(string(&settings, "url"))?;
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
                    self.stop().await?;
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
                let state = self.app_update.check(&self.ws.root)?;
                self.emit(Event::AppUpdate(state)).await;
            }
            DownloadAppUpdate => {
                let state = self
                    .app_update
                    .download(&self.ws.root, self.events.clone())?;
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
            Maintain(action) => self.maintain(action).await?,
            LocalHttp(command) => {
                use super::mitm::capture::{Command, Recorder};
                match command {
                    Command::Start(port) => {
                        ensure!(self.page == Some(Page::Core), "请在内核设置中开始测试");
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
                        ensure!(self.page == Some(Page::Core), "请在内核设置中检查脚本");
                        self.catalog.control["mitm"]["script"].clone()
                    }
                    _ => Value::Null,
                };
                let session = super::tools::Session {
                    local_scripts,
                    running: self
                        .process
                        .as_ref()
                        .map(|p| (p.api.clone(), p.files.clone())),
                    assets: self.assets.clone(),
                    current: self.catalog.current().to_owned(),
                };
                self.tool = Some(super::tools::Job {
                    origin: self.page,
                    ticket,
                    selection,
                    task: tokio::spawn(request.run(session)),
                });
            }
            Check => {
                ensure!(self.catalog.has_profile(), "请先添加并选中订阅，再检查配置");
                let cfg = self.catalog.draft().compile(&self.ws)?;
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
            Probe(request) => {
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
                self.probes
                    .start(request, runtime, self.events.clone(), routes);
            }
            Refresh => self.refresh().await?,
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
                let cfg = self.catalog.draft().compile(&self.ws)?;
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
                let text = self.catalog.read(&self.ws, &document)?;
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
                        let res = match super::plugins::mesl::open_and_fetch(&auth_data).await {
                            Ok((new_url, yaml)) => {
                                super::plugins::mesl::ensure_logo(
                                    &super::plugins::PluginStore::profile_icon_path(&self.ws, &id),
                                )
                                .await;
                                self.apply_mesl_profile(&id, new_url, yaml).await
                            }
                            Err(err) => {
                                session.auth_data = None;
                                let _ = super::plugins::mesl::save_session(&path, &session);
                                self.emit_plugins().await;
                                Err(anyhow::anyhow!(
                                    "MESL 登录状态已失效或临时订阅已过期，请点击该订阅的「登录更新」重新获取：{err:#}"
                                ))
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
            Delay(names) => self.delay(names)?,
            Close(id) => self.api()?.close(id.as_deref()).await?,
            ToggleRule(i, disabled) => {
                self.api()?.toggle_rule(i, disabled).await?;
                self.refresh_after_change("已更新规则").await;
            }
            UpdateProvider(kind, name) => {
                self.api()?.refresh_provider(&kind, &name).await?;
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
            DecodeQr(bytes) => self.emit(Event::Qr(wireguard::decode_qr(&bytes)?)).await,
            Import(path) => {
                ensure!(self.process.is_none(), "请先停止内核再导入备份");
                let d = if path.is_dir() {
                    backup::import_dir(&path, &self.catalog)?
                } else {
                    backup::import_zip(
                        &storage::read_limited(&path, storage::ARCHIVE_LIMIT)?,
                        &self.catalog,
                    )?
                };
                self.restore(d).await?;
            }
            ExportOverride(id, path) => {
                let text = self.catalog.read(&self.ws, &Document::Override(id))?;
                storage::atomic_write(&path, text.as_bytes())?;
                self.emit(Event::Notice("已导出覆写".into())).await;
            }
            Backup(path) => {
                ensure!(!path.try_exists()?, "备份文件已存在，请使用新文件名");
                storage::atomic_write(&path, &backup::export(&self.ws, &self.catalog)?)?;
                self.emit(Event::Notice("已导出备份".into())).await;
            }
            Upload => {
                backup::upload(&self.catalog, backup::export(&self.ws, &self.catalog)?).await?;
                self.emit(Event::Notice("已上传 WebDAV 备份".into())).await;
            }
            Restore => {
                ensure!(self.process.is_none(), "请先停止内核再恢复");
                let zip = backup::download(&self.catalog).await?;
                self.restore(backup::import_zip(&zip, &self.catalog)?)
                    .await?;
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
        draft.compile(&self.ws)?;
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

    fn delay(&mut self, names: Vec<String>) -> Result<()> {
        let api = self.api()?.clone();
        if let Some(task) = self.delay.take() {
            task.abort()
        }
        let tx = self.events.clone();
        let (url, ms) = self.delay_settings();
        self.delay = Some(tokio::spawn(async move {
            let mut pending = names.iter().cloned().collect::<HashSet<_>>();
            if let Some(rpc) = api.rpc.as_ref().filter(|r| r.supports("delay.run"))
                && !names.is_empty()
            {
                let _ = run_delays(rpc, &names, &url, ms, &mut pending, &tx, Event::Delay).await;
            }
            stream::iter(names.into_iter().filter(|name| pending.remove(name)))
                .for_each_concurrent(DELAY_CONCURRENCY, |name| {
                    let tx = tx.clone();
                    let api = &api;
                    let url = &url;
                    async move {
                        let result = api.test_delay(&name, url, ms).await.unwrap_or_default();
                        let _ = tx.send(Event::Delay(name, result)).await;
                    }
                })
                .await;
            let _ = tx.send(Event::DelaysDone).await;
        }));
        Ok(())
    }
}

const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_DELAY_TEST_TIMEOUT: u64 = 8000;
const DELAY_CONCURRENCY: usize = 32;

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
    let mut feed = rpc
        .subscribe(
            "delay.run",
            json!({"proxies":names,"url":url,"timeout":ms,"concurrency":DELAY_CONCURRENCY}),
        )
        .await?;
    while !pending.is_empty() {
        for item in tokio::time::timeout(Duration::from_millis(ms + 3000), feed.next()).await?? {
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
        for links in [true, false] {
            let path = tmp
                .path()
                .join(if links { "links.txt" } else { "expanded.yaml" });
            let req = Request::Export {
                id: id.clone(),
                path: path.clone(),
                links,
            };
            s.handle(Action::Profile(req.clone())).await?;
            let file = std::fs::read_to_string(path)?;
            if links {
                assert!(file.contains("trojan://") && file.lines().count() == 2);
            } else {
                assert_eq!(crate::config::parse(&file)?["rules"], parsed["rules"]);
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
                client.send(Action::View(Some(Page::Core)))?;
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
                Event::Delay,
            )
            .await?;
            assert!(pending.is_empty());
            let mut seen = HashSet::new();
            while let Ok(Event::Delay(name, ms)) = rx.try_recv() {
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
        let disabled = effective_control(&saved, true);
        assert_eq!(disabled["tun"]["enable"], false);
        assert_eq!(disabled["tun"]["stack"], "mixed");
        assert_eq!(effective_control(&saved, false)["tun"]["enable"], true);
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
                            client.dispatch(Action::Delay(vec![]), Some(4))?;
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
            Ok((Action::Delay(_), Some(4)))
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
}
