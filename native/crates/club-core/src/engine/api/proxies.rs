use super::{Api, Delay, Proxies, Proxy};
use crate::engine::process::rpc::{Rpc, Subscription};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, timeout_at};

static NEXT_SNAPSHOT_EPOCH: AtomicU64 = AtomicU64::new(1);

fn next_snapshot_epoch() -> u64 {
    NEXT_SNAPSHOT_EPOCH.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Deserialize)]
pub struct Selection {
    pub changed: bool,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Deserialize)]
struct Changes {
    #[serde(default)]
    groups: Vec<Value>,
    #[serde(default)]
    nodes: Vec<Value>,
    #[serde(default)]
    removed: Vec<String>,
}

#[derive(Deserialize)]
struct States {
    proxies: Vec<State>,
}
#[derive(Deserialize)]
struct State {
    name: String,
    udp: bool,
    alive: bool,
    history: Vec<Delay>,
}

impl States {
    async fn read(rpc: &Rpc, params: Value) -> Result<Self> {
        Ok(serde_json::from_value(
            rpc.call("proxy.states", params).await?,
        )?)
    }

    fn apply(self, groups: &mut Proxies) {
        for state in self.proxies {
            if let Some(p) = groups.proxies.get_mut(&state.name) {
                p.udp = state.udp;
                p.alive = Some(state.alive);
                p.history = state.history;
            }
        }
    }
}

impl Proxies {
    fn merge(&mut self, value: Value, mut changed: Option<&mut Vec<String>>) -> Result<bool> {
        let delta: Changes = serde_json::from_value(value)?;
        let mut touched = false;
        for key in delta.removed {
            if crate::engine::probe::is_internal_probe_group(&key) {
                continue;
            }
            if self.proxies.remove(&key).is_some() {
                touched = true;
            }
        }
        for mut item in delta.nodes.into_iter().chain(delta.groups) {
            let Value::String(name) = item["name"].take() else {
                anyhow::bail!("缺少代理名称")
            };
            if crate::engine::probe::is_internal_probe_group(&name) {
                continue;
            }
            let mut proxy = serde_json::from_value::<Proxy>(item)?;
            if !proxy.all.is_empty() {
                proxy
                    .all
                    .retain(|m| !crate::engine::probe::is_internal_probe_group(m));
            }
            if let Some(names) = changed.as_mut() {
                names.push(name.clone());
            }
            self.proxies.insert(name, proxy);
            touched = true;
        }
        Ok(touched)
    }

    async fn route_states(&mut self, rpc: &Rpc, mode: &str, preferred: Option<&str>) -> Result<()> {
        if let Some((_, names)) = self.route_choices(mode, preferred)
            && !names.is_empty()
        {
            States::read(rpc, json!({"names":names})).await?.apply(self);
        }
        Ok(())
    }
}

pub(crate) enum Update {
    Topology(Vec<Value>),
    Events(Vec<Value>),
}

pub(crate) struct ProxyWatch {
    rpc: Rpc,
    route_mode: Option<String>,
    route_preferred: Option<String>,
    feed: Subscription,
    delays: Option<Subscription>,
    awaiting: HashMap<String, (String, Instant)>,
    pub current: Arc<Proxies>,
}

impl ProxyWatch {
    pub async fn open(
        rpc: &Rpc,
        route_mode: Option<&str>,
        route_preferred: Option<&str>,
    ) -> Result<Self> {
        let delays = if rpc.supports("events.watch") {
            rpc.subscribe("events.watch", json!({"delays":true,"maxBatchMs":200}))
                .await
                .ok()
        } else {
            None
        };
        let mut feed = rpc.subscribe("proxy.watch", json!({})).await?;
        let mut current = Proxies {
            snapshot_epoch: next_snapshot_epoch(),
            ..Proxies::default()
        };
        current.merge(feed.snapshot.take(), None)?;
        let mut watch = Self {
            rpc: rpc.clone(),
            route_mode: route_mode.map(str::to_owned),
            route_preferred: route_preferred.map(str::to_owned),
            feed,
            delays,
            awaiting: HashMap::new(),
            current: Arc::new(current),
        };
        if let Some(mode) = route_mode {
            Arc::make_mut(&mut watch.current)
                .route_states(rpc, mode, route_preferred)
                .await?;
        } else if let Some(first) = watch.current.groups().first() {
            // The desktop expands the first visible group by default. Fill its
            // cards before sharing the topology with the UI.
            watch.load(watch.current.proxies[first].all.clone()).await?;
        }
        Ok(watch)
    }

    pub async fn load(&mut self, mut names: Vec<String>) -> Result<bool> {
        names.retain(|n| {
            self.current
                .proxies
                .get(n)
                .is_some_and(|p| p.alive.is_none())
        });
        if names.is_empty() {
            return Ok(false);
        }
        names.sort_unstable();
        names.dedup();
        // At near-full coverage the list of names costs more than the few
        // extra records. Limit this shortcut to one extra per 16 requested.
        let params = if self.current.proxies.len() - names.len() <= names.len() / 16 {
            json!({})
        } else {
            json!({"names":names})
        };
        let states = States::read(&self.rpc, params).await?;
        if states.proxies.is_empty() {
            return Ok(false);
        }
        states.apply(Arc::make_mut(&mut self.current));
        Ok(true)
    }

    // A successful select acknowledges the intent immediately. An unchanged
    // route may never produce a proxy delta, even when a pin was added/removed.
    pub fn selected(&mut self, group: &str, target: &str, changed: bool) -> bool {
        let Some(item) = self.current.proxies.get(group) else {
            return false;
        };
        if !target.is_empty() && !item.all.iter().any(|m| m == target) {
            return false;
        }
        if changed || self.awaiting.contains_key(group) {
            self.awaiting.insert(
                group.to_owned(),
                (target.to_owned(), Instant::now() + Duration::from_secs(2)),
            );
        }
        if (!target.is_empty() && item.now != target)
            || item.fixed.as_ref().is_some_and(|v| v != target)
        {
            let item = Arc::make_mut(&mut self.current)
                .proxies
                .get_mut(group)
                .unwrap();
            if let Some(fixed) = &mut item.fixed {
                target.clone_into(fixed);
            }
            if !target.is_empty() {
                target.clone_into(&mut item.now);
            }
        }
        true
    }

    pub async fn next(&mut self) -> Result<Update> {
        let deadline = self.awaiting.values().map(|(_, deadline)| *deadline).min();
        let receive = async {
            tokio::select! {
                rows=self.feed.next()=>rows.map(Update::Topology),
                rows=async{self.delays.as_mut().unwrap().next().await},if self.delays.is_some()=>rows.map(Update::Events)
            }
        };
        match deadline {
            None => receive.await,
            Some(deadline) => timeout_at(deadline, receive)
                .await
                .map_err(|_| anyhow::anyhow!("等待代理组变更超时"))?,
        }
    }

    // delay.value is the just-recorded global sample. Never keep the URL
    // or clone the entire topology for a latency-only update.
    fn delays(&self, rows: Vec<Value>) -> HashMap<String, u32> {
        let visible = self.route_mode.as_ref().map(|mode| {
            self.current
                .route_choices(mode, self.route_preferred.as_deref())
                .map(|(_, choices)| choices)
                .unwrap_or_default()
        });
        let mut changes = HashMap::new();
        for mut row in rows {
            if row["type"] != "delay" {
                continue;
            }
            if let (Some(value), Value::String(name)) = (row["value"].as_i64(), row["name"].take())
                && !crate::engine::probe::is_internal_probe_group(&name)
                && self.current.proxies.contains_key(&name)
                && visible
                    .as_ref()
                    .is_none_or(|choices| choices.contains(&&name))
            {
                changes.insert(name, u32::try_from(value).unwrap_or_default());
            }
        }
        changes
    }

    #[cfg(test)]
    pub(crate) fn subscription_id(&self) -> u64 {
        self.feed.id()
    }

    pub async fn apply(&mut self, rows: Result<Update>) -> Result<Option<HashMap<String, u32>>> {
        let rows = match rows? {
            Update::Topology(rows) => rows,
            Update::Events(rows) => return Ok(Some(self.delays(rows))),
        };
        let current = Arc::make_mut(&mut self.current);
        let mut changed = Vec::new();
        let mut touched = false;
        for row in rows {
            touched |= current.merge(row, Some(&mut changed))?;
        }
        if !touched {
            return Ok(Some(HashMap::new()));
        }
        for group in &changed {
            if let Some((expected, _)) = self.awaiting.get(group)
                && current
                    .proxies
                    .get(group)
                    .is_some_and(|p| p.fixed.as_deref().unwrap_or(&p.now) == expected)
            {
                self.awaiting.remove(group);
            }
        }
        // The grid requests fresh details for changed nodes only if shown.
        if let Some(mode) = &self.route_mode {
            current
                .route_states(&self.rpc, mode, self.route_preferred.as_deref())
                .await?;
        }
        Ok(None)
    }
}

// This cache belongs to one Process. Route counters can repeat after a restart.
// Selection seq also covers pins that leave the current route unchanged.
#[derive(Default)]
pub(crate) struct PageCache(Option<PageSnapshot>);

struct PageSnapshot {
    key: (u64, u64, u64),
    groups: Arc<Proxies>,
    last: Instant,
}

impl PageCache {
    pub fn expire(&mut self) {
        if self
            .0
            .as_ref()
            .is_some_and(|page| page.last.elapsed() >= Duration::from_secs(30))
        {
            self.0 = None;
        }
    }

    pub async fn read(&mut self, api: &Api, selection: u64) -> Result<Arc<Proxies>> {
        let rpc = api.ipc()?;
        // Drop the subscription immediately. An idle MCP session needs no watcher.
        let key = if rpc.supports("route.watch") {
            rpc.subscribe("route.watch", json!({}))
                .await
                .ok()
                .and_then(|feed| {
                    let v = feed.snapshot;
                    if v["running"] != true {
                        return None;
                    }
                    Some((v["epoch"].as_u64()?, v["version"].as_u64()?, selection))
                })
        } else {
            None
        };
        self.expire();
        if let Some(page) = &mut self.0
            && Some(page.key) == key
        {
            page.last = Instant::now();
            return Ok(page.groups.clone());
        }
        self.0 = None;
        let groups = Arc::new(api.topology().await?);
        self.0 = key.map(|key| PageSnapshot {
            key,
            groups: groups.clone(),
            last: Instant::now(),
        });
        Ok(groups)
    }
}

impl Api {
    pub(crate) async fn member_states(
        &self,
        names: &[String],
    ) -> Result<HashMap<String, (bool, Option<u32>)>> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }
        let states = States::read(self.ipc()?, json!({"names":names})).await?;
        Ok(states
            .proxies
            .into_iter()
            .map(|s| (s.name, (s.alive, s.history.last().map(|h| h.delay))))
            .collect())
    }

    pub(crate) async fn topology(&self) -> Result<Proxies> {
        let mut groups = Proxies::default();
        groups.merge(self.ipc()?.call("proxy.groups", json!({})).await?, None)?;
        Ok(groups)
    }

    pub(crate) async fn routes(&self, mode: &str, preferred: Option<&str>) -> Result<Proxies> {
        let mut groups = self.topology().await?;
        groups.route_states(self.ipc()?, mode, preferred).await?;
        Ok(groups)
    }

    pub async fn proxies(&self) -> Result<Proxies> {
        let mut groups = self.topology().await?;
        groups.snapshot_epoch = next_snapshot_epoch();
        States::read(self.ipc()?, json!({}))
            .await?
            .apply(&mut groups);
        Ok(groups)
    }

    pub async fn select(&self, group: &str, name: &str) -> Result<Selection> {
        Ok(serde_json::from_value(
            self.ipc()?
                .call("proxy.select", json!({"group":group,"proxy":name}))
                .await?,
        )?)
    }

    pub async fn unfix(&self, group: &str) -> Result<Selection> {
        self.select(group, "").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::loopback::start;

    #[test]
    fn select_allows_missing_sequence_but_requires_route_change_flag() -> Result<()> {
        for changed in [true, false] {
            let result: Selection = serde_json::from_value(json!({"changed":changed}))?;
            assert_eq!(result.changed, changed);
            assert_eq!(result.seq, 0);
        }
        assert!(serde_json::from_value::<Selection>(json!({"seq":5})).is_err());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_fixing_current_choice_changes_intent_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (core, _) = start(dir.path(), json!({"proxy-groups":[
            {"name":"Smart","type":"smart","proxies":["DIRECT","REJECT"],"url":"http://127.0.0.1:1","interval":0},
            {"name":"Auto","type":"url-test","proxies":["DIRECT","REJECT"],"url":"http://127.0.0.1:1","interval":0}
        ],"rules":["MATCH,DIRECT"]})).await?;
        let api = &core.api;
        for group in ["Smart", "Auto"] {
            let now = api.topology().await?.proxies[group].now.clone();
            let fixed = api.select(group, &now).await?;
            assert!(!fixed.changed);
            assert_eq!(api.select(group, &now).await?.seq, fixed.seq);
            assert_eq!(
                api.topology().await?.proxies[group].fixed.as_ref(),
                Some(&now)
            );
            let reset = api.unfix(group).await?;
            assert!(!reset.changed);
            assert!(reset.seq > fixed.seq);
            assert_eq!(api.unfix(group).await?.seq, reset.seq);
            assert_eq!(
                api.topology().await?.proxies[group].fixed.as_deref(),
                Some("")
            );
        }
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_proxy_pages_follow_selection_and_provider_replacement() -> Result<()> {
        use crate::engine::process::Signal;
        let dir = tempfile::tempdir()?;
        let work = dir.path().join("work");
        std::fs::create_dir(&work)?;
        std::fs::write(
            work.join("nodes.yaml"),
            "proxies: [{name: old, type: http, server: 127.0.0.1, port: 1}]",
        )?;
        let (mut core,_) = start(dir.path(),json!({
            "proxy-providers":{"test":{"type":"file","path":"./nodes.yaml","health-check":{"enable":false,"url":"http://127.0.0.1:1"}}},
            "proxy-groups":[{"name":"A","type":"select","proxies":["DIRECT","REJECT"],"use":["test"]}],
            "rules":["MATCH,DIRECT"]
        })).await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Signal::Events(changes) = core.next_signal().await
                    && !changes.providers.is_empty()
                {
                    break;
                }
            }
        })
        .await?;
        let api = &core.api;
        let cache = &mut core.pages;
        let first = cache.read(api, 1).await?;
        assert!(first.proxies.contains_key("old"));
        assert!(Arc::ptr_eq(&first, &cache.read(api, 1).await?));
        api.select("A", "REJECT").await?;
        let changed = cache.read(api, 1).await?;
        assert_eq!(changed.proxies["A"].now, "REJECT");
        let pinned = cache.read(api, 2).await?;
        assert!(!Arc::ptr_eq(&changed, &pinned));
        api.ipc()?.call("provider.sideLoad",json!({"name":"test","data":"proxies: [{name: new, type: http, server: 127.0.0.1, port: 1}]"})).await?;
        let updated = cache.read(api, 2).await?;
        assert!(!updated.proxies.contains_key("old"));
        assert!(updated.proxies.contains_key("new"));
        cache.0.as_mut().unwrap().last -= Duration::from_secs(31);
        cache.expire();
        assert!(cache.0.is_none());
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_proxy_health_updates_latency_without_reloading_groups() -> Result<()> {
        use crate::engine::process::Signal;
        let dir = tempfile::tempdir()?;
        let work = dir.path().join("work");
        std::fs::create_dir(&work)?;
        std::fs::write(
            work.join("nodes.yaml"),
            "proxies: [{name: local, type: http, server: 127.0.0.1, port: 1}]",
        )?;
        let (mut core,_)=start(dir.path(),json!({
            "proxy-providers":{"test":{"type":"file","path":"./nodes.yaml","health-check":{"enable":false,"url":"http://127.0.0.1:1"}}},
            "proxy-groups":[{"name":"A","type":"select","proxies":["DIRECT","REJECT"],"use":["test"]}],
            "rules":["MATCH,DIRECT"]
        })).await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Signal::Events(changes) = core.next_signal().await
                    && !changes.providers.is_empty()
                {
                    break;
                }
            }
        })
        .await?;
        let rpc = core.api.ipc()?;
        let mut watch = ProxyWatch::open(rpc, None, None).await?;
        let first = watch.current.clone();
        let id = watch.subscription_id();
        core.api.healthcheck_provider("test").await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let batch = watch.next().await;
                if let Some(changes) = watch.apply(batch).await?
                    && changes.get("local") == Some(&0)
                {
                    break;
                }
            }
            anyhow::Ok(())
        })
        .await??;
        assert_eq!(watch.subscription_id(), id);
        assert!(Arc::ptr_eq(&watch.current, &first));
        let synthetic = vec![
            json!({"type":"delay","name":"DIRECT","value":42}),
            json!({"type":"delay","name":"DIRECT","value":28}),
            json!({"type":"delay","name":"missing","value":24}),
            json!({"type":"stateChanged"}),
        ];
        assert_eq!(
            watch.delays(synthetic),
            HashMap::from([("DIRECT".into(), 28)])
        );
        let direct = ProxyWatch::open(rpc, Some("direct"), None).await?;
        assert!(
            direct
                .delays(vec![json!({"type":"delay","name":"DIRECT","value":6})])
                .is_empty()
        );
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_proxy_grid_avoids_sending_nearly_every_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let nodes: Vec<_> = (0..256)
            .map(|i| {
                json!({
                    "name":format!("n{i:04}"),"type":"http","server":"127.0.0.1","port":1
                })
            })
            .collect();
        let names: Vec<_> = nodes.iter().map(|n| &n["name"]).collect();
        let (core, _) = start(
            dir.path(),
            json!({
                "proxies":nodes,
                "proxy-groups":[{"name":"All","type":"select","proxies":names}],
                "rules":["MATCH,REJECT"]
            }),
        )
        .await?;
        let mut watch = ProxyWatch::open(core.api.ipc()?, None, None).await?;
        assert!(watch.current.proxies.values().all(|p| p.alive.is_some()));
        assert!(!watch.load(vec!["GLOBAL".into(), "n0001".into()]).await?);
        drop(watch);
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_proxy_delta_selection_and_reset() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (core,_)=start(dir.path(),json!({"proxy-groups":[
            {"name":"A","type":"select","proxies":["DIRECT","REJECT"],"icon":"icon"},
            {"name":"Auto","type":"url-test","proxies":["DIRECT","REJECT"],"url":"http://127.0.0.1:1","hidden":true}
        ],"rules":["MATCH,DIRECT"]})).await?;
        let api = &core.api;
        let rpc = api.rpc.as_ref().unwrap();
        let page = api.member_states(&["DIRECT".into()]).await?;
        assert!(page.contains_key("DIRECT"));
        assert!(!page.contains_key("REJECT"));
        assert!(api.member_states(&[]).await?.is_empty());
        let mut watch = ProxyWatch::open(rpc, None, None).await?;
        let reference: Proxies = api.get("/proxies").await?;
        let dashboard = ProxyWatch::open(rpc, Some("rule"), None).await?;
        assert_eq!(dashboard.current.routes("rule"), reference.routes("rule"));
        assert!(dashboard.current.proxies["DIRECT"].alive.is_some());
        assert!(dashboard.current.proxies["Auto"].alive.is_none());
        drop(dashboard);
        assert_eq!(watch.current.groups(), reference.groups());
        assert_eq!(
            watch.current.visible_groups(true),
            reference.visible_groups(true)
        );
        assert!(watch.current.proxies["DIRECT"].alive.is_some());
        assert!(watch.current.proxies["Auto"].alive.is_none());
        let first = watch.current.clone();
        assert!(!watch.load(vec!["DIRECT".into(), "missing".into()]).await?);
        assert!(!watch.load(vec![]).await?);
        assert!(Arc::ptr_eq(&watch.current, &first));
        assert!(watch.load(vec!["Auto".into(), "Auto".into()]).await?);
        assert!(watch.current.proxies["Auto"].alive.is_some());
        assert!(watch.current.proxies["GLOBAL"].alive.is_none());
        let names = reference.proxies.keys().cloned().collect();
        assert!(watch.load(names).await?);
        for (key, old) in &reference.proxies {
            let new = &watch.current.proxies[key];
            assert_eq!(
                (
                    &new.kind, &new.now, &new.all, &new.fixed, new.udp, new.hidden, &new.icon
                ),
                (
                    &old.kind, &old.now, &old.all, &old.fixed, old.udp, old.hidden, &old.icon
                )
            );
        }
        api.select("A", "REJECT").await?;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while watch.current.proxies["A"].now != "REJECT" {
                let rows = watch.next().await;
                watch.apply(rows).await?;
            }
            anyhow::Ok(())
        })
        .await??;
        assert_eq!(
            watch.current.proxies["DIRECT"].alive,
            reference.proxies["DIRECT"].alive
        );
        api.select("Auto", "REJECT").await?;
        assert_eq!(
            api.proxies().await?.proxies["Auto"].fixed.as_deref(),
            Some("REJECT")
        );
        api.unfix("Auto").await?;
        assert_eq!(
            api.proxies().await?.proxies["Auto"].fixed.as_deref(),
            Some("")
        );
        drop(watch);
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_custom_url_auto_group_recovers_via_group_test_url_and_allocates_monotonic_epochs()
    -> Result<()> {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target_port = target.local_addr()?.port();
        let target_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = target.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let enabled = Arc::new(AtomicBool::new(false));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let good_port = proxy_listener.local_addr()?.port();
        let enabled_srv = Arc::clone(&enabled);
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut client, _)) = proxy_listener.accept().await {
                if !enabled_srv.load(Ordering::Acquire) {
                    drop(client);
                    continue;
                }
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let Some(first) = head.lines().next() else {
                        return;
                    };
                    let mut parts = first.split_whitespace();
                    if parts.next() == Some("CONNECT")
                        && let Some(dest) = parts.next()
                        && let Ok(mut remote) = tokio::net::TcpStream::connect(dest).await
                        && client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok()
                    {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                    }
                });
            }
        });

        let dead_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let group_url = format!("http://127.0.0.1:{target_port}/custom-group-check");
        let dir = tempfile::tempdir()?;
        let (core, _) = start(
            dir.path(),
            json!({
                "proxies": [
                    {"name": "Dead", "type": "http", "server": "127.0.0.1", "port": dead_port},
                    {"name": "Good", "type": "http", "server": "127.0.0.1", "port": good_port}
                ],
                "proxy-groups": [
                    {"name": "UrlT", "type": "url-test", "proxies": ["Dead", "Good"], "url": group_url, "interval": 3600, "lazy": false},
                    {"name": "Fall", "type": "fallback", "proxies": ["Dead", "Good"], "url": group_url, "interval": 3600, "lazy": false}
                ],
                "rules": ["MATCH,UrlT"]
            }),
        )
        .await?;

        tokio::time::sleep(Duration::from_millis(400)).await;
        let rpc = core.api.ipc()?;
        let watch1 = ProxyWatch::open(rpc, None, None).await?;
        let epoch1 = watch1.current.snapshot_epoch;
        assert!(epoch1 > 0);
        assert_eq!(watch1.current.proxies["UrlT"].test_url, group_url);
        assert_eq!(watch1.current.proxies["UrlT"].now, "Dead");
        assert_eq!(watch1.current.proxies["Fall"].now, "Dead");
        drop(watch1);

        let mut watch2 = ProxyWatch::open(rpc, None, None).await?;
        assert!(watch2.current.snapshot_epoch > epoch1);

        // Node recovers; testing with a different URL leaves UrlT/Fall stuck,
        // while testing with the group's effective_test_url immediately heals both.
        enabled.store(true, Ordering::Release);
        let wrong_url = format!("http://127.0.0.1:{target_port}/other-app-url");
        assert!(core.api.test_delay("Good", &wrong_url, 2000).await? > 0);
        assert_eq!(core.api.topology().await?.proxies["UrlT"].now, "Dead");

        let effective = watch2.current.proxies["UrlT"]
            .effective_test_url(&wrong_url)
            .to_owned();
        assert_eq!(effective, group_url);
        assert!(core.api.test_delay("Good", &effective, 2000).await? > 0);
        tokio::time::timeout(Duration::from_secs(3), async {
            while watch2.current.proxies["UrlT"].now != "Good"
                || watch2.current.proxies["Fall"].now != "Good"
            {
                let rows = watch2.next().await;
                watch2.apply(rows).await?;
            }
            anyhow::Ok(())
        })
        .await??;

        drop(watch2);
        core.stop().await?;
        proxy_task.abort();
        target_task.abort();
        Ok(())
    }
}
