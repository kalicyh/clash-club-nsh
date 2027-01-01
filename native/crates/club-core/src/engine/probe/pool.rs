//! Authenticated loopback probe slot pool for concurrent per-node arbitrary
//! HTTPS probing in Concord v0.1.1+3 without modifying core binaries.
//!
//! Each slot pairs a hidden `select` group (`__club_probe_slot_k`, `include-all: true`)
//! with a loopback HTTP listener (`127.0.0.1:<ephemeral>`, per-session CSPRNG Basic Auth,
//! `proxy: __club_probe_slot_k`). Because `listener.proxy` sets Concord's `special_proxy`,
//! probes bypass `mode` (`rule`/`global`/`direct`), mesh claims, and hosts, while working
//! uniformly for both static `proxies:` and `proxy-providers` nodes.
use super::{
    Report, ServiceId, Target, executor, lookup_exit, parse_exit_response,
    registry::CustomServiceStore, selected::check_pinned_stamp,
};
use crate::{config::string, engine::process::rpc::Rpc};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream};
use reqwest::Client;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;

pub const PROBE_SLOT_PREFIX: &str = "__club_probe_slot_";
pub const PROBE_LISTENER_PREFIX: &str = "__club_probe_in_";
pub const SLOT_COUNT: usize = 8;

const DEFAULT_SLOT_TIMEOUT: Duration = Duration::from_secs(8);

pub fn is_internal_probe_group(name: &str) -> bool {
    name.starts_with(PROBE_SLOT_PREFIX)
}

pub fn is_internal_probe_listener(name: &str) -> bool {
    name.starts_with(PROBE_LISTENER_PREFIX)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSlotSpec {
    pub index: usize,
    pub group: String,
    pub listener: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl ProbeSlotSpec {
    pub fn proxy_url(&self) -> String {
        format!(
            "http://{}:{}@127.0.0.1:{}",
            self.username, self.password, self.port
        )
    }
}

#[derive(Clone)]
struct SlotClients {
    follow: Client,
    no_redirect: Client,
}

struct PoolInner {
    specs: Vec<ProbeSlotSpec>,
    semaphore: Arc<Semaphore>,
    available: Mutex<VecDeque<usize>>,
    faulty: Mutex<HashSet<usize>>,
    clients: Vec<Mutex<Option<SlotClients>>>,
}

#[derive(Clone)]
pub struct ProbePool {
    inner: Arc<PoolInner>,
}

pub struct SlotLease {
    pool: Arc<PoolInner>,
    slot_index: usize,
    node: String,
    clients: SlotClients,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl SlotLease {
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    pub fn group(&self) -> &str {
        &self.pool.specs[self.slot_index].group
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    pub fn proxy_url(&self) -> String {
        self.pool.specs[self.slot_index].proxy_url()
    }

    pub fn client(&self) -> &Client {
        &self.clients.follow
    }

    pub fn no_redirect_client(&self) -> &Client {
        &self.clients.no_redirect
    }
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        if let Ok(mut queue) = self.pool.available.lock() {
            queue.push_back(self.slot_index);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NodeProbeResult {
    pub node: String,
    pub exit: Option<Report>,
    pub google_region: Option<String>,
    pub google_cn: Option<bool>,
    pub services: BTreeMap<ServiceId, Report>,
}

fn random_hex_token(byte_len: usize) -> Result<String> {
    let mut bytes = vec![0u8; byte_len];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("无法生成探测槽位随机密钥"))?;
    let mut out = String::with_capacity(byte_len * 2);
    use std::fmt::Write;
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn reserve_ephemeral_ports(count: usize) -> Result<Vec<u16>> {
    // Keep every listener bound until all distinct ports are obtained, then drop.
    let mut bound = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind(("127.0.0.1", 0)).context("无法分配本机探测端口")?;
        ports.push(listener.local_addr()?.port());
        bound.push(listener);
    }
    drop(bound);
    Ok(ports)
}

impl ProbePool {
    pub fn new() -> Result<Self> {
        Self::with_slot_count(SLOT_COUNT)
    }

    pub fn with_slot_count(count: usize) -> Result<Self> {
        ensure!((1..=8).contains(&count), "探测槽位数范围 1–8");
        let ports = reserve_ephemeral_ports(count)?;
        let mut specs = Vec::with_capacity(count);
        let mut available = VecDeque::with_capacity(count);
        let mut clients = Vec::with_capacity(count);
        for (index, port) in ports.into_iter().enumerate() {
            specs.push(ProbeSlotSpec {
                index,
                group: format!("{PROBE_SLOT_PREFIX}{index}"),
                listener: format!("{PROBE_LISTENER_PREFIX}{index}"),
                port,
                username: format!("club-probe-{index}"),
                password: random_hex_token(16)?,
            });
            available.push_back(index);
            clients.push(Mutex::new(None));
        }
        Ok(Self {
            inner: Arc::new(PoolInner {
                specs,
                semaphore: Arc::new(Semaphore::new(count)),
                available: Mutex::new(available),
                faulty: Mutex::new(HashSet::new()),
                clients,
            }),
        })
    }

    pub fn slots(&self) -> &[ProbeSlotSpec] {
        &self.inner.specs
    }

    /// Updates which listener slots failed to bind (based on Concord `engine.state` faults)
    /// so `acquire_for_node` skips broken slots instead of failing probes.
    pub fn mark_faulty_listeners(&self, faults: &[Value]) {
        let mut broken = HashSet::new();
        for fault in faults {
            let service = string(fault, "service");
            for spec in &self.inner.specs {
                if service == spec.listener || service.contains(&spec.listener) {
                    broken.insert(spec.index);
                }
            }
        }
        if let Ok(mut guard) = self.inner.faulty.lock() {
            *guard = broken;
        }
    }

    /// Injects internal hidden `select` groups and authenticated loopback HTTP
    /// listeners into the compiled runtime config right before writing `work/config.yaml`.
    /// Must NOT be called on `compile_export` or standby configs.
    pub fn inject_into_runtime(&self, cfg: &mut Value) {
        let Some(root) = cfg.as_object_mut() else {
            return;
        };
        let groups = root
            .entry("proxy-groups")
            .or_insert_with(|| Value::Array(Vec::new()));
        if !groups.is_array() {
            *groups = Value::Array(Vec::new());
        }
        if let Some(list) = groups.as_array_mut() {
            list.retain(|g| !is_internal_probe_group(string(g, "name")));
            for spec in &self.inner.specs {
                list.push(json!({
                    "name": spec.group,
                    "type": "select",
                    "hidden": true,
                    "include-all": true,
                    "empty-fallback": "DIRECT",
                }));
            }
        }

        let listeners = root
            .entry("listeners")
            .or_insert_with(|| Value::Array(Vec::new()));
        if !listeners.is_array() {
            *listeners = Value::Array(Vec::new());
        }
        if let Some(list) = listeners.as_array_mut() {
            list.retain(|l| !is_internal_probe_listener(string(l, "name")));
            for spec in &self.inner.specs {
                list.push(json!({
                    "name": spec.listener,
                    "type": "http",
                    "listen": "127.0.0.1",
                    "port": spec.port,
                    "proxy": spec.group,
                    "users": [{
                        "username": spec.username,
                        "password": spec.password,
                    }],
                }));
            }
        }
    }

    async fn get_or_build_clients(&self, index: usize) -> Result<SlotClients> {
        if let Some(existing) = self.inner.clients[index]
            .lock()
            .ok()
            .and_then(|g| g.clone())
        {
            return Ok(existing);
        }
        let proxy_url = self.inner.specs[index].proxy_url();
        let built = tokio::task::spawn_blocking(move || -> reqwest::Result<SlotClients> {
            Ok(SlotClients {
                follow: executor::build_proxy_client(&proxy_url, DEFAULT_SLOT_TIMEOUT, true)?,
                no_redirect: executor::build_proxy_client(&proxy_url, DEFAULT_SLOT_TIMEOUT, false)?,
            })
        })
        .await
        .context("初始化探测客户端任务中断")?
        .context("无法创建节点探测 HTTP 客户端")?;
        if let Ok(mut slot) = self.inner.clients[index].lock() {
            *slot = Some(built.clone());
        }
        Ok(built)
    }

    /// Acquires an exclusive probe slot, switches its hidden `select` group to
    /// `node_name`, and returns a RAII `SlotLease`.
    pub async fn acquire_for_node(&self, rpc: &Rpc, node_name: &str) -> Result<SlotLease> {
        ensure!(!node_name.trim().is_empty(), "节点名称不能为空");
        let permit = self
            .inner
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .context("探测池已关闭")?;
        let slot_index = {
            let mut queue = self
                .inner
                .available
                .lock()
                .map_err(|_| anyhow::anyhow!("探测池状态锁异常"))?;
            let faulty = self.inner.faulty.lock().ok();
            let pos = queue
                .iter()
                .position(|idx| faulty.as_ref().is_none_or(|f| !f.contains(idx)));
            match pos {
                Some(i) => queue.remove(i).unwrap(),
                None => bail!("没有可用的本机探测监听端口，请重启内核"),
            }
        };
        let group = self.inner.specs[slot_index].group.clone();
        let select_res = rpc
            .call("proxy.select", json!({"group": group, "proxy": node_name}))
            .await;
        if let Err(err) = select_res {
            if let Ok(mut queue) = self.inner.available.lock() {
                queue.push_back(slot_index);
            }
            return Err(err).with_context(|| format!("无法将探测槽位切换至节点「{node_name}」"));
        }
        let clients = match self.get_or_build_clients(slot_index).await {
            Ok(c) => c,
            Err(err) => {
                if let Ok(mut queue) = self.inner.available.lock() {
                    queue.push_back(slot_index);
                }
                return Err(err);
            }
        };
        Ok(SlotLease {
            pool: Arc::clone(&self.inner),
            slot_index,
            node: node_name.to_owned(),
            clients,
            _permit: permit,
        })
    }

    /// Probes exit IP (optional) and any mix of built-in + custom services through
    /// a single leased slot pinned to `node_name`.
    pub async fn probe_node_services(
        &self,
        rpc: &Rpc,
        node_name: &str,
        targets: &[ServiceId],
        registry: &CustomServiceStore,
        include_exit: bool,
    ) -> Result<NodeProbeResult> {
        let lease = self.acquire_for_node(rpc, node_name).await?;
        let follow_client = lease.client().clone();
        let no_redirect_client = lease.no_redirect_client().clone();

        let exit_fut = async {
            if !include_exit {
                return None;
            }
            if rpc.supports("probe.outboundIp")
                && rpc.supports("route.watch")
                && let Some(report) = probe_exit_pinned_rpc(rpc, node_name).await
            {
                return Some(report);
            }
            let report =
                executor::probe_service(&follow_client, &ServiceId::EXIT, None, None).await;
            report.ip.is_some().then_some(report)
        };

        let unique_targets: Vec<ServiceId> = {
            let mut seen = HashSet::new();
            targets
                .iter()
                .filter(|id| !id.is_exit() && seen.insert((*id).clone()))
                .cloned()
                .collect()
        };

        let services_fut = async {
            let specs: Vec<(ServiceId, Option<super::registry::CustomServiceSpec>)> =
                unique_targets
                    .iter()
                    .map(|id| (id.clone(), registry.find(id).cloned()))
                    .collect();
            let results: Vec<(ServiceId, Report)> = stream::iter(specs)
                .map(|(id, spec)| {
                    let follow = &follow_client;
                    let no_redir = &no_redirect_client;
                    async move {
                        let client = match &spec {
                            Some(s) if !s.follow_redirects || !s.headers.is_empty() => no_redir,
                            _ => follow,
                        };
                        let report =
                            executor::probe_service(client, &id, spec.as_ref(), None).await;
                        (id, report)
                    }
                })
                .buffer_unordered(4)
                .collect()
                .await;
            results.into_iter().collect::<BTreeMap<ServiceId, Report>>()
        };

        let (exit, mut services) = tokio::join!(exit_fut, services_fut);

        let (mut google_region, mut google_cn) = executor::derive_google_cn(
            services.get(&ServiceId::Builtin(Target::Gemini)),
            services.get(&ServiceId::Builtin(Target::YouTube)),
        );
        // If Antigravity was requested without Gemini or YouTube, fetch lightweight
        // Google GeoIP so CN-routed nodes are never misclassified as available.
        if services.contains_key(&ServiceId::Builtin(Target::Antigravity))
            && google_region.is_none()
        {
            let (geo_region, geo_cn) = executor::probe_google_geo(&follow_client).await;
            google_region = geo_region;
            google_cn = geo_cn;
        }
        if let Some(ag) = services.get_mut(&ServiceId::Builtin(Target::Antigravity)) {
            executor::apply_google_geo_to_antigravity(ag, google_region.as_deref(), google_cn);
        }

        drop(lease);
        Ok(NodeProbeResult {
            node: node_name.to_owned(),
            exit,
            google_region,
            google_cn,
            services,
        })
    }
}

async fn probe_exit_pinned_rpc(rpc: &Rpc, proxy: &str) -> Option<Report> {
    let stamp = rpc.subscribe("route.watch", json!({})).await.ok()?.snapshot;
    let report = lookup_exit(|url| {
        let stamp = stamp.clone();
        async move {
            let Ok(reply) = rpc
                .call(
                    "probe.outboundIp",
                    json!({"proxy": proxy, "urls": [url], "timeout": 5500}),
                )
                .await
            else {
                return Report::default();
            };
            if check_pinned_stamp(&reply, &stamp).is_err() || !reply["error"].is_null() {
                return Report::default();
            }
            let Some(mut parsed) = parse_exit_response(url, string(&reply, "body")) else {
                return Report::default();
            };
            if let Some(delay) = reply["delay"].as_u64() {
                parsed.delay_ms = u32::try_from(delay).ok();
            }
            parsed
        }
    })
    .await;
    report.ip.is_some().then_some(report)
}
