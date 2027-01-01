//! Concord uses private IPC. Its authenticated loopback controller supplies
//! rule flags and fallback streams.
pub(crate) mod preview;
mod proxies;
pub(super) use proxies::{PageCache, ProxyWatch};
mod resources;
use anyhow::{Context, Result, bail, ensure};
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest},
};

#[cfg(unix)]
type Stream = tokio::net::UnixStream;
#[cfg(windows)]
type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

pub enum Conn {
    Socket(Stream),
    Tcp(TcpStream),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Socket(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Socket(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Socket(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Socket(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub const API_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
enum Endpoint {
    Socket(PathBuf),
    Tcp { addr: SocketAddr, secret: String },
}

#[derive(Clone, Debug)]
pub struct Api {
    endpoint: Endpoint,
    pub(super) rpc: Option<super::process::rpc::Rpc>,
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Proxy {
    #[serde(default)]
    pub pending_members: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub now: String,
    pub fixed: Option<String>,
    pub all: Vec<String>,
    #[serde(rename = "testUrl", default)]
    pub test_url: String,
    pub alive: Option<bool>,
    pub hidden: bool,
    pub history: Vec<Delay>,
    pub udp: bool,
    pub icon: String,
}

impl Proxy {
    pub fn is_group(&self) -> bool {
        !self.all.is_empty()
            || matches!(
                self.kind.to_ascii_lowercase().as_str(),
                "selector"
                    | "select"
                    | "smart"
                    | "urltest"
                    | "url-test"
                    | "fallback"
                    | "loadbalance"
                    | "load-balance"
                    | "relay"
            )
    }

    pub fn is_auto_group(&self) -> bool {
        matches!(
            self.kind.to_ascii_lowercase().as_str(),
            "urltest" | "url-test" | "fallback" | "loadbalance" | "load-balance" | "smart"
        )
    }

    pub fn is_active_member(&self, name: &str) -> bool {
        (!self.now.is_empty() && self.now == name)
            || self
                .fixed
                .as_deref()
                .is_some_and(|pinned| !pinned.is_empty() && pinned == name)
    }

    pub fn last_delay(&self) -> Option<u32> {
        self.history.last().map(|entry| entry.delay)
    }

    pub fn effective_test_url<'a>(&'a self, fallback: &'a str) -> &'a str {
        let custom = self.test_url.trim();
        if self.is_auto_group() && !custom.is_empty() {
            custom
        } else {
            fallback
        }
    }
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Delay {
    pub delay: u32,
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Proxies {
    pub proxies: BTreeMap<String, Proxy>,
    #[serde(default)]
    preview_order: Option<Vec<String>>,
    /// Monotonic epoch assigned per live `ProxyWatch` / full snapshot read.
    /// Allows UI overlays (`s.delays`) to discard stale latency entries whenever
    /// a fresh snapshot replaces an older watch session (page switch, refresh,
    /// hot-reload, or core resync). `0` for previews and synthetic test fixtures.
    #[serde(default)]
    pub snapshot_epoch: u64,
}

/// A dashboard only keeps the visible choices, never the full proxy history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteGroup {
    pub name: String,
    pub current: String,
    pub choices: Vec<(String, Option<u32>)>,
    /// Live leaf of the selection. Smart and load balancing may have no single leaf.
    pub node: Option<String>,
}

impl Proxies {
    pub fn is_preview(&self) -> bool {
        self.preview_order.is_some()
    }

    fn leaf<'a>(&'a self, mut name: &'a str) -> Option<String> {
        let mut seen = std::collections::HashSet::new();
        while seen.insert(name) {
            let proxy = self.proxies.get(name)?;
            if proxy.all.is_empty() {
                return (!proxy.kind.is_empty() && !proxy.pending_members && !proxy.is_group())
                    .then(|| name.to_owned());
            }
            let next = proxy
                .fixed
                .as_ref()
                .filter(|v| !v.is_empty())
                .unwrap_or(&proxy.now);
            if next.is_empty() || !proxy.all.contains(next) {
                return None;
            }
            name = next;
        }
        None
    }

    // Rule mode may route individual services through groups other than the
    // displayed selector. Do not reuse results after any group changes.
    pub fn selection(&self) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut h = DefaultHasher::new();
        for (key, proxy) in &self.proxies {
            if !proxy.all.is_empty() && !super::probe::is_internal_probe_group(key) {
                (key, &proxy.now, &proxy.fixed).hash(&mut h);
            }
        }
        h.finish()
    }

    fn route_choices<'a>(
        &'a self,
        mode: &str,
        preferred: Option<&str>,
    ) -> Option<(&'a str, Vec<&'a String>)> {
        let selectable = |name: &str| {
            !super::probe::is_internal_probe_group(name)
                && self.proxies.get(name).is_some_and(|p| {
                    (!p.hidden || name == "GLOBAL")
                        && p.kind.eq_ignore_ascii_case("Selector")
                        && !p.all.is_empty()
                })
        };
        let resolve_preferred = |start: &str| -> Option<&'a str> {
            let mut seen = std::collections::HashSet::new();
            let (mut name, mut proxy) = self.proxies.get_key_value(start)?;
            while seen.insert(name.as_str()) {
                if name != "GLOBAL" && selectable(name) {
                    return Some(name.as_str());
                }
                if proxy.all.is_empty() {
                    return None;
                }
                let next = proxy
                    .fixed
                    .as_ref()
                    .filter(|v| !v.is_empty())
                    .unwrap_or(&proxy.now);
                if next.is_empty() || !proxy.all.contains(next) {
                    return None;
                }
                (name, proxy) = self.proxies.get_key_value(next.as_str())?;
            }
            None
        };
        let name = match mode {
            "direct" => return None,
            "global" => selectable("GLOBAL").then_some("GLOBAL")?,
            _ => preferred.and_then(resolve_preferred).or_else(|| {
                self.proxies
                    .get("GLOBAL")
                    .into_iter()
                    .flat_map(|root| &root.all)
                    .chain(self.proxies.keys())
                    .map(String::as_str)
                    .find(|&n| n != "GLOBAL" && selectable(n))
            })?,
        };
        let group = &self.proxies[name];
        let mut choices = Vec::with_capacity(3);
        for node in &group.all {
            if super::probe::is_internal_probe_group(node)
                || choices.contains(&node)
                || self
                    .proxies
                    .get(node)
                    .is_some_and(|p| p.hidden && *node != group.now)
            {
                continue;
            }
            choices.push(node);
            if choices.len() == 3 {
                break;
            }
        }
        if !choices.contains(&&group.now) && group.all.contains(&group.now) {
            choices.insert(0, &group.now);
            choices.truncate(3);
        }
        Some((name, choices))
    }

    pub fn routes(&self, mode: &str) -> Option<RouteGroup> {
        self.routes_with_preferred(mode, None)
    }

    pub fn routes_with_preferred(&self, mode: &str, preferred: Option<&str>) -> Option<RouteGroup> {
        let (name, choices) = self.route_choices(mode, preferred)?;
        let group = &self.proxies[name];
        let choices = choices
            .into_iter()
            .map(|node| {
                let ms = self
                    .proxies
                    .get(node)
                    .and_then(|p| p.history.last())
                    .map(|v| v.delay);
                (node.clone(), ms)
            })
            .collect();
        Some(RouteGroup {
            name: name.to_owned(),
            current: group.now.clone(),
            node: self.leaf(name),
            choices,
        })
    }

    pub fn groups(&self) -> Vec<String> {
        self.visible_groups(false)
    }

    pub fn visible_groups(&self, show_hidden: bool) -> Vec<String> {
        if let Some(order) = &self.preview_order {
            return order
                .iter()
                .filter(|name| {
                    !super::probe::is_internal_probe_group(name)
                        && (show_hidden || !self.proxies[*name].hidden)
                })
                .cloned()
                .collect();
        }
        let mut groups = vec![];
        let mut seen = std::collections::HashSet::new();
        if let Some(root) = self.proxies.get("GLOBAL") {
            for name in &root.all {
                if !super::probe::is_internal_probe_group(name)
                    && self
                        .proxies
                        .get(name)
                        .is_some_and(|p| !p.all.is_empty() && (show_hidden || !p.hidden))
                    && seen.insert(name.as_str())
                {
                    groups.push(name.clone())
                }
            }
        }
        for (name, p) in &self.proxies {
            if !super::probe::is_internal_probe_group(name)
                && (show_hidden || !p.hidden)
                && !p.all.is_empty()
                && seen.insert(name.as_str())
            {
                groups.push(name.clone());
            }
        }
        groups
    }

    pub fn visible_groups_in_mode(&self, show_hidden: bool, mode: &str) -> Vec<String> {
        let mut groups = self.visible_groups(show_hidden);
        if mode == "global"
            && self
                .proxies
                .get("GLOBAL")
                .is_some_and(|p| !p.all.is_empty())
        {
            groups.retain(|name| name != "GLOBAL");
            groups.insert(0, "GLOBAL".to_owned());
        }
        groups
    }
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    pub index: Option<usize>,
    pub disabled: bool,
    pub extra: Option<RuleExtra>,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct RuleExtra {
    pub disabled: bool,
}

impl Rule {
    pub fn is_disabled(&self) -> bool {
        self.disabled || self.extra.as_ref().is_some_and(|v| v.disabled)
    }
}

pub type Connections = Snapshot<Connection>;

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(
    default,
    rename_all = "camelCase",
    bound(
        serialize = "T: Serialize",
        deserialize = "T: Deserialize<'de> + Default"
    )
)]
pub struct Snapshot<T> {
    pub download_total: u64,
    pub upload_total: u64,
    pub memory: u64,
    #[serde(default, deserialize_with = "nullable")]
    pub connections: Vec<T>,
}

fn nullable<'de, T: Deserialize<'de> + Default, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default, rename_all = "camelCase")]
pub struct Connection {
    pub id: String,
    pub metadata: Metadata,
    #[serde(default)]
    pub diagnostics: super::diagnostics::Phases,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    #[serde(default, deserialize_with = "nullable")]
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default, rename_all = "camelCase")]
pub struct Metadata {
    pub host: String,
    pub process: String,
    pub network: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub source_port: String,
    pub process_path: String,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub count: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub memory: u64,
}
impl Summary {
    pub fn decode(frame: &[u8]) -> serde_json::Result<Self> {
        // IgnoredAny is zero-sized. Serde can count the array without building
        // any per-connection strings or retaining the entries.
        let snapshot: Snapshot<serde::de::IgnoredAny> = serde_json::from_slice(frame)?;
        Ok(Self::from(&snapshot))
    }
}

impl<T> From<&Snapshot<T>> for Summary {
    fn from(c: &Snapshot<T>) -> Self {
        Self {
            count: c.connections.len(),
            upload_total: c.upload_total,
            download_total: c.download_total,
            memory: c.memory,
        }
    }
}

impl Connection {
    pub fn host(&self) -> &str {
        if self.metadata.host.is_empty() {
            &self.metadata.destination_ip
        } else {
            &self.metadata.host
        }
    }
}

#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(default)]
pub struct Speed {
    pub up: u64,
    pub down: u64,
}

impl Api {
    pub(super) fn ipc(&self) -> Result<&super::process::rpc::Rpc> {
        self.rpc.as_ref().context("内核未连接")
    }

    pub fn new(path: PathBuf) -> Self {
        Self {
            rpc: None,
            endpoint: Endpoint::Socket(path),
        }
    }

    pub fn tcp(addr: SocketAddr, secret: impl Into<String>) -> Self {
        Self {
            rpc: None,
            endpoint: Endpoint::Tcp {
                addr,
                secret: secret.into(),
            },
        }
    }

    fn secret(&self) -> &str {
        match &self.endpoint {
            Endpoint::Tcp { secret, .. } => secret.as_str(),
            Endpoint::Socket(_) => "",
        }
    }

    async fn connect(&self) -> Result<Conn> {
        match &self.endpoint {
            Endpoint::Socket(path) => {
                #[cfg(unix)]
                let stream = Stream::connect(path).await?;
                #[cfg(windows)]
                let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(path)?;
                Ok(Conn::Socket(stream))
            }
            Endpoint::Tcp { addr, .. } => Ok(Conn::Tcp(TcpStream::connect(*addr).await?)),
        }
    }

    pub(super) async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Bytes> {
        timeout(Duration::from_secs(30), async {
            Self::request_on(self.connect().await?, self.secret(), method, path, body).await
        })
        .await
        .context("等待内核响应超时")?
    }

    pub(super) async fn request_on(
        stream: Conn,
        secret: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Bytes> {
        let io = TokioIo::new(stream);
        let (mut tx, conn) = http1::handshake(io).await?;
        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _conn = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));
        if path == "/version" && !secret.is_empty() {
            // A different service can win the ephemeral port. Check for the
            // controller's unauthenticated response on this very connection
            // before sending the newly generated credential.
            let probe = Request::get(path)
                .header("Host", "localhost")
                .body(Full::new(Bytes::new()))?;
            let reply = tx.send_request(probe).await?;
            ensure!(
                reply.status() == hyper::StatusCode::UNAUTHORIZED,
                "控制接口未要求认证"
            );
            let body = Limited::new(reply.into_body(), 1024)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("控制接口认证响应异常"))?
                .to_bytes();
            ensure!(
                serde_json::from_slice::<Value>(&body)?["message"] == "Unauthorized",
                "控制接口认证响应异常"
            );
            tx.ready().await?;
        }
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "localhost")
            .header("Connection", "close");
        if !secret.is_empty() {
            builder = builder.header("Authorization", format!("Bearer {secret}"));
        }
        let payload = if let Some(v) = body {
            builder = builder.header("Content-Type", "application/json");
            Bytes::from(serde_json::to_vec(&v)?)
        } else {
            Bytes::new()
        };
        let response = tx.send_request(builder.body(Full::new(payload))?).await?;
        let code = response.status();
        ensure!(code.is_success(), "内核请求失败，HTTP {}", code.as_u16());
        Ok(Limited::new(response.into_body(), API_LIMIT)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("内核响应过大或中断"))?
            .to_bytes())
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        serde_json::from_slice(&self.request(Method::GET, path, None).await?)
            .context("无法解析内核响应")
    }

    pub async fn version(&self) -> Result<String> {
        let v = self.get::<Value>("/version").await?;
        Ok(v["version"]
            .as_str()
            .context("无法读取内核版本")?
            .to_owned())
    }
    pub async fn test_delay(&self, name: &str, url: &str, ms: u64) -> Result<u32> {
        let reply = self
            .ipc()?
            .call(
                "delay.test",
                json!({"proxy":name,"url":url,"timeout":ms.clamp(500,20000)}),
            )
            .await?;
        reply["value"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
            .context("延迟测试失败")
    }

    pub(super) async fn close_group(&self, group: &str) -> Result<()> {
        // Take a fresh snapshot. The UI cache may still have queued changes.
        if let Some(rpc) = self
            .rpc
            .as_ref()
            .filter(|r| r.supports("connection.watch") && r.supports("connection.close"))
        {
            let snapshot = rpc
                .subscribe("connection.watch", json!({"counters":false}))
                .await?
                .snapshot;
            let ids = crate::config::array(&snapshot, "connections")
                .iter()
                .filter(|row| {
                    crate::config::array(row, "chains")
                        .iter()
                        .any(|name| name == group)
                })
                .filter_map(|row| row["id"].as_u64())
                .collect::<Vec<_>>();
            if !ids.is_empty() {
                rpc.call("connection.close", json!({"ids":ids})).await?;
            }
        } else {
            let snapshot: Connections = self.get("/connections").await?;
            for c in snapshot
                .connections
                .iter()
                .filter(|c| c.chains.iter().any(|g| g == group))
            {
                self.close(Some(&c.id)).await?;
            }
        }
        Ok(())
    }

    pub async fn close(&self, id: Option<&str>) -> Result<()> {
        if let Some(rpc) = self.rpc.as_ref().filter(|r| r.supports("connection.close")) {
            let params = match id {
                Some(id) => json!({"ids":[id.parse::<u64>()?]}),
                None => json!({"all":true}),
            };
            rpc.call("connection.close", params).await?;
            return Ok(());
        }
        let path = match id {
            Some(id) => format!("/connections/{}", urlencoding::encode(id)),
            None => "/connections".into(),
        };
        self.request(Method::DELETE, &path, None).await?;
        Ok(())
    }

    pub async fn patch(&self, patch: Value) -> Result<()> {
        self.ipc()?.call("config.patch", patch).await?;
        Ok(())
    }

    pub async fn stream(&self, path: &str) -> Result<Feed> {
        let url = match &self.endpoint {
            Endpoint::Socket(_) => format!("ws://localhost{path}"),
            Endpoint::Tcp { addr, .. } => format!("ws://{addr}{path}"),
        };
        let mut req = url.into_client_request()?;
        let secret = self.secret();
        if !secret.is_empty() {
            req.headers_mut()
                .insert("Authorization", format!("Bearer {secret}").parse()?);
        }
        let (socket, _) = timeout(Duration::from_secs(5), async {
            let conn = self.connect().await?;
            Ok::<_, anyhow::Error>(client_async(req, conn).await?)
        })
        .await??;
        Ok(Feed(socket))
    }
}

pub struct Feed(WebSocketStream<Conn>);

impl Feed {
    pub async fn read<T: DeserializeOwned>(&mut self) -> Result<T> {
        Ok(serde_json::from_slice(&self.frame().await?)?)
    }

    pub(super) async fn frame(&mut self) -> Result<Bytes> {
        while let Some(message) = self.0.next().await {
            match message? {
                m @ (Message::Text(_) | Message::Binary(_)) => return Ok(m.into_data()),
                Message::Close(_) => break,
                _ => continue,
            }
        }
        bail!("内核连接已中断")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_follows_nested_groups_and_invalidates_other_service_selections() {
        let mut data: Proxies = serde_json::from_value(json!({"proxies": {
            "GLOBAL":{"type":"Selector","all":["Primary","Stream"],"now":"Primary"},
            "Primary":{"type":"Selector","all":["Smart"],"now":"Smart"},
            "Stream":{"type":"Selector","all":["A","B"],"now":"B"},
            "Smart":{"type":"Smart","all":["A","B","Primary"],"now":"A","fixed":"B"},
            "A":{"type":"AnyTLS"},"B":{"type":"Shadowsocks"}
        }}))
        .unwrap();
        let selection = data.selection();
        let before = data.routes("rule").unwrap();
        assert_eq!(before.node.as_deref(), Some("B"));
        data.proxies.get_mut("Stream").unwrap().now = "A".into();
        assert_ne!(selection, data.selection());
        data.proxies.get_mut("Smart").unwrap().fixed = None;
        assert_eq!(data.routes("global").unwrap().node.as_deref(), Some("A"));
        for unresolved in ["Primary", "unknown", ""] {
            data.proxies.get_mut("Smart").unwrap().now = unresolved.into();
            assert_eq!(data.routes("rule").unwrap().node, None);
        }
    }

    #[test]
    fn automatic_route_changes_without_a_visible_selector() {
        let mut data: Proxies = serde_json::from_value(json!({"proxies": {
            "Auto":{"type":"URLTest","all":["A","B"],"now":"A"}
        }}))
        .unwrap();
        assert!(data.routes("rule").is_none());
        let before = data.selection();
        data.proxies.get_mut("Auto").unwrap().now = "B".into();
        assert_ne!(before, data.selection());
    }

    #[test]
    fn quick_routes_respect_mode_group_order_and_the_current_selection() {
        let data: Proxies = serde_json::from_value(json!({"proxies": {
            "GLOBAL": {"type":"Selector", "all":["Private","Auto","Work","A"], "now":"Work"},
            "A": {"type":"Selector", "all":["D"], "now":"D"},
            "Private": {"type":"Selector", "all":["D"], "now":"D", "hidden":true},
            "Auto": {"type":"URLTest", "all":["B","C"], "now":"B"},
            "Work": {"type":"Selector", "all":["Private","B","B","C","D","E"], "now":"E"},
            "B": {"history":[{"delay":100},{"delay":18}]},
            "C": {"history":[{"delay":0}]}
        }}))
        .unwrap();
        let quick = data.routes("rule").unwrap();
        assert_eq!((&*quick.name, &*quick.current), ("Work", "E"));
        assert_eq!(
            quick.choices,
            [
                ("E".into(), None),
                ("B".into(), Some(18)),
                ("C".into(), Some(0))
            ]
        );
        let global = data.routes("global").unwrap();
        assert_eq!(global.name, "GLOBAL");
        assert_eq!(global.choices[1].0, "Work");
        assert!(data.routes("direct").is_none());
        assert!(Proxies::default().routes("rule").is_none());
    }

    #[test]
    fn global_mode_shows_and_pins_global_group_even_when_hidden() {
        let data: Proxies = serde_json::from_value(json!({"proxies": {
            "GLOBAL": {"type":"Selector", "all":["DIRECT","Primary","Auto"], "now":"DIRECT", "hidden":true},
            "Primary": {"type":"Selector", "all":["A"], "now":"A"},
            "Auto": {"type":"URLTest", "all":["A"], "now":"A"},
            "Hidden": {"type":"Selector", "all":["A"], "now":"A", "hidden":true},
            "A": {"type":"Shadowsocks"}
        }}))
        .unwrap();
        assert_eq!(data.visible_groups(false), ["Primary", "Auto"]);
        assert_eq!(
            data.visible_groups_in_mode(false, "rule"),
            ["Primary", "Auto"]
        );
        assert_eq!(
            data.visible_groups_in_mode(false, "global"),
            ["GLOBAL", "Primary", "Auto"]
        );
        assert_eq!(
            data.visible_groups_in_mode(true, "global"),
            ["GLOBAL", "Primary", "Auto", "Hidden"]
        );
    }

    #[test]
    fn rule_mode_routes_prefer_match_target_over_first_group() {
        let data: Proxies = serde_json::from_value(json!({"proxies": {
            "GLOBAL": {"type":"Selector", "all":["AI 严选","MESL","Auto"], "now":"AI 严选"},
            "AI 严选": {"type":"Selector", "all":["Armenia"], "now":"Armenia"},
            "MESL": {"type":"Selector", "all":["JP-04","US-01"], "now":"JP-04"},
            "Auto": {"type":"URLTest", "all":["MESL","JP-04"], "now":"MESL"},
            "Armenia": {"type":"Shadowsocks"},
            "JP-04": {"type":"Shadowsocks"},
            "US-01": {"type":"Shadowsocks"}
        }}))
        .unwrap();
        // Without a MATCH hint, falls back to first visible Selector in GLOBAL.
        assert_eq!(data.routes("rule").unwrap().name, "AI 严选");
        // With MATCH,MESL, rule mode resolves to MESL and its leaf JP-04.
        let matched = data.routes_with_preferred("rule", Some("MESL")).unwrap();
        assert_eq!(matched.name, "MESL");
        assert_eq!(matched.node.as_deref(), Some("JP-04"));
        // Non-Selector MATCH target (Auto -> MESL) walks to MESL.
        let nested = data.routes_with_preferred("rule", Some("Auto")).unwrap();
        assert_eq!(nested.name, "MESL");
        assert_eq!(nested.node.as_deref(), Some("JP-04"));
        // DIRECT or missing target falls back to first visible Selector.
        assert_eq!(
            data.routes_with_preferred("rule", Some("DIRECT"))
                .unwrap()
                .name,
            "AI 严选"
        );
        // Global mode still uses GLOBAL even when a MATCH hint is provided.
        assert_eq!(
            data.routes_with_preferred("global", Some("MESL"))
                .unwrap()
                .name,
            "GLOBAL"
        );
        assert!(data.routes_with_preferred("direct", Some("MESL")).is_none());
    }

    #[test]
    fn proxy_domain_helpers_handle_test_url_active_members_and_group_kinds() {
        let data: Proxies = serde_json::from_value(json!({"proxies": {
            "Auto": {
                "type": "URLTest",
                "now": "Good",
                "fixed": "Pinned",
                "all": ["Dead", "Good", "Pinned"],
                "testUrl": "http://cp.cloudflare.com/generate_204"
            },
            "Fall": {
                "type": "Fallback",
                "now": "Good",
                "fixed": "",
                "all": ["Good"],
                "testUrl": ""
            },
            "Sel": {
                "type": "Selector",
                "now": "Good",
                "all": ["Good", "Dead"],
                "testUrl": "http://provider.example/health"
            },
            "Good": {
                "type": "Shadowsocks",
                "history": [{"delay": 0}, {"delay": 42}]
            }
        }}))
        .unwrap();

        let auto = &data.proxies["Auto"];
        assert!(auto.is_group());
        assert!(auto.is_auto_group());
        assert!(auto.is_active_member("Good"));
        assert!(auto.is_active_member("Pinned"));
        assert!(!auto.is_active_member("Dead"));
        assert_eq!(
            auto.effective_test_url("https://www.gstatic.com/generate_204"),
            "http://cp.cloudflare.com/generate_204"
        );

        let fall = &data.proxies["Fall"];
        assert!(fall.is_auto_group());
        assert!(!fall.is_active_member(""));
        assert_eq!(
            fall.effective_test_url("https://www.gstatic.com/generate_204"),
            "https://www.gstatic.com/generate_204"
        );

        let sel = &data.proxies["Sel"];
        assert!(sel.is_group());
        assert!(!sel.is_auto_group());
        assert_eq!(
            sel.effective_test_url("https://www.gstatic.com/generate_204"),
            "https://www.gstatic.com/generate_204"
        );

        let leaf = &data.proxies["Good"];
        assert!(!leaf.is_group());
        assert!(!leaf.is_auto_group());
        assert_eq!(leaf.last_delay(), Some(42));
    }
}
