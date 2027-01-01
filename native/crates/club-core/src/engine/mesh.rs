//! Tailnet controls share a watch on the settings and status pages. Updates replace
//! the entire snapshot. Never retain the challenge URL in that snapshot.
use super::{events::Event, process::rpc::Rpc};
use crate::config::{array, string};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Arc};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target {
    id: String,
    addr: IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Peer {
    pub name: String,
    pub online: bool,
    pub exit: bool,
    pub selected: bool,
    pub target: Target,
}

impl Peer {
    fn parse(v: &Value, exit: &str) -> Option<Self> {
        let id = string(v, "id");
        if id.is_empty() || id.len() > 256 {
            return None;
        }
        let addr = array(v, "addrs")
            .iter()
            .find_map(|ip| ip.as_str()?.parse().ok())?;
        Some(Self {
            name: label(string(v, "name")),
            online: v["online"] == true,
            exit: v["exitOption"] == true,
            selected: id == exit,
            target: Target {
                id: id.into(),
                addr,
            },
        })
    }
    pub fn addr(&self) -> IpAddr {
        self.target.addr
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkippedRoute {
    pub route: String,
    pub peer_name: String,
    pub local_link: String,
}

impl SkippedRoute {
    fn parse(v: &Value) -> Option<Self> {
        let route = label(string(v, "route"));
        let local_link = label(string(v, "localLink"));
        if route.is_empty() || local_link.is_empty() {
            return None;
        }
        Some(Self {
            route,
            peer_name: label(string(v, "peerName")),
            local_link,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    pub state: String,
    pub login: String,
    pub name: String,
    pub own: Option<Peer>,
    pub has_exit: bool,
    pub count: usize,
    pub peers: Arc<[Peer]>,
    pub skipped_routes: Arc<[SkippedRoute]>,
}

fn label(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect()
}

impl Status {
    pub fn parse(v: &Value) -> Self {
        let exit = string(v, "exitNode");
        let peers = array(v, "peers");
        Self {
            state: label(string(v, "state")),
            login: label(string(&v["login"], "state")),
            name: label(string(v, "name")),
            own: Peer::parse(&v["own"], exit),
            has_exit: !exit.is_empty(),
            count: peers.len(),
            peers: peers
                .iter()
                .filter_map(|p| Peer::parse(p, exit))
                .take(4096)
                .collect(),
            skipped_routes: array(v, "skippedRoutes")
                .iter()
                .filter_map(SkippedRoute::parse)
                .take(256)
                .collect(),
        }
    }
    pub fn summary(&self) -> String {
        let base = self.description();
        if self.state == "running" && !self.skipped_routes.is_empty() {
            format!("{base} · {} 条子网与本地重叠", self.skipped_routes.len())
        } else {
            base.to_owned()
        }
    }
    pub fn description(&self) -> &'static str {
        match self.state.as_str() {
            "starting" => "正在连接",
            "needsLogin" => match self.login.as_str() {
                "fetching" => "正在请求登录链接",
                "ready" => "请在浏览器完成登录",
                "failed" => "无法获取登录链接，请检查控制服务器或重试",
                _ => "等待登录",
            },
            "needsApproval" => "等待网络管理员批准设备",
            "running" => "已连接",
            "stopped" => "已停止",
            "failed" => "启动失败，请检查状态目录和网络设置",
            _ => "等待内核状态",
        }
    }
    fn peer(&self, target: &Target, exit: bool) -> Result<&Peer> {
        ensure!(self.state == "running", "组网尚未连接");
        let peer = self
            .peers
            .iter()
            .find(|p| p.target == *target)
            .context("设备或地址已变更，请刷新后重试")?;
        ensure!(!exit || peer.exit, "此设备不再提供出口");
        Ok(peer)
    }
}

pub(super) async fn watch(
    rpc: &Rpc,
    tx: &tokio::sync::mpsc::Sender<super::streams::Sample>,
    generation: u64,
) -> Result<()> {
    let mut feed = rpc
        .subscribe(
            "mesh.watch",
            json!({"network":"tailscale","maxBatchMs":250}),
        )
        .await?;
    let mut row = feed.snapshot.take();
    loop {
        ensure!(row["network"] == "tailscale", "组网状态无效");
        tx.send(super::streams::Sample::Mesh(
            generation,
            Status::parse(&row),
        ))
        .await?;
        row = feed.next().await?.pop().context("组网事件为空")?;
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Refresh,
    Login,
    OpenLogin,
    CopyLogin,
    Logout,
    Ping(Target),
    SetExit(Option<Target>),
}

pub fn parse_login_url(url: &str) -> Option<url::Url> {
    let url = url::Url::parse(url).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.as_str().len() > 4096
    {
        return None;
    }
    Some(url)
}

pub fn login_url(url: &str, control: &Value) -> Option<String> {
    let url = parse_login_url(url)?;
    let server = string(&control["mesh"]["tailscale"], "control-url");
    let allowed = if server.is_empty() {
        url.scheme() == "https"
            && url.host_str() == Some("login.tailscale.com")
            && url.port().is_none()
    } else {
        url::Url::parse(server).is_ok_and(|s| s.origin() == url.origin())
    };
    allowed.then(|| url.to_string())
}

async fn current(rpc: &Rpc) -> Result<Value> {
    rpc.call("mesh.status", json!({"network":"tailscale"}))
        .await
        .map_err(|_| anyhow::anyhow!("读取组网状态失败"))
}

async fn ping(rpc: &Rpc, addr: IpAddr) -> Result<(f64, &'static str)> {
    let reply = rpc
        .call(
            "mesh.ping",
            json!({"network":"tailscale","addr":addr,"timeoutMs":5000}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("组网探测失败或超时"))?;
    let latency = reply["latencyUs"].as_u64().context("内核没有返回延迟")? as f64 / 1000.;
    let path = match string(&reply, "path") {
        "direct" => "直连",
        "relay" => "中继",
        "peer" => "设备转发",
        _ => "未知路径",
    };
    Ok((latency, path))
}

pub(super) struct Outcome {
    pub event: Event,
    pub exit_node: Option<String>,
}

impl Outcome {
    fn event(event: Event) -> Self {
        Self {
            event,
            exit_node: None,
        }
    }
}

impl Request {
    pub(super) async fn run(self, rpc: &Rpc) -> Result<Outcome> {
        let network = json!({"network":"tailscale"});
        let raw = current(rpc).await?;
        let status = Status::parse(&raw);
        let message = match self {
            Self::Refresh => return Ok(Outcome::event(Event::Mesh(status))),
            Self::OpenLogin | Self::CopyLogin => {
                ensure!(
                    status.state == "needsLogin" && status.login == "ready",
                    "登录状态已变化，请刷新后重试"
                );
                return Ok(Outcome::event(Event::MeshLogin {
                    url: string(&raw["login"], "url").to_owned(),
                    copy: matches!(self, Self::CopyLogin),
                }));
            }
            Self::Login => {
                ensure!(
                    status.state == "needsLogin"
                        && matches!(status.login.as_str(), "idle" | "failed"),
                    "已登录或正在获取链接"
                );
                rpc.call("mesh.login", network)
                    .await
                    .map_err(|_| anyhow::anyhow!("请求登录失败，请检查组网设置"))?;
                "已请求登录，请等待链接就绪"
            }
            Self::Logout => {
                ensure!(
                    matches!(status.state.as_str(), "running" | "needsApproval"),
                    "当前没有已登录的设备"
                );
                rpc.call("mesh.logout", network)
                    .await
                    .map_err(|_| anyhow::anyhow!("退出登录失败，请刷新状态"))?;
                "已请求退出组网登录"
            }
            Self::SetExit(peer) => {
                ensure!(status.state == "running", "组网尚未连接");
                let addr = match peer {
                    Some(target) => {
                        let peer = status.peer(&target, true)?;
                        // Controllers can omit online presence for reachable peers.
                        // Recheck the exact peer and its routes after the round trip.
                        if !peer.online {
                            ping(rpc, peer.addr()).await?;
                            Status::parse(&current(rpc).await?).peer(&target, true)?;
                        }
                        peer.addr().to_string()
                    }
                    None => String::new(),
                };
                if rpc.supports("mesh.setExitNode") {
                    // Status reports a peer id, but the setter consumes an IP or a name.
                    rpc.call(
                        "mesh.setExitNode",
                        json!({"network":"tailscale","exitNode":addr}),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("更新组网出口失败，请检查权限和设备状态"))?;
                    return Ok(Outcome::event(Event::Notice(
                        "已提交出口变更，请核对当前出口".into(),
                    )));
                }
                return Ok(Outcome {
                    event: Event::Notice("已提交出口变更，请核对当前出口".into()),
                    exit_node: Some(addr),
                });
            }
            Self::Ping(peer) => {
                let (latency, path) = ping(rpc, status.peer(&peer, false)?.addr()).await?;
                return Ok(Outcome::event(Event::Notice(format!(
                    "组网延迟 {latency:.2} ms · {path}"
                ))));
            }
        };
        Ok(Outcome::event(Event::Notice(message.into())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        events::Page,
        loopback,
        streams::{Sample, Streams},
    };
    use tokio::{
        sync::mpsc,
        time::{Duration, timeout},
    };

    #[test]
    fn challenges_are_transient_and_only_the_known_origin_opens() {
        let secret = "https://login.tailscale.com/a/private";
        let status = Status::parse(
            &json!({"state":"needsLogin","login":{"state":"ready","url":secret},"error":"private"}),
        );
        assert!(!format!("{status:?}").contains("private"));
        assert!(login_url(secret, &Value::Null).is_some());
        for raw in [
            "http://login.tailscale.com/",
            "https://login.tailscale.com.bad/",
            "https://user@login.tailscale.com/",
            "file:///secret",
            "https://login.tailscale.com:444/",
        ] {
            assert!(login_url(raw, &Value::Null).is_none());
        }
        let control = json!({"mesh":{"tailscale":{"control-url":"https://headscale.test:5000"}}});
        assert!(login_url("https://headscale.test:5000/a/private", &control).is_some());
        assert!(login_url(secret, &control).is_none());
        let control = json!({"mesh":{"tailscale":{"control-url":"http://192.0.2.1:33425"}}});
        assert!(login_url("http://192.0.2.1:33425/a/private", &control).is_some());
        assert!(login_url("http://192.0.2.1:40183/a/private", &control).is_none());
        assert!(login_url("https://192.0.2.1:33425/a/private", &control).is_none());
        assert!(parse_login_url("http://192.0.2.1:40183/a/private").is_some());
        assert!(parse_login_url("file:///secret").is_none());
    }

    #[test]
    fn skipped_routes_parse_and_update_summary() {
        let running = Status::parse(&json!({
            "state": "running",
            "skippedRoutes": [
                {"route": "192.168.9.0/24", "peerId": "r", "peerName": "router", "localLink": "192.168.9.101/24"},
                {"route": "", "localLink": "192.168.9.101/24"}
            ]
        }));
        assert_eq!(running.skipped_routes.len(), 1);
        assert_eq!(running.skipped_routes[0].route, "192.168.9.0/24");
        assert_eq!(running.skipped_routes[0].peer_name, "router");
        assert_eq!(running.skipped_routes[0].local_link, "192.168.9.101/24");
        assert_eq!(running.summary(), "已连接 · 1 条子网与本地重叠");

        let legacy = Status::parse(&json!({"state": "running"}));
        assert!(legacy.skipped_routes.is_empty());
        assert_eq!(legacy.summary(), "已连接");
    }

    #[test]
    fn peers_are_rechecked_by_identity_address_and_exit_capability() -> Result<()> {
        let mut raw = json!({"state":"running","exitNode":"p1","peers":[{"id":"p1","name":"host","addrs":["100.64.0.2"],"online":true,"exitOption":true}]});
        let status = Status::parse(&raw);
        let p = &status.peers[0];
        assert!(p.selected);
        assert_eq!(
            status.peer(&p.target, true)?.addr().to_string(),
            "100.64.0.2"
        );
        raw["peers"][0]["exitOption"] = json!(false);
        assert!(Status::parse(&raw).peer(&p.target, true).is_err());
        assert!(Status::parse(&raw).peer(&p.target, false).is_ok());
        raw["peers"][0]["id"] = json!("p2");
        assert!(Status::parse(&raw).peer(&p.target, false).is_err());
        raw["peers"][0]["id"] = json!("p1");
        raw["peers"][0]["addrs"] = json!(["100.64.0.3"]);
        assert!(Status::parse(&raw).peer(&p.target, false).is_err());
        Ok(())
    }

    fn isolated_tailnet() -> Value {
        json!({"mesh":{"tailscale":{"enable":true,"ephemeral":true,"hostname":"club-local-check",
            "control-url":"https://127.0.0.1:1","dialer-proxy":"REJECT","state-dir":"ts-state"}},
            "rules":["MATCH,REJECT"]})
    }

    #[tokio::test]
    #[ignore = "waits for the bundled Tailscale control server timeout (30 seconds)"]
    async fn isolated_login_retry_reaches_the_bundled_tailnet() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (core, _) = loopback::start(tmp.path(), isolated_tailnet()).await?;
        let rpc = core.api.ipc()?;
        let (tx, mut rx) = mpsc::channel(16);
        let mut streams = Streams::default();
        streams.sync(&core.api, &tx, Some(Page::Tailscale), false, false, true);
        timeout(Duration::from_secs(45), async {
            let mut retried = false;
            while let Some(sample) = rx.recv().await {
                let Sample::Mesh(_, status) = sample else {
                    continue;
                };
                assert!(matches!(status.state.as_str(), "starting" | "needsLogin"));
                match status.login.as_str() {
                    "failed" if !retried => {
                        assert!(matches!(
                            Request::Login.run(rpc).await?.event,
                            Event::Notice(_)
                        ));
                        retried = true;
                    }
                    "fetching" if retried => {
                        assert!(Request::Login.run(rpc).await.is_err());
                        return anyhow::Ok(());
                    }
                    _ => {}
                }
            }
            anyhow::bail!("mesh.watch ended before login retry")
        })
        .await??;
        streams.stop();
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_mesh_watch_status_and_page_lifetime() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (core, _) = loopback::start(tmp.path(), isolated_tailnet()).await?;
        let rpc = core.api.ipc()?;
        let (tx, mut rx) = mpsc::channel(16);
        let mut streams = Streams::default();
        streams.sync(&core.api, &tx, Some(Page::Tailscale), false, false, true);
        let grade = streams.generation;
        timeout(Duration::from_secs(7), async {
            while let Some(sample) = rx.recv().await {
                if let Sample::Mesh(g, status) = sample {
                    assert_eq!(g, grade);
                    assert_ne!(status.state, "failed", "{}", status.description());
                    if status.state == "needsLogin" {
                        return anyhow::Ok(());
                    }
                }
            }
            anyhow::bail!("mesh.watch ended")
        })
        .await??;
        assert!(
            matches!(Request::Refresh.run(rpc).await?.event, Event::Mesh(s) if s.state == "needsLogin")
        );
        assert!(Request::Logout.run(rpc).await.is_err());
        assert!(Request::SetExit(None).run(rpc).await.is_err());
        streams.sync(&core.api, &tx, None, false, false, true);
        assert_ne!(grade, streams.generation);
        assert!(
            Sample::Mesh(grade, Status::default())
                .ui(streams.generation)
                .is_none()
        );
        core.stop().await?;
        Ok(())
    }
}
