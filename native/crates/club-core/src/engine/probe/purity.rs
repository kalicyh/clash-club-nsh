//! On-demand per-node purity probes reusing the shared `probe::Report` model,
//! `lookup_exit_with`, and `parse::combine`. Third-party reputation APIs live in
//! QuickJS node plugins (`engine::plugins::node`), never hardcoded here.
use super::{
    EXIT_BACKUPS, Report, Risk, RiskLevel, Target, lookup_exit_with, parse, parse_exit_response,
    selected::check_pinned_stamp,
};
use crate::{
    config::string,
    engine::{api::Proxies, plugins::NodeExitInfo, process::rpc::Rpc},
};
use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

const ESTIMATE: &str = "ipapi.is · 本地估算";
pub const TTL: Duration = Duration::from_secs(1800);
pub const CLEAN_MIN_SCORE: u8 = 76;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum Update {
    Started(Vec<String>),
    Measured(String, Result<Box<Measurement>, String>),
    Expired(Vec<String>),
    Done,
    Reset,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Measurement {
    pub exit: Report,
    pub warning: Option<std::borrow::Cow<'static, str>>,
}

impl Measurement {
    pub fn from_report(exit: Report) -> Self {
        Self {
            exit,
            warning: None,
        }
    }

    pub fn score(&self) -> Option<u8> {
        self.exit.risk.map(Risk::purity)
    }

    pub fn source(&self) -> &'static str {
        match self.exit.risk {
            Some(Risk::IpPure(_)) => "IPPure",
            Some(Risk::Estimated(_)) => ESTIMATE,
            None => "未提供风险分",
        }
    }

    pub fn estimated(&self) -> bool {
        self.exit.risk.is_some_and(Risk::is_estimated)
    }

    pub fn risk_level(&self) -> Option<RiskLevel> {
        self.exit.risk.map(Risk::level)
    }

    pub(in crate::engine) fn from_node_exit(info: &NodeExitInfo) -> Option<Self> {
        let ip = info.ip.parse::<IpAddr>().ok()?;
        Some(Self::from_report(Report {
            support: super::Support::Available,
            country: info.country.clone(),
            region: info.region.clone(),
            city: info.city.clone(),
            ip: Some(ip),
            network: info.network,
            risk: info.risk,
            secondary_ipv6: info.secondary_ipv6.as_deref().and_then(|s| s.parse().ok()),
            operator: info.operator.clone(),
            vpn: info.vpn,
            proxy: info.proxy,
            tor: info.tor,
            abuse: info.abuse,
            listed: info.listed,
            node: None,
            delay_ms: u32::try_from(info.delay_ms).ok().filter(|&ms| ms > 0),
            status_code: None,
            detail: None,
        }))
    }
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub name: String,
    pub measurement: Measurement,
    pub age_seconds: u64,
}

#[derive(Clone)]
struct Cached {
    at: Instant,
    result: Result<Box<Measurement>, String>,
}

/// Engine-owned in-memory purity cache with 30-minute TTL.
#[derive(Default)]
pub(in crate::engine) struct Store {
    entries: HashMap<String, Cached>,
}

impl Store {
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn has_fresh_score(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|entry| {
            entry.at.elapsed() < TTL && entry.result.as_ref().is_ok_and(|m| m.score().is_some())
        })
    }

    pub fn insert(&mut self, name: String, result: Result<Box<Measurement>, String>) {
        self.entries.insert(
            name,
            Cached {
                at: Instant::now(),
                result,
            },
        );
    }

    pub fn snapshot(&self, min_score: Option<u8>) -> Vec<Snapshot> {
        let mut items: Vec<Snapshot> = self
            .entries
            .iter()
            .filter_map(|(name, entry)| {
                let elapsed = entry.at.elapsed();
                if elapsed >= TTL {
                    return None;
                }
                let measurement = entry.result.as_ref().ok()?;
                if let Some(min) = min_score
                    && measurement.score().is_none_or(|score| score < min)
                {
                    return None;
                }
                Some(Snapshot {
                    name: name.clone(),
                    measurement: (**measurement).clone(),
                    age_seconds: elapsed.as_secs(),
                })
            })
            .collect();
        items.sort_by(|a, b| {
            b.measurement
                .score()
                .cmp(&a.measurement.score())
                .then_with(|| a.name.cmp(&b.name))
        });
        items
    }

    pub fn prune_expired(&mut self) -> Vec<String> {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.at.elapsed() >= TTL)
            .map(|(name, _)| name.clone())
            .collect();
        for name in &expired {
            self.entries.remove(name);
        }
        expired
    }
}

pub fn eligible(model: &Proxies, name: &str) -> bool {
    let Some(node) = model.proxies.get(name) else {
        return false;
    };
    !name.trim().is_empty()
        && !matches!(
            name,
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
        )
        && node.all.is_empty()
        && !node.pending_members
        && !matches!(
            node.kind.to_ascii_lowercase().as_str(),
            "" | "direct"
                | "reject"
                | "rejectdrop"
                | "reject-drop"
                | "pass"
                | "compatible"
                | "selector"
                | "smart"
                | "urltest"
                | "fallback"
                | "loadbalance"
                | "relay"
        )
}

async fn observe(rpc: &Rpc, stamp: &Value, name: &str, url: &str) -> Result<Report> {
    let reply = rpc
        .call(
            "probe.outboundIp",
            json!({"proxy":name,"urls":[url],"timeout":5500}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("内核探测失败"))?;
    check_pinned_stamp(&reply, stamp)?;
    ensure!(reply["error"].is_null(), "节点无法连接检测服务");
    let body = string(&reply, "body");
    ensure!(body.len() <= 65536, "检测响应过大");
    parse_exit_response(url, body).context("检测服务未返回有效出口 IP")
}

fn combine_detail(primary: Result<Report>, extra: Result<Report>) -> Result<Measurement> {
    match (primary, extra) {
        (Ok(first), Ok(other)) => {
            let same_family_mismatch = matches!(
                (first.ip, other.ip),
                (Some(IpAddr::V4(a)), Some(IpAddr::V4(b))) if a != b
            ) || matches!(
                (first.ip, other.ip),
                (Some(IpAddr::V6(a)), Some(IpAddr::V6(b))) if a != b
            );
            let exit = parse::combine(&[first, other]);
            Ok(Measurement {
                exit,
                warning: same_family_mismatch.then_some(std::borrow::Cow::Borrowed(
                    "两次探测出口不同，已忽略其他 IP 的信息",
                )),
            })
        }
        (Ok(first), _) => Ok(Measurement::from_report(first)),
        (_, Ok(other)) => Ok(Measurement::from_report(other)),
        (Err(err), Err(_)) => Err(err),
    }
}

async fn measure(
    rpc: &Rpc,
    stamp: &Value,
    name: &str,
    enrich_details: bool,
) -> Result<Measurement> {
    if enrich_details {
        // Single-node inspection queries IPPure and ipapi.is in parallel to fill
        // anonymity/abuse flags without doubling latency.
        let (primary, extra) = tokio::join!(
            observe(rpc, stamp, name, Target::Exit.url()),
            observe(rpc, stamp, name, EXIT_BACKUPS[0]),
        );
        return combine_detail(primary, extra);
    }
    // Batch scans reuse `lookup_exit_with(true, ...)` so IPPure satisfies scored
    // nodes in a single request and only falls back to backups when needed.
    let exit = lookup_exit_with(true, |url| async move {
        observe(rpc, stamp, name, url).await.unwrap_or_default()
    })
    .await;
    ensure!(exit.ip.is_some(), "节点无法连接检测服务");
    Ok(Measurement::from_report(exit))
}

pub(in crate::engine) enum Progress {
    Measured(String, Result<Box<Measurement>, String>),
    Failed(String),
    Done,
}

pub(in crate::engine) async fn run(
    rpc: Rpc,
    names: Vec<String>,
    enrich_details: bool,
    tx: mpsc::Sender<Progress>,
) {
    let outcome: Result<()> = async {
        let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
        ensure!(stamp["running"] == true, "请先启动内核");
        let throttle = !enrich_details;
        let mut jobs = stream::iter(names)
            .map(|name| {
                let rpc = &rpc;
                let stamp = &stamp;
                async move {
                    let result = measure(rpc, stamp, &name, enrich_details)
                        .await
                        .map(Box::new)
                        .map_err(|err| err.to_string());
                    if throttle {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    (name, result)
                }
            })
            .buffer_unordered(3);
        while let Some((name, result)) = jobs.next().await {
            if tx.send(Progress::Measured(name, result)).await.is_err() {
                break;
            }
        }
        Ok(())
    }
    .await;
    if let Err(error) = outcome {
        let _ = tx.send(Progress::Failed(error.to_string())).await;
    }
    let _ = tx.send(Progress::Done).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ip: &str, risk: u64) -> Report {
        let data = json!({"ip":ip,"fraudScore":risk,"asOrganization":"Example Network"});
        parse_exit_response(Target::Exit.url(), &data.to_string()).unwrap()
    }

    #[test]
    fn purity_reuses_probe_report_and_only_merges_matching_ips() {
        let first = sample("203.0.113.5", 4);
        let result = Measurement::from_report(first.clone());
        assert_eq!(result.score(), Some(96));
        assert_eq!(result.risk_level(), Some(RiskLevel::VeryClean));
        assert_eq!(result.exit.operator.as_deref(), Some("Example Network"));
        assert_eq!(
            Measurement::from_report(sample("203.0.113.6", 100)).score(),
            Some(0)
        );
        assert_eq!(
            Measurement::from_report(sample("203.0.113.6", 125)).score(),
            None
        );

        let same_ip_extra = parse_exit_response(
            EXIT_BACKUPS[0],
            &json!({"ip":"203.0.113.5","is_vpn":true,"is_proxy":false,"is_tor":false,"is_abuser":true,"is_blacklisted":false}).to_string(),
        )
        .unwrap();
        let merged = combine_detail(Ok(first.clone()), Ok(same_ip_extra)).unwrap();
        assert!(merged.warning.is_none());
        assert_eq!(merged.score(), Some(96));
        assert_eq!(merged.exit.vpn, Some(true));
        assert_eq!(merged.exit.abuse, Some(true));
        assert_eq!(merged.exit.listed, Some(false));

        let other_ip = parse_exit_response(
            EXIT_BACKUPS[0],
            &json!({"ip":"203.0.113.6","is_vpn":true,"is_proxy":true,"is_tor":false}).to_string(),
        )
        .unwrap();
        let mismatched = combine_detail(Ok(first), Ok(other_ip)).unwrap();
        assert_eq!(mismatched.exit.vpn, None);
        assert_eq!(mismatched.score(), Some(96));
        assert!(mismatched.warning.is_some());
    }

    #[test]
    fn detail_combine_preserves_secondary_ipv6_without_false_mismatch_warning() {
        let v4 = sample("203.0.113.5", 10);
        let v6 = parse_exit_response(
            EXIT_BACKUPS[0],
            &json!({"ip":"2001:db8::9","is_vpn":false,"is_proxy":false,"is_tor":false}).to_string(),
        )
        .unwrap();
        let merged = combine_detail(Ok(v4), Ok(v6)).unwrap();
        assert!(merged.warning.is_none());
        assert_eq!(merged.exit.ip, Some("203.0.113.5".parse().unwrap()));
        assert_eq!(
            merged.exit.secondary_ipv6,
            Some("2001:db8::9".parse().unwrap())
        );
    }

    #[test]
    fn store_tracks_freshness_and_expiry() {
        let mut store = Store::default();
        store.insert(
            "Node A".into(),
            Ok(Box::new(Measurement::from_report(sample(
                "203.0.113.5",
                10,
            )))),
        );
        assert!(store.has_fresh_score("Node A"));
        store.entries.insert(
            "Old".into(),
            Cached {
                at: Instant::now() - TTL,
                result: Ok(Box::new(Measurement::from_report(sample(
                    "203.0.113.5",
                    10,
                )))),
            },
        );
        assert!(!store.has_fresh_score("Old"));
        assert_eq!(store.prune_expired(), vec!["Old".to_owned()]);
    }

    #[test]
    fn store_snapshot_sorts_filters_and_skips_expired() {
        let mut store = Store::default();
        store.insert(
            "Node Low".into(),
            Ok(Box::new(Measurement::from_report(sample(
                "203.0.113.1",
                50,
            )))),
        );
        store.insert(
            "Node High".into(),
            Ok(Box::new(Measurement::from_report(sample(
                "203.0.113.2",
                10,
            )))),
        );
        store.insert("Node Err".into(), Err("timeout".into()));
        store.entries.insert(
            "Node Stale".into(),
            Cached {
                at: Instant::now() - TTL,
                result: Ok(Box::new(Measurement::from_report(sample("203.0.113.3", 5)))),
            },
        );
        let all: Vec<_> = store
            .snapshot(None)
            .into_iter()
            .map(|s| (s.name, s.measurement.score()))
            .collect();
        assert_eq!(
            all,
            vec![
                ("Node High".to_owned(), Some(90)),
                ("Node Low".to_owned(), Some(50)),
            ]
        );
        let clean: Vec<_> = store
            .snapshot(Some(CLEAN_MIN_SCORE))
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(clean, vec!["Node High".to_owned()]);
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_purity_uses_the_requested_node_without_selecting_it() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = tempfile::tempdir()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (core, _) = crate::engine::loopback::start(dir.path(), json!({
            "proxies":[{"name":"Fixture","type":"http","server":"127.0.0.1","port":listener.local_addr()?.port()}],
            "proxy-groups":[{"name":"Choice","type":"select","proxies":["REJECT","Fixture"]}],
            "rules":["MATCH,REJECT"]
        })).await?;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            for method in ["CONNECT ", "GET "] {
                line.clear();
                reader.read_line(&mut line).await?;
                assert!(line.starts_with(method), "{line}");
                while line != "\r\n" {
                    line.clear();
                    assert!(reader.read_line(&mut line).await? > 0);
                }
                if method == "CONNECT " {
                    reader.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                }
            }
            reader.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ip\":\"203.0.113.9\",\"is_tor\":false,\"is_proxy\":true,\"is_vpn\":false}").await
        });
        let model = core.api.topology().await?;
        assert!(eligible(&model, "Fixture"));
        assert!(!eligible(&model, "Choice") && !eligible(&model, "DIRECT"));
        let rpc = core.api.ipc()?;
        assert!(rpc.supports("probe.outboundIp") && rpc.supports("route.watch"));
        let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
        let report = Measurement::from_report(
            observe(rpc, &stamp, "Fixture", "http://127.0.0.1:8123/").await?,
        );
        assert_eq!(report.score(), Some(80));
        assert!(report.estimated());
        assert_eq!(core.api.topology().await?.proxies["Choice"].now, "REJECT");
        server.await??;
        core.stop().await
    }
}
