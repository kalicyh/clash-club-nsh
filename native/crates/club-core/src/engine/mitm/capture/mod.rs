//! A separate, short-lived local HTTP proxy for a developer's own test
//! service. Never enable recording on the user's normal proxy or TUN.
use super::{Rpc, call};
use crate::{
    config,
    engine::process::{Inspector, rpc::Subscription},
    storage,
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{net::TcpListener, path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use uuid::Uuid;

mod report;
pub use report::Report;

const LIFETIME: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum Command {
    Start(u16),
    Read(Uuid, Query),
    Stop,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum Query {
    Page { before: Option<u64>, errors: bool },
    Connection(u64),
    Detail(u64),
    Bodies(u64),
}

pub(crate) struct Recorder {
    id: Uuid,
    queries: mpsc::Sender<Query>,
    results: mpsc::Receiver<Result<Arc<Report>>>,
    worker: JoinHandle<()>,
}

impl Recorder {
    pub fn start(assets: PathBuf, target: u16) -> Result<Self> {
        Self::with_timeout(config::core::binary(&assets)?, target, LIFETIME)
    }

    fn with_timeout(binary: PathBuf, target: u16, ttl: Duration) -> Result<Self> {
        ensure!(target > 0, "请填写本机 HTTP 服务端口");
        let id = Uuid::new_v4();
        let (queries, rx) = mpsc::channel(2);
        let (tx, results) = mpsc::channel(2);
        let worker = tokio::spawn(async move {
            let task = serve(binary, target, id, rx, &tx, ttl);
            // Bound the entire task, including IPC, startup and a blocked UI.
            if let Ok(Err(e)) = timeout(ttl, task).await {
                let _ = tx.send(Err(e)).await;
            }
        });
        Ok(Self {
            id,
            queries,
            results,
            worker,
        })
    }

    pub fn request(&self, id: Uuid, query: Query) -> Result<()> {
        ensure!(self.id == id, "测试会话已变化");
        self.queries
            .try_send(query)
            .map_err(|_| anyhow::anyhow!("会话已结束或仍在查询"))
    }

    pub async fn next(&mut self) -> Option<Result<Arc<Report>>> {
        self.results.recv().await
    }
}
impl Drop for Recorder {
    fn drop(&mut self) {
        // Dropping the isolated inspector kills its owned child and removes
        // the temporary home even if a query is still waiting for a reply.
        self.worker.abort();
    }
}

fn reserve(target: u16) -> Result<TcpListener> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    if listener.local_addr()?.port() == target {
        return Ok(TcpListener::bind("127.0.0.1:0")?);
    }
    Ok(listener)
}

fn healthy(s: &serde_json::Value) -> bool {
    s["state"] == "running" && config::array(s, "faults").is_empty()
}

async fn launch(
    binary: PathBuf,
    target: u16,
    reserved: TcpListener,
) -> Result<(Inspector, u16, Subscription)> {
    let isolated = Inspector::isolated(binary).await?;
    let port = reserved.local_addr()?.port();
    let cfg = json!({
        "port":port,"allow-lan":false,"bind-address":"127.0.0.1",
        "log-level":"silent","find-process-mode":"off","mode":"rule",
        "hosts":{"localhost":"127.0.0.1"},"ipv6":false,
        "dns":{"enable":false},"tun":{"enable":false},
        "rules":[format!("AND,((DOMAIN,localhost),(DST-PORT,{target})),DIRECT"),"MATCH,REJECT"],
        "mitm":{
            "enable":true,"decrypt-tls":false,"hostname":[format!("localhost:{target}")],
            "client-source-address":["127.0.0.1"],
            "limits":{"capture-entries":64,"capture-bytes":2*1024*1024,"max-body-size":64*1024,"max-sessions":8}
        }
    });
    storage::atomic_write(
        &isolated.dir.join("config.yaml"),
        &serde_json::to_vec(&cfg)?,
    )?;
    let rpc = &isolated.rpc;
    for method in ["mitm.query", "mitm.exchanges", "mitm.exchange", "mitm.body"] {
        ensure!(rpc.supports(method), "当前内核缺少记录诊断能力");
    }
    let mut params = isolated.apply_params();
    params["source"]["whole"]["options"] = json!({"mitmCapture":true});
    call(rpc, "config.apply", params, "无法启用独立回环诊断").await?;
    drop(reserved);
    call(rpc, "engine.start", json!({}), "无法启动本机测试端口").await?;
    let health = rpc
        .subscribe("engine.state", json!({}))
        .await
        .map_err(|_| anyhow::anyhow!("无法核对测试端口状态"))?;
    Ok((isolated, port, health))
}

async fn open(
    binary: PathBuf,
    target: u16,
    mut reserved: TcpListener,
) -> Result<(Inspector, u16, Subscription)> {
    let mut can_retry = true;
    loop {
        let (isolated, port, health) = launch(binary.clone(), target, reserved).await?;
        let state = &health.snapshot;
        if healthy(state) {
            return Ok((isolated, port, health));
        }
        // Concord takes a port number, not our listening socket. Another process
        // can claim the port between releasing the reservation and engine.start.
        let faults = config::array(state, "faults");
        ensure!(
            can_retry
                && state["state"] == "running"
                && matches!(faults, [f] if f["service"] == "http" && f["reason"] == "address_in_use"),
            "测试监听未就绪，请重新启动会话"
        );
        can_retry = false;
        reserved = reserve(target)?;
    }
}

async fn serve(
    binary: PathBuf,
    target: u16,
    id: Uuid,
    mut queries: mpsc::Receiver<Query>,
    tx: &mpsc::Sender<Result<Arc<Report>>>,
    ttl: Duration,
) -> Result<()> {
    let until = (chrono::Local::now() + ttl).format("%H:%M:%S").to_string();
    let (isolated, port, mut health) = open(binary, target, reserve(target)?).await?;
    let mut report = Report::new(id, port, target, until);
    let rpc = &isolated.rpc;
    report
        .read(
            rpc,
            Query::Page {
                before: None,
                errors: false,
            },
        )
        .await?;
    let mut result = Ok(Arc::new(report.clone()));
    while tx.send(result).await.is_ok() {
        let query = loop {
            tokio::select! {
                next = queries.recv() => match next {
                    Some(next) => break next,
                    None => return Ok(()),
                },
                state = health.next() => {
                    ensure!(
                        state.is_ok_and(|states| states.last().is_some_and(healthy)),
                        "测试监听已中断"
                    );
                }
            }
        };
        result = report
            .read(rpc, query)
            .await
            .map(|_| Arc::new(report.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
