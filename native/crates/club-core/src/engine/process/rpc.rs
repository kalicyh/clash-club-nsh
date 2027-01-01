//! A single reader routes replies and stream batches. Registration happens before
//! writing the request, and the first event may immediately follow its reply.
use super::concord::{read_frame, write_frame};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

const CREDIT: usize = 8;
type Events = mpsc::Sender<Value>;
struct Pending {
    response: oneshot::Sender<Value>,
    events: Option<Events>,
}

enum Message {
    Request(u64, Value, Pending),
    Credit(u64),
    Cancel(u64),
}

#[derive(Debug, Default)]
struct CreditQueue {
    counts: Mutex<HashMap<u64, u64>>,
    notify: Notify,
}

impl CreditQueue {
    fn add(&self, sub: u64) {
        let mut counts = self.counts.lock().unwrap();
        *counts.entry(sub).or_default() += 1;
        drop(counts);
        self.notify.notify_one();
    }

    fn take_one(&self) -> Option<(u64, u64)> {
        let mut counts = self.counts.lock().unwrap();
        let sub = *counts.keys().next()?;
        let n = counts.remove(&sub)?;
        Some((sub, n))
    }

    fn clear_sub(&self, sub: u64) {
        self.counts.lock().unwrap().remove(&sub);
    }
}

#[derive(Debug, Clone)]
pub struct Rpc {
    out: mpsc::Sender<Message>,
    credits: Arc<CreditQueue>,
    next: Arc<AtomicU64>,
    pub(super) methods: Arc<[String]>,
}

struct Cancel {
    out: mpsc::Sender<Message>,
    id: u64,
}

impl Drop for Cancel {
    fn drop(&mut self) {
        if self.id != 0
            && let Err(mpsc::error::TrySendError::Full(msg)) =
                self.out.try_send(Message::Cancel(self.id))
        {
            let out = self.out.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = out.send(msg).await;
                });
            }
        }
    }
}

pub struct Subscription {
    _cancel: Cancel,
    out: mpsc::Sender<Message>,
    credits: Arc<CreditQueue>,
    sub: u64,
    seq: u64,
    lossy: bool,
    pub snapshot: Value,
    events: mpsc::Receiver<Value>,
}

impl Subscription {
    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.sub
    }

    pub async fn next(&mut self) -> Result<Vec<Value>> {
        let mut event = self.events.recv().await.context("内核订阅中断")?;
        self.seq += 1;
        ensure!(
            event["seq"] == self.seq
                && event["resync"] != true
                && (self.lossy || event["dropped"].as_u64().unwrap_or(0) == 0),
            "内核订阅需要重新同步"
        );
        let Value::Array(rows) = event["data"].take() else {
            anyhow::bail!("内核事件格式错误")
        };
        // Prefer the ordered command queue so credit stays FIFO-ordered relative
        // to subsequent Cancel frames; coalesce into CreditQueue if transiently full.
        match self.out.try_send(Message::Credit(self.sub)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => self.credits.add(self.sub),
            Err(mpsc::error::TrySendError::Closed(_)) => anyhow::bail!("内核订阅中断"),
        }
        Ok(rows)
    }
}

impl Rpc {
    pub(super) fn connect(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> (Self, JoinHandle<()>) {
        let (out, rx) = mpsc::channel(128);
        let credits = Arc::new(CreditQueue::default());
        let dispatch_credits = Arc::clone(&credits);
        let task = tokio::spawn(async move {
            let _ = dispatch(io, rx, dispatch_credits).await;
        });
        (
            Self {
                out,
                credits,
                next: Arc::new(AtomicU64::new(1)),
                methods: Arc::default(),
            },
            task,
        )
    }

    pub fn supports(&self, method: &str) -> bool {
        self.methods.iter().any(|m| m == method)
    }

    async fn request(
        &self,
        method: &str,
        params: Value,
        events: Option<Events>,
    ) -> Result<(Value, Cancel)> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (response, reply) = oneshot::channel();
        let req = json!({"jsonrpc":"2.0","method":method,"id":id,"params":params});
        timeout(Duration::from_secs(30), async {
            self.out
                .send(Message::Request(id, req, Pending { response, events }))
                .await
                .context("内核已断开")?;
            let mut cancel = Cancel {
                out: self.out.clone(),
                id,
            };
            let mut msg = reply.await.context("内核已断开")?;
            if let Some(error) = msg.get("error") {
                // Error replies complete the request without creating a subscription.
                cancel.id = 0;
                // An active download shares the same completion event with new callers.
                if method == "geo.update"
                    && error["code"] == -32012
                    && error["data"]["state"] == "updating"
                {
                    return Ok((json!({}), cancel));
                }
                anyhow::bail!("{}", error["message"].as_str().unwrap_or("内核请求失败"))
            }
            Ok((msg["result"].take(), cancel))
        })
        .await
        .context("等待 Concord 响应超时")?
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let (result, mut cancel) = self.request(method, params, None).await?;
        cancel.id = 0;
        Ok(result)
    }

    pub async fn subscribe(&self, method: &str, mut params: Value) -> Result<Subscription> {
        let (tx, events) = mpsc::channel(CREDIT);
        params["credit"] = json!(CREDIT);
        let (mut result, cancel) = self.request(method, params, Some(tx)).await?;
        let sub = result["sub"].as_u64().context("内核订阅号无效")?;
        Ok(Subscription {
            _cancel: cancel,
            out: self.out.clone(),
            credits: Arc::clone(&self.credits),
            sub,
            seq: 0,
            // Logs use drop_oldest. Lost entries cannot be recovered by resubscribing.
            lossy: method == "log.watch",
            snapshot: result["snapshot"].take(),
            events,
        })
    }
}

async fn dispatch(
    io: impl AsyncRead + AsyncWrite + Unpin,
    mut incoming: mpsc::Receiver<Message>,
    credits: Arc<CreditQueue>,
) -> Result<()> {
    let (mut read, mut write) = tokio::io::split(io);
    let (frames, mut rx) = mpsc::channel::<Vec<u8>>(128);
    let writer = async {
        while let Some(frame) = rx.recv().await {
            write_frame(&mut write, &frame).await?;
        }
        Ok(())
    };
    let router = async {
        let mut pending = HashMap::<u64, Pending>::new();
        let mut subs = HashMap::<u64, (u64, Events)>::new();
        let mut pending_write: Option<Vec<u8>> = None;
        loop {
            // Never cancel a partial length-prefixed read and never stall reads
            // while waiting for outbound frame capacity (prevents bidirectional socket deadlock).
            let mut read_one = std::pin::pin!(read_frame(&mut read));
            let raw = loop {
                if pending_write.is_none()
                    && let Some((sub, n)) = credits.take_one()
                    && subs.contains_key(&sub)
                {
                    let msg =
                        json!({"jsonrpc":"2.0","method":"$/credit","params":{"sub":sub,"n":n}});
                    pending_write = Some(serde_json::to_vec(&msg)?);
                }
                tokio::select! {
                    frame = &mut read_one => break frame?,
                    permit = frames.reserve(), if pending_write.is_some() => {
                        let permit = permit.map_err(|_| anyhow::anyhow!("内核写入通道已关闭"))?;
                        permit.send(pending_write.take().unwrap());
                    }
                    cmd = incoming.recv(), if pending_write.is_none() => {
                        let Some(cmd) = cmd else { return Ok(()); };
                        let message = match cmd {
                            Message::Request(id, value, waiter) => {
                                pending.insert(id, waiter);
                                Some(value)
                            }
                            Message::Credit(sub) => subs.contains_key(&sub).then(|| {
                                json!({"jsonrpc":"2.0","method":"$/credit","params":{"sub":sub,"n":1}})
                            }),
                            Message::Cancel(id) => {
                                pending.remove(&id);
                                subs.retain(|sub, (request, _)| {
                                    let keep = *request != id;
                                    if !keep {
                                        credits.clear_sub(*sub);
                                    }
                                    keep
                                });
                                Some(json!({"jsonrpc":"2.0","method":"$/cancel","params":{"id":id}}))
                            }
                        };
                        if let Some(message) = message {
                            pending_write = Some(serde_json::to_vec(&message)?);
                        }
                    }
                    _ = credits.notify.notified(), if pending_write.is_none() => {}
                }
            };
            let mut msg: Value = serde_json::from_slice(&raw)?;
            if let Some(id) = msg["id"].as_u64()
                && let Some(p) = pending.remove(&id)
            {
                if let Some(events) = p.events
                    && let Some(sub) = msg["result"]["sub"].as_u64()
                {
                    subs.insert(sub, (id, events));
                }
                let _ = p.response.send(msg);
            } else if msg["method"] == "$/event"
                && let Some(sub) = msg["params"]["sub"].as_u64()
                && let Some((_, tx)) = subs.get(&sub)
                && tx.try_send(msg["params"].take()).is_err()
            {
                subs.remove(&sub);
                credits.clear_sub(sub);
            }
        }
    };
    tokio::select! {result=writer=>result,result=router=>result}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn mesh_commands_recheck_status_and_use_an_address_for_the_exit() -> Result<()> {
        use crate::engine::{
            events::Event,
            mesh::{Request, Status},
        };
        let (io, mut peer) = tokio::io::duplex(8192);
        let (rpc, task) = Rpc::connect(io);
        let connected = json!({"network":"tailscale","state":"running","peers":[
            {"id":"id1","addrs":["100.64.0.44"],"exitOption":true,"online":true}
        ]});
        let target = Status::parse(&connected).peers[0].target.clone();
        let network = json!({"network":"tailscale"});
        let challenge = "http://headscale.test:33425/register/example";
        let ready = json!({"state":"needsLogin","login":{"state":"ready","url":challenge}});
        let server = async move {
            for (method, params, answer) in [
                (
                    "mesh.status",
                    network.clone(),
                    json!({"state":"needsLogin","login":{"state":"failed"}}),
                ),
                ("mesh.login", network.clone(), json!({})),
                ("mesh.status", network.clone(), ready.clone()),
                ("mesh.status", network.clone(), ready),
                ("mesh.status", network.clone(), connected.clone()),
                (
                    "mesh.ping",
                    json!({"network":"tailscale","addr":"100.64.0.44","timeoutMs":5000}),
                    json!({"path":"direct","latencyUs":1500}),
                ),
                ("mesh.status", network.clone(), connected.clone()),
                ("mesh.status", network.clone(), connected.clone()),
                ("mesh.status", network.clone(), connected),
                ("mesh.logout", network, json!({})),
            ] {
                let req: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
                assert_eq!(req["method"], method);
                assert_eq!(req["params"], params);
                write_frame(
                    &mut peer,
                    &serde_json::to_vec(&json!({"id":req["id"],"result":answer}))?,
                )
                .await?;
            }
            anyhow::Ok(())
        };
        let client = async {
            Request::Login.run(&rpc).await?;
            assert!(
                matches!(Request::OpenLogin.run(&rpc).await?.event, Event::MeshLogin { url, copy: false } if url == challenge)
            );
            assert!(
                matches!(Request::CopyLogin.run(&rpc).await?.event, Event::MeshLogin { url, copy: true } if url == challenge)
            );
            assert!(
                matches!(Request::Ping(target.clone()).run(&rpc).await?.event, Event::Notice(text) if text.contains("1.50 ms"))
            );
            assert_eq!(
                Request::SetExit(Some(target))
                    .run(&rpc)
                    .await?
                    .exit_node
                    .as_deref(),
                Some("100.64.0.44")
            );
            assert_eq!(
                Request::SetExit(None).run(&rpc).await?.exit_node.as_deref(),
                Some("")
            );
            Request::Logout.run(&rpc).await?;
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(server, client)
        })
        .await??;
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn mesh_unknown_presence_needs_a_live_probe_and_a_matching_exit() -> Result<()> {
        use crate::engine::{
            events::Event,
            mesh::{Request, Status},
        };
        let (io, mut server) = tokio::io::duplex(8192);
        let (rpc, task) = Rpc::connect(io);
        let status = json!({"state":"running","peers":[
            {"id":"a","addrs":["100.64.0.7"],"online":false,"exitOption":true}
        ]});
        let target = Status::parse(&status).peers[0].target.clone();
        let mut replaced = status.clone();
        replaced["peers"][0]["id"] = json!("b");
        let service = async move {
            let pong = json!({"path":"relay","latencyUs":2200});
            for (method, reply) in [
                ("mesh.status", status.clone()),
                ("mesh.ping", pong.clone()),
                ("mesh.status", status.clone()),
                ("mesh.ping", Value::Null),
                ("mesh.status", status.clone()),
                ("mesh.ping", pong.clone()),
                ("mesh.status", replaced),
                ("mesh.status", status.clone()),
                ("mesh.ping", pong),
                ("mesh.status", status),
            ] {
                let req: Value = serde_json::from_slice(&read_frame(&mut server).await?)?;
                assert_eq!(req["method"], method);
                if method == "mesh.ping" {
                    assert_eq!(req["params"]["addr"], "100.64.0.7");
                }
                let answer = if reply.is_null() {
                    json!({"id":req["id"],"error":{"message":"timeout"}})
                } else {
                    json!({"id":req["id"],"result":reply})
                };
                write_frame(&mut server, &serde_json::to_vec(&answer)?).await?;
            }
            anyhow::Ok(())
        };
        let client = async {
            assert!(
                matches!(Request::Ping(target.clone()).run(&rpc).await?.event,
                Event::Notice(text) if text.contains("中继"))
            );
            let exit = Request::SetExit(Some(target));
            assert!(exit.clone().run(&rpc).await.is_err());
            assert!(exit.clone().run(&rpc).await.is_err());
            assert_eq!(
                exit.run(&rpc).await?.exit_node.as_deref(),
                Some("100.64.0.7")
            );
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(service, client)
        })
        .await??;
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn only_unfinished_requests_send_cancel() -> Result<()> {
        let (io, mut peer) = tokio::io::duplex(4096);
        let (rpc, task) = Rpc::connect(io);
        timeout(Duration::from_secs(2), async {
            let rpc = rpc.clone();
            let op = tokio::spawn(async move {
                assert!(rpc.call("first", json!({})).await.is_err());
                rpc.call("second", json!({})).await
            });
            let req: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
            let reply = json!({"id":req["id"],"error":{"message":"rejected"}});
            write_frame(&mut peer, &serde_json::to_vec(&reply)?).await?;
            let next: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
            assert_eq!(next["method"], "second");
            op.abort();
            let cancel: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
            assert_eq!(cancel["method"], "$/cancel");
            assert_eq!(cancel["params"]["id"], next["id"]);
            anyhow::Ok(())
        })
        .await??;
        drop(peer);
        timeout(Duration::from_secs(2), task).await??;
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_watch_retries_after_failed_resync() -> Result<()> {
        use crate::engine::live::Live;
        let (io, mut peer) = tokio::io::duplex(8192);
        let (rpc, task) = Rpc::connect(io);
        let server = async move {
            for attempt in 1..=3 {
                let mut req: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
                while req["method"] == "$/cancel" {
                    req = serde_json::from_slice(&read_frame(&mut peer).await?)?;
                }
                assert_eq!(req["method"], "connection.watch");
                let msg = if attempt == 2 {
                    json!({"id":req["id"],"error":{"message":"busy"}})
                } else {
                    json!({"id":req["id"],"result":{"sub":attempt,"snapshot":{"connections":[]}}})
                };
                write_frame(&mut peer, &serde_json::to_vec(&msg)?).await?;
                if attempt != 2 {
                    let event = json!({"method":"$/event","params":{"sub":attempt,"seq":1,"resync":attempt==1,"data":[{"closed":[4]}]}});
                    write_frame(&mut peer, &serde_json::to_vec(&event)?).await?;
                }
            }
            read_frame(&mut peer).await?;
            anyhow::Ok(())
        };
        let client = async {
            let mut live = Live::start(rpc.clone(), None, true).await?;
            assert!(live.next().await.is_err());
            assert!(live.resync(None).await.is_err());
            assert!(!live.connected());
            live.check(None).await?;
            assert!(live.connected());
            assert_eq!(live.interruptions, 1);
            assert_eq!(live.next().await?, vec![json!({"closed":[4]})]);
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(server, client)
        })
        .await??;
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn interleaved_events_credit_cancel_and_disconnect() -> Result<()> {
        let (io, mut peer) = tokio::io::duplex(8192);
        let (rpc, task) = Rpc::connect(io);
        let server = async move {
            let mut ids = HashMap::new();
            for _ in 0..2 {
                let req: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
                ids.insert(
                    req["method"].as_str().unwrap().to_owned(),
                    req["id"].clone(),
                );
            }
            for msg in [
                json!({"id":ids["watch"],"result":{"sub":91,"snapshot":7}}),
                json!({"method":"$/event","params":{"sub":91,"seq":1,"data":[12]}}),
                json!({"id":ids["call"],"result":42}),
                json!({"method":"$/event","params":{"sub":91,"seq":3,"data":[]}}),
            ] {
                write_frame(&mut peer, &serde_json::to_vec(&msg)?).await?;
            }
            let credit: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
            assert_eq!(credit["params"], json!({"sub":91,"n":1}));
            let cancel: Value = serde_json::from_slice(&read_frame(&mut peer).await?)?;
            assert_eq!(cancel["method"], "$/cancel");
            assert_eq!(cancel["params"]["id"], ids["watch"]);
            read_frame(&mut peer).await?;
            Ok::<_, anyhow::Error>(())
        };
        let client = async {
            let (mut feed, result) = tokio::try_join!(
                rpc.subscribe("watch", json!({})),
                rpc.call("call", json!({}))
            )?;
            assert_eq!(result, 42);
            assert_eq!(feed.snapshot, 7);
            assert_eq!(feed.next().await?, vec![json!(12)]);
            assert!(feed.next().await.is_err());
            drop(feed);
            assert!(rpc.call("lost", json!({})).await.is_err());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(server, client)
        })
        .await??;
        task.await?;
        Ok(())
    }
}
