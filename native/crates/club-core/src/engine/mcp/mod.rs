//! Optional loopback MCP transport. All tools share the same serial writer
//! as UI commands. Waiting for local approval does not block that writer.
mod local;
mod protocol;
mod schema;
mod tools;

use super::{events::Event, service::Service};
use crate::config::{Catalog, string};
use anyhow::{Context, Result, ensure};
use protocol::Server;
use ring::hmac;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    time::{Instant, timeout_at},
};

#[derive(Clone, PartialEq)]
pub(super) struct Policy {
    port: u16,
    token: String,
    write: bool,
    auto: bool,
}

impl Policy {
    fn read(c: &Catalog) -> Result<Option<Self>> {
        let a = &c.app;
        if a["mcpEnabled"] != true {
            return Ok(None);
        }
        let port = a["mcpPort"]
            .as_u64()
            .or_else(|| string(a, "mcpPort").parse().ok())
            .filter(|p| (1024..=65535).contains(p))
            .context("MCP 端口应为 1024 至 65535")? as u16;
        let token = string(a, "mcpToken").to_owned();
        ensure!(
            (32..=256).contains(&token.len()) && token.bytes().all(|c| c.is_ascii_graphic()),
            "请重新生成 MCP 令牌"
        );
        let write = a["mcpAllowWrites"] == true;
        Ok(Some(Self {
            port,
            token,
            write,
            auto: write && a["mcpAutoApprove"] == true,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Error {
    Busy,
    Invalid,
    NotFound,
    ReadOnly,
    Denied,
    Unavailable,
    Required,
    Unauthorized,
    Conflict,
    Validation,
    Duplicate,
    Timeout,
    Core,
    TooLarge,
    Network,
    Backend,
}

impl Error {
    fn details(self) -> (&'static str, &'static str) {
        match self {
            Self::Busy => ("BUSY", "Another operation is pending."),
            Self::Invalid => (
                "INVALID_ARGUMENT",
                "Check tool arguments and allowed fields.",
            ),
            Self::NotFound => ("NOT_FOUND", "Requested item does not exist."),
            Self::ReadOnly => ("READ_ONLY", "Writes are disabled."),
            Self::Denied => ("USER_DENIED", "The user declined this operation."),
            Self::Unavailable => (
                "APPROVAL_UNAVAILABLE",
                "Local approval is unavailable or timed out.",
            ),
            Self::Required => ("APPROVAL_REQUIRED", "Local confirmation is now required."),
            Self::Unauthorized => ("UNAUTHORIZED", "Service settings changed. Reconnect."),
            Self::Conflict => ("CONFLICT", "The target changed. Read it again and retry."),
            Self::Validation => ("VALIDATION_FAILED", "Configuration validation failed."),
            Self::Duplicate => ("DUPLICATE_NAME", "The name is already in use."),
            Self::Timeout => ("TIMEOUT", "The operation timed out."),
            Self::Core => ("CORE_UNAVAILABLE", "Start the core with an active profile."),
            Self::TooLarge => ("RESULT_TOO_LARGE", "Reduce the page size."),
            Self::Network => ("NETWORK_ERROR", "The upstream operation failed."),
            Self::Backend => ("BACKEND_ERROR", "The requested operation failed."),
        }
    }
}
type Reply = Result<Value, Error>;
pub(super) struct Call {
    policy: Policy,
    tool: &'static schema::Tool,
    args: Value,
    reply: oneshot::Sender<Reply>,
}

struct Pending {
    id: u64,
    revision: u64,
    expires: Instant,
    call: Call,
}

pub(super) struct Bridge {
    server: Option<Server>,
    tx: mpsc::Sender<Call>,
    pub requests: mpsc::Receiver<Call>,
    pending: Option<Pending>,
    seq: u64,
    key: hmac::Key,
}

pub(super) struct Binding(Option<Policy>, Option<TcpListener>);

impl Bridge {
    pub fn new() -> Result<Self> {
        let (tx, requests) = mpsc::channel(8);
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("无法生成本机编辑版本密钥"))?;
        Ok(Self {
            server: None,
            tx,
            requests,
            pending: None,
            seq: 0,
            key,
        })
    }

    fn revision(&self, scope: &str, v: &Value) -> String {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(scope.as_bytes());
        ctx.update(&[0]);
        ctx.update(v.to_string().as_bytes());
        let tag = ctx.sign();
        tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    pub async fn prepare(&self, c: &Catalog) -> Result<Binding> {
        let policy = Policy::read(c)?;
        let mut socket = None;
        if let Some(p) = &policy
            && !self
                .server
                .as_ref()
                .is_some_and(|s| s.policy.borrow().port == p.port)
        {
            socket = Some(
                TcpListener::bind(("127.0.0.1", p.port))
                    .await
                    .context("MCP 本机端口不可用，请更换端口")?,
            );
        }
        Ok(Binding(policy, socket))
    }
    pub fn activate(&mut self, binding: Binding) {
        match binding {
            Binding(None, _) => self.server = None,
            Binding(Some(policy), Some(socket)) => {
                self.server = Some(Server::start(socket, policy, self.tx.clone()))
            }
            Binding(Some(policy), None) => {
                if let Some(server) = &self.server {
                    server.policy.send_replace(policy);
                }
            }
        }
    }

    fn authorize(&self, call: &Call, confirmed: bool) -> Result<(), Error> {
        let current = self
            .server
            .as_ref()
            .ok_or(Error::Unauthorized)?
            .policy
            .borrow();
        if current.token != call.policy.token || current.port != call.policy.port {
            return Err(Error::Unauthorized);
        }
        if call.tool.write {
            if !current.write || !call.policy.write {
                return Err(Error::ReadOnly);
            }
            if !confirmed && call.policy.auto && !current.auto {
                return Err(Error::Required);
            }
        }
        Ok(())
    }
    pub async fn next(&mut self) -> Option<Call> {
        if let Some(p) = &mut self.pending {
            tokio::select! {
                biased;
                _=timeout_at(p.expires,p.call.reply.closed())=>None,
                call=self.requests.recv()=>call,
            }
        } else {
            self.requests.recv().await
        }
    }
    fn revoke(&mut self, expired: bool) -> bool {
        let Some(p) = self.pending.take() else {
            return false;
        };
        let _ = p.call.reply.send(Err(if expired {
            Error::Unavailable
        } else {
            Error::Unauthorized
        }));
        true
    }
    pub fn approval_invalid(&self, revision: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.revision != revision || self.authorize(&p.call, true).is_err())
    }
}

impl Service {
    pub(super) async fn mcp_init(&mut self) {
        match self.mcp.prepare(&self.catalog).await {
            Ok(b) => self.mcp.activate(b),
            Err(e) => {
                self.catalog.app["mcpEnabled"] = json!(false);
                self.emit(Event::Failure(e.to_string())).await;
            }
        }
    }

    pub(super) async fn mcp_cancel(&mut self, expired: bool) {
        if self.mcp.revoke(expired) {
            self.emit(Event::Approval(None)).await;
        }
    }

    pub(super) async fn mcp_request(&mut self, call: Call) {
        if call.reply.is_closed() {
            return;
        }
        if let Err(e) = self.mcp.authorize(&call, false) {
            let _ = call.reply.send(Err(e));
            return;
        }
        if call.tool.write {
            if self.mcp.pending.is_some() {
                let _ = call.reply.send(Err(Error::Busy));
                return;
            }
            if !call.policy.auto {
                let summary = match self.describe(&call).await {
                    Ok(summary) => summary,
                    Err(e) => {
                        let _ = call.reply.send(Err(e));
                        return;
                    }
                };
                if call.reply.is_closed() {
                    return;
                }
                self.mcp.seq = self.mcp.seq.wrapping_add(1);
                let id = self.mcp.seq;
                self.mcp.pending = Some(Pending {
                    id,
                    revision: self.revision,
                    expires: Instant::now() + Duration::from_secs(90),
                    call,
                });
                if self
                    .events
                    .try_send(Event::Approval(Some((id, summary))))
                    .is_err()
                {
                    self.mcp.revoke(true);
                }
                return;
            }
        }
        self.mcp_execute(call).await;
    }

    pub(super) async fn mcp_decide(&mut self, id: u64, accepted: bool) {
        if self.mcp.pending.as_ref().is_none_or(|p| p.id != id) {
            return;
        }
        let pending = self.mcp.pending.take().unwrap();
        self.emit(Event::Approval(None)).await;
        let call = pending.call;
        let err = if !accepted {
            Some(Error::Denied)
        } else if Instant::now() >= pending.expires {
            Some(Error::Unavailable)
        } else if pending.revision != self.revision {
            Some(Error::Conflict)
        } else {
            self.mcp.authorize(&call, true).err()
        };
        if let Some(e) = err {
            let _ = call.reply.send(Err(e));
        } else {
            self.mcp_execute(call).await;
        }
    }
    async fn mcp_execute(&mut self, call: Call) {
        if call.reply.is_closed() {
            return;
        }
        let result = self.perform(&call).await;
        let _ = call.reply.send(result);
    }
}
