//! Desktop-only Concord diagnostics. Only summaries cross the service boundary.
//! Never pass raw IPC errors, module contents, resource URLs or script output to
//! notifications, logs, the MCP server or themes.
use super::{events::Event, process::rpc::Rpc, tools::Session};
use crate::{
    config::{self, array, string},
    storage,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

pub mod capture;
mod certificate;
mod modules;
mod script;
pub mod trust;
pub use script::Review;
pub use trust::{
    CaStatus, MitmRuntimeGate, apply_runtime_gate, inspect_ca_on_disk, install_ca_trust,
    uninstall_ca_trust,
};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Certificate(Certificate),
    Validate(PathBuf),
    ReadModule(PathBuf),
    Modules,
    ReviewScript(String),
    RunScript(Review),
    Fetch(modules::Target),
}

pub use certificate::Certificate;
pub use modules::Modules;

async fn call(rpc: &Rpc, method: &str, params: Value, failure: &'static str) -> Result<Value> {
    ensure!(rpc.supports(method), "此内核缺少所需的 HTTP 诊断接口");
    rpc.call(method, params)
        .await
        .map_err(|_| anyhow::anyhow!(failure))
}

impl Request {
    pub(super) async fn run(self, session: &Session) -> Result<Event> {
        match self {
            Self::Certificate(request) => request.run(session).await,
            Self::Validate(path) => modules::inspect(session, path, false).await,
            Self::ReadModule(path) => modules::inspect(session, path, true).await,
            Self::ReviewScript(name) => script::review(session, name).await,
            Self::RunScript(review) => review.execute(session).await,
            Self::Modules => modules::status(session.live()?.0.ipc()?, None).await,
            Self::Fetch(target) => modules::status(session.live()?.0.ipc()?, Some(target)).await,
        }
    }
}
