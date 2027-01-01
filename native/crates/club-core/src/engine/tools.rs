//! Long-running local tool requests share a bounded worker. Cancelling the
//! waiter drops its IPC request and keeps results from an old configuration
//! out of a new view.
use super::{
    api::Api,
    events::{Event, Page},
    probe::{CustomServiceStore, NodeProbeResult, ProbePool},
    process::CoreFiles,
};
use anyhow::{Context, Result};
use std::{path::PathBuf, sync::Arc};
use tokio::task::JoinHandle;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Tool {
    Mesh(super::mesh::Request),
    Mitm(super::mitm::Request),
    Rules(super::rules::Request),
    Probe {
        proxy: String,
        services: bool,
    },
    NodePlugin {
        plugin: super::plugins::NodePlugin,
        proxy: String,
    },
    Provider {
        profile: String,
        request: super::providers::Request,
    },
}

pub(super) struct Session {
    pub running: Option<(Api, CoreFiles)>,
    pub work_dir: PathBuf,
    pub proxy_port: Option<u16>,
    pub assets: PathBuf,
    pub current: String,
    pub local_scripts: serde_json::Value,
}
impl Session {
    pub fn live(&self) -> Result<&(Api, CoreFiles)> {
        self.running.as_ref().context("请先启动内核")
    }

    pub async fn isolated(&self) -> Result<super::process::Inspector> {
        super::process::Inspector::isolated(crate::config::core::binary(&self.assets)?).await
    }
}

pub(super) struct Output {
    pub event: Event,
    pub node_probe: Option<(String, NodeProbeResult)>,
    pub mesh_exit_node: Option<String>,
    pub refresh_mitm_ca: bool,
}

impl Output {
    fn event(event: Event) -> Self {
        Self {
            event,
            node_probe: None,
            mesh_exit_node: None,
            refresh_mitm_ca: false,
        }
    }
}

impl Tool {
    pub(super) async fn run(
        self,
        session: Session,
        probe_pool: Option<Arc<ProbePool>>,
        custom_services: CustomServiceStore,
    ) -> Result<Output> {
        match self {
            Self::Mesh(request) => {
                request
                    .run(session.live()?.0.ipc()?)
                    .await
                    .map(|outcome| Output {
                        event: outcome.event,
                        node_probe: None,
                        mesh_exit_node: outcome.exit_node,
                        refresh_mitm_ca: false,
                    })
            }
            Self::Mitm(request) => {
                let refresh_mitm_ca = matches!(
                    request,
                    super::mitm::Request::Certificate(
                        super::mitm::Certificate::Create | super::mitm::Certificate::Info
                    )
                );
                request.run(&session).await.map(|event| Output {
                    event,
                    node_probe: None,
                    mesh_exit_node: None,
                    refresh_mitm_ca,
                })
            }
            Self::Rules(request) => request.run(&session).await.map(Output::event),
            Self::Provider { profile, request } => {
                anyhow::ensure!(profile == session.current, "订阅已切换，请重新选择集合");
                let (api, files) = session.live()?;
                request
                    .run(api, files.dir.clone(), profile)
                    .await
                    .map(Output::event)
            }
            Self::Probe { proxy, services } => {
                super::probe::selected(session.live()?.0.ipc()?, proxy, services)
                    .await
                    .map(Output::event)
            }
            Self::NodePlugin { plugin, proxy } => {
                let (result, probe_result) = super::plugins::node::run_with_context(
                    session.live()?.0.ipc()?,
                    probe_pool.as_deref(),
                    &plugin,
                    &proxy,
                    session.proxy_port,
                    &custom_services,
                )
                .await?;
                Ok(Output {
                    event: Event::NodePluginResult(Arc::new(result)),
                    node_probe: probe_result.map(|res| (session.current, res)),
                    mesh_exit_node: None,
                    refresh_mitm_ca: false,
                })
            }
        }
    }
}

pub(super) struct Job {
    pub ticket: Option<u64>,
    pub origin: Option<Page>,
    pub selection: Option<u64>,
    pub task: JoinHandle<Result<Output>>,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.task.abort();
    }
}
