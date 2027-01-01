//! Subscriptions belong to the child. Replacing it drops queued messages, even
//! when the new configuration happens to reuse the same provider names.
use super::{
    Process,
    rpc::{Rpc, Subscription},
};
use crate::config::string;
use anyhow::Result;
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};
use tokio::time::{Instant, sleep_until};

#[derive(Default)]
pub(crate) struct Changes {
    pub providers: HashMap<(String, String), bool>,
    pub selections: Vec<(u64, String, String)>,
}

impl Changes {
    fn collect(rows: Vec<Value>) -> Self {
        let mut batch = Self::default();
        for row in rows {
            match string(&row, "type") {
                "resourceUpdate"
                    if matches!(string(&row, "kind"), "proxyProvider" | "ruleProvider") =>
                {
                    let failed = match string(&row, "phase") {
                        "updated" | "unchanged" => false,
                        "failed" => true,
                        _ => continue,
                    };
                    batch.providers.insert(
                        (string(&row, "kind").into(), string(&row, "name").into()),
                        failed,
                    );
                }
                "stateChanged" if row["change"]["type"] == "selected" => {
                    let change = &row["change"];
                    if let (Some(seq), Some(group), Some(proxy)) = (
                        row["seq"].as_u64(),
                        change["group"].as_str(),
                        change["proxy"].as_str(),
                    ) {
                        batch.selections.push((seq, group.into(), proxy.into()));
                    }
                }
                _ => {}
            }
        }
        batch
    }
}

pub(crate) enum Signal {
    Exit,
    Events(Changes),
    Health(Value),
    Resync,
}

#[derive(Default)]
pub(super) struct Monitor {
    events: Option<Subscription>,
    pub state: Option<Subscription>,
    retry: Option<Instant>,
}

impl Monitor {
    pub async fn listen(&mut self, rpc: &Rpc) -> Result<()> {
        if rpc.supports("events.watch") {
            self.events = Some(
                rpc.subscribe("events.watch", json!({"state":true,"maxBatchMs":40}))
                    .await?,
            );
        }
        Ok(())
    }

    async fn next(&mut self) -> Signal {
        tokio::select! {
            rows = async { self.events.as_mut().unwrap().next().await }, if self.events.is_some() => {
                match rows {
                    Ok(rows) => Signal::Events(Changes::collect(rows)),
                    Err(_) => { self.events = None; Signal::Resync }
                }
            }
            rows = async { self.state.as_mut().unwrap().next().await }, if self.state.is_some() => {
                if let Some(state) = rows.ok().and_then(|mut rows| rows.pop()) {
                    Signal::Health(state)
                } else {
                    self.state = None;
                    Signal::Resync
                }
            }
            _ = async { sleep_until(self.retry.unwrap()).await }, if self.retry.is_some() => Signal::Resync,
            else => std::future::pending().await,
        }
    }
}

impl Process {
    pub(crate) async fn next_signal(&mut self) -> Signal {
        tokio::select! {
            status = self.child.wait() => {
                #[cfg(target_os = "macos")]
                if let (Ok(status),Some(log)) = (status,&self.output) { log.exit(status).await; }
                #[cfg(not(target_os = "macos"))]
                let _ = status;
                Signal::Exit
            }
            signal = self.monitor.next() => signal,
        }
    }

    pub(crate) async fn resync(&mut self, cfg: &Value) -> Result<()> {
        self.monitor.retry = Some(Instant::now() + Duration::from_secs(2));
        self.monitor.listen(&self.rpc).await?;
        self.verify(cfg, super::MixedPort::Optional).await?;
        self.monitor.retry = None;
        self.save_selections().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coalesces_terminal_events_by_provider_kind_and_name() {
        let row = |kind: &str, phase: &str| json!({"type":"resourceUpdate","name":"p","kind":kind,"phase":phase});
        let changes = Changes::collect(vec![
            row("proxyProvider", "updating"),
            row("proxyProvider", "failed"),
            row("proxyProvider", "unchanged"),
            row("ruleProvider", "failed"),
            row("geo", "updated"),
            row("ruleProvider", "updating"),
            json!({"type":"stateChanged","seq":5,"change":{"type":"selected","group":"A","proxy":""}}),
        ]);
        assert_eq!(changes.providers.len(), 2);
        assert!(changes.providers[&("ruleProvider".into(), "p".into())]);
        assert!(!changes.providers[&("proxyProvider".into(), "p".into())]);
        assert_eq!(changes.selections, vec![(5, "A".into(), "".into())]);
    }
}
