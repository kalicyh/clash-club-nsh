//! Explicit desktop operations only. No system settings or saved DNS policies
//! are written by these calls.
use super::{events::Event, service::Service};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::net::SocketAddr;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Maintenance {
    ClearDns,
    FlushFakeIp,
    ResetResolvers,
    Network { servers: String, interface: bool },
    ReleaseMemory,
    Pressure { critical: bool },
    ResetTraffic,
}

fn network_params(servers: &str, interface: bool) -> Result<Value> {
    let mut params = json!({"interfaceChanged":interface});
    if !servers.trim().is_empty() {
        let mut parsed = Vec::new();
        for server in servers.split([',', '，', '\n']) {
            let addr = server
                .trim()
                .parse::<SocketAddr>()
                .context("DNS 请填写 IP 和端口，如 192.0.2.1:53 或 [2001:db8::1]:53")?;
            ensure!(
                addr.port() != 0 && !addr.ip().is_unspecified(),
                "DNS 地址或端口无效"
            );
            if !parsed.contains(&addr) {
                parsed.push(addr);
            }
            ensure!(parsed.len() <= 16, "最多可传入 16 个 DNS 地址");
        }
        params["dnsServers"] = json!(parsed);
    }
    Ok(params)
}

impl Service {
    pub(super) async fn maintain(&mut self, action: Maintenance) -> Result<()> {
        use Maintenance::*;
        let reset = matches!(action, ResetTraffic);
        let (method, params, note) = match action {
            ClearDns => ("dns.clearCache", json!({}), "已清除 DNS 缓存"),
            FlushFakeIp => ("dns.flushFakeIp", json!({}), "已清除 Fake IP 映射"),
            ResetResolvers => ("network.reset", json!({}), "已重置 DNS 上游连接"),
            Network { servers, interface } => (
                "network.update",
                network_params(&servers, interface)?,
                if interface {
                    "已通知内核切换网络并断开原有连接"
                } else {
                    "已通知内核刷新网络信息"
                },
            ),
            ReleaseMemory => ("core.releaseMemory", json!({}), "已请求内核释放空闲内存"),
            Pressure { critical } => (
                "core.setPressure",
                json!({"level":if critical{3}else{2}}),
                "已通知内核内存压力，约 60 秒后自动解除本次信号",
            ),
            ResetTraffic => (
                "traffic.reset",
                json!({}),
                "已重置本次内核流量计数，历史记录保留",
            ),
        };
        let api = self.api()?.clone();
        let rpc = api.ipc()?;
        ensure!(rpc.supports(method), "当前内核不支持此操作");
        if reset {
            let totals = rpc.subscribe("traffic.watch", json!({})).await?.snapshot;
            self.portrait.sample(super::api::Summary {
                upload_total: totals["totalUp"].as_u64().context("缺少上传计数")?,
                download_total: totals["totalDown"].as_u64().context("缺少下载计数")?,
                ..Default::default()
            });
        }
        rpc.call(method, params)
            .await
            .map_err(|_| anyhow::anyhow!("内核未完成操作，请检查运行状态"))?;
        if method == "network.update" {
            self.emit(Event::InvalidateProbes).await;
        }
        if reset {
            self.portrait.reset_counters();
            self.portrait.save(&self.ws);
            // Discard samples already queued with the pre-reset totals.
            self.streams.stop();
            self.sync().await;
        }
        self.emit(Event::Notice(note.into())).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_servers_are_explicit_deduplicated_socket_addresses() -> Result<()> {
        assert_eq!(
            network_params("", false)?,
            json!({"interfaceChanged":false})
        );
        assert_eq!(
            network_params("[::1]:53, 127.0.0.1:53,127.0.0.1:53", false)?["dnsServers"],
            json!(["[::1]:53", "127.0.0.1:53"])
        );
        for bad in [
            "::1",
            "example.com:53",
            "0.0.0.0:53",
            "127.0.0.1:0",
            "1.1.1.1:53,",
        ] {
            assert!(network_params(bad, false).is_err());
        }
        Ok(())
    }
}
