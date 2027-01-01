//! A requested outbound can differ from the route the dashboard observes.
//! Keep measurements separate and never display an upstream response body.
use super::{EXIT_BACKUPS, Target, parse};
use crate::{
    config::{array, string},
    engine::{events::Event, process::rpc::Rpc},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

#[allow(dead_code)]
pub(super) fn check_stamp(reply: &Value, stamp: &Value) -> Result<()> {
    ensure!(
        stamp["running"] == true
            && stamp["epoch"].is_u64()
            && stamp["version"].is_u64()
            && reply["epoch"] == stamp["epoch"]
            && reply["version"] == stamp["version"],
        "探测期间路由已变化，请重新探测"
    );
    Ok(())
}

/// Pinned-proxy probes only depend on the config reload/restart `epoch`, never
/// on unrelated group selection bumps (`route_version`) from background probe slots.
pub(super) fn check_pinned_stamp(reply: &Value, stamp: &Value) -> Result<()> {
    ensure!(
        stamp["running"] == true && stamp["epoch"].is_u64() && reply["epoch"] == stamp["epoch"],
        "探测期间配置已重载，请重新探测"
    );
    Ok(())
}

fn service(item: &Value) -> String {
    let status = match string(item, "status") {
        "available" => "可用",
        "unavailable" => "不可用",
        "restricted" => "受限",
        "disallowed-isp" => "运营商受限",
        "blocked" => "已阻止",
        "unsupported-region" => "地区不支持",
        "originals-only" => "仅自制内容",
        "coming-soon" => "尚未上线",
        "timeout" => "超时",
        _ => "失败",
    };
    let region = string(item, "region");
    let region = if region.len() <= 3 && region.bytes().all(|c| c.is_ascii_alphabetic()) {
        region
    } else {
        ""
    };
    let delay = item["delay"]
        .as_i64()
        .filter(|n| *n > 0)
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_default();
    let ip = string(item, "ip")
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|v| v.to_string())
        .unwrap_or_default();
    [string(item, "name"), status, region, &delay, &ip]
        .into_iter()
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join("    ")
}

async fn run(rpc: &Rpc, proxy: &str, services: bool, urls: &[&str]) -> Result<String> {
    ensure!(
        !proxy.trim().is_empty(),
        "请输入运行配置中的节点或代理组名称"
    );
    let reply = if services {
        rpc.call(
            "probe.services",
            json!({"proxy":proxy,"names":[],"timeout":4000}),
        )
        .await
    } else {
        rpc.call(
            "probe.outboundIp",
            json!({"proxy":proxy,"urls":urls,"timeout":6000}),
        )
        .await
    }
    .map_err(|_| anyhow::anyhow!("内核探测失败，请检查节点名称和网络"))?;
    let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
    if services {
        let items = array(&reply, "items");
        ensure!(!items.is_empty(), "内核没有返回服务检查结果");
        for row in items {
            check_pinned_stamp(row, &stamp)?;
        }
        Ok(items.iter().map(service).collect::<Vec<_>>().join("\n"))
    } else {
        check_pinned_stamp(&reply, &stamp)?;
        ensure!(reply["error"].is_null(), "未能通过指定代理获取出口 IP");
        let data = parse::ippure(string(&reply, "body")).context("出口服务未返回可识别的 IP")?;
        let ip = data.ip.context("未获得出口 IP")?;
        let delay = reply["delay"].as_i64().unwrap_or_default();
        let route = array(&reply, "chains")
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" → ");
        Ok(format!(
            "出口 IP    {ip}\n国家或地区    {}\n耗时    {delay} ms\n代理链    {route}",
            data.country.as_deref().unwrap_or("未知")
        ))
    }
}

pub(in crate::engine) async fn selected(rpc: &Rpc, proxy: String, services: bool) -> Result<Event> {
    let mut urls = vec![Target::Exit.url()];
    urls.extend(EXIT_BACKUPS);
    let report = run(rpc, &proxy, services, &urls).await?;
    let title = if services {
        "服务可用性"
    } else {
        "出口 IP"
    };
    Ok(Event::Detail(
        format!("指定代理 · {title}"),
        format!("代理    {proxy}\n{report}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_probe_and_untrusted_output_are_rejected() {
        let stamp = json!({"running":true,"epoch":2,"version":12});
        assert!(check_stamp(&json!({"epoch":2,"version":11}), &stamp).is_err());
        assert!(
            !service(&json!({"name":"github","region":"hidden","ip":"hidden","status":"hidden"}))
                .contains("hidden")
        );
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_probe_selects_outbound_and_restricts_response_fields() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let (core, _) =
            crate::engine::loopback::start(dir.path(), json!({"rules":["MATCH,REJECT"]})).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await?;
            let mut buf = [0; 2048];
            let n = client.read(&mut buf).await?;
            assert!(n > 0);
            client.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ip\":\"203.0.113.6\",\"private\":\"secret\"}").await
        });
        let rpc = core.api.ipc()?;
        let result = run(rpc, "DIRECT", false, &[&url]).await?;
        assert!(result.contains("203.0.113.6") && !result.contains("secret"));
        server.await??;
        let report = run(rpc, "REJECT", true, &[]).await?;
        assert!(report.contains("google") && report.lines().count() == 13);
        core.stop().await
    }
}
