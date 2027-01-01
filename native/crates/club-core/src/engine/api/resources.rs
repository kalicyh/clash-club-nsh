use super::{Api, Rule};
use crate::{
    config::{array, string},
    engine::events::Provider,
};
use anyhow::{Context, Result, ensure};
use hyper::Method;
use serde_json::json;

const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

fn count_default_provider_proxies(groups: &serde_json::Value) -> usize {
    array(groups, "nodes")
        .iter()
        .filter(|n| n["provider"].is_null())
        .count()
        + array(groups, "groups")
            .iter()
            .filter(|g| {
                let name = string(g, "name");
                name != "GLOBAL" && !crate::engine::probe::is_internal_probe_group(name)
            })
            .count()
}

impl Api {
    pub async fn update_geo(&self) -> Result<()> {
        let rpc = self.ipc()?;
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            // Subscribe before starting any fetch. Even a local file can finish before the reply.
            let mut events = rpc.subscribe("events.watch", json!({})).await?;
            let mut pending = vec!["MMDB", "ASN", "GEOSITE"];
            for kind in &pending {
                rpc.call("geo.update", json!({"type":kind}))
                    .await
                    .with_context(|| format!("无法启动 {kind} 更新"))?;
            }
            let mut failed = Vec::new();
            while !pending.is_empty() {
                for event in events.next().await? {
                    if event["type"] != "resourceUpdate" || event["kind"] != "geo" {
                        continue;
                    }
                    let Some(index) = pending.iter().position(|kind| event["name"] == *kind) else {
                        continue;
                    };
                    match string(&event, "phase") {
                        "updated" | "unchanged" => {}
                        "failed" => failed.push(pending[index]),
                        _ => continue,
                    }
                    pending.swap_remove(index);
                }
            }
            ensure!(failed.is_empty(), "地理数据更新失败，{}", failed.join("、"));
            Ok(())
        })
        .await
        .context("等待地理数据更新超时")?
    }

    // rule.list omits disabled flags. Read the index and flag together for edits.
    pub(crate) async fn rules(&self) -> Result<Vec<Rule>> {
        #[derive(serde::Deserialize)]
        struct Response {
            rules: Vec<Rule>,
        }
        Ok(self.get::<Response>("/rules").await?.rules)
    }

    pub(crate) async fn toggle_rule(&self, index: usize, disabled: bool) -> Result<()> {
        self.request(
            Method::PATCH,
            "/rules/disable",
            Some(json!({index.to_string():disabled})),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn dns_query(&self, host: &str, kind: &str) -> Result<String> {
        let rpc = self.ipc()?;
        let result = rpc
            .call("dns.query", json!({"name":host,"qtype":kind}))
            .await?;
        Ok(array(&result, "answers")
            .iter()
            .map(|a| string(a, "data"))
            .collect::<Vec<_>>()
            .join("\n"))
    }

    pub(crate) async fn providers(&self, include_default: bool) -> Result<Vec<Provider>> {
        let rpc = self.ipc()?;
        let result = rpc.call("provider.list", json!({})).await?;
        let mut providers = Vec::new();
        for row in result["providers"].as_array().context("无效的集合列表")? {
            let kind = match string(row, "type") {
                "proxy" if row["name"] == "default" => continue,
                "proxy" => "proxies",
                "rule" => "rules",
                _ => continue,
            };
            providers.push(Provider {
                name: string(row, "name").into(),
                kind: kind.into(),
                driver: string(row, "vehicleType").into(),
                format: string(row, "format").into(),
                count: row["count"].as_u64().context("集合缺少数量")? as usize,
                updated: row["updatedAt"]
                    .as_i64()
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map_or_else(
                        || ZERO_TIME.to_owned(),
                        |t| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    ),
            });
        }
        providers.sort_by_key(|p| p.kind == "rules");
        if include_default {
            // The controller synthesizes default from local nodes and non-GLOBAL, non-internal groups.
            let groups = rpc.call("proxy.groups", json!({})).await?;
            let count = count_default_provider_proxies(&groups);
            let index = providers.partition_point(|p| p.kind == "proxies");
            providers.insert(
                index,
                Provider {
                    name: "default".into(),
                    kind: "proxies".into(),
                    driver: "Compatible".into(),
                    format: String::new(),
                    count,
                    updated: ZERO_TIME.into(),
                },
            );
        }
        Ok(providers)
    }

    pub async fn refresh_provider(&self, kind: &str, name: &str) -> Result<()> {
        ensure!(matches!(kind, "rules" | "proxies"), "无效的提供者类型");
        if kind == "proxies" && name == "default" {
            return Ok(());
        }
        // provider.update resolves a shared name to the rule provider first.
        // Only write through IPC when its resolution matches the requested kind.
        if let Some(rpc) = &self.rpc
            && let Ok(info) = rpc.call("provider.get", json!({"name":name})).await
            && info["type"] == if kind == "rules" { "rule" } else { "proxy" }
        {
            rpc.call("provider.update", json!({"name":name})).await?;
            return Ok(());
        }
        self.request(
            Method::PUT,
            &format!("/providers/{kind}/{}", urlencoding::encode(name)),
            None,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn healthcheck_provider(&self, name: &str) -> Result<()> {
        ensure!(name != "default", "内置节点不属于外部集合");
        if let Some(rpc) = self
            .rpc
            .as_ref()
            .filter(|r| r.supports("provider.healthCheck"))
        {
            rpc.call("provider.healthCheck", json!({"name":name}))
                .await?;
            return Ok(());
        }
        self.request(
            Method::GET,
            &format!(
                "/providers/proxies/{}/healthcheck",
                urlencoding::encode(name)
            ),
            None,
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::loopback::start;
    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_geo_waits_for_all_failures() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir()?;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", server.local_addr()?);
        let (core,_)=start(dir.path(),json!({"geox-url":{"mmdb":format!("{url}/mmdb"),"asn":format!("{url}/asn"),"geosite":format!("{url}/site")},"rules":["MATCH,DIRECT"]})).await?;
        let general = core
            .api
            .rpc
            .as_ref()
            .unwrap()
            .call("config.general", json!({}))
            .await?;
        for kind in ["mmdb", "asn", "geosite"] {
            assert!(string(&general["geoxUrl"], kind).starts_with(&url));
        }
        let serve = tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                let _ = stream.read(&mut [0; 2048]).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let error = core.api.update_geo().await.unwrap_err().to_string();
        serve.abort();
        for kind in ["MMDB", "ASN", "GEOSITE"] {
            assert!(error.contains(kind), "{error}");
        }
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_provider_counts_and_rule_flags() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let work = dir.path().join("work");
        std::fs::create_dir(&work)?;
        let nodes = work.join("nodes.yaml");
        let rules = work.join("rules.yaml");
        std::fs::write(
            &nodes,
            "proxies: [{name: trial, type: http, server: 127.0.0.1, port: 1}]",
        )?;
        std::fs::write(&rules, "payload: ['test.invalid']")?;
        let (mut core, _) = start(
            dir.path(),
            json!({
                "proxy-providers":{"same":{"type":"file","path":"./nodes.yaml"}},
                "rule-providers":{"same":{"type":"file","behavior":"domain","path":"./rules.yaml"}},
                "proxy-groups":[{"name":"A","type":"select","use":["same"]}],
                "rules":["RULE-SET,same,DIRECT","MATCH,DIRECT"]
            }),
        )
        .await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut pending = std::collections::HashSet::from(["proxyProvider", "ruleProvider"]);
            while !pending.is_empty() {
                if let crate::engine::process::Signal::Events(changes) = core.next_signal().await {
                    for ((kind, name), failed) in changes.providers {
                        assert!(!failed);
                        if name == "same" {
                            pending.remove(kind.as_str());
                        }
                    }
                }
            }
        })
        .await?;
        let api = &core.api;
        let reference: serde_json::Value = api.get("/providers/proxies").await?;
        let providers = api.providers(true).await?;
        let default = providers.iter().find(|p| p.name == "default").unwrap();
        assert_eq!(
            default.count,
            array(&reference["providers"]["default"], "proxies").len()
        );
        assert_eq!(
            default.updated,
            reference["providers"]["default"]["updatedAt"]
        );
        let counts = |rows: &[Provider]| {
            let count = |kind: &str| {
                rows.iter()
                    .find(|p| p.kind == kind && p.name == "same")
                    .unwrap()
                    .count
            };
            (count("proxies"), count("rules"))
        };
        assert_eq!(counts(&providers), (1, 1));
        std::fs::write(
            &nodes,
            "proxies: [{name: trial, type: http, server: 127.0.0.1, port: 1}, {name: second, type: http, server: 127.0.0.1, port: 2}]",
        )?;
        api.refresh_provider("proxies", "same").await?;
        assert_eq!(counts(&api.providers(false).await?), (2, 1));
        std::fs::write(&rules, "payload: ['test.invalid','extra.invalid']")?;
        api.refresh_provider("rules", "same").await?;
        assert_eq!(counts(&api.providers(false).await?), (2, 2));
        assert!(!api.rules().await?[0].is_disabled());
        api.toggle_rule(0, true).await?;
        assert!(api.rules().await?[0].is_disabled());
        core.stop().await
    }

    #[test]
    fn default_provider_count_excludes_global_and_internal_probe_groups() {
        let groups = json!({
            "nodes": [
                {"name": "JP-01", "provider": null},
                {"name": "Prov-01", "provider": "AirportA"}
            ],
            "groups": [
                {"name": "GLOBAL"},
                {"name": "Proxy"},
                {"name": "__club_probe_slot_0"},
                {"name": "__club_probe_slot_1"},
                {"name": "__club_probe_slot_2"},
                {"name": "__club_probe_slot_3"}
            ]
        });
        assert_eq!(count_default_provider_proxies(&groups), 2);
    }
}
