//! Right-click node plugins: built-in Concord probe plugins + sandboxed QuickJS scripts.
use super::{Badge, BadgeTone, NodeExitInfo, NodePlugin, NodePluginResult, NodeServiceItem};
use crate::{
    config::{array, string},
    engine::{
        probe::{self, Network, Risk},
        process::rpc::Rpc,
    },
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub const BUILTIN_FULL: &str = "builtin:full";

pub fn builtins() -> Vec<NodePlugin> {
    vec![NodePlugin {
        id: BUILTIN_FULL.into(),
        name: "节点状态检测".into(),
        description: "通过指定节点并行探测出口 IP、归属地、IPPure 纯净度、Google 送中与主流流媒体 / AI（含 Antigravity）解锁状态"
            .into(),
        builtin: true,
        enabled: true,
        needs: vec!["exit".into(), "services".into()],
        source: String::new(),
    }]
}

fn check_stamp(reply: &Value, stamp: &Value) -> Result<()> {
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

#[derive(Clone, Debug)]
struct ExitProbe {
    ip: String,
    secondary_ipv6: Option<String>,
    location: String,
    country: String,
    country_code: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    network: Option<Network>,
    risk: Option<Risk>,
    delay_ms: i64,
    chains: String,
}

impl ExitProbe {
    fn to_info(&self) -> NodeExitInfo {
        NodeExitInfo {
            ip: self.ip.clone(),
            secondary_ipv6: self.secondary_ipv6.clone(),
            country: self.country_code.clone(),
            region: self.region_name.clone(),
            city: self.city_name.clone(),
            network: self.network,
            risk: self.risk,
            delay_ms: self.delay_ms,
            chains: self.chains.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct ServiceProbeItem {
    name: String,
    status_code: String,
    status_label: String,
    region: String,
    delay_ms: i64,
    ip: String,
}

impl ServiceProbeItem {
    fn to_item(&self) -> NodeServiceItem {
        NodeServiceItem {
            name: self.name.clone(),
            status_code: self.status_code.clone(),
            status_label: self.status_label.clone(),
            region: self.region.clone(),
            ip: self.ip.clone(),
            delay_ms: self.delay_ms,
        }
    }
}

async fn probe_exit(rpc: &Rpc, proxy: &str) -> Result<ExitProbe> {
    let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
    let delay_ms = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
    let chains = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let data = probe::lookup_exit(|url| {
        let stamp = stamp.clone();
        let delay_ms = delay_ms.clone();
        let chains = chains.clone();
        async move {
            let Ok(reply) = rpc
                .call(
                    "probe.outboundIp",
                    json!({"proxy": proxy, "urls": [url], "timeout": 5000}),
                )
                .await
            else {
                return probe::Report::default();
            };
            if check_stamp(&reply, &stamp).is_err() || !reply["error"].is_null() {
                return probe::Report::default();
            }
            let Some(report) = probe::parse_exit_response(url, string(&reply, "body")) else {
                return probe::Report::default();
            };
            if delay_ms.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                delay_ms.store(
                    reply["delay"].as_i64().unwrap_or_default(),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            if let Ok(mut guard) = chains.lock()
                && guard.is_empty()
            {
                *guard = array(&reply, "chains")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" → ");
            }
            report
        }
    })
    .await;
    let ip = data.ip.context("未能通过指定节点获取出口 IP")?.to_string();
    let country = data.country.clone().unwrap_or_else(|| "未知".into());
    let mut loc = Vec::new();
    if let Some(c) = &data.country {
        loc.push(c.as_str());
    }
    if let Some(r) = &data.region
        && data.country.as_deref() != Some(r.as_str())
    {
        loc.push(r.as_str());
    }
    if let Some(c) = &data.city
        && !loc.contains(&c.as_str())
    {
        loc.push(c.as_str());
    }
    let location = if loc.is_empty() {
        "未知".into()
    } else {
        loc.join(" · ")
    };
    let delay_ms = delay_ms.load(std::sync::atomic::Ordering::Relaxed);
    let chains = chains.lock().map(|g| g.clone()).unwrap_or_default();
    Ok(ExitProbe {
        ip,
        secondary_ipv6: data.secondary_ipv6.map(|ip| ip.to_string()),
        location,
        country,
        country_code: data.country,
        region_name: data.region,
        city_name: data.city,
        network: data.network,
        risk: data.risk,
        delay_ms,
        chains,
    })
}

fn service_status_label(code: &str) -> (&'static str, BadgeTone) {
    match code {
        "available" => ("可用", BadgeTone::Good),
        "originals-only" => ("仅自制", BadgeTone::Warn),
        "restricted" | "disallowed-isp" => ("受限", BadgeTone::Warn),
        "blocked" | "unsupported-region" => ("不支持", BadgeTone::Danger),
        "coming-soon" => ("未上线", BadgeTone::Warn),
        "timeout" => ("超时", BadgeTone::Danger),
        "unavailable" => ("不可用", BadgeTone::Danger),
        _ => ("失败", BadgeTone::Danger),
    }
}

async fn probe_services(rpc: &Rpc, proxy: &str) -> Result<Vec<ServiceProbeItem>> {
    let reply = rpc
        .call(
            "probe.services",
            json!({"proxy": proxy, "names": [], "timeout": 4000}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("流媒体与 AI 探测失败，请检查节点连接状态"))?;
    let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
    let items = array(&reply, "items");
    ensure!(!items.is_empty(), "内核没有返回服务检查结果");
    let mut out = Vec::with_capacity(items.len());
    for row in items {
        check_stamp(row, &stamp)?;
        let code = string(row, "status").to_owned();
        let (label, _) = service_status_label(&code);
        let region = string(row, "region");
        let region = if region.len() <= 3 && region.bytes().all(|c| c.is_ascii_alphabetic()) {
            region.to_owned()
        } else {
            String::new()
        };
        let name = string(row, "name").to_owned();
        let status_label = if (name == "gemini" || name == "youtube")
            && code == "unsupported-region"
            && region.eq_ignore_ascii_case("CN")
        {
            "已送中".to_owned()
        } else {
            label.to_owned()
        };
        let ip = string(row, "ip")
            .parse::<std::net::IpAddr>()
            .map(|v| v.to_string())
            .unwrap_or_default();
        out.push(ServiceProbeItem {
            name,
            status_code: code,
            status_label,
            region,
            delay_ms: row["delay"].as_i64().unwrap_or_default(),
            ip,
        });
    }
    Ok(out)
}

fn exit_badges_and_rows(
    exit: &ExitProbe,
    badges: &mut Vec<Badge>,
    rows: &mut Vec<(String, String)>,
) {
    if let Some(net) = exit.network {
        let (text, tone) = match net {
            Network::Residential => ("住宅网络", BadgeTone::Good),
            Network::Mobile => ("移动网络", BadgeTone::Good),
            Network::Business => ("商业宽带", BadgeTone::Neutral),
            Network::Hosting => ("机房 IP", BadgeTone::Warn),
        };
        badges.push(Badge {
            label: text.into(),
            tone,
        });
    }
    if let Some(risk) = exit.risk {
        let (score, estimated) = match risk {
            Risk::IpPure(s) => (s, false),
            Risk::Estimated(s) => (s, true),
        };
        let (tier, tone) = match score {
            0..=15 => ("极度纯净", BadgeTone::Good),
            16..=35 => ("纯净", BadgeTone::Good),
            36..=60 => ("一般", BadgeTone::Warn),
            _ => ("高风险", BadgeTone::Danger),
        };
        let prefix = if estimated { "估算 " } else { "" };
        badges.push(Badge {
            label: format!("{prefix}{score}% {tier}"),
            tone,
        });
    }
    rows.push(("出口 IP".into(), exit.ip.clone()));
    rows.push(("归属地".into(), exit.location.clone()));
    rows.push(("耗时".into(), format!("{} ms", exit.delay_ms)));
    if !exit.chains.is_empty() {
        rows.push(("代理链".into(), exit.chains.clone()));
    }
}

fn service_badges_and_rows(
    items: &[ServiceProbeItem],
    badges: &mut Vec<Badge>,
    rows: &mut Vec<(String, String)>,
) {
    let ok = items
        .iter()
        .filter(|i| i.status_code == "available")
        .count();
    badges.push(Badge {
        label: format!("可用 {ok}/{}", items.len()),
        tone: if ok * 2 >= items.len() {
            BadgeTone::Good
        } else if ok > 0 {
            BadgeTone::Warn
        } else {
            BadgeTone::Danger
        },
    });
    for item in items {
        let mut parts = vec![item.status_label.clone()];
        if !item.region.is_empty() {
            parts.push(item.region.clone());
        }
        if item.delay_ms > 0 {
            parts.push(format!("{} ms", item.delay_ms));
        }
        rows.push((item.name.clone(), parts.join(" · ")));
    }
}

fn google_region_and_antigravity(
    exit: Option<&NodeExitInfo>,
    services: &[NodeServiceItem],
) -> (Option<Badge>, Option<NodeServiceItem>) {
    let find = |k: &str| services.iter().find(|s| s.name.eq_ignore_ascii_case(k));
    let gemini = find("gemini");
    let youtube = find("youtube");
    let google = find("google");

    let norm = |raw: &str| -> String {
        match raw.trim().to_ascii_uppercase().as_str() {
            "CHN" => "CN".into(),
            "HKG" => "HK".into(),
            "MAC" => "MO".into(),
            "TWN" => "TW".into(),
            "JPN" => "JP".into(),
            "USA" => "US".into(),
            other => other.to_owned(),
        }
    };

    let gemini_region = gemini.map(|s| norm(&s.region)).unwrap_or_default();
    let yt_region = youtube.map(|s| norm(&s.region)).unwrap_or_default();
    let google_region = if !gemini_region.is_empty() {
        gemini_region.clone()
    } else {
        yt_region.clone()
    };
    let is_cn = gemini_region == "CN" || yt_region == "CN";
    let is_gemini_blocked =
        gemini.is_some_and(|s| matches!(s.status_code.as_str(), "unsupported-region" | "blocked"));

    let exit_country = exit
        .and_then(|e| e.country.as_deref())
        .map(norm)
        .unwrap_or_default();

    let badge = if is_cn {
        Some(Badge {
            label: "Google 已送中 (CN)".into(),
            tone: BadgeTone::Danger,
        })
    } else if is_gemini_blocked {
        Some(Badge {
            label: if google_region.is_empty() {
                "Google 地区受限".into()
            } else {
                format!("Google 地区受限 · {google_region}")
            },
            tone: BadgeTone::Danger,
        })
    } else if !google_region.is_empty() {
        if !exit_country.is_empty() && exit_country != google_region {
            Some(Badge {
                label: format!("Google 归属漂移 · {google_region}"),
                tone: BadgeTone::Warn,
            })
        } else {
            Some(Badge {
                label: format!("Google 未送中 · {google_region}"),
                tone: BadgeTone::Good,
            })
        }
    } else {
        None
    };

    // Synthesize Antigravity status from Google reachability + Google GeoIP.
    let antigravity = if services
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case("antigravity"))
    {
        None
    } else {
        let delay_ms = gemini
            .map(|s| s.delay_ms)
            .filter(|&d| d > 0)
            .or_else(|| google.map(|s| s.delay_ms).filter(|&d| d > 0))
            .unwrap_or(0);
        let (status_code, status_label) = if is_cn {
            ("unsupported-region", "已送中")
        } else if is_gemini_blocked {
            ("unsupported-region", "地区受限")
        } else if gemini.is_some_and(|s| s.status_code == "available")
            || google.is_some_and(|s| s.status_code == "available")
        {
            ("available", "可用")
        } else if gemini.is_some_and(|s| s.status_code == "timeout")
            || google.is_some_and(|s| s.status_code == "timeout")
        {
            ("timeout", "超时")
        } else {
            ("failed", "失败")
        };
        Some(NodeServiceItem {
            name: "antigravity".into(),
            status_code: status_code.into(),
            status_label: status_label.into(),
            region: google_region,
            ip: String::new(),
            delay_ms,
        })
    };

    (badge, antigravity)
}

pub async fn run(rpc: &Rpc, plugin: &NodePlugin, proxy: &str) -> Result<NodePluginResult> {
    ensure!(!proxy.trim().is_empty(), "请选择有效的代理节点");
    match plugin.id.as_str() {
        BUILTIN_FULL => {
            let (exit_res, svc_res) =
                tokio::join!(probe_exit(rpc, proxy), probe_services(rpc, proxy));
            let mut badges = Vec::new();
            let mut rows = Vec::new();
            let exit_info = match exit_res {
                Ok(exit) => {
                    exit_badges_and_rows(&exit, &mut badges, &mut rows);
                    Some(exit.to_info())
                }
                Err(err) => {
                    rows.push(("出口探测".into(), format!("失败（{err}）")));
                    None
                }
            };
            let mut services = match svc_res {
                Ok(items) => {
                    service_badges_and_rows(&items, &mut badges, &mut rows);
                    items.iter().map(ServiceProbeItem::to_item).collect()
                }
                Err(err) => {
                    rows.push(("服务探测".into(), format!("失败（{err}）")));
                    Vec::new()
                }
            };
            if !services.is_empty() {
                let (geo_badge, ag_item) =
                    google_region_and_antigravity(exit_info.as_ref(), &services);
                if let Some(badge) = geo_badge {
                    badges.insert(0, badge);
                }
                if let Some(ag) = ag_item {
                    services.push(ag);
                }
            }
            ensure!(!rows.is_empty(), "节点状态检测未返回任何结果");
            Ok(NodePluginResult {
                plugin_id: plugin.id.clone(),
                plugin_name: plugin.name.clone(),
                proxy: proxy.to_owned(),
                title: plugin.name.clone(),
                badges,
                rows,
                exit: exit_info,
                services,
            })
        }
        _ => run_custom_script(rpc, plugin, proxy).await,
    }
}

/// Validates a custom JS node plugin file and extracts its manifest metadata.
///
/// Expected script structure:
/// ```js
/// defineNodePlugin({
///   id: 'my-check',
///   name: '我的节点检测',
///   description: '自定义展示出口与解锁',
///   needs: ['exit', 'services'],
///   run(ctx) {
///     return { title: ctx.node.name, badges: [{ label: 'OK', tone: 'good' }], rows: [['IP', ctx.exit?.ip ?? '-']] };
///   }
/// });
/// ```
pub fn inspect_script(source: &str) -> Result<NodePlugin> {
    ensure!(source.len() <= 512 * 1024, "节点插件脚本不能超过 512 KiB");
    let raw = eval_plugin_js(source, None)?;
    let id = string(&raw, "id").trim().to_owned();
    let name = string(&raw, "name").trim().to_owned();
    let description = string(&raw, "description").trim().to_owned();
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && !id.starts_with("builtin:")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "节点插件 id 仅允许字母、数字、-、_、. 且不能以 builtin: 开头"
    );
    ensure!(
        !name.is_empty() && name.chars().count() <= 40,
        "节点插件名称无效"
    );
    let needs = array(&raw, "needs")
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| matches!(*s, "exit" | "services"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    Ok(NodePlugin {
        id,
        name,
        description,
        builtin: false,
        enabled: true,
        needs: if needs.is_empty() {
            vec!["exit".into()]
        } else {
            needs
        },
        source: source.to_owned(),
    })
}

async fn run_custom_script(
    rpc: &Rpc,
    plugin: &NodePlugin,
    proxy: &str,
) -> Result<NodePluginResult> {
    let want_exit = plugin.needs.iter().any(|n| n == "exit");
    let want_services = plugin.needs.iter().any(|n| n == "services");
    let exit_val = if want_exit {
        probe_exit(rpc, proxy).await.ok().map(|e| {
            json!({
                "ip": e.ip,
                "location": e.location,
                "country": e.country,
                "network": e.network.map(|n| format!("{n:?}").to_lowercase()),
                "risk": e.risk.map(|r| match r { Risk::IpPure(v) | Risk::Estimated(v) => v }),
                "delay": e.delay_ms,
                "chains": e.chains,
            })
        })
    } else {
        None
    };
    let services_val = if want_services {
        probe_services(rpc, proxy).await.ok().map(|list| {
            Value::Array(
                list.into_iter()
                    .map(|i| {
                        json!({
                            "name": i.name,
                            "status": i.status_code,
                            "label": i.status_label,
                            "region": i.region,
                            "delay": i.delay_ms,
                            "ip": i.ip,
                        })
                    })
                    .collect(),
            )
        })
    } else {
        None
    };
    let ctx = json!({
        "node": { "name": proxy },
        "exit": exit_val,
        "services": services_val,
    });
    let source = plugin.source.clone();
    let out = tokio::task::spawn_blocking(move || eval_plugin_js(&source, Some(&ctx))).await??;
    let title = {
        let t = string(&out, "title").trim();
        if t.is_empty() {
            plugin.name.clone()
        } else {
            t.chars().take(80).collect()
        }
    };
    let badges = array(&out, "badges")
        .iter()
        .take(12)
        .filter_map(|b| {
            let label = string(b, "label").trim();
            if label.is_empty() {
                return None;
            }
            let tone = match string(b, "tone") {
                "good" => BadgeTone::Good,
                "warn" => BadgeTone::Warn,
                "danger" => BadgeTone::Danger,
                _ => BadgeTone::Neutral,
            };
            Some(Badge {
                label: label.chars().take(40).collect(),
                tone,
            })
        })
        .collect();
    let rows = array(&out, "rows")
        .iter()
        .take(64)
        .filter_map(|row| {
            let pair = row.as_array()?;
            let k = pair.first()?.as_str()?.trim();
            let v = pair.get(1)?.as_str()?.trim();
            if k.is_empty() {
                return None;
            }
            Some((k.chars().take(40).collect(), v.chars().take(200).collect()))
        })
        .collect();
    Ok(NodePluginResult {
        plugin_id: plugin.id.clone(),
        plugin_name: plugin.name.clone(),
        proxy: proxy.to_owned(),
        title,
        badges,
        rows,
        exit: None,
        services: Vec::new(),
    })
}

fn eval_plugin_js(script: &str, ctx_input: Option<&Value>) -> Result<Value> {
    let rt = rquickjs::Runtime::new().map_err(|_| anyhow::anyhow!("无法创建脚本环境"))?;
    rt.set_memory_limit(32 * 1024 * 1024);
    rt.set_max_stack_size(512 * 1024);
    let deadline = Instant::now() + Duration::from_secs(2);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| anyhow::anyhow!("无法初始化脚本环境"))?;
    let text = ctx
        .with(|c| -> rquickjs::Result<String> {
            c.eval::<(), _>(
                "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}});\
                 globalThis.__clubPlugin=null;\
                 globalThis.defineNodePlugin=function(spec){globalThis.__clubPlugin=spec;return spec;};",
            )?;
            let run_expr = if ctx_input.is_some() {
                "(() => { const p = globalThis.__clubPlugin; if (!p || typeof p.run !== 'function') throw new Error('missing run'); return JSON.stringify(p.run(JSON.parse(input)) || {}); })()"
            } else {
                "(() => { const p = globalThis.__clubPlugin; if (!p || typeof p.run !== 'function') throw new Error('missing defineNodePlugin/run'); return JSON.stringify({ id: p.id || '', name: p.name || '', description: p.description || '', needs: Array.isArray(p.needs) ? p.needs : [] }); })()"
            };
            let source = format!("(function(input){{\n{script}\n;return {run_expr};\n}})");
            let fun: rquickjs::Function = c.eval(source)?;
            fun.call((ctx_input.map(ToString::to_string).unwrap_or_default(),))
        })
        .map_err(|_| anyhow::anyhow!("节点插件脚本执行失败，请检查 defineNodePlugin 定义与返回值"))?;
    let value: Value = serde_json::from_str(&text).context("节点插件未返回有效的 JSON 对象")?;
    ensure!(value.is_object(), "节点插件需要返回一个对象");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_node_plugin_inspects_and_runs_in_sandbox() -> Result<()> {
        let script = r#"
defineNodePlugin({
  id: 'custom.exit-summary',
  name: '精简出口摘要',
  description: '只展示 IP 与地区',
  needs: ['exit'],
  run(ctx) {
    return {
      title: '出口摘要',
      badges: [{ label: ctx.exit.country, tone: 'good' }],
      rows: [['节点', ctx.node.name], ['IP', ctx.exit.ip]]
    };
  }
});
"#;
        let plugin = inspect_script(script)?;
        assert_eq!(plugin.id, "custom.exit-summary");
        assert_eq!(plugin.name, "精简出口摘要");
        assert_eq!(plugin.needs, vec!["exit"]);
        let out = eval_plugin_js(
            script,
            Some(&json!({"node":{"name":"HK 01"},"exit":{"ip":"203.0.113.9","country":"HK"}})),
        )?;
        assert_eq!(out["title"], "出口摘要");
        assert_eq!(out["rows"][1], json!(["IP", "203.0.113.9"]));
        Ok(())
    }

    #[test]
    fn google_geo_badge_detects_cn_and_synthesizes_antigravity() {
        let exit = NodeExitInfo {
            ip: "187.33.153.196".into(),
            secondary_ipv6: None,
            country: Some("ES".into()),
            region: None,
            city: None,
            network: None,
            risk: None,
            delay_ms: 200,
            chains: String::new(),
        };
        let services = vec![
            NodeServiceItem {
                name: "gemini".into(),
                status_code: "unsupported-region".into(),
                status_label: "已送中".into(),
                region: "CN".into(),
                ip: String::new(),
                delay_ms: 500,
            },
            NodeServiceItem {
                name: "google".into(),
                status_code: "available".into(),
                status_label: "可用".into(),
                region: String::new(),
                ip: String::new(),
                delay_ms: 300,
            },
        ];
        let (badge, ag) = google_region_and_antigravity(Some(&exit), &services);
        let badge = badge.expect("badge");
        assert_eq!(badge.label, "Google 已送中 (CN)");
        assert_eq!(badge.tone, BadgeTone::Danger);
        let ag = ag.expect("antigravity");
        assert_eq!(ag.name, "antigravity");
        assert_eq!(ag.status_label, "已送中");
        assert_eq!(ag.region, "CN");
    }
}
