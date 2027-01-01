//! Right-click node plugins: built-in Concord probe plugins + sandboxed QuickJS scripts.
use super::{
    Badge, BadgeTone, NodeExitInfo, NodeLookup, NodePlugin, NodePluginResult, NodeServiceItem,
};
use crate::{
    config::{array, string, subscription::read_body},
    engine::{
        probe::{
            self, CustomServiceStore, Network, NodeProbeResult, ProbePool, Report, Risk, ServiceId,
            Support, Target,
        },
        process::rpc::Rpc,
    },
};
use anyhow::{Context, Result, ensure};
use reqwest::{
    Client, Proxy, Url,
    header::{HeaderName, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};

pub const BUILTIN_FULL: &str = "builtin:full";

/// Ready-to-import QuickJS node plugin template for third-party IP reputation
/// providers (AbuseIPDB, Scamalytics, IPQualityScore, etc.). The core executes
/// the declarative HTTPS `lookup` with core-controlled routing and passes the
/// parsed response into `run(ctx)`.
pub const REPUTATION_TEMPLATE: &str = r#"defineNodePlugin({
  id: 'reputation.abuseipdb',
  name: 'AbuseIPDB 信誉查询',
  description: '通过第三方信誉接口查询节点出口 IP（支持替换为 Scamalytics / IPQualityScore 等）',
  needs: ['exit'],
  lookup: {
    url: 'https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90',
    headers: {
      Key: 'YOUR_API_KEY',
      Accept: 'application/json'
    },
    via: 'core'
  },
  run(ctx) {
    const ip = ctx.exit?.ip ?? '-';
    const data = ctx.lookup?.json?.data;
    if (!ctx.lookup?.ok || !data) {
      return {
        title: 'AbuseIPDB 查询失败',
        badges: [{ label: '查询失败', tone: 'danger' }],
        rows: [['出口 IP', ip], ['错误', ctx.lookup?.error ?? '请检查 API Key 或额度']]
      };
    }
    const risk = Number(data.abuseConfidenceScore ?? 0);
    const purity = Math.max(0, Math.min(100, 100 - risk));
    const tone = risk < 25 ? 'good' : risk < 50 ? 'warn' : 'danger';
    return {
      title: `纯净度 ${purity} / 100`,
      badges: [
        { label: `举报置信度 ${risk}%`, tone },
        { label: `举报 ${data.totalReports ?? 0} 次`, tone: data.totalReports ? 'warn' : 'good' }
      ],
      rows: [
        ['出口 IP', data.ipAddress || ip],
        ['ISP', data.isp || ctx.exit?.operator || '未知'],
        ['国家/地区', data.countryCode || ctx.exit?.country || '未知'],
        ['用途类型', data.usageType || '未知'],
        ['Tor 出口', data.isTor ? '是' : '否']
      ]
    };
  }
});
"#;

pub fn builtins() -> Vec<NodePlugin> {
    vec![NodePlugin {
        id: BUILTIN_FULL.into(),
        name: "节点状态检测".into(),
        description: "通过指定节点并行探测出口 IP、归属地、IPPure 纯净度、Google 送中与主流流媒体 / AI（含 Antigravity）解锁状态"
            .into(),
        builtin: true,
        enabled: true,
        needs: vec!["exit".into(), "services".into()],
        lookup: None,
        source: String::new(),
    }]
}

fn check_stamp(reply: &Value, stamp: &Value) -> Result<()> {
    ensure!(
        stamp["running"] == true && stamp["epoch"].is_u64() && reply["epoch"] == stamp["epoch"],
        "探测期间配置已重载，请重新探测"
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
    operator: Option<String>,
    vpn: Option<bool>,
    proxy: Option<bool>,
    tor: Option<bool>,
    abuse: Option<bool>,
    listed: Option<bool>,
    delay_ms: i64,
    chains: String,
}

impl ExitProbe {
    fn from_report(data: &Report, chains: String) -> Option<Self> {
        let ip = data.ip?.to_string();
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
        Some(Self {
            ip,
            secondary_ipv6: data.secondary_ipv6.map(|ip| ip.to_string()),
            location,
            country,
            country_code: data.country.clone(),
            region_name: data.region.clone(),
            city_name: data.city.clone(),
            network: data.network,
            risk: data.risk,
            operator: data.operator.clone(),
            vpn: data.vpn,
            proxy: data.proxy,
            tor: data.tor,
            abuse: data.abuse,
            listed: data.listed,
            delay_ms: i64::from(data.delay_ms.unwrap_or_default()),
            chains,
        })
    }

    fn to_info(&self) -> NodeExitInfo {
        NodeExitInfo {
            ip: self.ip.clone(),
            secondary_ipv6: self.secondary_ipv6.clone(),
            country: self.country_code.clone(),
            region: self.region_name.clone(),
            city: self.city_name.clone(),
            network: self.network,
            risk: self.risk,
            operator: self.operator.clone(),
            vpn: self.vpn,
            proxy: self.proxy,
            tor: self.tor,
            abuse: self.abuse,
            listed: self.listed,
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
        let service_id =
            ServiceId::parse_lenient(&self.name).unwrap_or(ServiceId::Builtin(Target::Google));
        NodeServiceItem {
            custom: service_id.is_custom(),
            service_id,
            name: self.name.clone(),
            status_code: self.status_code.clone(),
            status_label: self.status_label.clone(),
            region: self.region.clone(),
            ip: self.ip.clone(),
            delay_ms: self.delay_ms,
            detail: String::new(),
        }
    }
}

fn service_item_from_report(
    id: &ServiceId,
    custom_store: &CustomServiceStore,
    report: &Report,
) -> NodeServiceItem {
    let region = report.country.clone().unwrap_or_default();
    let detail = report.detail.clone().unwrap_or_default();
    let is_google_cn = detail == "google-cn"
        || (matches!(
            id,
            ServiceId::Builtin(Target::Gemini | Target::YouTube | Target::Antigravity)
        ) && region.eq_ignore_ascii_case("CN"));
    let (status_code, status_label) = match report.support {
        Support::Available => ("available", "可用"),
        Support::Reachable => {
            if matches!(
                id,
                ServiceId::Builtin(Target::GitHub | Target::Google | Target::Antigravity)
            ) {
                ("available", "可用")
            } else {
                ("reachable", "可达")
            }
        }
        Support::Restricted => match detail.as_str() {
            "originals-only" => ("originals-only", "仅自制"),
            "disallowed-isp" => ("disallowed-isp", "受限"),
            _ => ("restricted", "受限"),
        },
        Support::Unsupported => {
            if is_google_cn {
                ("unsupported-region", "已送中")
            } else if detail == "blocked" {
                ("blocked", "不支持")
            } else {
                ("unsupported-region", "不支持")
            }
        }
        Support::Timeout => ("timeout", "超时"),
        Support::Failed => ("failed", "失败"),
    };
    let name = match id {
        ServiceId::Builtin(target) => target.id_str().to_owned(),
        ServiceId::Custom(slug) => custom_store
            .find_by_slug(slug)
            .map(|spec| spec.name.clone())
            .unwrap_or_else(|| slug.clone()),
    };
    NodeServiceItem {
        service_id: id.clone(),
        name,
        custom: id.is_custom(),
        status_code: status_code.into(),
        status_label: status_label.into(),
        region,
        ip: report.ip.map(|v| v.to_string()).unwrap_or_default(),
        delay_ms: i64::from(report.delay_ms.unwrap_or_default()),
        detail,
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
        operator: data.operator,
        vpn: data.vpn,
        proxy: data.proxy,
        tor: data.tor,
        abuse: data.abuse,
        listed: data.listed,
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
        let score = risk.value();
        let level = risk.level();
        let tone = match level {
            probe::RiskLevel::VeryClean | probe::RiskLevel::Clean => BadgeTone::Good,
            probe::RiskLevel::Neutral | probe::RiskLevel::LowRisk => BadgeTone::Warn,
            probe::RiskLevel::MediumRisk | probe::RiskLevel::HighRisk => BadgeTone::Danger,
        };
        let prefix = if risk.is_estimated() { "估算 " } else { "" };
        badges.push(Badge {
            label: format!("{prefix}{score}% {}", level.label()),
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
        crate::engine::probe::parse::normalize_country_code(raw)
            .unwrap_or_else(|| raw.trim().to_ascii_uppercase())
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
            service_id: ServiceId::Builtin(Target::Antigravity),
            name: "antigravity".into(),
            custom: false,
            status_code: status_code.into(),
            status_label: status_label.into(),
            region: google_region,
            ip: String::new(),
            delay_ms,
            detail: if is_cn {
                "google-cn".into()
            } else {
                String::new()
            },
        })
    };

    (badge, antigravity)
}

fn node_service_badges_and_rows(
    items: &[NodeServiceItem],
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

pub async fn run(
    rpc: &Rpc,
    plugin: &NodePlugin,
    proxy: &str,
    proxy_port: Option<u16>,
) -> Result<NodePluginResult> {
    run_with_context(
        rpc,
        None,
        plugin,
        proxy,
        proxy_port,
        &CustomServiceStore::default(),
    )
    .await
    .map(|(res, _)| res)
}

/// Unified right-click node probe execution. When `pool` is provided, executes
/// built-in + enabled custom services concurrently through a leased authenticated
/// loopback probe slot and returns the raw `NodeProbeResult` so callers can persist
/// it straight into `NodeProbeCache`.
pub async fn run_with_context(
    rpc: &Rpc,
    pool: Option<&ProbePool>,
    plugin: &NodePlugin,
    proxy: &str,
    proxy_port: Option<u16>,
    custom_store: &CustomServiceStore,
) -> Result<(NodePluginResult, Option<NodeProbeResult>)> {
    ensure!(!proxy.trim().is_empty(), "请选择有效的代理节点");
    match plugin.id.as_str() {
        BUILTIN_FULL => {
            if let Some(pool) = pool {
                let mut targets = ServiceId::builtin_services();
                for spec in custom_store.enabled() {
                    targets.push(spec.service_id());
                }
                let probe_res = pool
                    .probe_node_services(rpc, proxy, &targets, custom_store, true)
                    .await?;
                let mut badges = Vec::new();
                let mut rows = Vec::new();
                let exit_info = match probe_res
                    .exit
                    .as_ref()
                    .and_then(|r| ExitProbe::from_report(r, proxy.to_owned()))
                {
                    Some(exit) => {
                        exit_badges_and_rows(&exit, &mut badges, &mut rows);
                        Some(exit.to_info())
                    }
                    None => {
                        rows.push(("出口探测".into(), "失败（未能获取出口 IP）".into()));
                        None
                    }
                };
                let services: Vec<NodeServiceItem> = targets
                    .iter()
                    .filter_map(|id| {
                        probe_res
                            .services
                            .get(id)
                            .map(|report| service_item_from_report(id, custom_store, report))
                    })
                    .collect();
                if !services.is_empty() {
                    node_service_badges_and_rows(&services, &mut badges, &mut rows);
                    let (geo_badge, _) =
                        google_region_and_antigravity(exit_info.as_ref(), &services);
                    if let Some(badge) = geo_badge {
                        badges.insert(0, badge);
                    }
                }
                ensure!(!rows.is_empty(), "节点状态检测未返回任何结果");
                return Ok((
                    NodePluginResult {
                        plugin_id: plugin.id.clone(),
                        plugin_name: plugin.name.clone(),
                        proxy: proxy.to_owned(),
                        title: plugin.name.clone(),
                        badges,
                        rows,
                        exit: exit_info,
                        services,
                    },
                    Some(probe_res),
                ));
            }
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
            Ok((
                NodePluginResult {
                    plugin_id: plugin.id.clone(),
                    plugin_name: plugin.name.clone(),
                    proxy: proxy.to_owned(),
                    title: plugin.name.clone(),
                    badges,
                    rows,
                    exit: exit_info,
                    services,
                },
                None,
            ))
        }
        _ => run_custom_script(rpc, pool, plugin, proxy, proxy_port, custom_store).await,
    }
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v) => {
            let [first, second, ..] = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || first == 0
                || first >= 240
                || (first == 100 && (64..128).contains(&second))
                || (first == 198 && (18..=19).contains(&second))
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_unique_local()
                || v.is_unicast_link_local()
        }
    }
}

fn is_disallowed_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v)) => is_disallowed_ip(IpAddr::V4(v)),
        Some(url::Host::Ipv6(v)) => is_disallowed_ip(IpAddr::V6(v)),
        Some(url::Host::Domain(domain)) => {
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            host == "localhost"
                || host.ends_with(".localhost")
                || host.ends_with(".local")
                || host.ends_with(".internal")
        }
        None => true,
    }
}

fn parse_lookup(raw: &Value) -> Result<Option<NodeLookup>> {
    if raw.is_null() {
        return Ok(None);
    }
    ensure!(raw.is_object(), "节点插件 lookup 必须是一个对象");
    let url_str = string(raw, "url").trim().to_owned();
    let url = Url::parse(&url_str).context("节点插件 lookup.url 必须是完整的 HTTPS 地址")?;
    let placeholders = url_str.matches("{ip}").count();
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && placeholders <= 1
            && (placeholders == 0
                || (!url[..url::Position::BeforePath].contains("{ip}")
                    && (url.path().contains("%7Bip%7D")
                        || url.query().is_some_and(|query| query.contains("{ip}"))))),
        "节点插件 lookup.url 必须是公网 HTTPS 地址，且 {{ip}} 占位符仅允许出现在路径或查询参数中"
    );
    ensure!(
        !is_disallowed_host(&url),
        "节点插件 lookup.url 不允许访问本机或内网地址"
    );
    let via = match string(raw, "via").trim() {
        "" | "core" => "core".to_owned(),
        "node" => "node".to_owned(),
        _ => anyhow::bail!("节点插件 lookup.via 仅支持 'core' 或 'node'"),
    };
    let mut headers = BTreeMap::new();
    if let Some(map) = raw.get("headers").and_then(Value::as_object) {
        ensure!(map.len() <= 8, "节点插件 lookup.headers 最多 8 个请求头");
        for (name, val) in map {
            let v = val
                .as_str()
                .context("节点插件 lookup.headers 的值必须为字符串")?;
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("无效的请求头名称：{name}"))?;
            ensure!(
                !matches!(
                    header_name.as_str(),
                    "host" | "connection" | "content-length" | "proxy-authorization"
                ),
                "请求头 {name} 不允许在插件中覆盖"
            );
            HeaderValue::from_str(v).with_context(|| format!("无效的请求头值：{name}"))?;
            headers.insert(name.clone(), v.to_owned());
        }
    }
    ensure!(
        via != "node" || headers.is_empty(),
        "lookup.via = 'node' 暂不支持自定义请求头，请使用 via: 'core'"
    );
    Ok(Some(NodeLookup {
        url: url_str,
        headers,
        via,
    }))
}

async fn run_lookup(
    rpc: &Rpc,
    spec: &NodeLookup,
    proxy: &str,
    exit_ip: Option<&str>,
    proxy_port: Option<u16>,
) -> Value {
    let url = if spec.url.contains("{ip}") {
        let Some(ip) = exit_ip.and_then(|s| s.parse::<IpAddr>().ok()) else {
            return json!({"ok": false, "error": "未能获取节点出口 IP"});
        };
        spec.url.replace("{ip}", &ip.to_canonical().to_string())
    } else {
        spec.url.clone()
    };
    if spec.via == "node" {
        let result: Result<Value> = async {
            let stamp = rpc.subscribe("route.watch", json!({})).await?.snapshot;
            let reply = rpc
                .call(
                    "probe.outboundIp",
                    json!({"proxy": proxy, "urls": [url], "timeout": 6500}),
                )
                .await
                .map_err(|_| anyhow::anyhow!("内核探测失败"))?;
            check_stamp(&reply, &stamp)?;
            ensure!(reply["error"].is_null(), "节点无法连接目标接口");
            let text = string(&reply, "body");
            ensure!(text.len() <= 65536, "接口响应过大");
            let parsed = serde_json::from_str::<Value>(text).ok();
            Ok(json!({
                "ok": true,
                "status": 200,
                "json": parsed,
                "text": text,
            }))
        }
        .await;
        return match result {
            Ok(v) => v,
            Err(err) => json!({"ok": false, "error": err.to_string()}),
        };
    }
    let headers = spec.headers.clone();
    let result: Result<Value> = async {
        let client = tokio::task::spawn_blocking(move || {
            let mut builder = Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(4))
                .timeout(Duration::from_secs(8));
            if let Some(port) = proxy_port {
                builder = builder
                    .no_proxy()
                    .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?);
            }
            builder.build()
        })
        .await
        .context("无法初始化插件请求客户端")??;
        let mut req = client.get(&url);
        for (name, val) in &headers {
            let mut value = HeaderValue::from_str(val)?;
            value.set_sensitive(true);
            req = req.header(HeaderName::from_bytes(name.as_bytes())?, value);
        }
        let resp = req.send().await.context("无法连接自定义信誉接口")?;
        let status = resp.status().as_u16();
        let ok = resp.status().is_success();
        let bytes = read_body(resp, 65536).await?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        Ok(json!({
            "ok": ok,
            "status": status,
            "json": parsed,
            "text": text,
            "error": (!ok).then(|| format!("HTTP {status}")),
        }))
    }
    .await;
    match result {
        Ok(v) => v,
        Err(err) => json!({"ok": false, "error": err.to_string()}),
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
///   lookup: { url: 'https://example.com/check?ip={ip}', headers: {}, via: 'core' },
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
    let lookup = parse_lookup(&raw["lookup"])?;
    let mut needs = array(&raw, "needs")
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| matches!(*s, "exit" | "services"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if lookup.as_ref().is_some_and(|l| l.url.contains("{ip}")) && !needs.iter().any(|n| n == "exit")
    {
        needs.push("exit".into());
    }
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
        lookup,
        source: source.to_owned(),
    })
}

async fn run_custom_script(
    rpc: &Rpc,
    pool: Option<&ProbePool>,
    plugin: &NodePlugin,
    proxy: &str,
    proxy_port: Option<u16>,
    custom_store: &CustomServiceStore,
) -> Result<(NodePluginResult, Option<NodeProbeResult>)> {
    let want_exit = plugin.needs.iter().any(|n| n == "exit")
        || plugin
            .lookup
            .as_ref()
            .is_some_and(|l| l.url.contains("{ip}"));
    let want_services = plugin.needs.iter().any(|n| n == "services");

    let mut cached_probe_result: Option<NodeProbeResult> = None;
    let mut exit_probe: Option<ExitProbe> = None;
    let mut services_val: Option<Value> = None;
    let mut google_region: Option<String> = None;
    let mut google_cn: Option<bool> = None;

    if let Some(pool) = pool
        && (want_exit || want_services)
    {
        let targets = if want_services {
            let mut list = ServiceId::builtin_services();
            for spec in custom_store.enabled() {
                list.push(spec.service_id());
            }
            list
        } else {
            Vec::new()
        };
        if let Ok(res) = pool
            .probe_node_services(rpc, proxy, &targets, custom_store, want_exit)
            .await
        {
            exit_probe = res
                .exit
                .as_ref()
                .and_then(|r| ExitProbe::from_report(r, proxy.to_owned()));
            google_region = res.google_region.clone();
            google_cn = res.google_cn;
            if want_services {
                let items: Vec<Value> = targets
                    .iter()
                    .filter_map(|id| {
                        res.services.get(id).map(|report| {
                            let item = service_item_from_report(id, custom_store, report);
                            json!({
                                "id": item.service_id.as_str(),
                                "name": item.name,
                                "custom": item.custom,
                                "status": item.status_code,
                                "label": item.status_label,
                                "region": item.region,
                                "delay": item.delay_ms,
                                "ip": item.ip,
                                "detail": item.detail,
                            })
                        })
                    })
                    .collect();
                services_val = Some(Value::Array(items));
            }
            cached_probe_result = Some(res);
        }
    } else {
        if want_exit {
            exit_probe = probe_exit(rpc, proxy).await.ok();
        }
        if want_services && let Ok(list) = probe_services(rpc, proxy).await {
            let items: Vec<NodeServiceItem> = list.iter().map(ServiceProbeItem::to_item).collect();
            for item in &items {
                if item.name.eq_ignore_ascii_case("gemini") && !item.region.is_empty() {
                    google_region = Some(item.region.to_ascii_uppercase());
                    google_cn = Some(item.region.eq_ignore_ascii_case("CN"));
                    break;
                }
            }
            if google_region.is_none() {
                for item in &items {
                    if item.name.eq_ignore_ascii_case("youtube") && !item.region.is_empty() {
                        google_region = Some(item.region.to_ascii_uppercase());
                        google_cn = Some(item.region.eq_ignore_ascii_case("CN"));
                        break;
                    }
                }
            }
            services_val = Some(Value::Array(
                items
                    .into_iter()
                    .map(|i| {
                        json!({
                            "id": i.service_id.as_str(),
                            "name": i.name,
                            "custom": i.custom,
                            "status": i.status_code,
                            "label": i.status_label,
                            "region": i.region,
                            "delay": i.delay_ms,
                            "ip": i.ip,
                            "detail": i.detail,
                        })
                    })
                    .collect(),
            ));
        }
    }

    let exit_val = exit_probe.as_ref().map(|e| {
        json!({
            "ip": e.ip,
            "secondaryIpv6": e.secondary_ipv6,
            "location": e.location,
            "country": e.country,
            "network": e.network.map(|n| format!("{n:?}").to_lowercase()),
            "risk": e.risk.map(Risk::value),
            "purity": e.risk.map(Risk::purity),
            "operator": e.operator,
            "vpn": e.vpn,
            "proxy": e.proxy,
            "tor": e.tor,
            "abuse": e.abuse,
            "listed": e.listed,
            "delay": e.delay_ms,
            "chains": e.chains,
        })
    });
    let lookup_val = if let Some(spec) = &plugin.lookup {
        Some(
            run_lookup(
                rpc,
                spec,
                proxy,
                exit_probe.as_ref().map(|e| e.ip.as_str()),
                proxy_port,
            )
            .await,
        )
    } else {
        None
    };
    let ctx = json!({
        "node": { "name": proxy },
        "exit": exit_val,
        "lookup": lookup_val,
        "services": services_val,
        "googleRegion": google_region,
        "googleCn": google_cn,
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
    Ok((
        NodePluginResult {
            plugin_id: plugin.id.clone(),
            plugin_name: plugin.name.clone(),
            proxy: proxy.to_owned(),
            title,
            badges,
            rows,
            exit: exit_probe.map(|e| e.to_info()),
            services: Vec::new(),
        },
        cached_probe_result,
    ))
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
            c.eval::<(), _>(script)?;
            let plugin: rquickjs::Object = c.globals().get("__clubPlugin")?;
            let run: rquickjs::Function = plugin.get("run")?;
            let result: rquickjs::Value = if let Some(input) = ctx_input {
                let parsed: rquickjs::Value = c.json_parse(input.to_string())?;
                run.call((parsed,))?
            } else {
                c.eval(
                    "(() => { const p = globalThis.__clubPlugin; return { id: p.id || '', name: p.name || '', description: p.description || '', needs: Array.isArray(p.needs) ? p.needs : [], lookup: p.lookup && typeof p.lookup === 'object' ? p.lookup : null }; })()",
                )?
            };
            let Some(encoded) = c.json_stringify(result)? else {
                return Ok("{}".into());
            };
            encoded.to_string()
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
    fn reputation_plugin_template_validates_and_runs_in_sandbox() -> Result<()> {
        let plugin = inspect_script(REPUTATION_TEMPLATE)?;
        assert_eq!(plugin.id, "reputation.abuseipdb");
        assert!(plugin.needs.iter().any(|n| n == "exit"));
        let lookup = plugin.lookup.as_ref().expect("lookup spec");
        assert_eq!(lookup.via, "core");
        assert!(lookup.url.contains("{ip}"));
        let out = eval_plugin_js(
            REPUTATION_TEMPLATE,
            Some(&json!({
                "node": {"name": "US 01"},
                "exit": {"ip": "203.0.113.5", "country": "US", "operator": "Example ISP"},
                "lookup": {
                    "ok": true,
                    "status": 200,
                    "json": {"data": {"ipAddress": "203.0.113.5", "abuseConfidenceScore": 18, "totalReports": 2, "isp": "Example ISP", "countryCode": "US", "usageType": "Data Center", "isTor": false}}
                }
            })),
        )?;
        assert_eq!(out["title"], "纯净度 82 / 100");
        assert_eq!(out["badges"][0]["label"], "举报置信度 18%");
        Ok(())
    }

    #[test]
    fn lookup_validation_blocks_private_hosts_and_unsafe_headers() {
        for bad in [
            json!({"url": "http://example.org/?ip={ip}"}),
            json!({"url": "https://{ip}.example.org/"}),
            json!({"url": "https://127.0.0.1/check/{ip}"}),
            json!({"url": "https://192.168.1.1/check/{ip}"}),
            json!({"url": "https://localhost/check/{ip}"}),
            json!({"url": "https://example.org/{ip}", "headers": {"Host": "evil.com"}}),
            json!({"url": "https://example.org/{ip}", "headers": {"Key": "abc"}, "via": "node"}),
            json!({"url": "https://example.org/{ip}", "via": "direct"}),
        ] {
            assert!(parse_lookup(&bad).is_err(), "expected rejection for {bad}");
        }
        let ok = parse_lookup(&json!({
            "url": "https://api.ipqualityscore.com/api/json/ip/demo/{ip}",
            "headers": {"Accept": "application/json"},
            "via": "core"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(ok.via, "core");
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
            operator: None,
            vpn: None,
            proxy: None,
            tor: None,
            abuse: None,
            listed: None,
            delay_ms: 200,
            chains: String::new(),
        };
        let services = vec![
            NodeServiceItem {
                service_id: ServiceId::Builtin(Target::Gemini),
                name: "gemini".into(),
                custom: false,
                status_code: "unsupported-region".into(),
                status_label: "已送中".into(),
                region: "CN".into(),
                ip: String::new(),
                delay_ms: 500,
                detail: "google-cn".into(),
            },
            NodeServiceItem {
                service_id: ServiceId::Builtin(Target::Google),
                name: "google".into(),
                custom: false,
                status_code: "available".into(),
                status_label: "可用".into(),
                region: String::new(),
                ip: String::new(),
                delay_ms: 300,
                detail: String::new(),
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
