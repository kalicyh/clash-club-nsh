use super::{Catalog, Document, Draft, Kind, array, parse, string, validate_profile, yaml};
use crate::{
    engine::{
        filter::{FilterGroupStore, FilterStateStore, apply_dynamic_filter_groups},
        plugins::{
            BUILTIN_DYNAMIC_FILTER, OverrideStage, PluginStore,
            overrides::{JS_CTX_BOOTSTRAP, run_override_plugin},
        },
        probe::{CustomServiceStore, NodeProbeCache, Target},
    },
    storage::Workspace,
};
use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

const SMART: &str = "smart-core-override";
const EXCLUDE: &str = "route-exclude-address";

/// Optional runtime context passed into `Draft::compile_*_with_context` so
/// managed overrides (Dynamic Filter Proxy Groups, custom JS Override Plugins)
/// and regular JS overrides (`main(config, ctx)`) can read cached probe/plugin
/// state synchronously with zero network I/O.
#[derive(Clone, Copy, Default)]
pub struct CompileContext<'a> {
    pub probe_cache: Option<&'a NodeProbeCache>,
    pub custom_services: Option<&'a CustomServiceStore>,
    pub filter_groups: Option<&'a FilterGroupStore>,
    pub filter_states: Option<&'a FilterStateStore>,
    pub plugins: Option<&'a PluginStore>,
}

/// Builds the read-only JSON payload passed into `JS_CTX_BOOTSTRAP` for
/// `main(config, ctx)` and `defineOverridePlugin.apply(config, ctx)`.
pub fn build_js_context(catalog: &Catalog, profile_id: &str, ctx: &CompileContext<'_>) -> Value {
    let profile_name = if !profile_id.is_empty() && profile_id != "default" {
        catalog
            .item(Kind::Profile, profile_id)
            .ok()
            .map(|item| string(item, "name").to_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let custom_list = ctx.custom_services.map(|s| s.list()).unwrap_or(&[]);
    let probe = match ctx.probe_cache {
        Some(cache) => cache.to_js_snapshot(profile_id, custom_list),
        None => {
            let mut services: Vec<Value> = Target::SERVICES
                .into_iter()
                .map(|t| {
                    json!({
                        "id": t.id_str(),
                        "name": t.name(),
                        "builtin": true,
                    })
                })
                .collect();
            for spec in custom_list.iter().filter(|s| s.enabled) {
                services.push(json!({
                    "id": spec.service_id().as_str(),
                    "name": spec.name,
                    "builtin": false,
                }));
            }
            json!({
                "updatedAt": 0,
                "nodes": {},
                "services": services,
            })
        }
    };

    let mut enabled_plugins = Vec::new();
    if let Some(plugins) = ctx.plugins {
        if plugins.dynamic_filter_enabled() && ctx.filter_groups.is_none_or(|f| f.enabled) {
            enabled_plugins.push(BUILTIN_DYNAMIC_FILTER.to_owned());
        }
        for op in plugins.override_plugins() {
            if op.applies_to_profile(profile_id) {
                enabled_plugins.push(op.id.clone());
            }
        }
        if plugins.mesl_enabled() {
            enabled_plugins.push(crate::engine::plugins::mesl::BUILTIN_MESL.to_owned());
        }
    } else if ctx.filter_groups.is_some_and(|f| f.enabled) {
        enabled_plugins.push(BUILTIN_DYNAMIC_FILTER.to_owned());
    }

    let dynamic_groups: Vec<Value> = ctx
        .filter_groups
        .map(|fg| {
            fg.rules
                .iter()
                .map(|rule| {
                    let state = ctx.filter_states.and_then(|s| s.get(profile_id, &rule.id));
                    let matched = state
                        .map(|s| s.all_matched_names())
                        .unwrap_or_default();
                    json!({
                        "id": rule.id,
                        "name": rule.name,
                        "enabled": fg.enabled && rule.enabled && rule.applies_to_profile(profile_id),
                        "matched": matched,
                        "lastRunAt": state.map_or(0, |s| s.last_run_at),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "profile": {
            "id": profile_id,
            "name": profile_name,
        },
        "probe": probe,
        "plugins": {
            "enabled": enabled_plugins,
            "dynamicGroups": dynamic_groups,
        },
    })
}

pub fn merge(target: &mut Value, patch: Value, overlay: bool) -> Result<()> {
    let Value::Object(fields) = patch else {
        anyhow::bail!("合并对象必须是映射")
    };
    if !target.is_object() {
        *target = json!({})
    }
    for (mut key, value) in fields {
        let prepend = overlay && value.is_array() && key.starts_with('+');
        let append = overlay && value.is_array() && key.ends_with('+') && !prepend;
        let replace = overlay && value.is_object() && key.ends_with('!');
        if prepend {
            key.remove(0);
        }
        if append || replace {
            key.pop();
        }
        if overlay
            && (value.is_array() || value.is_object())
            && key.starts_with('<')
            && key.ends_with('>')
        {
            key = key[1..key.len() - 1].to_owned();
        }
        let entry = &mut target[&key];
        match value {
            Value::Object(_) if !replace => merge(entry, value, overlay)?,
            Value::Array(mut list) if prepend || append => {
                if entry.is_null() {
                    *entry = Value::Array(list);
                    continue;
                }
                let existing = entry
                    .as_array_mut()
                    .with_context(|| format!("{key} 不是列表，无法追加"))?;
                if prepend {
                    list.append(existing);
                    *existing = list
                } else {
                    existing.append(&mut list)
                }
            }
            _ => *entry = value,
        }
    }
    Ok(())
}

fn run_script(script: &str, input: Option<&Value>, js_ctx: Option<&Value>) -> Result<Value> {
    ensure!(script.len() <= 2 * 1024 * 1024, "覆写脚本超过 2 MiB");
    let rt = rquickjs::Runtime::new().map_err(|_| anyhow::anyhow!("无法创建脚本环境"))?;
    rt.set_memory_limit(96 * 1024 * 1024);
    rt.set_max_stack_size(512 * 1024);
    let deadline = Instant::now() + Duration::from_secs(2);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| anyhow::anyhow!("无法初始化脚本环境"))?;
    let default_ctx = json!({
        "profile": {"id": "", "name": ""},
        "probe": {"updatedAt": 0, "nodes": {}, "services": []},
        "plugins": {"enabled": [], "dynamicGroups": []},
    });
    let raw_ctx = js_ctx.unwrap_or(&default_ctx);
    let text = ctx
        .with(|c| -> rquickjs::Result<String> {
            c.eval::<(), _>(
                "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}})",
            )?;
            c.eval::<(), _>(script)?;
            let main: rquickjs::Function = c.globals().get("main")?;
            if let Some(cfg) = input {
                let parsed: rquickjs::Value = c.json_parse(cfg.to_string())?;
                let parsed_ctx: rquickjs::Value = c.json_parse(raw_ctx.to_string())?;
                let prepare_ctx: rquickjs::Function = c.eval(JS_CTX_BOOTSTRAP)?;
                let frozen_ctx: rquickjs::Value = prepare_ctx.call((parsed_ctx,))?;
                let result: rquickjs::Value = main.call((parsed, frozen_ctx))?;
                let Some(encoded) = c.json_stringify(result)? else {
                    return Ok(String::new());
                };
                encoded.to_string()
            } else {
                Ok("{}".into())
            }
        })
        .map_err(|_| anyhow::anyhow!("JavaScript 覆写失败，请检查脚本、内存和执行时间"))?;
    let out: Value = serde_json::from_str(&text).context("脚本需要定义 main(config) 并返回配置")?;
    ensure!(out.is_object(), "脚本需要返回一个配置对象");
    Ok(out)
}

pub(super) fn check_script(script: &str) -> Result<()> {
    run_script(script, None, None).map(drop)
}

pub(super) fn validate_rules(edits: &Value) -> Result<()> {
    for key in ["prepend", "append", "delete"] {
        if let Some(list) = edits.get(key) {
            ensure!(
                list.as_array()
                    .is_some_and(|l| l.iter().all(Value::is_string)),
                "{key} 应为规则字符串列表"
            );
        }
    }
    Ok(())
}

// The editor and compiler must interpret offsets identically. An offset counts
// from the head for prepend and from the tail for append, before deletions.
pub(super) fn insert_rules<T>(
    rules: &mut Vec<T>,
    edits: &Value,
    mut make: impl FnMut(&str, bool) -> T,
) {
    for key in ["prepend", "append"] {
        let append = key == "append";
        let mut normal = vec![];
        for rule in array(edits, key) {
            let raw = rule.as_str().expect("validated rule");
            if let Some((offset, rest)) = raw.split_once(',')
                && rest.contains(',')
                && let Ok(n) = offset.trim().parse::<usize>()
            {
                let i = if append {
                    rules.len().saturating_sub(n)
                } else {
                    n.min(rules.len())
                };
                rules.insert(i, make(rest, append));
            } else {
                normal.push(make(raw, append));
            }
        }
        if append {
            rules.append(&mut normal)
        } else if !normal.is_empty() {
            normal.append(rules);
            *rules = normal
        }
    }
}

fn apply_rules(rules: &mut Vec<(Value, bool)>, edits: &Value) -> Result<()> {
    validate_rules(edits)?;
    insert_rules(rules, edits, |raw, _| (json!(raw), true));
    let deleted = super::rule_edits::deletions(edits);
    rules.retain(|(v, _)| !v.as_str().is_some_and(|s| deleted.contains(s)));
    Ok(())
}

// Both transforms put the list back. Move the existing strings and objects,
// including potentially large group memberships, instead of cloning them.
fn take_list(profile: &mut Value, key: &str) -> Vec<Value> {
    profile
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default()
}

fn smart(profile: &mut Value, explicit: &[bool]) -> Result<HashMap<String, String>> {
    let mut changes = HashMap::new();
    let mut fallback = None;
    ensure!(
        profile["profile"].is_null() || profile["profile"].is_object(),
        "无效的 profile"
    );
    let mut groups = take_list(profile, "proxy-groups");
    let mut taken: HashSet<String> = groups
        .iter()
        .filter_map(|g| g["name"].as_str().map(str::to_owned))
        .chain(
            array(profile, "proxies")
                .iter()
                .filter_map(|p| p["name"].as_str().map(str::to_owned)),
        )
        .collect();
    for group in &mut groups {
        if matches!(string(group, "type"), "url-test" | "load-balance") {
            let old = string(group, "name").to_owned();
            group["type"] = json!("smart");
            let new = if old.contains("(Smart Group)") {
                old.clone()
            } else {
                let mut candidate = format!("{old}(Smart Group)");
                while !taken.insert(candidate.clone()) {
                    candidate.push('+');
                }
                candidate
            };
            group["name"] = json!(new);
            changes.insert(old, new);
        }
    }
    if changes.is_empty() {
        fallback = groups
            .iter()
            .find(|g| g["type"] == "smart")
            .map(|g| string(g, "name").to_owned());
        if fallback.is_none() {
            let nodes: Vec<_> = array(profile, "proxies")
                .iter()
                .filter_map(|p| p["name"].as_str())
                .collect();
            if !nodes.is_empty() {
                let mut name = "Smart Group".to_owned();
                while groups.iter().any(|g| g["name"] == name) || nodes.contains(&name.as_str()) {
                    name.push('+')
                }
                groups.insert(0, json!({"name":name,"type":"smart","proxies":nodes}));
                fallback = Some(name);
            }
        }
    }
    for g in &mut groups {
        if let Some(nodes) = g.get_mut("proxies").and_then(Value::as_array_mut) {
            for name in nodes {
                if let Some(new) = name.as_str().and_then(|s| changes.get(s)) {
                    *name = json!(new)
                }
            }
        }
    }
    profile["proxy-groups"] = Value::Array(groups);
    if !changes.is_empty()
        && let Some(proxies) = profile.get_mut("proxies").and_then(Value::as_array_mut)
    {
        for p in proxies {
            if let Some(new) = p["dialer-proxy"].as_str().and_then(|s| changes.get(s)) {
                p["dialer-proxy"] = json!(new);
            }
        }
    }
    let rewrite_smart_rule = |rule: &mut Value, allow_fallback: bool| {
        let Some(s) = rule.as_str().filter(|s| !s.starts_with("SUB-RULE,")) else {
            return;
        };
        // Logical conditions and regexes can contain commas. The destination
        // is the last field before optional rule flags.
        let mut fields: Vec<_> = s.split(',').map(str::trim).collect();
        let start = if fields.first() == Some(&"MATCH") {
            1
        } else {
            2
        };
        let Some(target) = fields.iter_mut().skip(start).rev().find(|s| {
            !matches!(
                **s,
                "no-resolve" | "src" | "prefer-ipv6" | "force-remote-dns"
            )
        }) else {
            return;
        };
        if super::local::BUILTIN_OUTBOUNDS.contains(target) {
            return;
        }
        // A rule override explicitly chose its target. Follow group renames,
        // but never replace that choice with the automatic Smart fallback.
        let automatic = fallback
            .as_ref()
            .filter(|_| allow_fallback && !s.contains("(("));
        if let Some(new) = changes.get(*target).or(automatic) {
            *target = new;
            *rule = json!(fields.join(","));
        }
    };
    if let Some(rules) = profile.get_mut("rules").and_then(Value::as_array_mut) {
        for (i, rule) in rules.iter_mut().enumerate() {
            rewrite_smart_rule(rule, explicit.get(i) != Some(&true));
        }
    }
    if !changes.is_empty()
        && let Some(sub_rules) = profile.get_mut("sub-rules").and_then(Value::as_object_mut)
    {
        for list in sub_rules.values_mut().filter_map(Value::as_array_mut) {
            for rule in list {
                rewrite_smart_rule(rule, false);
            }
        }
    }
    Ok(changes)
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                // RFC 6598 CGNAT / Tailscale 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

pub fn is_non_public_net(net: IpNet) -> bool {
    net.prefix_len() > 0 && is_non_public_ip(net.network()) && is_non_public_ip(net.broadcast())
}

fn subtract_v4(base: Ipv4Net, cut: Ipv4Net) -> Vec<Ipv4Net> {
    if cut.prefix_len() <= base.prefix_len() && cut.contains(&base.network()) {
        return Vec::new();
    }
    if !base.contains(&cut.network()) {
        return vec![base];
    }
    let mut out = Vec::new();
    let mut cur = base;
    while cur.prefix_len() < cut.prefix_len() {
        let next_len = cur.prefix_len() + 1;
        let step = 1u32 << (32 - next_len);
        let left_ip = cur.network();
        let right_ip = std::net::Ipv4Addr::from(u32::from(left_ip) | step);
        let left = Ipv4Net::new(left_ip, next_len).unwrap();
        let right = Ipv4Net::new(right_ip, next_len).unwrap();
        if left.contains(&cut.network()) {
            out.push(right);
            cur = left;
        } else {
            out.push(left);
            cur = right;
        }
    }
    out
}

fn subtract_v6(base: Ipv6Net, cut: Ipv6Net) -> Vec<Ipv6Net> {
    if cut.prefix_len() <= base.prefix_len() && cut.contains(&base.network()) {
        return Vec::new();
    }
    if !base.contains(&cut.network()) {
        return vec![base];
    }
    let mut out = Vec::new();
    let mut cur = base;
    while cur.prefix_len() < cut.prefix_len() {
        let next_len = cur.prefix_len() + 1;
        let step = 1u128 << (128 - next_len);
        let left_ip = cur.network();
        let right_ip = std::net::Ipv6Addr::from(u128::from(left_ip) | step);
        let left = Ipv6Net::new(left_ip, next_len).unwrap();
        let right = Ipv6Net::new(right_ip, next_len).unwrap();
        if left.contains(&cut.network()) {
            out.push(right);
            cur = left;
        } else {
            out.push(left);
            cur = right;
        }
    }
    out
}

fn subtract_net(base: IpNet, cut: IpNet) -> Vec<IpNet> {
    match (base, cut) {
        (IpNet::V4(b), IpNet::V4(c)) => subtract_v4(b, c).into_iter().map(IpNet::V4).collect(),
        (IpNet::V6(b), IpNet::V6(c)) => subtract_v6(b, c).into_iter().map(IpNet::V6).collect(),
        _ => vec![base],
    }
}

/// Keeps explicitly proxied private/CGNAT/ULA `IP-CIDR` rules reachable through TUN
/// even when the user excludes broader RFC1918 ranges in `tun.route-exclude-address`.
fn subtract_proxied_private_cidrs(profile: &Value, exclude: &mut Vec<String>) {
    if exclude.is_empty() {
        return;
    }
    let mut direct_seen = HashSet::new();
    let mut proxied = Vec::new();
    for rule in array(profile, "rules").iter().filter_map(Value::as_str) {
        let mut parts = rule.split(',').map(str::trim);
        let Some(kind) = parts.next() else { continue };
        if !kind.eq_ignore_ascii_case("IP-CIDR") && !kind.eq_ignore_ascii_case("IP-CIDR6") {
            continue;
        }
        let (Some(raw_cidr), Some(target)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(net) = raw_cidr.parse::<IpNet>().map(|n| n.trunc()) else {
            continue;
        };
        if !is_non_public_net(net) {
            continue;
        }
        if target.eq_ignore_ascii_case("DIRECT")
            || target.eq_ignore_ascii_case("REJECT")
            || target.eq_ignore_ascii_case("REJECT-DROP")
            || target.eq_ignore_ascii_case("PASS")
        {
            direct_seen.insert(net);
            continue;
        }
        if !direct_seen.contains(&net) {
            proxied.push(net);
        }
    }
    if proxied.is_empty() {
        return;
    }
    let proxied = IpNet::aggregate(&proxied);
    let mut next = Vec::with_capacity(exclude.len());
    for raw in exclude.drain(..) {
        let parsed = raw
            .trim()
            .parse::<IpNet>()
            .ok()
            .or_else(|| raw.trim().parse::<IpAddr>().ok().map(IpNet::from))
            .map(|n| n.trunc());
        let Some(net) = parsed else {
            next.push(raw);
            continue;
        };
        if !proxied.iter().any(|cut| match (net, *cut) {
            (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
            (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
            _ => false,
        }) {
            next.push(raw);
            continue;
        }
        let mut pieces = vec![net];
        for cut in &proxied {
            pieces = pieces
                .into_iter()
                .flat_map(|piece| subtract_net(piece, *cut))
                .collect();
            if pieces.is_empty() {
                break;
            }
        }
        for piece in IpNet::aggregate(&pieces) {
            next.push(piece.to_string());
        }
    }
    *exclude = next;
}

fn is_local_dns_server(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.eq_ignore_ascii_case("system") || trimmed.eq_ignore_ascii_case("system://") {
        return true;
    }
    let stripped = trimmed
        .split_once('#')
        .map_or(trimmed, |(left, _)| left)
        .trim();
    let host = if let Some((_, rest)) = stripped.split_once("://") {
        rest.split('/').next().unwrap_or("")
    } else {
        stripped
    };
    let ip_str = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or("")
    } else {
        host
    };
    ip_str.parse::<IpAddr>().is_ok_and(is_non_public_ip)
}

fn policy_has_local_server(value: &Value) -> bool {
    match value {
        Value::String(s) => is_local_dns_server(s),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .any(is_local_dns_server),
        _ => false,
    }
}

fn apply_lan_dns_to_system(profile: &mut Value) {
    if profile["dns"]["enable"] != true {
        return;
    }
    let Some(dns) = profile.get_mut("dns").and_then(Value::as_object_mut) else {
        return;
    };
    const LAN_SUFFIXES: [&str; 3] = ["+.lan", "+.local", "+.home.arpa"];
    let enhanced = dns
        .get("enhanced-mode")
        .and_then(Value::as_str)
        .unwrap_or("fake-ip");
    if enhanced == "fake-ip" {
        let filter = dns
            .entry("fake-ip-filter")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(list) = filter.as_array_mut() {
            let has_wildcard = list
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s.trim() == "*");
            if !has_wildcard {
                for domain in LAN_SUFFIXES {
                    if !list
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|s| s.trim().eq_ignore_ascii_case(domain))
                    {
                        list.push(json!(domain));
                    }
                }
            }
        }
    }
    let policy = dns.entry("nameserver-policy").or_insert_with(|| json!({}));
    if let Some(map) = policy.as_object_mut() {
        for domain in LAN_SUFFIXES {
            if !map.get(domain).is_some_and(policy_has_local_server) {
                map.insert(domain.into(), json!(["system://"]));
            }
        }
        // Subscriptions often route `*.lan` to public DoH; override only if not already local.
        if let Some(existing) = map.get("*.lan")
            && !policy_has_local_server(existing)
        {
            map.insert("*.lan".into(), json!(["system://"]));
        }
    }
}

fn exclude_proxy_servers(profile: &Value, exclude: &mut Vec<String>) {
    // Concord appends both legacy lists. Index their union for lookups, but
    // leave every explicit prefix (and any invalid input) for the core.
    let configured = exclude.iter().map(String::as_str).chain(
        ["inet4-route-exclude-address", "inet6-route-exclude-address"]
            .into_iter()
            .flat_map(|key| array(&profile["tun"], key))
            .filter_map(Value::as_str),
    );
    let covered = IpNet::aggregate(
        &configured
            .filter_map(|s| {
                let s = s.trim();
                s.parse()
                    .ok()
                    .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
            })
            .collect(),
    );
    let hosts = array(profile, "proxies")
        .iter()
        .filter_map(|p| {
            string(p, "server")
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .ok()
        })
        .filter(|ip| {
            let end = covered.partition_point(|net| net.network() <= *ip);
            end == 0 || !covered[end - 1].contains(ip)
        })
        .map(IpNet::from)
        .collect();
    // Only coalesce complete ranges. A gap must still go through the TUN.
    exclude.extend(
        IpNet::aggregate(&hosts)
            .into_iter()
            .map(|net| net.to_string()),
    );
}

// Concord 0.1.1 reads system DNS only as a member of the upstream list.
// Normalize before replacing the list so a subscription cannot opt a local override in.
pub(super) fn migrate_system_dns(cfg: &mut Value) {
    let Some(dns) = cfg.get_mut("dns").and_then(Value::as_object_mut) else {
        return;
    };
    if dns.shift_remove("append-system") != Some(Value::Bool(true)) {
        return;
    }
    let servers = dns.entry("nameserver").or_insert_with(|| {
        // Concord 0.1.0 defaults when the subscription omitted nameserver.
        json!(["https://doh.pub/dns-query", "tls://223.5.5.5:853"])
    });
    if servers.is_null() {
        *servers = json!([]);
    } else if servers.is_string() {
        *servers = Value::Array(vec![servers.take()]);
    }
    if let Some(list) = servers.as_array_mut()
        && !list
            .iter()
            .filter_map(Value::as_str)
            .any(|s| matches!(s.trim(), "system" | "system://"))
    {
        list.push(json!("system://"));
    }
}

const DNS_UPSTREAM_LIST_KEYS: [&str; 5] = [
    "nameserver",
    "proxy-server-nameserver",
    "direct-nameserver",
    "default-nameserver",
    "fallback",
];

const DNS_UPSTREAM_POLICY_KEYS: [&str; 2] = ["nameserver-policy", "proxy-server-nameserver-policy"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoopbackTarget {
    Ip(IpAddr),
    Localhost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlainLoopbackUpstream {
    target: LoopbackTarget,
    port: u16,
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn parse_dns_listen(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let full = match trimmed.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => trimmed.to_owned(),
    };
    if let Ok(addr) = full.parse::<SocketAddr>() {
        return Some(SocketAddr::new(unmap_ip(addr.ip()), addr.port()));
    }
    let (host, port) = full.rsplit_once(':')?;
    if host.eq_ignore_ascii_case("localhost") {
        let port = port.parse::<u16>().ok()?;
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    None
}

fn parse_plain_loopback_upstream(entry: &str) -> Option<PlainLoopbackUpstream> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body_and_frag = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("udp") && !scheme.eq_ignore_ascii_case("tcp") {
            return None;
        }
        rest
    } else {
        if trimmed.eq_ignore_ascii_case("system") {
            return None;
        }
        trimmed
    };
    let (body, fragment) = body_and_frag
        .split_once('#')
        .map_or((body_and_frag, None), |(b, f)| (b, Some(f)));
    if let Some(fragment) = fragment {
        let mut proxy = None;
        for part in fragment.split('&') {
            if !part.contains('=') {
                proxy = Some(part.trim());
            }
        }
        if let Some(tag) = proxy
            && !tag.is_empty()
            && !tag.eq_ignore_ascii_case("DIRECT")
        {
            return None;
        }
    }
    let authority_end = body.find(['/', '?']).unwrap_or(body.len());
    let authority = &body[..authority_end];
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Ok(ip) = hostport.parse::<IpAddr>() {
        let ip = unmap_ip(ip);
        return ip.is_loopback().then_some(PlainLoopbackUpstream {
            target: LoopbackTarget::Ip(ip),
            port: 53,
        });
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            None if after.is_empty() => 53,
            Some(p) => p.parse::<u16>().ok()?,
            None => return None,
        };
        let ip = unmap_ip(host.parse::<IpAddr>().ok()?);
        return ip.is_loopback().then_some(PlainLoopbackUpstream {
            target: LoopbackTarget::Ip(ip),
            port,
        });
    }
    let (host, port) = match hostport.matches(':').count() {
        0 => (hostport, 53),
        1 => {
            let (host, port) = hostport.split_once(':')?;
            (host, port.parse::<u16>().ok()?)
        }
        _ => return None,
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Some(PlainLoopbackUpstream {
            target: LoopbackTarget::Localhost,
            port,
        });
    }
    let ip = unmap_ip(host.parse::<IpAddr>().ok()?);
    ip.is_loopback().then_some(PlainLoopbackUpstream {
        target: LoopbackTarget::Ip(ip),
        port,
    })
}

fn targets_dns_listen(upstream: PlainLoopbackUpstream, listen: SocketAddr) -> bool {
    if listen.port() == 0 || upstream.port != listen.port() {
        return false;
    }
    let listen_ip = unmap_ip(listen.ip());
    match upstream.target {
        LoopbackTarget::Ip(ip) => {
            let wildcard = listen_ip.is_unspecified()
                && ip.is_loopback()
                && (listen_ip.is_ipv6() || ip.is_ipv4());
            ip == listen_ip || wildcard
        }
        LoopbackTarget::Localhost => {
            listen_ip.is_unspecified()
                || listen_ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
                || listen_ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
        }
    }
}

fn strip_matching_dns_upstreams(dns: &mut Map<String, Value>, listen: SocketAddr) {
    let matches = |entry: &str| {
        parse_plain_loopback_upstream(entry).is_some_and(|up| targets_dns_listen(up, listen))
    };
    for key in DNS_UPSTREAM_LIST_KEYS {
        let remove_key = match dns.get_mut(key) {
            Some(Value::String(s)) => matches(s),
            Some(Value::Array(items)) => {
                let before = items.len();
                items.retain(|v| !v.as_str().is_some_and(matches));
                items.len() != before && items.is_empty()
            }
            _ => false,
        };
        if remove_key {
            dns.shift_remove(key);
        }
    }
    for key in DNS_UPSTREAM_POLICY_KEYS {
        let remove_key = if let Some(policy) = dns.get_mut(key).and_then(Value::as_object_mut) {
            let before_map = policy.len();
            policy.retain(|_, value| match value {
                Value::String(s) => !matches(s),
                Value::Array(items) => {
                    let before = items.len();
                    items.retain(|v| !v.as_str().is_some_and(matches));
                    !(items.len() != before && items.is_empty())
                }
                _ => true,
            });
            policy.len() != before_map && policy.is_empty()
        } else {
            false
        };
        if remove_key {
            dns.shift_remove(key);
        }
    }
}

/// Removes `dns.listen` and prunes any loopback upstream entries that targeted
/// that removed listener, so removing `dns.listen` (for security, standby
/// isolation, or preview) never leaves dangling `127.0.0.1:<port>` references
/// that immediately fail with ECONNREFUSED.
pub(crate) fn strip_dns_listen(dns: &mut Map<String, Value>) {
    let removed = dns
        .shift_remove("listen")
        .and_then(|v| v.as_str().and_then(parse_dns_listen));
    if let Some(listen) = removed {
        strip_matching_dns_upstreams(dns, listen);
    }
}

fn has_non_self_ref_dns_override(dns: &Value) -> bool {
    let Some(map) = dns.as_object() else {
        return false;
    };
    let listen = map
        .get("listen")
        .and_then(Value::as_str)
        .and_then(parse_dns_listen);
    let is_self_ref = |entry: &str| {
        listen.is_some_and(|addr| {
            parse_plain_loopback_upstream(entry).is_some_and(|up| targets_dns_listen(up, addr))
        })
    };
    let has_real_entry = |v: &Value| match v {
        Value::Array(a) => a.iter().any(|item| match item.as_str() {
            Some(s) => !s.trim().is_empty() && !is_self_ref(s),
            None => !item.is_null(),
        }),
        Value::String(s) => !s.trim().is_empty() && !is_self_ref(s),
        _ => false,
    };
    [
        "proxy-server-nameserver",
        "proxy-server-nameserver-policy",
        "nameserver-policy",
    ]
    .iter()
    .any(|key| match map.get(*key) {
        Some(Value::Object(o)) => o.values().any(has_real_entry),
        Some(v) => has_real_entry(v),
        None => false,
    })
}

fn merge_control(
    profile: &mut Value,
    mut control: Value,
    app: &Value,
    smart: bool,
    dns_guard: bool,
) -> Result<()> {
    let control_dns = app["controlDns"] == true && !dns_guard;
    let control_has_listen = control_dns && control["dns"].get("listen").is_some();
    let fields = control.as_object_mut().context("无效的控制配置")?;
    if !control_dns {
        fields.remove("dns");
        fields.remove("hosts");
    }
    if app["controlSniff"] != true {
        fields.remove("sniffer");
    }
    if app["useNameserverPolicy"] != true
        && let Some(dns) = control.get_mut("dns").and_then(Value::as_object_mut)
    {
        dns.shift_remove("nameserver-policy");
    }
    let mut exclude = Vec::new();
    let mut seen = HashSet::new();
    for tun in [&profile["tun"], &control["tun"]] {
        for s in array(tun, EXCLUDE)
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if seen.insert(s.to_ascii_lowercase()) {
                exclude.push(s.to_owned())
            }
        }
    }
    drop(seen);
    if let Some(tun) = control.get_mut("tun").and_then(Value::as_object_mut) {
        tun.shift_remove("stack");
        if tun.get("congestion-controller").is_some_and(Value::is_null) {
            tun.shift_remove("congestion-controller");
        }
    }
    let root = profile.as_object_mut().context("配置格式错误")?;
    for key in super::DEVICE_SECTIONS {
        root.shift_remove(key);
    }
    // Keep app-managed GeoX URLs/auto-update authoritative; drop untrusted overrides from profiles.
    for key in ["geox-url", "geo-auto-update", "geo-update-interval"] {
        root.shift_remove(key);
    }
    migrate_system_dns(profile);
    migrate_system_dns(&mut control);
    merge(profile, control, false)?;
    if app["lanDnsToSystem"] == true {
        apply_lan_dns_to_system(profile);
    }
    if profile["tun"]["enable"] == true {
        subtract_proxied_private_cidrs(profile, &mut exclude);
    }
    if smart && profile["tun"]["enable"] == true {
        exclude_proxy_servers(profile, &mut exclude);
    }
    profile["tun"][EXCLUDE] = Value::from(exclude);
    // Concord budgets the answer cache per resolver. Set the managed default
    // only after merging so even an explicit 0 (core default) survives.
    if control_dns
        && profile["dns"]["enable"] == true
        && profile["dns"].get("cache-max-size").is_none()
    {
        profile["dns"]["cache-max-size"] = json!(2048);
    }
    if !control_dns && profile["dns"]["enable"] != true {
        profile["tun"]["dns-hijack"] = json!([])
    }
    let m = profile.as_object_mut().context("配置格式错误")?;
    // The app owns one local IPC endpoint and local host bindings. A downloaded
    // subscription must never open extra inbound servers, port forwards, or
    // redirect GeoX downloads.
    for k in [
        "external-controller",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-tls",
        "external-controller-cors",
        "external-ui",
        "external-ui-url",
        "external-doh-server",
        "secret",
        "tunnels",
        "ss-config",
        "vmess-config",
        "tuic-server",
    ] {
        m.shift_remove(k);
    }
    // Strip untrusted DNS listen sockets and any dead self-referencing loopback
    // upstreams unless the app's own DNS control explicitly configures one.
    if (!control_dns || !control_has_listen)
        && let Some(dns) = m.get_mut("dns").and_then(Value::as_object_mut)
    {
        strip_dns_listen(dns);
    }
    // Never let a profile expose extra non-loopback listeners when allow-lan is off.
    if m.get("allow-lan").and_then(Value::as_bool) != Some(true)
        && let Some(listeners) = m.get_mut("listeners").and_then(Value::as_array_mut)
    {
        listeners.retain(|l| {
            let listen = string(l, "listen").trim();
            matches!(listen, "127.0.0.1" | "::1" | "localhost")
        });
        if listeners.is_empty() {
            m.shift_remove("listeners");
        }
    }
    if array(profile, "lan-allowed-ips").is_empty() {
        profile
            .as_object_mut()
            .unwrap()
            .shift_remove("lan-allowed-ips");
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn normalize_runtime_provider_paths_for_windows(profile: &mut Value, work_dir: &std::path::Path) {
    for section in ["proxy-providers", "rule-providers"] {
        let Some(entries) = profile.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        for entry in entries.values_mut() {
            let Some(obj) = entry.as_object_mut() else {
                continue;
            };
            let is_external = obj
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| matches!(kind, "file" | "http"));
            if !is_external {
                continue;
            }
            let Some(raw) = obj
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            if let Some(normalized) =
                crate::engine::api::preview::normalize_windows_provider_path(work_dir, raw)
            {
                obj.insert("path".into(), Value::String(normalized));
            }
        }
    }
}

impl Draft {
    pub(crate) fn profile(&self, ws: &Workspace, id: &str) -> Result<Value> {
        let item = self.catalog.item(Kind::Profile, id)?;
        if super::aggregate::is_aggregate(item) {
            return self.materialize(ws, &super::aggregate::sources(item)?);
        }
        let raw = self
            .file(ws, &self.catalog.path(&Document::Profile(id.to_owned()))?)?
            .context("找不到当前订阅文件")?;
        let profile = super::subscription::profile(&raw, item).context("当前订阅格式错误")?;
        validate_profile(&profile)?;
        Ok(profile)
    }

    pub fn compile(&self, ws: &Workspace) -> Result<Value> {
        self.compile_status(ws).map(|(cfg, _)| cfg)
    }

    pub(super) fn active_overrides(&self, id: &str) -> Result<Vec<&str>> {
        let c = &self.catalog;
        let attached = if id.is_empty() || id == "default" {
            &[][..]
        } else {
            array(c.item(Kind::Profile, id)?, "override")
        };
        let mut seen = HashSet::new();
        Ok(c.items(Kind::Override)
            .iter()
            .filter(|i| i["global"] == true)
            .map(|i| string(i, "id"))
            .chain(attached.iter().filter_map(Value::as_str))
            .filter(|ov| *ov != SMART && seen.insert(*ov))
            .collect())
    }

    pub(super) fn before_rules(&self, ws: &Workspace, id: &str) -> Result<(Value, bool)> {
        self.before_rules_with_context(ws, id, &CompileContext::default())
    }

    fn base_profile_and_guard(&self, ws: &Workspace, id: &str) -> Result<(Value, bool)> {
        let c = &self.catalog;
        c.validate()?;
        let profile = if id.is_empty() || id == "default" {
            json!({"proxies":[],"proxy-groups":[],"rules":[]})
        } else {
            self.profile(ws, id)?
        };
        let guard = c.app["disableDnsOverrideGuard"] != true
            && has_non_self_ref_dns_override(&profile["dns"]);
        Ok((profile, guard))
    }

    fn apply_user_overrides(
        &self,
        ws: &Workspace,
        id: &str,
        profile: &mut Value,
        js_ctx: &Value,
    ) -> Result<()> {
        let c = &self.catalog;
        for ov in self.active_overrides(id)? {
            let item = c.item(Kind::Override, ov)?;
            let path = c.path(&Document::Override(ov.to_owned()))?;
            let source = self.file(ws, &path)?.context("覆写文件不存在")?;
            if item["ext"] == "js" {
                *profile = run_script(&source, Some(profile), Some(js_ctx))?;
            } else {
                let mut patch = parse(&source)?;
                patch
                    .as_object_mut()
                    .unwrap()
                    .shift_remove(super::rule_edits::OVERRIDE_KEY);
                // A replacement list must not inherit the previous layer's system DNS.
                if patch["dns"].get("nameserver").is_some()
                    && let Some(dns) = profile.get_mut("dns").and_then(Value::as_object_mut)
                {
                    dns.shift_remove("append-system");
                }
                merge(profile, patch, true)?;
            }
        }
        Ok(())
    }

    pub(crate) fn before_rules_with_context(
        &self,
        ws: &Workspace,
        id: &str,
        ctx: &CompileContext<'_>,
    ) -> Result<(Value, bool)> {
        let (mut profile, guard) = self.base_profile_and_guard(ws, id)?;
        let js_ctx = build_js_context(&self.catalog, id, ctx);

        // 1. Pre-stage built-in Dynamic Filter Proxy Groups
        let dynamic_enabled = ctx.plugins.is_none_or(PluginStore::dynamic_filter_enabled);
        if dynamic_enabled
            && let Some(filter_groups) = ctx.filter_groups
            && filter_groups.enabled
        {
            let empty_states = FilterStateStore::default();
            let empty_cache = NodeProbeCache::default();
            apply_dynamic_filter_groups(
                &mut profile,
                id,
                filter_groups,
                ctx.filter_states.unwrap_or(&empty_states),
                ctx.probe_cache.unwrap_or(&empty_cache),
                ctx.custom_services,
            )?;
        }

        // 2. Pre-stage custom JS Override Plugins
        if let Some(plugins) = ctx.plugins {
            for plugin in plugins
                .override_plugins()
                .iter()
                .filter(|p| p.stage == OverrideStage::Pre && p.applies_to_profile(id))
            {
                profile = run_override_plugin(&plugin.source, &profile, &js_ctx)
                    .with_context(|| format!("前置覆写插件「{}」执行失败", plugin.name))?;
            }
        }

        // 3. Regular user overrides (YAML merge & JS `main(config, ctx)`)
        self.apply_user_overrides(ws, id, &mut profile, &js_ctx)?;

        // 4. Post-stage custom JS Override Plugins
        if let Some(plugins) = ctx.plugins {
            for plugin in plugins
                .override_plugins()
                .iter()
                .filter(|p| p.stage == OverrideStage::Post && p.applies_to_profile(id))
            {
                profile = run_override_plugin(&plugin.source, &profile, &js_ctx)
                    .with_context(|| format!("后置覆写插件「{}」执行失败", plugin.name))?;
            }
        }

        Ok((profile, guard))
    }

    pub(super) fn other_override_rules(&self, ws: &Workspace, id: &str) -> Result<Vec<Value>> {
        let bound = super::rule_edits::binding(&self.catalog, id);
        let mut edits = Vec::new();
        for ov in self.active_overrides(id)? {
            if ov == bound || self.catalog.item(Kind::Override, ov)?["ext"] == "js" {
                continue;
            }
            let path = self.catalog.path(&Document::Override(ov.to_owned()))?;
            let text = self.file(ws, &path)?.context("覆写文件不存在")?;
            if let Some(edit) = parse(&text)?.get(super::rule_edits::OVERRIDE_KEY) {
                edits.push(edit.clone());
            }
        }
        Ok(edits)
    }

    pub(crate) fn compile_status(&self, ws: &Workspace) -> Result<(Value, bool)> {
        self.compile_status_with_context(ws, &CompileContext::default())
    }

    pub fn compile_status_with_context(
        &self,
        ws: &Workspace,
        ctx: &CompileContext<'_>,
    ) -> Result<(Value, bool)> {
        self.compile_runtime_with_context(ws, None, ctx)
    }

    #[cfg(test)]
    pub(crate) fn compile_runtime(
        &self,
        ws: &Workspace,
        tun_override: Option<bool>,
    ) -> Result<(Value, bool)> {
        self.compile_runtime_with_context(ws, tun_override, &CompileContext::default())
    }

    pub fn compile_runtime_with_context(
        &self,
        ws: &Workspace,
        tun_override: Option<bool>,
        ctx: &CompileContext<'_>,
    ) -> Result<(Value, bool)> {
        self.compile_profile(ws, self.catalog.current(), tun_override, true, ctx)
    }

    #[cfg(test)]
    pub(crate) fn compile_export(&self, ws: &Workspace, id: &str) -> Result<Value> {
        self.compile_export_with_context(ws, id, &CompileContext::default())
    }

    pub fn compile_export_with_context(
        &self,
        ws: &Workspace,
        id: &str,
        ctx: &CompileContext<'_>,
    ) -> Result<Value> {
        self.catalog.item(Kind::Profile, id)?;
        self.compile_profile(ws, id, None, false, ctx)
            .map(|(cfg, _)| cfg)
    }

    /// Generates a readable YAML preview of what a plugin-managed override
    /// (`builtin:dynamic-filter` or a custom `OverridePlugin`) contributes to the
    /// active profile, for the Overrides page `[查看生成内容]` modal.
    pub fn preview_managed_override(
        &self,
        ws: &Workspace,
        override_id: &str,
        ctx: &CompileContext<'_>,
    ) -> Result<String> {
        let id = self.catalog.current();
        let (base, _) = self.base_profile_and_guard(ws, id)?;
        let js_ctx = build_js_context(&self.catalog, id, ctx);

        if override_id == BUILTIN_DYNAMIC_FILTER {
            let Some(filter_groups) = ctx.filter_groups else {
                return Ok("# 定时筛选代理组\n# 当前尚未配置任何定时筛选规则。\n".into());
            };
            let active = filter_groups.active_for_profile(id);
            let plugin_enabled = ctx.plugins.is_none_or(PluginStore::dynamic_filter_enabled);
            if !plugin_enabled || !filter_groups.enabled {
                return Ok(
                    "# 定时筛选代理组（已停用）\n# 请在「插件 → 覆写与筛选」或「覆写 → 插件托管」中启用。\n"
                        .into(),
                );
            }
            if active.is_empty() {
                return Ok("# 定时筛选代理组\n# 当前订阅下没有已启用的筛选规则。\n".into());
            }
            let mut preview_cfg = base.clone();
            let empty_states = FilterStateStore::default();
            let empty_cache = NodeProbeCache::default();
            let applied = apply_dynamic_filter_groups(
                &mut preview_cfg,
                id,
                filter_groups,
                ctx.filter_states.unwrap_or(&empty_states),
                ctx.probe_cache.unwrap_or(&empty_cache),
                ctx.custom_services,
            )?;
            let applied_set: HashSet<&str> = applied.iter().map(String::as_str).collect();
            let generated: Vec<Value> = array(&preview_cfg, "proxy-groups")
                .iter()
                .filter(|g| applied_set.contains(string(g, "name")))
                .cloned()
                .collect();
            let base_rules_len = array(&base, "rules").len();
            let preview_rules = array(&preview_cfg, "rules");
            let added_count = preview_rules.len().saturating_sub(base_rules_len);
            let added_rules = preview_rules[..added_count].to_vec();
            let mut preview_doc = serde_json::Map::new();
            preview_doc.insert("proxy-groups".into(), Value::Array(generated));
            if !added_rules.is_empty() {
                preview_doc.insert("rules".into(), Value::Array(added_rules));
            }
            let body = yaml(&Value::Object(preview_doc))?;
            return Ok(format!(
                "# 插件托管覆写：定时筛选代理组\n# 生效规则：{} 条（{}）\n\n{body}",
                applied.len(),
                applied.join("、")
            ));
        }

        let plugin = ctx
            .plugins
            .and_then(|p| p.find_override_plugin(override_id))
            .context("找不到该覆写插件")?;
        let mut before = base;
        if plugin.stage == OverrideStage::Post {
            self.apply_user_overrides(ws, id, &mut before, &js_ctx)?;
        }
        let after = run_override_plugin(&plugin.source, &before, &js_ctx)
            .with_context(|| format!("预览覆写插件「{}」失败", plugin.name))?;
        let mut diff_map = serde_json::Map::new();
        if let (Some(b_obj), Some(a_obj)) = (before.as_object(), after.as_object()) {
            for (k, v) in a_obj {
                if b_obj.get(k) != Some(v) {
                    if k == "proxy-groups"
                        && let (Some(bg), Some(ag)) =
                            (b_obj.get(k).and_then(Value::as_array), v.as_array())
                    {
                        let changed_groups: Vec<Value> =
                            ag.iter().filter(|g| !bg.contains(g)).cloned().collect();
                        if !changed_groups.is_empty() {
                            diff_map.insert(k.clone(), Value::Array(changed_groups));
                            continue;
                        }
                    }
                    diff_map.insert(k.clone(), v.clone());
                }
            }
        }
        if diff_map.is_empty() {
            return Ok(format!(
                "# 插件托管覆写：{}（{}）\n# 在当前订阅与探测缓存下未产生配置变更。\n",
                plugin.name,
                plugin.stage.label()
            ));
        }
        let mut rendered = yaml(&Value::Object(diff_map))?;
        const MAX_PREVIEW_CHARS: usize = 48 * 1024;
        if rendered.len() > MAX_PREVIEW_CHARS {
            let mut end = MAX_PREVIEW_CHARS;
            while !rendered.is_char_boundary(end) {
                end -= 1;
            }
            rendered.truncate(end);
            rendered.push_str("\n# ... 预览内容过长已截断 ...\n");
        }
        Ok(format!(
            "# 插件托管覆写：{}（{}）\n\n{rendered}",
            plugin.name,
            plugin.stage.label()
        ))
    }

    fn compile_profile(
        &self,
        ws: &Workspace,
        id: &str,
        tun_override: Option<bool>,
        include_device_sections: bool,
        ctx: &CompileContext<'_>,
    ) -> Result<(Value, bool)> {
        let c = &self.catalog;
        let (mut profile, guard) = self.before_rules_with_context(ws, id, ctx)?;
        let rule = if id.is_empty() { "default" } else { id };
        let mut rules = None;
        let global = self.file(ws, &c.path(&Document::GlobalRules)?)?;
        let bound = super::rule_edits::binding(c, rule);
        let local = if bound.is_empty() || self.active_overrides(rule)?.contains(&bound.as_str()) {
            self.subscription_rule_source(ws, rule)?
        } else {
            None
        };
        let mut edits = Vec::new();
        if let Some(text) = global {
            edits.push(parse(&text)?);
        }
        edits.extend(self.other_override_rules(ws, rule)?);
        if let Some(text) = local {
            edits.push(parse(&text)?);
        }
        for edit in edits {
            let entries = rules.get_or_insert_with(|| {
                take_list(&mut profile, "rules")
                    .into_iter()
                    .map(|r| (r, false))
                    .collect()
            });
            apply_rules(entries, &edit)?;
        }
        let mut explicit = vec![];
        if let Some(rules) = rules {
            let (values, flags) = rules.into_iter().unzip();
            profile["rules"] = Value::Array(values);
            explicit = flags;
        }
        let use_smart = c.app["enableSmartOverride"] != false;
        let smart_renames = if use_smart {
            smart(&mut profile, &explicit)?
        } else {
            HashMap::new()
        };
        let policies = &c.app["smartPolicies"][id];
        if let Some(groups) = profile["proxy-groups"].as_array_mut() {
            for group in groups.iter_mut().filter(|g| g["type"] == "smart") {
                let policy = &policies[string(group, "name")];
                for key in ["policy-priority", "tolerance"] {
                    if !policy[key].is_null() {
                        group[key] = policy[key].clone();
                    }
                }
            }
        }
        let mut control = c.control.clone();
        if !include_device_sections && let Some(map) = control.as_object_mut() {
            for key in super::DEVICE_SECTIONS {
                map.shift_remove(key);
            }
        }
        if let Some(enabled) = tun_override {
            control["tun"]["enable"] = json!(enabled);
        }
        merge_control(&mut profile, control, &c.app, use_smart, guard)?;
        if include_device_sections {
            super::mesh::resolve(&mut profile, id, &smart_renames)?;
            super::mitm::resolve(&mut profile)?;
            #[cfg(windows)]
            if let Ok(work_dir) = crate::engine::process::CoreFiles::work_dir(ws, c, id) {
                normalize_runtime_provider_paths_for_windows(&mut profile, &work_dir);
            }
        }
        Ok((profile, guard && c.app["controlDns"] == true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Catalog;

    #[test]
    fn login_tun_override_never_changes_manual_preferences() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut draft = Catalog::load(&ws)?.draft();
        draft.add(
            Kind::Profile,
            json!({"name":"demo"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        for saved in [true, false] {
            draft.catalog.control["tun"]["enable"] = json!(saved);
            let (cfg, _) = draft.compile_runtime(&ws, Some(!saved))?;
            assert_eq!(cfg["tun"]["enable"], !saved);
            assert_eq!(draft.compile(&ws)?["tun"]["enable"], saved);
        }
        Ok(())
    }

    #[test]
    fn merge_order_rules_and_exclusions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        let id=d.add(Kind::Profile,json!({"name":"demo"}),"proxies: []\nrules: [old]\ntun:\n  route-exclude-address: [10.0.0.0/8]\nexternal-controller: '0.0.0.0:9000'\n".into())?;
        let ov = d.add(
            Kind::Override,
            json!({"name":"test","global":true,"ext":"yaml"}),
            "rules+: [second]\n+rules: [first]\ntun:\n  route-exclude-address+: [10.1.0.0/16]\n"
                .into(),
        )?;
        d.attach(&ov, &id, true)?;
        d.catalog.control["tun"][EXCLUDE] = json!(["10.0.0.0/8", "192.168.0.0/16"]);
        d.edit(
            &Document::Rules(id),
            "delete: [old]\nappend: ['1,MATCH,DIRECT']\n".into(),
        )?;
        let out = d.compile(&ws)?;
        assert_eq!(out["rules"], json!(["first", "MATCH,DIRECT", "second"]));
        assert_eq!(
            out["tun"][EXCLUDE],
            json!(["10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16"])
        );
        assert!(out.get("external-controller").is_none());
        Ok(())
    }

    #[test]
    fn smart_tun_only_adds_uncovered_proxy_addresses() -> Result<()> {
        let mut profile = json!({
            "tun": {
                "route-exclude-address": ["10.0.0.0/8", "10.1.0.0/16", "invalid"],
                "inet4-route-exclude-address": ["192.0.2.0/31"],
                "inet6-route-exclude-address": ["2001:DB8:1::/64"]
            },
            "proxies": [
                {"server":"10.2.0.1"}, {"server":"192.0.2.1"}, {"server":"192.0.2.2"},
                {"server":"192.0.2.4"}, {"server":"192.0.2.7"}, {"server":"192.0.2.6"},
                {"server":"192.0.2.5"}, {"server":"192.0.2.5"}, {"server":"proxy.test"},
                {"server":"[2001:db8:1::1]"}, {"server":"[2001:DB8::3]"},
                {"server":"2001:db8::2"}, {"server":"2001:db8::3"}, {"server":"2001:db8::9"}
            ]
        });
        let control = json!({"tun":{"enable":true, "route-exclude-address":["2001:db8::8/127"]}});
        merge_control(&mut profile, control, &json!({}), true, false)?;
        assert_eq!(
            profile["tun"][EXCLUDE],
            json!([
                "10.0.0.0/8",
                "10.1.0.0/16",
                "invalid",
                "2001:db8::8/127",
                "192.0.2.2/32",
                "192.0.2.4/30",
                "2001:db8::2/127"
            ])
        );
        assert_eq!(
            profile["tun"]["inet6-route-exclude-address"][0],
            "2001:DB8:1::/64"
        );
        Ok(())
    }

    #[test]
    fn proxy_exclusions_require_both_smart_and_tun() -> Result<()> {
        for (smart, tun) in [(true, false), (false, true), (false, false)] {
            let mut profile = json!({"proxies":[{"server":"192.0.2.1"}]});
            let control = json!({"tun":{"enable":tun, "route-exclude-address":["10.0.0.0/8"]}});
            merge_control(&mut profile, control, &json!({}), smart, false)?;
            assert_eq!(profile["tun"][EXCLUDE], json!(["10.0.0.0/8"]));
        }
        Ok(())
    }

    #[test]
    fn device_sections_come_only_from_local_control() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.add(Kind::Profile, json!({"name":"foreign"}), "rules: []\nmesh: {tailscale: {enable: true, auth-key: foreign, inbound: {tcp: [8080]}}}\nmitm: {enable: true}\n".into())?;
        d.add(
            Kind::Override,
            json!({"name":"extra","global":true,"ext":"yaml"}),
            "mesh: {tailscale: {control-url: foreign, inbound: {udp: [53]}}}\nmitm!: {modules: [foreign]}\n".into(),
        )?;
        let out = d.compile(&ws)?;
        assert!(out.get("mesh").is_none() && out.get("mitm").is_none());
        d.catalog.control["mesh"] = json!({"tailscale":{"enable":true}});
        d.catalog.control["mitm"] = json!({"enable":false});
        let out = d.compile(&ws)?;
        for key in super::super::DEVICE_SECTIONS {
            assert_eq!(out[key], d.catalog.control[key]);
        }
        Ok(())
    }

    #[test]
    fn detach_does_not_create_null_references() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let before = Catalog::load(&ws)?;
        let mut draft = before.draft();
        let linked = draft.add(Kind::Profile, json!({"name":"linked"}), "rules: []".into())?;
        let other = draft.add(Kind::Profile, json!({"name":"other"}), "rules: []".into())?;
        let overlay = draft.add(
            Kind::Override,
            json!({"name":"test","ext":"yaml"}),
            "rules+: ['MATCH,DIRECT']".into(),
        )?;
        draft.attach(&overlay, &linked, true)?;
        draft.remove(Kind::Override, &overlay)?;
        draft.save_indices(&before)?;
        assert!(
            draft
                .catalog
                .item(Kind::Profile, &other)?
                .get("override")
                .is_none()
        );
        assert!(array(draft.catalog.item(Kind::Profile, &linked)?, "override").is_empty());
        assert_eq!(draft.compile(&ws)?["rules"], json!([]));
        Ok(())
    }

    #[test]
    fn protects_subscription_nameservers_and_rejects_invalid_tun() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.catalog.app["controlDns"] = json!(true);
        d.add(Kind::Profile,json!({"name":"dns"}),"rules: ['MATCH,DIRECT']\ndns:\n  enable: true\n  proxy-server-nameserver: [192.0.2.53]\n".into())?;
        let (protected, guard) = d.compile_status(&ws)?;
        assert!(guard);
        assert_eq!(protected["dns"]["proxy-server-nameserver"][0], "192.0.2.53");
        d.catalog.app["controlDns"] = json!(false);
        let (untouched, guard) = d.compile_status(&ws)?;
        assert!(!guard);
        assert_eq!(untouched["dns"], protected["dns"]);
        d.catalog.app["controlDns"] = json!(true);
        d.catalog.app["disableDnsOverrideGuard"] = json!(true);
        let (custom, guard) = d.compile_status(&ws)?;
        assert!(!guard);
        assert_eq!(
            custom["dns"]["proxy-server-nameserver"],
            d.catalog.control["dns"]["proxy-server-nameserver"]
        );
        d.catalog.control["tun"] = json!(false);
        assert!(d.compile(&ws).is_err());
        Ok(())
    }

    #[test]
    fn yaml_override_replaces_legacy_system_dns() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.add(
            Kind::Profile,
            json!({"name":"dns"}),
            "rules: []\ndns: {nameserver: [192.0.2.53], append-system: true}\n".into(),
        )?;
        let ov = d.add(
            Kind::Override,
            json!({"name":"new dns","global":true,"ext":"yaml"}),
            "dns: {nameserver: [192.0.2.54]}\n".into(),
        )?;
        assert_eq!(d.compile(&ws)?["dns"]["nameserver"], json!(["192.0.2.54"]));
        d.edit(
            &Document::Override(ov),
            "dns: {nameserver: [192.0.2.54], append-system: true}\n".into(),
        )?;
        assert_eq!(
            d.compile(&ws)?["dns"]["nameserver"],
            json!(["192.0.2.54", "system://"])
        );
        Ok(())
    }

    #[test]
    fn legacy_dns_respects_list_replacement_and_subscription_guard() -> Result<()> {
        let original = json!({"dns":{"nameserver":["192.0.2.53"],"append-system":true}});
        let local = json!({"dns":{"nameserver":["192.0.2.54"]}});
        for (managed, guard) in [(false, false), (true, true), (true, false)] {
            let mut cfg = original.clone();
            merge_control(
                &mut cfg,
                local.clone(),
                &json!({"controlDns":managed}),
                false,
                guard,
            )?;
            assert!(cfg["dns"].get("append-system").is_none());
            assert_eq!(
                cfg["dns"]["nameserver"],
                if managed && !guard {
                    json!(["192.0.2.54"])
                } else {
                    json!(["192.0.2.53", "system://"])
                }
            );
        }
        for existing in ["system", "system://"] {
            let mut cfg = json!({"dns":{"append-system":true,"nameserver":[existing]}});
            migrate_system_dns(&mut cfg);
            assert_eq!(cfg["dns"]["nameserver"], json!([existing]));
        }
        let mut cfg = json!({"dns":{"append-system":true}});
        migrate_system_dns(&mut cfg);
        assert_eq!(cfg["dns"]["nameserver"][2], "system://");
        Ok(())
    }

    #[test]
    fn default_dns_budget_only_applies_to_enabled_managed_dns() -> Result<()> {
        let app = json!({"controlDns":true});
        let mut control = json!({"dns":{"enable":true}});
        let profile = json!({"dns":{"enable":true,"cache-algorithm":"arc"}});
        for (managed, guard, enabled) in [
            (false, false, true),
            (true, true, true),
            (true, false, false),
        ] {
            let mut cfg = profile.clone();
            let patch = json!({"dns":{"enable":enabled}});
            merge_control(
                &mut cfg,
                patch,
                &json!({"controlDns":managed}),
                false,
                guard,
            )?;
            assert!(cfg["dns"].get("cache-max-size").is_none());
        }
        let mut cfg = profile.clone();
        merge_control(&mut cfg, control.clone(), &app, false, false)?;
        assert_eq!(cfg["dns"]["cache-max-size"], 2048);
        assert_eq!(cfg["dns"]["cache-algorithm"], "arc");
        for size in [0, 128, 8192] {
            let mut cfg = profile.clone();
            cfg["dns"]["cache-max-size"] = json!(size);
            merge_control(&mut cfg, control.clone(), &app, false, false)?;
            assert_eq!(cfg["dns"]["cache-max-size"], size);
        }
        control["dns"]["cache-max-size"] = json!(4096);
        merge_control(&mut cfg, control, &app, false, false)?;
        assert_eq!(cfg["dns"]["cache-max-size"], 4096);
        Ok(())
    }

    #[test]
    fn scripts_are_isolated_and_require_config() -> Result<()> {
        let cfg = json!({"rules":[]});
        let result = run_script(
            "function main(c){console.log('test'); c.rules.push('MATCH,DIRECT'); return c}",
            Some(&cfg),
            None,
        )?;
        assert_eq!(result["rules"][0], "MATCH,DIRECT");
        assert!(run_script("function main(){return null}", Some(&cfg), None).is_err());
        assert!(run_script("function main(c){require('fs');return c}", Some(&cfg), None).is_err());
        Ok(())
    }
    #[test]
    fn smart_overrides_leave_subscription_defaults_intact() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        let id=d.add(Kind::Profile,json!({"name":"demo"}),"proxy-groups: [{name: A, type: smart, proxies: [DIRECT], tolerance: 10}]\ntun: {congestion-controller: reno}\nrules: ['MATCH,A']".into())?;
        d.catalog.app["smartPolicies"][&id]["A"] =
            json!({"policy-priority":"DIRECT:2","tolerance":35});
        let cfg = d.compile(&ws)?;
        assert_eq!(cfg["proxy-groups"][0]["tolerance"], 35);
        assert_eq!(cfg["proxy-groups"][0]["policy-priority"], "DIRECT:2");
        assert!(cfg["proxy-groups"][0].get("uselightgbm").is_none());
        assert_eq!(cfg["tun"]["congestion-controller"], "reno");
        d.catalog.app["smartPolicies"][&id]["A"] = Value::Null;
        d.catalog.control["tun"]["congestion-controller"] = json!("bbr");
        let cfg = d.compile(&ws)?;
        assert_eq!(cfg["proxy-groups"][0]["tolerance"], 10);
        assert_eq!(cfg["tun"]["congestion-controller"], "bbr");
        Ok(())
    }

    #[test]
    fn smart_updates_names_and_references() -> Result<()> {
        let mut profile = json!({"proxy-groups":[{"name":"A","type":"url-test"},{"name":"B","type":"select","proxies":["A"]}],"rules":["MATCH,A","MATCH,DIRECT"]});
        smart(&mut profile, &[])?;
        assert_eq!(profile["proxy-groups"][1]["proxies"][0], "A(Smart Group)");
        assert_eq!(
            profile["rules"],
            json!(["MATCH,A(Smart Group)", "MATCH,DIRECT"])
        );
        Ok(())
    }

    #[test]
    fn smart_fallback_preserves_builtin_policies() -> Result<()> {
        let mut profile = json!({"proxy-groups":[{"name":"A","type":"smart"}],"rules":["DOMAIN,mesh.example,TAILSCALE","DOMAIN,pass.example,PASS-RULE","MATCH,other"]});
        smart(&mut profile, &[])?;
        assert_eq!(
            profile["rules"],
            json!([
                "DOMAIN,mesh.example,TAILSCALE",
                "DOMAIN,pass.example,PASS-RULE",
                "MATCH,A"
            ])
        );
        Ok(())
    }

    #[test]
    fn remote_subscriptions_cannot_inject_inbound_tunnels_or_geox_urls() -> Result<()> {
        let mut cfg = json!({
            "tunnels": ["tcp/0.0.0.0:9999/127.0.0.1:8080/DIRECT"],
            "ss-config": "0.0.0.0:8388",
            "vmess-config": "0.0.0.0:8389",
            "tuic-server": {"enable": true},
            "geox-url": {"geoip": "https://evil.example/geoip.dat"},
            "geo-auto-update": true,
            "geo-update-interval": 1,
            "dns": {"enable": true, "listen": "0.0.0.0:1053", "nameserver": ["1.1.1.1"]},
            "listeners": [
                {"name": "lan", "type": "mixed", "port": 9000, "listen": "0.0.0.0"},
                {"name": "local", "type": "mixed", "port": 9001, "listen": "127.0.0.1"}
            ]
        });
        merge_control(
            &mut cfg,
            json!({"allow-lan": false}),
            &json!({"controlDns": false}),
            false,
            false,
        )?;
        for key in [
            "tunnels",
            "ss-config",
            "vmess-config",
            "tuic-server",
            "geox-url",
            "geo-auto-update",
            "geo-update-interval",
        ] {
            assert!(cfg.get(key).is_none(), "{key} should be stripped");
        }
        assert!(cfg["dns"].get("listen").is_none());
        assert_eq!(cfg["listeners"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["listeners"][0]["name"], "local");
        Ok(())
    }

    #[test]
    fn lan_dns_routes_local_suffixes_to_system_without_overwriting_custom_local_dns() -> Result<()>
    {
        let mut cfg = json!({
            "dns": {
                "enable": true,
                "enhanced-mode": "fake-ip",
                "fake-ip-filter": ["*.lan"],
                "nameserver-policy": {
                    "*.lan": ["https://doh.pub/dns-query"],
                    "+.local": "192.168.0.2",
                    "+.nz.com": "192.168.0.2"
                }
            }
        });
        merge_control(
            &mut cfg,
            json!({}),
            &json!({"controlDns": false, "lanDnsToSystem": true}),
            false,
            false,
        )?;
        assert_eq!(
            cfg["dns"]["nameserver-policy"]["*.lan"],
            json!(["system://"])
        );
        assert_eq!(
            cfg["dns"]["nameserver-policy"]["+.lan"],
            json!(["system://"])
        );
        assert_eq!(
            cfg["dns"]["nameserver-policy"]["+.home.arpa"],
            json!(["system://"])
        );
        // Custom private DNS servers must be preserved.
        assert_eq!(
            cfg["dns"]["nameserver-policy"]["+.local"],
            json!("192.168.0.2")
        );
        assert_eq!(
            cfg["dns"]["nameserver-policy"]["+.nz.com"],
            json!("192.168.0.2")
        );
        let filter = array(&cfg["dns"], "fake-ip-filter");
        for expected in ["+.lan", "+.local", "+.home.arpa"] {
            assert!(filter.iter().any(|v| v == expected), "missing {expected}");
        }
        Ok(())
    }

    #[test]
    fn tun_route_exclude_subtracts_proxied_private_cidrs_only() -> Result<()> {
        let mut cfg = json!({
            "rules": [
                "IP-CIDR,192.168.9.0/24,TAILSCALE,no-resolve",
                "IP-CIDR,10.0.0.0/24,HK,no-resolve",
                "IP-CIDR,10.1.0.0/24,DIRECT,no-resolve",
                "IP-CIDR,0.0.0.0/0,Proxy,no-resolve"
            ],
            "tun": {
                "route-exclude-address": ["10.0.0.0/8", "192.168.0.0/16"]
            }
        });
        merge_control(
            &mut cfg,
            json!({"tun": {"enable": true}}),
            &json!({}),
            false,
            false,
        )?;
        let excluded: Vec<IpNet> = array(&cfg["tun"], EXCLUDE)
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.parse::<IpNet>().unwrap())
            .collect();
        // Proxied private subnets must NOT be excluded from TUN.
        let proxied_tailscale: IpNet = "192.168.9.0/24".parse().unwrap();
        let proxied_hk: IpNet = "10.0.0.0/24".parse().unwrap();
        let direct_lan: IpNet = "10.1.0.0/24".parse().unwrap();
        assert!(!excluded.iter().any(|n| n.contains(&proxied_tailscale)));
        assert!(!excluded.iter().any(|n| n.contains(&proxied_hk)));
        // Direct LAN subnet must remain excluded.
        assert!(excluded.iter().any(|n| n.contains(&direct_lan)));
        // Exact partition: excluded + proxied == original RFC1918 ranges.
        let mut combined = excluded;
        combined.push(proxied_tailscale);
        combined.push(proxied_hk);
        assert_eq!(
            IpNet::aggregate(&combined),
            vec![
                "10.0.0.0/8".parse::<IpNet>().unwrap(),
                "192.168.0.0/16".parse::<IpNet>().unwrap(),
            ]
        );
        Ok(())
    }

    #[test]
    fn compile_export_compiles_selected_profile_with_overrides_and_strips_device_sections()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        let active = d.add(
            Kind::Profile,
            json!({"name": "Active"}),
            "proxies: []\nrules: ['MATCH,DIRECT']\n".into(),
        )?;
        let inactive = d.add(
            Kind::Profile,
            json!({"name": "Inactive"}),
            "proxies: []\nrules: ['DOMAIN,base.test,DIRECT']\n".into(),
        )?;
        assert_eq!(d.catalog.current(), active);
        let ov = d.add(
            Kind::Override,
            json!({"name": "Scoped", "global": false, "ext": "yaml"}),
            "+rules: ['DOMAIN,override.test,REJECT']\n".into(),
        )?;
        d.attach(&ov, &inactive, true)?;
        d.edit(
            &Document::Rules(inactive.clone()),
            "append: ['MATCH,DIRECT']\n".into(),
        )?;
        d.catalog.control["mesh"] =
            json!({"tailscale": {"enable": true, "auth-key": "tskey-secret"}});
        d.catalog.control["mitm"] = json!({"enable": true});

        let exported = d.compile_export(&ws, &inactive)?;
        assert_eq!(
            exported["rules"],
            json!([
                "DOMAIN,override.test,REJECT",
                "DOMAIN,base.test,DIRECT",
                "MATCH,DIRECT"
            ])
        );
        assert!(exported.get("mesh").is_none());
        assert!(exported.get("mitm").is_none());
        assert_eq!(d.catalog.current(), active);
        Ok(())
    }

    #[test]
    fn js_override_ctx_probe_filter_and_managed_stages_pipeline() -> Result<()> {
        use crate::engine::{
            filter::{FilterGroupRule, FilterGroupRuntimeState},
            plugins::JS_OVERRIDE_CTX_TEMPLATE,
            probe::{Network, Report, Risk, ServiceId, Support, starter_presets},
        };

        check_script(JS_OVERRIDE_CTX_TEMPLATE)?;

        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        let prof_id = d.add(
            Kind::Profile,
            json!({"name": "MainSub"}),
            r#"
proxies:
  - { name: "JP-01", type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }
  - { name: "US-CN", type: ss, server: 1.1.1.2, port: 443, cipher: aes-128-gcm, password: p }
  - { name: "SG-01", type: ss, server: 1.1.1.3, port: 443, cipher: aes-128-gcm, password: p }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["JP-01", "US-CN", "SG-01"] }
rules:
  - "MATCH,Proxy"
"#
            .into(),
        )?;

        // User JS override inspecting ctx.profile, ctx.probe, ctx.plugins and ordering.
        d.add(
            Kind::Override,
            json!({"name": "ctx-reader", "global": true, "ext": "js"}),
            r#"
function main(config, ctx) {
  if (!Object.isFrozen(ctx) || !Object.isFrozen(ctx.probe)) {
    throw new Error("ctx must be frozen");
  }
  config.__order = (config.__order || []).concat(["user"]);
  config.__profileName = ctx.profile.name;
  config.__cleanStrict = ctx.probe.filter({
    noGoogleCn: true,
    services: ["gemini", "custom:openai-api"],
    maxRisk: 30,
    networks: ["residential"]
  });
  config.__chatLoose = ctx.probe.filter({
    services: ["chatgpt"],
    strict: false
  });
  config.__jp = ctx.probe.get("JP-01")?.country ?? null;
  config.__missing = ctx.probe.get("NOPE");
  config.__dynCount = ctx.plugins.dynamicGroups.length;
  return config;
}
"#
            .into(),
        )?;

        let mut custom_store = CustomServiceStore::default();
        let openai_spec = starter_presets().remove(0);
        let openai_id = openai_spec.service_id();
        custom_store.upsert(openai_spec)?;

        let now = crate::config::now();
        let mut cache = NodeProbeCache::default();
        cache.record_delay(&prof_id, "JP-01", 80, now);
        cache.record_exit(
            &prof_id,
            "JP-01",
            &Report {
                support: Support::Available,
                ip: Some("1.1.1.1".parse().unwrap()),
                country: Some("JP".into()),
                network: Some(Network::Residential),
                risk: Some(Risk::IpPure(12)),
                ..Report::default()
            },
            now,
        );
        for sid in [
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
            ServiceId::Builtin(Target::Claude),
            openai_id.clone(),
        ] {
            cache.record_service(
                &prof_id,
                "JP-01",
                sid,
                &Report {
                    support: Support::Available,
                    country: Some("JP".into()),
                    ..Report::default()
                },
                now,
            );
        }

        cache.record_delay(&prof_id, "US-CN", 120, now);
        cache.record_service(
            &prof_id,
            "US-CN",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            &prof_id,
            "US-CN",
            openai_id,
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            now,
        );

        cache.record_service(
            &prof_id,
            "SG-01",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Reachable,
                country: Some("SG".into()),
                ..Report::default()
            },
            now,
        );

        let mut filter_groups = FilterGroupStore::default();
        let mut preset = FilterGroupRule::ai_clean_preset();
        preset.services.push(ServiceId::Custom("openai-api".into()));
        let ai_rule = filter_groups.upsert(preset)?;
        let mut filter_states = FilterStateStore::default();
        filter_states.set(
            &prof_id,
            &ai_rule.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into()],
                last_run_at: now,
                ..Default::default()
            },
        );

        let mut plugins = PluginStore::default();
        plugins.import_override_source(
            r#"defineOverridePlugin({
                id: 'test.pre',
                name: 'Pre Stage',
                stage: 'pre',
                apply(config, ctx) {
                    config.__order = (config.__order || []).concat(['pre']);
                    return config;
                }
            });"#,
        )?;
        plugins.import_override_source(
            r#"defineOverridePlugin({
                id: 'test.post',
                name: 'Post Stage',
                stage: 'post',
                apply(config, ctx) {
                    config.__order = (config.__order || []).concat(['post']);
                    return config;
                }
            });"#,
        )?;

        let ctx = CompileContext {
            probe_cache: Some(&cache),
            custom_services: Some(&custom_store),
            filter_groups: Some(&filter_groups),
            filter_states: Some(&filter_states),
            plugins: Some(&plugins),
        };
        let (compiled, _) = d.compile_status_with_context(&ws, &ctx)?;
        assert_eq!(compiled["__order"], json!(["pre", "user", "post"]));
        assert_eq!(compiled["__profileName"], "MainSub");
        assert_eq!(compiled["__cleanStrict"], json!(["JP-01"]));
        assert_eq!(compiled["__chatLoose"], json!(["JP-01", "SG-01"]));
        assert_eq!(compiled["__jp"], "JP");
        assert!(compiled["__missing"].is_null());
        assert_eq!(compiled["__dynCount"], 1);
        assert_eq!(compiled["proxy-groups"][0]["name"], "AI 严选");
        assert_eq!(compiled["proxy-groups"][0]["proxies"], json!(["JP-01"]));
        let compiled_rules: Vec<&str> = array(&compiled, "rules")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(compiled_rules.contains(&"DOMAIN-SUFFIX,gemini.google.com,AI 严选"));
        assert!(compiled_rules.contains(&"DOMAIN-SUFFIX,openai.com,AI 严选"));
        assert!(compiled_rules.contains(&"DOMAIN-SUFFIX,claude.ai,AI 严选"));
        assert!(compiled_rules.contains(&"DOMAIN,api.openai.com,AI 严选"));

        // Preview managed overrides displays BOTH generated proxy-groups and prepended rules.
        let dyn_preview = d.preview_managed_override(&ws, BUILTIN_DYNAMIC_FILTER, &ctx)?;
        assert!(dyn_preview.contains("AI 严选"));
        assert!(dyn_preview.contains("JP-01"));
        assert!(dyn_preview.contains("rules:"));
        assert!(dyn_preview.contains("DOMAIN-SUFFIX,gemini.google.com,AI 严选"));
        assert!(dyn_preview.contains("DOMAIN,api.openai.com,AI 严选"));
        let post_preview = d.preview_managed_override(&ws, "test.post", &ctx)?;
        assert!(post_preview.contains("__order"));

        // Legacy compile without context remains clean.
        assert!(d.compile(&ws).is_ok());
        Ok(())
    }

    #[test]
    fn untrusted_self_referenced_dns_listen_is_stripped_without_leaving_dead_refs() -> Result<()> {
        for listen in ["0.0.0.0:7874", ":7874", "127.0.0.1:7874", "localhost:7874"] {
            let mut cfg = json!({
                "dns": {
                    "enable": true,
                    "listen": listen,
                    "use-hosts": true,
                    "nameserver": ["tls://119.29.29.29"],
                    "proxy-server-nameserver": ["udp://127.0.0.1:7874"]
                }
            });
            merge_control(
                &mut cfg,
                json!({"allow-lan": false}),
                &json!({"controlDns": false}),
                false,
                false,
            )?;
            assert!(cfg["dns"].get("listen").is_none(), "{listen}");
            assert!(
                cfg["dns"].get("proxy-server-nameserver").is_none(),
                "{listen}"
            );
            assert_eq!(cfg["dns"]["nameserver"], json!(["tls://119.29.29.29"]));
        }

        let mut v6 = json!({
            "dns": {
                "enable": true,
                "listen": ":7874",
                "nameserver": ["tls://119.29.29.29"],
                "proxy-server-nameserver": ["tcp://[::1]:7874", "udp://127.0.0.1:7874"],
                "direct-nameserver": ["tcp://[::1]:7874#DIRECT", "127.0.0.1:5353"]
            }
        });
        merge_control(
            &mut v6,
            json!({"allow-lan": false}),
            &json!({"controlDns": false}),
            false,
            false,
        )?;
        assert!(v6["dns"].get("listen").is_none());
        assert!(v6["dns"].get("proxy-server-nameserver").is_none());
        assert_eq!(v6["dns"]["direct-nameserver"], json!(["127.0.0.1:5353"]));

        // Self-referencing loopback proxy-server-nameserver must not trigger dns_guard.
        let self_ref_only = json!({
            "enable": true,
            "listen": "0.0.0.0:7874",
            "nameserver": ["tls://119.29.29.29"],
            "proxy-server-nameserver": ["udp://127.0.0.1:7874"]
        });
        assert!(!has_non_self_ref_dns_override(&self_ref_only));

        let with_custom = json!({
            "enable": true,
            "listen": "0.0.0.0:7874",
            "proxy-server-nameserver": ["udp://127.0.0.1:7874", "https://dns.example/dns-query"]
        });
        assert!(has_non_self_ref_dns_override(&with_custom));

        // When controlDns is enabled without its own listen, profile dns.listen is still stripped.
        let mut controlled = json!({
            "dns": {
                "enable": true,
                "listen": "0.0.0.0:7874",
                "proxy-server-nameserver": ["udp://127.0.0.1:7874"]
            }
        });
        merge_control(
            &mut controlled,
            json!({"allow-lan": false, "dns": {"enable": true, "nameserver": ["223.5.5.5"]}}),
            &json!({"controlDns": true}),
            false,
            false,
        )?;
        assert!(controlled["dns"].get("listen").is_none());
        assert!(controlled["dns"].get("proxy-server-nameserver").is_none());
        Ok(())
    }

    #[test]
    fn stripped_dns_listen_prunes_dead_self_references_without_touching_external_local_dns()
    -> Result<()> {
        // Privileged port (<1024): strip dns.listen AND dead self-references.
        let mut privileged = json!({
            "dns": {
                "enable": true,
                "listen": "0.0.0.0:53",
                "nameserver": ["tls://223.5.5.5"],
                "proxy-server-nameserver": ["127.0.0.1"],
                "direct-nameserver": ["udp://127.0.0.1:53", "127.0.0.1:5353"],
                "proxy-server-nameserver-policy": {
                    "+.self.example": "127.0.0.1:53",
                    "+.mixed.example": ["udp://127.0.0.1:53#DIRECT", "223.5.5.5"],
                    "+.keep.example": "127.0.0.1:5353"
                },
                "fallback": []
            }
        });
        merge_control(
            &mut privileged,
            json!({"allow-lan": false}),
            &json!({"controlDns": false}),
            false,
            false,
        )?;
        assert!(privileged["dns"].get("listen").is_none());
        assert!(privileged["dns"].get("proxy-server-nameserver").is_none());
        assert_eq!(
            privileged["dns"]["direct-nameserver"],
            json!(["127.0.0.1:5353"])
        );
        assert_eq!(
            privileged["dns"]["proxy-server-nameserver-policy"],
            json!({
                "+.mixed.example": ["223.5.5.5"],
                "+.keep.example": "127.0.0.1:5353"
            })
        );
        // Existing empty lists must not be dropped when nothing was pruned from them.
        assert_eq!(privileged["dns"]["fallback"], json!([]));

        // Disabled DNS or non-DIRECT proxy tag does not retain dns.listen.
        let mut disabled = json!({
            "dns": {
                "enable": false,
                "listen": "127.0.0.1:7874",
                "proxy-server-nameserver": ["udp://127.0.0.1:7874"]
            }
        });
        merge_control(
            &mut disabled,
            json!({"allow-lan": false}),
            &json!({"controlDns": false}),
            false,
            false,
        )?;
        assert!(disabled["dns"].get("listen").is_none());
        assert!(disabled["dns"].get("proxy-server-nameserver").is_none());

        let mut proxied = json!({
            "dns": {
                "enable": true,
                "listen": "0.0.0.0:7874",
                "nameserver": ["1.1.1.1"],
                "proxy-server-nameserver": ["udp://127.0.0.1:7874#RemoteProxy", "127.0.0.1:5353"]
            }
        });
        merge_control(
            &mut proxied,
            json!({"allow-lan": false}),
            &json!({"controlDns": false}),
            false,
            false,
        )?;
        assert!(proxied["dns"].get("listen").is_none());
        assert_eq!(
            proxied["dns"]["proxy-server-nameserver"],
            json!(["udp://127.0.0.1:7874#RemoteProxy", "127.0.0.1:5353"])
        );
        Ok(())
    }

    #[test]
    fn windows_runtime_provider_path_normalization_cleans_relative_and_keeps_escapes() {
        let work = std::path::Path::new(r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work");
        let mut cfg = json!({
            "proxy-providers": {
                "Flower_SS": {
                    "type": "file",
                    "path": "./api-huacloud-profile.yaml",
                    "interval": 300
                },
                "Local": {
                    "type": "file",
                    "path": "./tmp-local.yaml"
                },
                "SubDir": {
                    "type": "http",
                    "url": "https://example.invalid/sub.yaml",
                    "path": "./providers/sub.yaml"
                },
                "Escape": {
                    "type": "file",
                    "path": "../outside.yaml"
                },
                "Inline": {
                    "type": "inline",
                    "payload": []
                }
            },
            "rule-providers": {
                "Ads": {
                    "type": "file",
                    "behavior": "domain",
                    "path": "./ruleset/ads.yaml"
                }
            }
        });

        normalize_runtime_provider_paths_for_windows(&mut cfg, work);

        assert_eq!(
            cfg["proxy-providers"]["Flower_SS"]["path"],
            json!("api-huacloud-profile.yaml")
        );
        assert_eq!(
            cfg["proxy-providers"]["Local"]["path"],
            json!("tmp-local.yaml")
        );
        assert_eq!(
            cfg["proxy-providers"]["SubDir"]["path"],
            json!(r"providers\sub.yaml")
        );
        // Escaping paths remain unchanged so Concord still rejects them.
        assert_eq!(
            cfg["proxy-providers"]["Escape"]["path"],
            json!("../outside.yaml")
        );
        assert_eq!(
            cfg["rule-providers"]["Ads"]["path"],
            json!(r"ruleset\ads.yaml")
        );
    }
}
