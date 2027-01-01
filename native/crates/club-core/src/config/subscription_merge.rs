//! Multi-UA subscription merging, protocol priority deduplication,
//! sing-box JSON fallback conversion, and share-link normalization.
use super::{aggregate, array, string};
use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

pub const PROTOCOLS: &[(&str, &str)] = &[
    ("anytls", "AnyTLS"),
    ("hysteria2", "Hysteria2"),
    ("tuic", "TUIC"),
    ("vless", "VLESS"),
    ("trojan", "Trojan"),
    ("ss", "Shadowsocks"),
    ("vmess", "VMess"),
    ("naive", "Naive"),
    ("mieru", "Mieru"),
    ("wireguard", "WireGuard"),
    ("hysteria", "Hysteria"),
    ("ssr", "SSR"),
    ("snell", "Snell"),
    ("socks5", "SOCKS5"),
    ("http", "HTTP"),
    ("ssh", "SSH"),
];

pub const RECOMMENDED_PROTOCOL_PRIORITY: &[&str] = &[
    "anytls",
    "hysteria2",
    "tuic",
    "vless",
    "trojan",
    "ss",
    "vmess",
];

pub const RECOMMENDED_MULTI_UAS: &[&str] = &["flclash", "clash-party", "v2rayn"];

pub fn canonical_protocol(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hy2" => "hysteria2".into(),
        "shadowsocks" => "ss".into(),
        "shadowsocksr" => "ssr".into(),
        "socks" | "socks5h" => "socks5".into(),
        "wg" => "wireguard".into(),
        "https" => "http".into(),
        other => other.into(),
    }
}

pub fn protocol_label(raw: &str) -> String {
    let key = canonical_protocol(raw);
    PROTOCOLS
        .iter()
        .find(|(id, _)| *id == key)
        .map_or_else(|| key.to_uppercase(), |(_, name)| (*name).into())
}

pub(crate) fn protocol_priority(item: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in array(item, "protocolPriority") {
        let Some(raw) = v.as_str() else { continue };
        let key = canonical_protocol(raw);
        if !key.is_empty() && seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

/// Normalize quirks in `anytls://` share links before sending to Concord's
/// `convert.decodeLinks` / `convert.subscription`:
/// - Add implicit `:443` when port is omitted (Concord skips portless `anytls://`).
/// - Normalize `insecure=true` / `allowInsecure=1|true` to `insecure=1`.
/// - Map `peer=` to `sni=` when `sni=` is missing.
pub(crate) fn normalize_share_link_line(line: &str) -> Cow<'_, str> {
    let Some((scheme, rest)) = line.split_once("://") else {
        return Cow::Borrowed(line);
    };
    if !scheme.eq_ignore_ascii_case("anytls") {
        return Cow::Borrowed(line);
    }
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_frag, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let has_port = if let Some(after_bracket) = hostport.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':'))
    } else {
        hostport.contains(':')
    };
    let fixed_hostport = if !hostport.is_empty() && !has_port {
        Cow::Owned(format!("{hostport}:443"))
    } else {
        Cow::Borrowed(hostport)
    };

    let mut changed = matches!(fixed_hostport, Cow::Owned(_));
    let fixed_query = query.map(|q| {
        let mut pairs: Vec<(Cow<'_, str>, Cow<'_, str>)> = Vec::new();
        let mut has_sni = false;
        let mut has_insecure = false;
        let mut peer_val: Option<&str> = None;
        let mut want_insecure = false;
        for part in q.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            if k.eq_ignore_ascii_case("sni") && !v.is_empty() {
                has_sni = true;
                pairs.push((Cow::Borrowed("sni"), Cow::Borrowed(v)));
            } else if k.eq_ignore_ascii_case("peer") && !v.is_empty() {
                peer_val = Some(v);
                pairs.push((Cow::Borrowed(k), Cow::Borrowed(v)));
            } else if k.eq_ignore_ascii_case("insecure") {
                has_insecure = true;
                if matches!(v.to_ascii_lowercase().as_str(), "1" | "true") {
                    if v != "1" || k != "insecure" {
                        changed = true;
                    }
                    pairs.push((Cow::Borrowed("insecure"), Cow::Borrowed("1")));
                } else {
                    pairs.push((Cow::Borrowed(k), Cow::Borrowed(v)));
                }
            } else if k.eq_ignore_ascii_case("allowinsecure") {
                if matches!(v.to_ascii_lowercase().as_str(), "1" | "true") {
                    want_insecure = true;
                    changed = true;
                }
                pairs.push((Cow::Borrowed(k), Cow::Borrowed(v)));
            } else {
                pairs.push((Cow::Borrowed(k), Cow::Borrowed(v)));
            }
        }
        if !has_sni && let Some(peer) = peer_val {
            changed = true;
            pairs.push((Cow::Borrowed("sni"), Cow::Borrowed(peer)));
        }
        if !has_insecure && want_insecure {
            changed = true;
            pairs.push((Cow::Borrowed("insecure"), Cow::Borrowed("1")));
        }
        pairs
            .into_iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    k.into_owned()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });

    if !changed {
        return Cow::Borrowed(line);
    }

    let mut out = String::with_capacity(line.len() + 16);
    out.push_str(scheme);
    out.push_str("://");
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(&fixed_hostport);
    out.push_str(path);
    if let Some(q) = fixed_query
        && !q.is_empty()
    {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    Cow::Owned(out)
}

/// Fast check for whether a payload is a sing-box JSON config carrying `outbounds`.
pub(crate) fn is_singbox_json(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    val.get("outbounds").is_some_and(Value::is_array)
        && ![
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "rules",
            "rule-providers",
            "listeners",
        ]
        .iter()
        .any(|k| val.get(k).is_some())
}

fn apply_singbox_tls(target: &mut Map<String, Value>, tls: &Value, sni_key: &str, force_tls: bool) {
    let Some(obj) = tls.as_object() else {
        return;
    };
    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    if !enabled && !force_tls {
        return;
    }
    if !force_tls {
        target.insert("tls".into(), json!(true));
    }
    if let Some(sni) = obj
        .get("server_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        target.insert(sni_key.into(), json!(sni));
    }
    if obj.get("insecure").and_then(Value::as_bool) == Some(true) {
        target.insert("skip-cert-verify".into(), json!(true));
    }
    if let Some(alpn) = obj
        .get("alpn")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        target.insert("alpn".into(), Value::Array(alpn.clone()));
    }
    if let Some(fp) = obj
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        target.insert("client-fingerprint".into(), json!(fp));
    }
    if let Some(reality) = obj
        .get("reality")
        .and_then(Value::as_object)
        .filter(|r| r.get("enabled").and_then(Value::as_bool) == Some(true))
    {
        let mut ropts = Map::new();
        if let Some(pk) = reality
            .get("public_key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            ropts.insert("public-key".into(), json!(pk));
        }
        if let Some(sid) = reality
            .get("short_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            ropts.insert("short-id".into(), json!(sid));
        }
        if !ropts.is_empty() {
            target.insert("reality-opts".into(), Value::Object(ropts));
        }
    }
}

fn apply_singbox_transport(target: &mut Map<String, Value>, transport: &Value) {
    let Some(obj) = transport.as_object() else {
        return;
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return;
    };
    match kind {
        "ws" => {
            target.insert("network".into(), json!("ws"));
            let mut opts = Map::new();
            if let Some(path) = obj
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("path".into(), json!(path));
            }
            if let Some(headers) = obj.get("headers").and_then(Value::as_object) {
                opts.insert("headers".into(), Value::Object(headers.clone()));
            }
            if let Some(ed) = obj.get("max_early_data").and_then(Value::as_u64) {
                opts.insert("max-early-data".into(), json!(ed));
            }
            if let Some(edh) = obj
                .get("early_data_header_name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("early-data-header-name".into(), json!(edh));
            }
            if !opts.is_empty() {
                target.insert("ws-opts".into(), Value::Object(opts));
            }
        }
        "grpc" => {
            target.insert("network".into(), json!("grpc"));
            let mut opts = Map::new();
            if let Some(sn) = obj
                .get("service_name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("grpc-service-name".into(), json!(sn));
            }
            if !opts.is_empty() {
                target.insert("grpc-opts".into(), Value::Object(opts));
            }
        }
        "httpupgrade" => {
            target.insert("network".into(), json!("ws"));
            let mut opts = Map::new();
            opts.insert("v2ray-http-upgrade".into(), json!(true));
            if let Some(path) = obj
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("path".into(), json!(path));
            }
            if let Some(host) = obj
                .get("host")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("headers".into(), json!({"Host": host}));
            }
            target.insert("ws-opts".into(), Value::Object(opts));
        }
        "http" => {
            target.insert("network".into(), json!("h2"));
            let mut opts = Map::new();
            if let Some(path) = obj
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("path".into(), json!(path));
            }
            if let Some(host) = obj.get("host").and_then(Value::as_array) {
                opts.insert("host".into(), Value::Array(host.clone()));
            }
            if !opts.is_empty() {
                target.insert("h2-opts".into(), Value::Object(opts));
            }
        }
        _ => {}
    }
}

fn singbox_duration_secs(val: Option<&Value>) -> Option<u64> {
    let val = val?;
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    if let Some(num) = s.strip_suffix('s') {
        num.parse::<u64>().ok()
    } else if let Some(num) = s.strip_suffix('m') {
        num.parse::<u64>().ok().map(|m| m * 60)
    } else {
        s.parse::<u64>().ok()
    }
}

fn convert_singbox_outbound(ob: &Value) -> Option<Value> {
    let kind = ob.get("type")?.as_str()?;
    let tag = ob
        .get("tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let server = ob
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let port = ob.get("server_port").and_then(Value::as_u64);

    let mut m = Map::new();
    m.insert("name".into(), json!(tag));

    match kind {
        "anytls" => {
            m.insert("type".into(), json!("anytls"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("password".into(), json!(string(ob, "password")));
            m.insert("udp".into(), json!(true));
            if let Some(v) = singbox_duration_secs(ob.get("idle_session_check_interval")) {
                m.insert("idle-session-check-interval".into(), json!(v));
            }
            if let Some(v) = singbox_duration_secs(ob.get("idle_session_timeout")) {
                m.insert("idle-session-timeout".into(), json!(v));
            }
            if let Some(v) = ob.get("min_idle_session").and_then(Value::as_u64) {
                m.insert("min-idle-session".into(), json!(v));
            }
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", true);
            }
        }
        "hysteria2" => {
            m.insert("type".into(), json!("hysteria2"));
            m.insert("server".into(), json!(server?));
            if let Some(p) = port {
                m.insert("port".into(), json!(p));
            }
            if let Some(ports) = ob.get("server_ports").and_then(Value::as_array) {
                let joined = ports
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",");
                if !joined.is_empty() {
                    m.insert("ports".into(), json!(joined));
                }
            }
            if !m.contains_key("port") && !m.contains_key("ports") {
                return None;
            }
            m.insert("password".into(), json!(string(ob, "password")));
            if let Some(up) = ob.get("up_mbps").and_then(Value::as_u64)
                && up > 0
            {
                m.insert("up".into(), json!(format!("{up} Mbps")));
            }
            if let Some(down) = ob.get("down_mbps").and_then(Value::as_u64)
                && down > 0
            {
                m.insert("down".into(), json!(format!("{down} Mbps")));
            }
            if let Some(obfs) = ob.get("obfs").and_then(Value::as_object) {
                if let Some(t) = obfs
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    m.insert("obfs".into(), json!(t));
                }
                if let Some(pw) = obfs
                    .get("password")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    m.insert("obfs-password".into(), json!(pw));
                }
            }
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", true);
            }
        }
        "tuic" => {
            m.insert("type".into(), json!("tuic"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("uuid".into(), json!(string(ob, "uuid")));
            if !string(ob, "password").is_empty() {
                m.insert("password".into(), json!(string(ob, "password")));
            }
            if !string(ob, "congestion_control").is_empty() {
                m.insert(
                    "congestion-controller".into(),
                    json!(string(ob, "congestion_control")),
                );
            }
            if !string(ob, "udp_relay_mode").is_empty() {
                m.insert("udp-relay-mode".into(), json!(string(ob, "udp_relay_mode")));
            }
            if ob.get("zero_rtt_handshake").and_then(Value::as_bool) == Some(true) {
                m.insert("reduce-rtt".into(), json!(true));
            }
            m.insert("udp".into(), json!(true));
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", true);
            }
        }
        "trojan" => {
            m.insert("type".into(), json!("trojan"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("password".into(), json!(string(ob, "password")));
            m.insert("udp".into(), json!(true));
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", true);
            }
            if let Some(tr) = ob.get("transport") {
                apply_singbox_transport(&mut m, tr);
            }
        }
        "vless" => {
            m.insert("type".into(), json!("vless"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("uuid".into(), json!(string(ob, "uuid")));
            if !string(ob, "flow").is_empty() {
                m.insert("flow".into(), json!(string(ob, "flow")));
            }
            if !string(ob, "packet_encoding").is_empty() {
                m.insert(
                    "packet-encoding".into(),
                    json!(string(ob, "packet_encoding")),
                );
            }
            m.insert("udp".into(), json!(true));
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "servername", false);
            }
            if let Some(tr) = ob.get("transport") {
                apply_singbox_transport(&mut m, tr);
            }
        }
        "vmess" => {
            m.insert("type".into(), json!("vmess"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("uuid".into(), json!(string(ob, "uuid")));
            m.insert(
                "alterId".into(),
                json!(ob.get("alter_id").and_then(Value::as_u64).unwrap_or(0)),
            );
            let cipher = string(ob, "security");
            m.insert(
                "cipher".into(),
                json!(if cipher.is_empty() { "auto" } else { cipher }),
            );
            m.insert("udp".into(), json!(true));
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "servername", false);
            }
            if let Some(tr) = ob.get("transport") {
                apply_singbox_transport(&mut m, tr);
            }
        }
        "shadowsocks" => {
            m.insert("type".into(), json!("ss"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            m.insert("cipher".into(), json!(string(ob, "method")));
            m.insert("password".into(), json!(string(ob, "password")));
            if !string(ob, "plugin").is_empty() {
                m.insert("plugin".into(), json!(string(ob, "plugin")));
            }
            m.insert("udp".into(), json!(true));
        }
        "socks" => {
            m.insert("type".into(), json!("socks5"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            if !string(ob, "username").is_empty() {
                m.insert("username".into(), json!(string(ob, "username")));
            }
            if !string(ob, "password").is_empty() {
                m.insert("password".into(), json!(string(ob, "password")));
            }
            m.insert("udp".into(), json!(true));
        }
        "http" => {
            m.insert("type".into(), json!("http"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            if !string(ob, "username").is_empty() {
                m.insert("username".into(), json!(string(ob, "username")));
            }
            if !string(ob, "password").is_empty() {
                m.insert("password".into(), json!(string(ob, "password")));
            }
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", false);
            }
        }
        "naive" => {
            m.insert("type".into(), json!("naive"));
            m.insert("server".into(), json!(server?));
            m.insert("port".into(), json!(port?));
            if !string(ob, "username").is_empty() {
                m.insert("username".into(), json!(string(ob, "username")));
            }
            if !string(ob, "password").is_empty() {
                m.insert("password".into(), json!(string(ob, "password")));
            }
            if ob.get("quic").and_then(Value::as_bool) == Some(true) {
                m.insert("quic".into(), json!(true));
            }
            if let Some(tls) = ob.get("tls") {
                apply_singbox_tls(&mut m, tls, "sni", true);
            }
        }
        _ => return None,
    }
    Some(Value::Object(m))
}

/// Convert a sing-box JSON configuration into a Clash-compatible profile Value.
pub(crate) fn convert_singbox_json(text: &str) -> Result<Option<(Value, String)>> {
    if !is_singbox_json(text) {
        return Ok(None);
    }
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let doc: Value = serde_json::from_str(trimmed)?;
    let outbounds = array(&doc, "outbounds");
    let mut proxies = Vec::new();
    let mut proxy_names = HashSet::new();
    for ob in outbounds {
        if let Some(mut proxy) = convert_singbox_outbound(ob) {
            let base = string(&proxy, "name").to_owned();
            let mut unique = base.clone();
            let mut n = 2usize;
            while !proxy_names.insert(unique.clone()) {
                unique = format!("{base} ({n})");
                n += 1;
            }
            proxy["name"] = json!(unique);
            proxies.push(proxy);
        }
    }
    ensure!(
        !proxies.is_empty(),
        "sing-box 配置中没有可转换的代理节点（已忽略直连/拦截/分组项）"
    );

    let ordered_proxy_names: Vec<String> = proxies
        .iter()
        .map(|p| string(p, "name").to_owned())
        .collect();

    // Preserve sing-box selector / urltest groups when present and valid.
    let mut groups = Vec::new();
    let mut group_names = HashSet::new();
    for ob in outbounds {
        let kind = string(ob, "type");
        if matches!(kind, "selector" | "urltest") {
            let tag = string(ob, "tag").trim();
            if !tag.is_empty() && !proxy_names.contains(tag) && group_names.insert(tag.to_owned()) {
                let gtype = if kind == "urltest" {
                    "url-test"
                } else {
                    "select"
                };
                let mut g = json!({"name": tag, "type": gtype, "proxies": []});
                if gtype == "url-test" {
                    g["url"] = json!(
                        ob.get("url")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("https://www.gstatic.com/generate_204")
                    );
                    g["interval"] = json!(
                        singbox_duration_secs(ob.get("interval"))
                            .filter(|n| *n > 0)
                            .unwrap_or(300)
                    );
                }
                groups.push((g, ob));
            }
        }
    }
    let mut built_groups = Vec::new();
    for (mut g, ob) in groups {
        let mut seen = HashSet::new();
        let mut members = Vec::new();
        for item in array(ob, "outbounds") {
            let Some(m) = item.as_str() else { continue };
            let mapped = if m.eq_ignore_ascii_case("direct") {
                "DIRECT"
            } else if m.eq_ignore_ascii_case("block") || m.eq_ignore_ascii_case("reject") {
                "REJECT"
            } else if proxy_names.contains(m) || group_names.contains(m) {
                m
            } else {
                continue;
            };
            if mapped != string(&g, "name") && seen.insert(mapped.to_owned()) {
                members.push(json!(mapped));
            }
        }
        if !members.is_empty() {
            g["proxies"] = Value::Array(members);
            built_groups.push(g);
        }
    }
    let default_group = if let Some(first) = built_groups.first() {
        string(first, "name").to_owned()
    } else {
        let mut name = "订阅节点".to_owned();
        while proxy_names.contains(&name) {
            name.push('_');
        }
        built_groups.push(json!({
            "name": name,
            "type": "select",
            "proxies": ordered_proxy_names,
        }));
        name
    };

    let note = format!("已从 sing-box 转换 {} 个节点", proxies.len());
    let profile = json!({
        "proxies": proxies,
        "proxy-groups": built_groups,
        "rules": [format!("MATCH,{default_group}")],
    });
    Ok(Some((profile, note)))
}

/// Wrap a bare YAML array of proxy objects (e.g. a proxy-provider payload)
/// into a valid Clash profile.
pub(crate) fn bare_proxy_list_to_profile(text: &str) -> Option<(Value, String)> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('-') && !trimmed.starts_with('[') {
        return None;
    }
    let val: Value = serde_saphyr::from_str(trimmed).ok()?;
    let list = val.as_array()?;
    if list.is_empty()
        || !list.iter().all(|v| {
            v.is_object()
                && !string(v, "name").trim().is_empty()
                && !string(v, "type").trim().is_empty()
        })
    {
        return None;
    }
    let mut names = Vec::with_capacity(list.len());
    let mut seen = HashSet::new();
    let mut proxies = Vec::with_capacity(list.len());
    for mut p in list.clone() {
        let base = string(&p, "name").trim().to_owned();
        let mut unique = base.clone();
        let mut n = 2usize;
        while !seen.insert(unique.clone()) {
            unique = format!("{base} ({n})");
            n += 1;
        }
        p["name"] = json!(unique);
        names.push(unique);
        proxies.push(p);
    }
    let mut group = "订阅节点".to_owned();
    while seen.contains(&group) {
        group.push('_');
    }
    let note = format!("已导入 {} 个节点列表", proxies.len());
    Some((
        json!({
            "proxies": proxies,
            "proxy-groups": [{"name": group, "type": "select", "proxies": names}],
            "rules": [format!("MATCH,{group}")],
        }),
        note,
    ))
}

fn is_protocol_token(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "anytls"
            | "hysteria2"
            | "hysteria"
            | "hy2"
            | "tuic"
            | "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "shadowsocksr"
            | "ss"
            | "ssr"
            | "wireguard"
            | "wg"
            | "naive"
            | "naiveproxy"
            | "mieru"
            | "snell"
            | "socks5"
            | "socks"
            | "ssh"
            | "reality"
    )
}

fn is_separator_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '-' | '_'
                | '|'
                | '/'
                | ':'
                | '·'
                | '•'
                | '['
                | ']'
                | '('
                | ')'
                | '{'
                | '}'
                | '【'
                | '】'
                | '（'
                | '）'
                | '「'
                | '」'
                | '《'
                | '》'
                | '<'
                | '>'
        )
}

/// Normalize a proxy display name into a logical node key by removing standalone
/// protocol tags (such as `[AnyTLS]`, `(HY2)`, `- Trojan`, `【VLESS】`) while
/// preserving region, line type, and index numbers.
pub(crate) fn canonical_node_key(name: &str) -> String {
    let mut kept_tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in name.chars() {
        if is_separator_char(c) {
            if !current.is_empty() {
                if !is_protocol_token(&current) {
                    kept_tokens.push(current.to_lowercase());
                }
                current.clear();
            }
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() && !is_protocol_token(&current) {
        kept_tokens.push(current.to_lowercase());
    }
    let normalized = kept_tokens.join(" ");
    let significant_chars = normalized.chars().filter(|c| !c.is_whitespace()).count();
    if significant_chars < 2 {
        name.trim().to_lowercase()
    } else {
        normalized
    }
}

fn scalar_field(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn exact_proxy_key(proxy: &Value) -> String {
    let proto = canonical_protocol(string(proxy, "type"));
    let server = string(proxy, "server").trim().to_ascii_lowercase();
    let port = {
        let p = scalar_field(proxy, "port");
        if p.is_empty() {
            scalar_field(proxy, "ports")
        } else {
            p
        }
    };
    let cred = {
        let uuid = string(proxy, "uuid");
        let pw = string(proxy, "password");
        let user = string(proxy, "username");
        format!("{user}:{uuid}:{pw}")
    };
    let sni = {
        let a = string(proxy, "sni");
        if a.is_empty() {
            string(proxy, "servername")
        } else {
            a
        }
    }
    .to_ascii_lowercase();
    let network = string(proxy, "network").to_ascii_lowercase();
    let ws_path = proxy["ws-opts"]["path"].as_str().unwrap_or_default();
    let grpc_svc = proxy["grpc-opts"]["grpc-service-name"]
        .as_str()
        .unwrap_or_default();
    let cipher = string(proxy, "cipher").to_ascii_lowercase();
    let flow = string(proxy, "flow").to_ascii_lowercase();
    let obfs = string(proxy, "obfs").to_ascii_lowercase();
    let reality_pk = proxy["reality-opts"]["public-key"]
        .as_str()
        .unwrap_or_default();
    format!(
        "{proto}|{server}|{port}|{cred}|{sni}|{network}|{ws_path}|{grpc_svc}|{cipher}|{flow}|{obfs}|{reality_pk}"
    )
}

pub(crate) struct MergeSource {
    pub label: String,
    pub config: Value,
    pub has_structure: bool,
}

pub(crate) struct MergeOutcome {
    pub config: Value,
    pub summary: String,
    pub deduplicated: usize,
}

fn protocol_rank(proto: &str, priority: &[String]) -> (u8, usize) {
    if let Some(pos) = priority.iter().position(|p| p == proto) {
        (0, pos)
    } else {
        (1, usize::MAX)
    }
}

fn resolve_alias<'a>(mut name: &'a str, aliases: &'a HashMap<String, String>) -> &'a str {
    for _ in 0..8 {
        let Some(next) = aliases.get(name) else {
            break;
        };
        if next == name {
            break;
        }
        name = next.as_str();
    }
    name
}

fn is_builtin_policy(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
    )
}

struct Winner {
    proxy: Value,
    proto: String,
    name: String,
    exact: String,
    proto_rank: (u8, usize),
    source_rank: usize,
}

/// Merge one or more Clash profiles (typically fetched concurrently with different UAs)
/// and apply exact + protocol-priority deduplication while keeping `proxy-groups` consistent.
pub(crate) fn merge_profiles(
    sources: Vec<MergeSource>,
    protocol_priority: &[String],
    failed_agents: &[String],
) -> Result<MergeOutcome> {
    ensure!(!sources.is_empty(), "没有可用的订阅配置");

    let base_idx = sources
        .iter()
        .position(|s| {
            !array(&s.config, "proxy-groups").is_empty() && !array(&s.config, "rules").is_empty()
        })
        .or_else(|| sources.iter().position(|s| s.has_structure))
        .unwrap_or(0);

    let base_proxy_names: HashSet<String> = array(&sources[base_idx].config, "proxies")
        .iter()
        .map(|p| string(p, "name").to_owned())
        .filter(|n| !n.is_empty())
        .collect();

    let mut winners: Vec<Winner> = Vec::new();
    let mut exact_index: HashMap<String, usize> = HashMap::new();
    let mut name_index: HashMap<String, usize> = HashMap::new();
    let mut canonical_index: HashMap<String, Vec<usize>> = HashMap::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut deduplicated = 0usize;

    // Walk base source first to keep familiar node ordering, while still using
    // `(protocol_rank, source_rank)` so user UA order & protocol priority govern winners.
    let mut visit_order = Vec::with_capacity(sources.len());
    visit_order.push(base_idx);
    for i in 0..sources.len() {
        if i != base_idx {
            visit_order.push(i);
        }
    }

    for src_idx in visit_order {
        for proxy in array(&sources[src_idx].config, "proxies") {
            let name = string(proxy, "name").trim().to_owned();
            let raw_type = string(proxy, "type").trim();
            if name.is_empty() || raw_type.is_empty() {
                continue;
            }
            let proto = canonical_protocol(raw_type);
            let exact = exact_proxy_key(proxy);
            let canonical = canonical_node_key(&name);
            let rank = protocol_rank(&proto, protocol_priority);

            // 1. Exact endpoint duplicate check.
            if let Some(&slot) = exact_index.get(&exact) {
                deduplicated += 1;
                if winners[slot].name != name {
                    aliases.insert(name, winners[slot].name.clone());
                }
                continue;
            }

            // 2. Exact proxy name collision check (Clash requires unique proxy names).
            if let Some(&slot) = name_index.get(&name) {
                deduplicated += 1;
                let existing = &winners[slot];
                let new_beats = (rank, src_idx) < (existing.proto_rank, existing.source_rank);
                if new_beats {
                    let old_exact = existing.exact.clone();
                    exact_index.remove(&old_exact);
                    exact_index.insert(exact.clone(), slot);
                    winners[slot] = Winner {
                        proxy: proxy.clone(),
                        proto,
                        name,
                        exact,
                        proto_rank: rank,
                        source_rank: src_idx,
                    };
                }
                continue;
            }

            // 3. Logical multi-protocol node match when protocol priority is active.
            if !protocol_priority.is_empty()
                && let Some(slots) = canonical_index.get(&canonical)
                && let Some(&slot) = slots.iter().find(|&&i| winners[i].proto != proto)
            {
                deduplicated += 1;
                let existing = &winners[slot];
                let new_beats = (rank, src_idx) < (existing.proto_rank, existing.source_rank);
                if new_beats {
                    let old_name = existing.name.clone();
                    let old_exact = existing.exact.clone();
                    name_index.remove(&old_name);
                    exact_index.remove(&old_exact);
                    aliases.insert(old_name, name.clone());
                    name_index.insert(name.clone(), slot);
                    exact_index.insert(exact.clone(), slot);
                    winners[slot] = Winner {
                        proxy: proxy.clone(),
                        proto,
                        name,
                        exact,
                        proto_rank: rank,
                        source_rank: src_idx,
                    };
                } else {
                    aliases.insert(name, existing.name.clone());
                }
                continue;
            }

            let slot = winners.len();
            exact_index.insert(exact.clone(), slot);
            name_index.insert(name.clone(), slot);
            canonical_index
                .entry(canonical.clone())
                .or_default()
                .push(slot);
            winners.push(Winner {
                proxy: proxy.clone(),
                proto,
                name,
                exact,
                proto_rank: rank,
                source_rank: src_idx,
            });
        }
    }

    let mut merged = sources[base_idx].config.clone();
    let mut surviving_proxies: Vec<Value> = winners.into_iter().map(|w| w.proxy).collect();
    for proxy in &mut surviving_proxies {
        if let Some(dialer) = proxy["dialer-proxy"].as_str().map(str::to_owned) {
            let resolved = resolve_alias(&dialer, &aliases);
            if resolved != dialer {
                proxy["dialer-proxy"] = json!(resolved);
            }
        }
    }

    let total_nodes = surviving_proxies.len();
    let surviving_names: HashSet<String> = surviving_proxies
        .iter()
        .map(|p| string(p, "name").to_owned())
        .collect();
    let ordered_surviving_names: Vec<String> = surviving_proxies
        .iter()
        .map(|p| string(p, "name").to_owned())
        .collect();

    if !surviving_proxies.is_empty() || merged.get("proxies").is_some() {
        merged["proxies"] = Value::Array(surviving_proxies);
    }

    // Collect secondary sources' explicit proxy-group memberships by group name.
    let mut extra_group_members: HashMap<String, Vec<String>> = HashMap::new();
    for (idx, src) in sources.iter().enumerate() {
        if idx == base_idx {
            continue;
        }
        for group in array(&src.config, "proxy-groups") {
            let gname = string(group, "name");
            if gname.is_empty() {
                continue;
            }
            let entry = extra_group_members.entry(gname.to_owned()).or_default();
            for member in array(group, "proxies") {
                if let Some(m) = member.as_str() {
                    let resolved = resolve_alias(m, &aliases);
                    if surviving_names.contains(resolved) {
                        entry.push(resolved.to_owned());
                    }
                }
            }
        }
    }

    let group_names: HashSet<String> = array(&merged, "proxy-groups")
        .iter()
        .map(|g| string(g, "name").to_owned())
        .filter(|n| !n.is_empty())
        .collect();

    let mut referenced_proxies: HashSet<String> = HashSet::new();
    let mut has_include_all = false;
    let mut broad_group_indices: Vec<usize> = Vec::new();
    let mut first_select_index: Option<usize> = None;

    if let Some(groups) = merged.get_mut("proxy-groups").and_then(Value::as_array_mut) {
        for (idx, group) in groups.iter_mut().enumerate() {
            if group["include-all"] == true || group["include-all-proxies"] == true {
                has_include_all = true;
            }
            let gname = string(group, "name").to_owned();
            let gtype = string(group, "type").to_owned();
            let Some(members) = group.get_mut("proxies").and_then(Value::as_array_mut) else {
                continue;
            };
            let base_hits = members
                .iter()
                .filter_map(Value::as_str)
                .filter(|m| base_proxy_names.contains(*m))
                .count();
            if !base_proxy_names.is_empty()
                && base_hits * 2 >= base_proxy_names.len()
                && matches!(
                    gtype.as_str(),
                    "select" | "url-test" | "fallback" | "load-balance" | "smart"
                )
            {
                broad_group_indices.push(idx);
            }
            if first_select_index.is_none() && gtype == "select" {
                first_select_index = Some(idx);
            }

            let mut seen = HashSet::new();
            let mut next = Vec::with_capacity(members.len());
            for member in members.drain(..) {
                let Some(m) = member.as_str() else { continue };
                let resolved = resolve_alias(m, &aliases);
                if resolved == gname {
                    continue;
                }
                if (is_builtin_policy(resolved)
                    || group_names.contains(resolved)
                    || surviving_names.contains(resolved))
                    && seen.insert(resolved.to_owned())
                {
                    if surviving_names.contains(resolved) {
                        referenced_proxies.insert(resolved.to_owned());
                    }
                    next.push(json!(resolved));
                }
            }
            if let Some(extra) = extra_group_members.get(&gname) {
                for m in extra {
                    if m != &gname && seen.insert(m.clone()) {
                        referenced_proxies.insert(m.clone());
                        next.push(json!(m));
                    }
                }
            }
            *members = next;
        }

        // Insert any newly discovered surviving nodes not yet present in any group.
        if !has_include_all {
            let unreferenced: Vec<&String> = ordered_surviving_names
                .iter()
                .filter(|n| !referenced_proxies.contains(*n))
                .collect();
            if !unreferenced.is_empty() {
                if groups.is_empty() {
                    let mut gname = "订阅节点".to_owned();
                    while surviving_names.contains(&gname) {
                        gname.push('_');
                    }
                    groups.push(json!({
                        "name": gname,
                        "type": "select",
                        "proxies": ordered_surviving_names,
                    }));
                    if array(&merged, "rules").is_empty() {
                        merged["rules"] = json!([format!("MATCH,{gname}")]);
                    }
                } else {
                    let targets: Vec<usize> = if !broad_group_indices.is_empty() {
                        broad_group_indices
                    } else if let Some(idx) = first_select_index {
                        vec![idx]
                    } else {
                        vec![]
                    };
                    for idx in targets {
                        let include_re =
                            aggregate::filters(string(&groups[idx], "filter"), "保留").ok();
                        let exclude_re =
                            aggregate::filters(string(&groups[idx], "exclude-filter"), "排除").ok();
                        let Some(members) =
                            groups[idx].get_mut("proxies").and_then(Value::as_array_mut)
                        else {
                            continue;
                        };
                        let mut seen: HashSet<String> = members
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        for node in &unreferenced {
                            let included = include_re.as_ref().is_none_or(|re| {
                                re.is_empty() || aggregate::matches_any(re, node).unwrap_or(false)
                            });
                            let excluded = exclude_re.as_ref().is_some_and(|re| {
                                !re.is_empty() && aggregate::matches_any(re, node).unwrap_or(false)
                            });
                            if included && !excluded && seen.insert((*node).clone()) {
                                members.push(json!(node));
                            }
                        }
                    }
                }
            }
        }
    } else if !ordered_surviving_names.is_empty() && array(&merged, "proxy-groups").is_empty() {
        let mut gname = "订阅节点".to_owned();
        while surviving_names.contains(&gname) {
            gname.push('_');
        }
        merged["proxy-groups"] = json!([{
            "name": gname,
            "type": "select",
            "proxies": ordered_surviving_names,
        }]);
        if array(&merged, "rules").is_empty() {
            merged["rules"] = json!([format!("MATCH,{gname}")]);
        }
    }

    let ok_labels: Vec<&str> = sources.iter().map(|s| s.label.as_str()).collect();
    let total_ua_attempts = sources.len() + failed_agents.len();
    let summary = if total_ua_attempts > 1 {
        let mut s = if failed_agents.is_empty() {
            format!(
                "多 UA 合并 {} 个（{}）· 共 {} 节点",
                sources.len(),
                ok_labels.join("、"),
                total_nodes
            )
        } else {
            format!(
                "多 UA 合并 {}/{} 个（{}；{} 失败）· 共 {} 节点",
                sources.len(),
                total_ua_attempts,
                ok_labels.join("、"),
                failed_agents.join("、"),
                total_nodes
            )
        };
        if deduplicated > 0 {
            s.push_str(&format!("（去重 {deduplicated}）"));
        }
        s
    } else if deduplicated > 0 {
        format!("按协议优先保留 {total_nodes} 节点（合并同类协议 {deduplicated}）")
    } else {
        String::new()
    };

    Ok(MergeOutcome {
        config: merged,
        summary,
        deduplicated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_node_key_strips_protocol_tags_without_merging_distinct_nodes() {
        assert_eq!(
            canonical_node_key("🇭🇰 香港 01 [AnyTLS]"),
            canonical_node_key("🇭🇰 香港 01 [Trojan]")
        );
        assert_eq!(
            canonical_node_key("🇭🇰 香港 01 (HY2)"),
            canonical_node_key("🇭🇰 香港 01")
        );
        assert_eq!(
            canonical_node_key("【VLESS】日本 02"),
            canonical_node_key("日本 02 - SS")
        );
        assert_ne!(
            canonical_node_key("🇭🇰 香港 01 [AnyTLS]"),
            canonical_node_key("🇭🇰 香港 02 [AnyTLS]")
        );
        assert_ne!(
            canonical_node_key("Singapore 01"),
            canonical_node_key("Russia 01")
        );
        assert_ne!(canonical_node_key("AnyTLS"), canonical_node_key("Trojan"));
    }

    #[test]
    fn normalize_anytls_link_adds_default_port_and_normalizes_flags() {
        assert_eq!(
            normalize_share_link_line(
                "anytls://secret@hk.example?allowInsecure=1&peer=a.com#HK: 01"
            ),
            "anytls://secret@hk.example:443?allowInsecure=1&peer=a.com&sni=a.com&insecure=1#HK: 01"
        );
        assert_eq!(
            normalize_share_link_line("anytls://secret@hk.example:8443?sni=a.com&insecure=true#HK"),
            "anytls://secret@hk.example:8443?sni=a.com&insecure=1#HK"
        );
        assert_eq!(
            normalize_share_link_line("trojan://pw@hk.example:443#A"),
            "trojan://pw@hk.example:443#A"
        );
    }

    #[test]
    fn singbox_json_with_anytls_converts_to_valid_clash_profile() -> Result<()> {
        let raw = r#"{
            "outbounds": [
                {"type": "selector", "tag": "Proxy", "outbounds": ["HK AnyTLS", "JP HY2", "direct"]},
                {"type": "anytls", "tag": "HK AnyTLS", "server": "hk.example", "server_port": 8443, "password": "pw", "tls": {"enabled": true, "server_name": "sni.example", "insecure": true, "utls": {"fingerprint": "chrome"}}},
                {"type": "hysteria2", "tag": "JP HY2", "server": "jp.example", "server_port": 443, "password": "pw2", "up_mbps": 50, "down_mbps": 200, "tls": {"enabled": true, "server_name": "jp.example"}},
                {"type": "direct", "tag": "direct"}
            ]
        }"#;
        assert!(is_singbox_json(raw));
        let (profile, note) = convert_singbox_json(raw)?.expect("converted");
        assert!(note.contains("2 个节点"));
        let proxies = array(&profile, "proxies");
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["type"], "anytls");
        assert_eq!(proxies[0]["sni"], "sni.example");
        assert_eq!(proxies[0]["skip-cert-verify"], true);
        assert_eq!(proxies[0]["client-fingerprint"], "chrome");
        assert_eq!(proxies[1]["type"], "hysteria2");
        assert_eq!(proxies[1]["down"], "200 Mbps");
        assert_eq!(profile["proxy-groups"][0]["name"], "Proxy");
        assert_eq!(
            profile["proxy-groups"][0]["proxies"],
            json!(["HK AnyTLS", "JP HY2", "DIRECT"])
        );
        super::super::validate_profile(&profile)?;
        Ok(())
    }

    #[test]
    fn merge_profiles_deduplicates_prefers_protocol_priority_and_updates_groups() -> Result<()> {
        let clash_party = json!({
            "proxies": [
                {"name": "香港 01 [Trojan]", "type": "trojan", "server": "hk1.example", "port": 443, "password": "p1"},
                {"name": "日本 01 [Trojan]", "type": "trojan", "server": "jp1.example", "port": 443, "password": "p2"}
            ],
            "proxy-groups": [
                {"name": "节点选择", "type": "select", "proxies": ["香港 01 [Trojan]", "日本 01 [Trojan]"]},
                {"name": "香港组", "type": "url-test", "proxies": ["香港 01 [Trojan]"]}
            ],
            "rules": ["MATCH,节点选择"]
        });
        let flclash = json!({
            "proxies": [
                {"name": "香港 01 [AnyTLS]", "type": "anytls", "server": "hk1.example", "port": 8443, "password": "p1"},
                {"name": "新加坡 01 [AnyTLS]", "type": "anytls", "server": "sg1.example", "port": 8443, "password": "p3"}
            ],
            "proxy-groups": [
                {"name": "节点选择", "type": "select", "proxies": ["香港 01 [AnyTLS]", "新加坡 01 [AnyTLS]"]}
            ],
            "rules": ["MATCH,节点选择"]
        });
        let v2rayn = json!({
            "proxies": [
                {"name": "日本 01 [HY2]", "type": "hysteria2", "server": "jp1.example", "port": 20000, "password": "p2"},
                {"name": "香港 01 [AnyTLS]", "type": "anytls", "server": "hk1.example", "port": 8443, "password": "p1"}
            ],
            "proxy-groups": [
                {"name": "订阅节点", "type": "select", "proxies": ["日本 01 [HY2]", "香港 01 [AnyTLS]"]}
            ],
            "rules": ["MATCH,订阅节点"]
        });

        let out = merge_profiles(
            vec![
                MergeSource {
                    label: "Clash Party".into(),
                    config: clash_party,
                    has_structure: true,
                },
                MergeSource {
                    label: "FlClash".into(),
                    config: flclash,
                    has_structure: true,
                },
                MergeSource {
                    label: "v2rayN".into(),
                    config: v2rayn,
                    has_structure: false,
                },
            ],
            &["anytls".into(), "hysteria2".into(), "trojan".into()],
            &[],
        )?;

        assert_eq!(array(&out.config, "proxies").len(), 3);
        assert_eq!(out.deduplicated, 3);
        let proxies = array(&out.config, "proxies");
        assert_eq!(proxies[0]["name"], "香港 01 [AnyTLS]");
        assert_eq!(proxies[0]["type"], "anytls");
        assert_eq!(proxies[1]["name"], "日本 01 [HY2]");
        assert_eq!(proxies[1]["type"], "hysteria2");
        assert_eq!(proxies[2]["name"], "新加坡 01 [AnyTLS]");

        let groups = array(&out.config, "proxy-groups");
        assert_eq!(
            groups[0]["proxies"],
            json!(["香港 01 [AnyTLS]", "日本 01 [HY2]", "新加坡 01 [AnyTLS]"])
        );
        // Region-specific group had its Trojan node seamlessly upgraded to AnyTLS!
        assert_eq!(groups[1]["proxies"], json!(["香港 01 [AnyTLS]"]));
        assert!(out.summary.contains("多 UA 合并 3 个"));
        assert!(out.summary.contains("去重 3"));
        Ok(())
    }
}
