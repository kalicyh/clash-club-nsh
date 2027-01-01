//! Device settings stay in local control YAML. Only the selected profile's
//! dialer goes to Concord, after overrides and Smart group renames.
use super::{Catalog, array, string};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

const BY_PROFILE: &str = "dialer-proxy-by-profile";
const DIALER: &str = "dialer-proxy";

pub fn dialer(c: &Catalog) -> &str {
    let ts = &c.control["mesh"]["tailscale"];
    ts[BY_PROFILE][c.current()]
        .as_str()
        .unwrap_or_else(|| string(ts, DIALER))
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target {
    pub name: String,
    pub kind: String,
    pub group: bool,
}

fn candidates(profile: &Value) -> impl Iterator<Item = (&str, &str, bool)> {
    [("proxy-groups", true), ("proxies", false)]
        .into_iter()
        .flat_map(move |(key, group)| {
            array(profile, key).iter().filter_map(move |entry| {
                let name = entry["name"].as_str()?;
                let kind = entry["type"].as_str()?;
                if name.trim().is_empty()
                    || kind.is_empty()
                    || matches!(
                        name,
                        "TAILSCALE" | "DIRECT" | "REJECT" | "PASS" | "PASS-RULE" | "COMPATIBLE"
                    )
                    || name.starts_with("REJECT-")
                    || (!group && name == "GLOBAL")
                {
                    return None;
                }
                Some((name, kind, group))
            })
        })
}

pub fn targets(profile: &Value) -> Vec<Target> {
    candidates(profile)
        .map(|(name, kind, group)| Target {
            name: name.into(),
            kind: kind.into(),
            group,
        })
        .collect()
}

fn check_port(protocol: &str, port: u16) -> Result<()> {
    ensure!(port != 0, "端口号应在 1 到 65535 之间");
    ensure!(
        protocol != "tcp" || port != 1,
        "TCP 端口 1 已由 Tailscale 的 PeerAPI 占用"
    );
    Ok(())
}

fn validate_inbound(inbound: &Value) -> Result<()> {
    if inbound.is_null() {
        return Ok(());
    }
    let table = inbound
        .as_object()
        .context("Tailscale 入站端口应按 tcp 和 udp 分组")?;
    for (key, list) in table {
        ensure!(
            matches!(key.as_str(), "tcp" | "udp"),
            "Tailscale 入站仅支持 tcp 和 udp"
        );
        let mut seen = std::collections::HashSet::new();
        for value in list.as_array().context("Tailscale 入站端口应为列表")? {
            let port = value
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .context("端口号应在 1 到 65535 之间")?;
            check_port(key, port)?;
            ensure!(seen.insert(port), "Tailscale {key} 入站端口 {port} 重复");
        }
    }
    Ok(())
}

fn targets_tailscale(rule: &Value) -> bool {
    let Some(s) = rule.as_str().filter(|s| !s.starts_with("SUB-RULE,")) else {
        return false;
    };
    let mut fields = s.split(',').map(str::trim);
    if fields.next() != Some("MATCH") {
        fields.next();
    }
    fields.rev().find(|s| {
        !matches!(
            *s,
            "no-resolve" | "src" | "prefer-ipv6" | "force-remote-dns"
        )
    }) == Some("TAILSCALE")
}

fn strip_disabled_rules(profile: &mut Value) {
    if profile["mesh"]["tailscale"]["enable"] == true {
        return;
    }
    if let Some(rules) = profile.get_mut("rules").and_then(Value::as_array_mut) {
        rules.retain(|rule| !targets_tailscale(rule));
    }
    if let Some(groups) = profile.get_mut("sub-rules").and_then(Value::as_object_mut) {
        for rules in groups.values_mut().filter_map(Value::as_array_mut) {
            rules.retain(|rule| !targets_tailscale(rule));
        }
    }
}

pub(super) fn resolve(
    profile: &mut Value,
    id: &str,
    renames: &std::collections::HashMap<String, String>,
) -> Result<()> {
    strip_disabled_rules(profile);
    validate_inbound(&profile["mesh"]["tailscale"]["inbound"])?;
    let Some(ts) = profile
        .get_mut("mesh")
        .and_then(|m| m.get_mut("tailscale"))
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    let Some(mapping) = ts.shift_remove(BY_PROFILE) else {
        return Ok(());
    };
    // Preserve manually configured dialers for profiles without a UI choice.
    let Some(raw_name) = mapping[id].as_str() else {
        return Ok(());
    };
    let name = renames
        .get(raw_name)
        .map(String::as_str)
        .unwrap_or(raw_name);
    ts.shift_remove(DIALER);
    if !name.is_empty() && candidates(profile).any(|(n, _, _)| n == name) {
        profile["mesh"]["tailscale"][DIALER] = json!(name);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Field {
    Hostname,
    ControlUrl,
    AuthKey,
    Proxy,
    Tcp,
    Udp,
}

impl Field {
    pub fn key(self) -> &'static str {
        match self {
            Self::Hostname => "hostname",
            Self::ControlUrl => "control-url",
            Self::AuthKey => "auth-key",
            Self::Proxy => DIALER,
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn validate(self, value: &str) -> Result<()> {
        if value.is_empty() {
            return Ok(());
        }
        match self {
            Self::Hostname => ensure!(
                value.parse::<std::net::Ipv6Addr>().is_ok()
                    || (value.len() <= 253
                        && value.split('.').all(|part| (1..=63).contains(&part.len())
                            && !part.starts_with('-')
                            && !part.ends_with('-')
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
                "请输入有效的设备名称，每段可用字母、数字和短横线"
            ),
            Self::ControlUrl => ensure!(
                value.split_once("://").is_some_and(|(scheme, rest)| {
                    matches!(scheme, "http" | "https") && !rest.starts_with('/')
                }) && !value.contains(['\\', '#', '@'])
                    && !value.contains(char::is_whitespace)
                    && url::Url::parse(value).is_ok_and(|url| url.has_host()
                        && url.port() != Some(0)
                        && url.username().is_empty()
                        && url.password().is_none()),
                "请输入完整的 HTTP 或 HTTPS 控制服务器地址，不要包含账号或密码"
            ),
            Self::AuthKey => ensure!(
                !value.contains(char::is_whitespace),
                "认证密钥不能包含空白字符"
            ),
            Self::Proxy | Self::Tcp | Self::Udp => {}
        }
        Ok(())
    }

    pub fn save(self, c: &mut Catalog, value: &str) -> Result<()> {
        let patch = if self == Self::Proxy {
            ensure!(c.has_profile(), "请先选择订阅");
            json!({BY_PROFILE: {c.current(): value}})
        } else if matches!(self, Self::Tcp | Self::Udp) {
            let mut ports = std::collections::BTreeSet::new();
            for part in value
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，'))
                .filter(|s| !s.is_empty())
            {
                let port = part
                    .parse::<u16>()
                    .context("请输入 1 到 65535 的端口号，多个端口用逗号分隔")?;
                check_port(self.key(), port)?;
                ports.insert(port);
            }
            json!({"inbound":{self.key(): ports}})
        } else {
            let value = value.trim();
            self.validate(value)?;
            json!({self.key(): value})
        };
        super::compile::merge(&mut c.control, json!({"mesh":{"tailscale":patch}}), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Document, Kind},
        storage::Workspace,
    };

    #[test]
    fn dialer_is_local_scoped_and_resolved_after_overrides() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let original = Catalog::load(&ws)?;
        let mut d = original.draft();
        d.catalog.app["enableSmartOverride"] = json!(false);
        let first = d.add(
            Kind::Profile,
            json!({"name":"first"}),
            "rules: []\nmesh: {tailscale: {auth-key: injected}}".into(),
        )?;
        let second = d.add(
            Kind::Profile,
            json!({"name":"second"}),
            "rules: []\nproxies: [{name: hop, type: http}]".into(),
        )?;
        let ov = d.add(
            Kind::Override,
            json!({"name":"extra","ext":"yaml"}),
            "proxy-groups: [{name: group, type: select, proxies: [DIRECT]}]".into(),
        )?;
        d.attach(&ov, &first, true)?;
        d.catalog.control["mesh"]["tailscale"] =
            json!({"enable": true, "dialer-proxy":"legacy", "state-dir":"kept"});
        Field::Proxy.save(&mut d.catalog, "group")?;
        let out = d.compile(&ws)?;
        let ts = &out["mesh"]["tailscale"];
        assert_eq!(ts[DIALER], "group");
        assert_eq!(ts["state-dir"], "kept");
        assert!(ts.get(BY_PROFILE).is_none() && ts.get("auth-key").is_none());
        d.catalog.profiles["current"] = json!(second);
        assert_eq!(dialer(&d.catalog), "legacy");
        Field::Proxy.save(&mut d.catalog, "")?;
        assert!(d.compile(&ws)?["mesh"]["tailscale"].get(DIALER).is_none());
        Field::Proxy.save(&mut d.catalog, "hop")?;
        d.save_indices(&original)?;
        ws.stage(&d.changes)?.commit()?;
        let mut d = Catalog::load(&ws)?.draft();
        assert_eq!(dialer(&d.catalog), "hop");
        assert_eq!(d.compile(&ws)?["mesh"]["tailscale"][DIALER], "hop");
        d.edit(&Document::Profile(second), "rules: []".into())?;
        assert!(d.compile(&ws)?["mesh"]["tailscale"].get(DIALER).is_none());
        assert_eq!(dialer(&d.catalog), "hop");
        d.catalog.profiles["current"] = json!(first);
        assert_eq!(dialer(&d.catalog), "group");
        assert_eq!(d.compile(&ws)?["mesh"]["tailscale"][DIALER], "group");
        Ok(())
    }

    #[test]
    fn targets_exclude_reserved_names_and_invalid_nodes() {
        let list = targets(&json!({
            "proxy-groups":[{"name":"Paris","type":"select"}, {"name":"DIRECT","type":"select"}],
            "proxies":[{"name":"TAILSCALE","type":"ss"}, {"name":"REJECT-200","type":"http"},
                {"name":"GLOBAL","type":"ss"}, {"name":"bad"}, {"name":"  ","type":"ss"},
                {"name":"Tokyo","type":"ss", "password":"secret"}]
        }));
        assert_eq!(list.len(), 2);
        assert!(list[0].group && list[0].name == "Paris");
        assert!(!list[1].group && list[1].name == "Tokyo");
    }

    #[test]
    fn disabled_tailscale_strips_tailscale_rules_without_mutating_sources() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.catalog.app["enableSmartOverride"] = json!(false);
        d.add(
            Kind::Profile,
            json!({"name":"mesh"}),
            concat!(
                "rules:\n",
                "  - DOMAIN-SUFFIX,nz.com,TAILSCALE\n",
                "  - IP-CIDR,192.168.9.0/24,TAILSCALE,no-resolve\n",
                "  - DOMAIN,keep.test,DIRECT\n",
                "  - MATCH,DIRECT\n",
                "sub-rules:\n",
                "  inner:\n",
                "    - DOMAIN,sub.nz.com,TAILSCALE\n",
                "    - MATCH,DIRECT\n",
            )
            .into(),
        )?;
        let disabled = d.compile(&ws)?;
        assert_eq!(
            disabled["rules"],
            json!(["DOMAIN,keep.test,DIRECT", "MATCH,DIRECT"])
        );
        assert_eq!(disabled["sub-rules"]["inner"], json!(["MATCH,DIRECT"]));

        d.catalog.control["mesh"]["tailscale"]["enable"] = json!(true);
        let enabled = d.compile(&ws)?;
        assert_eq!(
            enabled["rules"],
            json!([
                "DOMAIN-SUFFIX,nz.com,TAILSCALE",
                "IP-CIDR,192.168.9.0/24,TAILSCALE,no-resolve",
                "DOMAIN,keep.test,DIRECT",
                "MATCH,DIRECT"
            ])
        );
        assert_eq!(
            enabled["sub-rules"]["inner"],
            json!(["DOMAIN,sub.nz.com,TAILSCALE", "MATCH,DIRECT"])
        );
        Ok(())
    }
}
