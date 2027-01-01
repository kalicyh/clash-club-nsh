use super::{Catalog, array, string, valid_name};
use anyhow::{Context, Result, ensure};
use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use std::collections::HashSet;

pub const FLCLASH_VERSION: &str = "0.9.7";

pub const CLASH_PARTY: &str = concat!(
    "mihomo.party/v",
    env!("CLASH_CLUB_VERSION"),
    " (clash.meta)"
);

pub const MIHOMO: &str = "Mihomo";
pub const V2RAYN: &str = "v2rayN/7.13.8";
pub const SHADOWROCKET: &str = "Shadowrocket/2400";

pub const BUILT_INS: [(&str, &str); 5] = [
    ("flclash", "FlClash"),
    ("clash-party", "Clash Party"),
    ("mihomo", "Mihomo"),
    ("v2rayn", "v2rayN"),
    ("shadowrocket", "Shadowrocket"),
];

pub fn flclash() -> String {
    // Matches FlClash (pubspec.yaml 0.9.7 + lib/common/package.dart):
    // '${constant.appName}/v$version clash-verge Platform/${Platform.operatingSystem}'
    format!(
        "FlClash/v{FLCLASH_VERSION} clash-verge Platform/{}",
        std::env::consts::OS
    )
}

pub fn default_agent() -> String {
    flclash()
}

pub fn fallback_agents() -> [String; 2] {
    [CLASH_PARTY.to_owned(), MIHOMO.to_owned()]
}

pub fn saved(app: &Value) -> &[Value] {
    array(app, "userAgentPresets")
}

pub fn preset<'a>(app: &'a Value, id: &str) -> Option<&'a Value> {
    saved(app).iter().find(|entry| string(entry, "id") == id)
}

pub fn value(app: &Value, id: &str) -> Option<String> {
    match id {
        "flclash" => Some(flclash()),
        "clash-party" => Some(CLASH_PARTY.into()),
        "mihomo" => Some(MIHOMO.into()),
        "v2rayn" => Some(V2RAYN.into()),
        "shadowrocket" => Some(SHADOWROCKET.into()),
        "" => None,
        _ => preset(app, id).and_then(|entry| nonempty(entry, "value")),
    }
}

pub fn resolve(app: &Value, id_or_raw: &str) -> Option<String> {
    let trimmed = id_or_raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    value(app, trimmed).or_else(|| Some(trimmed.to_owned()))
}

pub fn label(app: &Value, id_or_raw: &str) -> String {
    let trimmed = id_or_raw.trim();
    if let Some((_, name)) = BUILT_INS.into_iter().find(|(key, _)| *key == trimmed) {
        return name.into();
    }
    if let Some(entry) = preset(app, trimmed) {
        let name = string(entry, "name");
        if !name.is_empty() {
            return name.into();
        }
    }
    trimmed.into()
}

fn nonempty(entry: &Value, key: &str) -> Option<String> {
    let text = string(entry, key);
    (!text.is_empty()).then(|| text.to_owned())
}

pub fn selected(app: &Value) -> &str {
    match string(app, "userAgentPreset") {
        "" if !string(app, "userAgent").is_empty() => "legacy",
        "" => "auto",
        id => id,
    }
}

pub fn effective(catalog: &Catalog, item: &Value) -> Option<String> {
    let app = &catalog.app;
    value(app, string(item, "userAgentPreset"))
        .or_else(|| nonempty(item, "userAgent"))
        .or_else(|| match selected(app) {
            "auto" => None,
            id => value(app, id).or_else(|| nonempty(app, "userAgent")),
        })
}

/// Resolve the configured multi-UA list for a profile item into `(label, ua_value)` pairs.
/// Returns empty when multi-UA concurrent fetching is disabled on this item.
pub fn multi_agents(catalog: &Catalog, item: &Value) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in array(item, "multiUserAgents") {
        let Some(raw) = entry.as_str() else {
            continue;
        };
        let Some(ua) = resolve(&catalog.app, raw) else {
            continue;
        };
        if seen.insert(ua.clone()) {
            out.push((label(&catalog.app, raw), ua));
        }
    }
    out
}

pub fn save(app: &mut Value, id: Option<&str>, name: &str, value: &str) -> Result<()> {
    let name = valid_name(name)?;
    let value = value.trim();
    ensure!(
        !value.is_empty()
            && HeaderValue::from_str(value).is_ok_and(|header| header.to_str().is_ok()),
        "请输入有效的 User-Agent 请求头"
    );
    let mut entries = saved(app).to_vec();
    if let Some(id) = id {
        let entry = entries
            .iter_mut()
            .find(|entry| string(entry, "id") == id)
            .context("此 User-Agent 预设已不存在")?;
        entry["name"] = json!(name);
        entry["value"] = json!(value);
    } else {
        entries.push(json!({"id":uuid::Uuid::new_v4().to_string(),"name":name,"value":value}));
    }
    app["userAgentPresets"] = json!(entries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_presets_follow_edits_and_subscription_override() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let workspace = crate::storage::Workspace::open(dir.path().into())?;
        let mut c = Catalog::load(&workspace)?;
        c.app["userAgent"] = json!("Legacy-Agent");
        assert_eq!(effective(&c, &Value::Null).as_deref(), Some("Legacy-Agent"));
        save(&mut c.app, None, "Example", "First-Agent")?;
        let id = string(&saved(&c.app)[0], "id").to_owned();
        c.app["userAgentPreset"] = json!(id);
        assert_eq!(effective(&c, &Value::Null).as_deref(), Some("First-Agent"));
        assert_eq!(
            effective(&c, &json!({"userAgent":"Per-Subscription"})).as_deref(),
            Some("Per-Subscription")
        );
        save(&mut c.app, Some(&id), "Updated", "Second-Agent")?;
        c.app["userAgentPreset"] = json!("auto");
        assert_eq!(effective(&c, &Value::Null), None);
        assert_eq!(
            effective(&c, &json!({"userAgentPreset":id})).as_deref(),
            Some("Second-Agent")
        );
        assert_eq!(
            default_agent(),
            format!(
                "FlClash/v0.9.7 clash-verge Platform/{}",
                std::env::consts::OS
            )
        );
        assert_eq!(
            effective(&c, &json!({"userAgentPreset":"flclash"})),
            Some(flclash())
        );
        assert_eq!(
            effective(&c, &json!({"userAgentPreset":"mihomo"})).as_deref(),
            Some("Mihomo")
        );
        assert_eq!(
            multi_agents(
                &c,
                &json!({"multiUserAgents":["flclash","clash-party","flclash",id]})
            ),
            vec![
                ("FlClash".into(), flclash()),
                ("Clash Party".into(), CLASH_PARTY.into()),
                ("Updated".into(), "Second-Agent".into()),
            ]
        );
        assert!(save(&mut c.app, None, "Invalid", "Line\nBreak").is_err());
        assert_eq!(saved(&c.app).len(), 1);
        Ok(())
    }
}
