//! Device-local MITM settings stored in `concord.yaml`.
//! Never merged from subscriptions/overrides and excluded from backups.
use super::{Catalog, array, parse, string, yaml};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::collections::HashSet;

/// Device-local option controlling whether TLS decryption is allowed when the
/// host OS does not trust the local MITM CA. Stripped before handing YAML to Concord.
pub const DECRYPT_UNTRUSTED: &str = "decrypt-untrusted";
pub const MODULES_SUBDIR: &str = "modules";

pub fn enabled(control: &Value) -> bool {
    control["mitm"]["enable"] == true
}

pub fn decrypt_tls(control: &Value) -> bool {
    control["mitm"]["decrypt-tls"].as_bool().unwrap_or(true)
}

pub fn decrypt_untrusted(control: &Value) -> bool {
    control["mitm"][DECRYPT_UNTRUSTED] == true
}

pub fn auto_quic_block(control: &Value) -> bool {
    control["mitm"]["auto-quic-block"].as_bool().unwrap_or(true)
}

pub fn h2(control: &Value) -> bool {
    control["mitm"]["h2"] == true
}

pub fn skip_server_cert_verify(control: &Value) -> bool {
    control["mitm"]["skip-server-cert-verify"] == true
}

pub fn hostnames(control: &Value) -> Vec<String> {
    string_list(&control["mitm"], "hostname")
}

pub fn hostnames_disabled(control: &Value) -> Vec<String> {
    string_list(&control["mitm"], "hostname-disabled")
}

pub fn skip_verify_hostnames(control: &Value) -> Vec<String> {
    string_list(&control["mitm"], "skip-server-cert-verify-hostname")
}

pub fn modules(control: &Value) -> &[Value] {
    array(&control["mitm"], "modules")
}

pub fn module_policy(control: &Value) -> Vec<(String, String)> {
    control["mitm"]["module-policy"]
        .as_object()
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

fn string_list(section: &Value, key: &str) -> Vec<String> {
    array(section, key)
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn resolve(profile: &mut Value) -> Result<()> {
    if let Some(mitm) = profile.get_mut("mitm").and_then(Value::as_object_mut) {
        mitm.shift_remove(DECRYPT_UNTRUSTED);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Field {
    Hostname,
    HostnameDisabled,
    SkipVerifyHostname,
    ModulePolicy,
}

impl Field {
    pub fn key(self) -> &'static str {
        match self {
            Self::Hostname => "hostname",
            Self::HostnameDisabled => "hostname-disabled",
            Self::SkipVerifyHostname => "skip-server-cert-verify-hostname",
            Self::ModulePolicy => "module-policy",
        }
    }

    pub fn format(self, control: &Value) -> String {
        match self {
            Self::Hostname => hostnames(control).join("\n"),
            Self::HostnameDisabled => hostnames_disabled(control).join("\n"),
            Self::SkipVerifyHostname => skip_verify_hostnames(control).join("\n"),
            Self::ModulePolicy => module_policy(control)
                .into_iter()
                .map(|(k, v)| format!("{k} = {v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    pub fn save(self, c: &mut Catalog, raw: &str) -> Result<()> {
        let value = match self {
            Self::Hostname | Self::HostnameDisabled | Self::SkipVerifyHostname => Value::Array(
                parse_host_list(raw)?
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
            Self::ModulePolicy => Value::Object(parse_policy_map(raw)?),
        };
        super::compile::merge(&mut c.control, json!({"mitm": {self.key(): value}}), false)
    }
}

pub fn parse_host_list(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for part in trimmed.split([',', '，']) {
            let entry = part.trim();
            if entry.is_empty() {
                continue;
            }
            ensure!(
                entry.len() <= 256 && !entry.chars().any(|c| c.is_control() || c.is_whitespace()),
                "主机名条目「{entry}」包含无效字符或过长"
            );
            ensure!(out.len() < 4096, "主机名条目数量不能超过 4096");
            if seen.insert(entry.to_ascii_lowercase()) {
                out.push(entry.to_owned());
            }
        }
    }
    Ok(out)
}

pub fn parse_policy_map(raw: &str) -> Result<Map<String, Value>> {
    let mut map = Map::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) else {
            bail!(
                "第 {} 行格式有误，请使用「模块策略 = 节点或代理组」",
                idx + 1
            );
        };
        let key = k.trim();
        let val = v.trim();
        ensure!(
            !key.is_empty()
                && !val.is_empty()
                && key.chars().count() <= 120
                && val.chars().count() <= 160
                && !key.chars().any(char::is_control)
                && !val.chars().any(char::is_control),
            "第 {} 行策略映射无效，请检查名称与长度",
            idx + 1
        );
        ensure!(map.len() < 512, "策略映射数量不能超过 512");
        map.insert(key.to_owned(), json!(val));
    }
    Ok(map)
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ModuleSource {
    Path(String),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModuleDraft {
    pub name: String,
    pub enabled: bool,
    pub source: ModuleSource,
    pub arguments: String,
    pub user_agent: String,
}

impl ModuleDraft {
    pub fn empty_inline() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            source: ModuleSource::Text(String::new()),
            arguments: String::new(),
            user_agent: String::new(),
        }
    }

    pub fn from_value(v: &Value) -> Self {
        let source = if let Some(path) = v["path"].as_str().filter(|s| !s.trim().is_empty()) {
            ModuleSource::Path(path.to_owned())
        } else {
            ModuleSource::Text(string(v, "text").to_owned())
        };
        let arguments = if let Some(obj) = v.get("arguments").and_then(Value::as_object)
            && !obj.is_empty()
        {
            yaml(&Value::Object(obj.clone()))
                .unwrap_or_default()
                .trim_end()
                .to_owned()
        } else {
            String::new()
        };
        Self {
            name: string(v, "name").to_owned(),
            enabled: v["enabled"].as_bool().unwrap_or(true),
            source,
            arguments,
            user_agent: string(v, "user-agent").to_owned(),
        }
    }
}

fn validate_module_path(path: &str) -> Result<String> {
    let clean = path.trim().replace('\\', "/");
    ensure!(
        !clean.is_empty()
            && clean.len() <= 240
            && !clean.starts_with('/')
            && !clean.starts_with('.')
            && !clean.contains(':')
            && !clean.chars().any(char::is_control)
            && clean
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != ".."),
        "模块路径应为工作目录 mitm/ 下的相对路径，例如 modules/example.sgmodule"
    );
    Ok(clean)
}

fn parse_module_arguments(raw: &str) -> Result<Option<Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(parsed) = parse(trimmed)
        && parsed.is_object()
    {
        return Ok(Some(parsed));
    }
    let mut map = Map::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            bail!(
                "参数第 {} 行格式有误，请使用 YAML 映射或「键 = 值」格式",
                idx + 1
            );
        };
        let key = k.trim();
        ensure!(
            !key.is_empty() && !key.chars().any(char::is_control),
            "参数第 {} 行键名无效",
            idx + 1
        );
        map.insert(key.to_owned(), json!(v.trim()));
    }
    ensure!(!map.is_empty(), "模块参数应为键值对映射");
    Ok(Some(Value::Object(map)))
}

pub fn infer_module_name(text: &str, fallback_stem: &str) -> String {
    for line in text.lines().take(24) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("#!name")
            .or_else(|| trimmed.strip_prefix("#!NAME"))
            && let Some((_, val)) = rest.split_once('=')
        {
            let candidate = val.trim();
            if !candidate.is_empty() && candidate.chars().count() <= 80 {
                return candidate.to_owned();
            }
        }
    }
    let stem = fallback_stem.trim();
    if !stem.is_empty() {
        stem.chars().take(80).collect()
    } else {
        "local-module".to_owned()
    }
}

pub fn unique_module_name(existing: &[Value], preferred: &str) -> String {
    let base = preferred.trim();
    let base = if base.is_empty() {
        "local-module"
    } else {
        base
    };
    let taken = |name: &str| {
        existing
            .iter()
            .any(|item| string(item, "name").eq_ignore_ascii_case(name))
    };
    if !taken(base) {
        return base.to_owned();
    }
    for n in 2..=9999 {
        let candidate = format!("{base} {n}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", uuid::Uuid::new_v4().simple())
}

pub fn safe_module_filename(stem: &str, ext: &str) -> String {
    let mut base: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    let base = base.trim_matches(['-', '.']);
    let base = if base.is_empty() {
        "module".to_owned()
    } else {
        base.chars().take(64).collect()
    };
    let clean_ext: String = ext
        .trim_start_matches('.')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let ext = if clean_ext.is_empty() {
        "sgmodule".to_owned()
    } else {
        clean_ext.to_ascii_lowercase()
    };
    format!("{base}.{ext}")
}

fn ensure_mitm_modules_mut(c: &mut Catalog) -> Result<&mut Vec<Value>> {
    if !c.control["mitm"].is_object() {
        c.control["mitm"] = json!({});
    }
    if !c.control["mitm"]["modules"].is_array() {
        c.control["mitm"]["modules"] = json!([]);
    }
    c.control["mitm"]["modules"]
        .as_array_mut()
        .context("mitm.modules 应为列表")
}

pub fn save_module(c: &mut Catalog, index: Option<usize>, draft: ModuleDraft) -> Result<()> {
    let name = draft.name.trim();
    ensure!(
        !name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control),
        "模块名称需为 1 至 80 个字符"
    );
    let user_agent = draft.user_agent.trim();
    ensure!(
        user_agent.chars().count() <= 256 && !user_agent.chars().any(char::is_control),
        "User-Agent 格式无效或过长"
    );
    let arguments = parse_module_arguments(&draft.arguments)?;
    let list = ensure_mitm_modules_mut(c)?;
    if let Some(i) = index {
        ensure!(i < list.len(), "模块不存在，请刷新页面后重试");
    } else {
        ensure!(list.len() < 4096, "模块数量已达上限");
    }
    ensure!(
        !list.iter().enumerate().any(|(i, item)| {
            Some(i) != index && string(item, "name").eq_ignore_ascii_case(name)
        }),
        "已存在同名模块「{name}」，请换一个名称"
    );
    let mut entry = index
        .and_then(|i| list.get(i).cloned())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let obj = entry.as_object_mut().expect("object entry");
    obj.insert("name".into(), json!(name));
    obj.insert("enabled".into(), json!(draft.enabled));
    match draft.source {
        ModuleSource::Path(path) => {
            let clean = validate_module_path(&path)?;
            obj.shift_remove("text");
            obj.insert("path".into(), json!(clean));
        }
        ModuleSource::Text(text) => {
            ensure!(!text.trim().is_empty(), "模块内容不能为空");
            ensure!(text.len() <= 2 * 1024 * 1024, "模块内容不能超过 2 MiB");
            obj.shift_remove("path");
            obj.insert("text".into(), json!(text));
        }
    }
    match arguments {
        Some(args) => {
            obj.insert("arguments".into(), args);
        }
        None => {
            obj.shift_remove("arguments");
        }
    }
    if user_agent.is_empty() {
        obj.shift_remove("user-agent");
    } else {
        obj.insert("user-agent".into(), json!(user_agent));
    }
    if let Some(i) = index {
        list[i] = entry;
    } else {
        list.push(entry);
    }
    Ok(())
}

pub fn toggle_module(c: &mut Catalog, index: usize, on: bool) -> Result<()> {
    let list = ensure_mitm_modules_mut(c)?;
    let entry = list
        .get_mut(index)
        .and_then(Value::as_object_mut)
        .context("模块不存在，请刷新页面后重试")?;
    entry.insert("enabled".into(), json!(on));
    Ok(())
}

pub fn remove_module(c: &mut Catalog, index: usize) -> Result<String> {
    let list = ensure_mitm_modules_mut(c)?;
    ensure!(index < list.len(), "模块不存在，请刷新页面后重试");
    let removed = list.remove(index);
    Ok(string(&removed, "name").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Workspace;

    #[test]
    fn host_list_and_policy_parsing_validate_and_deduplicate() -> Result<()> {
        let hosts = parse_host_list(
            "# comment\n*.example.com, -login.example.com\napi.example.net:8443，*.EXAMPLE.COM\n",
        )?;
        assert_eq!(
            hosts,
            vec![
                "*.example.com",
                "-login.example.com",
                "api.example.net:8443"
            ]
        );
        assert!(parse_host_list("bad host.com").is_err());

        let policy = parse_policy_map("# map\nPROXY = 节点选择\nDIRECT: DIRECT\n")?;
        assert_eq!(policy["PROXY"], "节点选择");
        assert_eq!(policy["DIRECT"], "DIRECT");
        assert!(parse_policy_map("broken line").is_err());
        Ok(())
    }

    #[test]
    fn module_crud_preserves_unknown_fields_and_strips_decrypt_untrusted_on_compile() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.add(
            crate::config::Kind::Profile,
            json!({"name": "p"}),
            "rules: [MATCH, DIRECT]".into(),
        )?;
        d.catalog.control["mitm"] = json!({
            "enable": true,
            "decrypt-untrusted": true,
            "auto-quic-block": true,
            "h2": true,
            "skip-server-cert-verify": false,
            "modules": [{
                "name": "Existing",
                "path": "modules/existing.sgmodule",
                "enabled": true,
                "attachments": {"a.js": "a.js"}
            }]
        });
        Field::Hostname.save(&mut d.catalog, "*.example.com\n-secret.example.com")?;
        Field::HostnameDisabled.save(&mut d.catalog, "ignore.example.com")?;
        Field::ModulePolicy.save(&mut d.catalog, "PROXY = 节点选择")?;

        save_module(
            &mut d.catalog,
            Some(0),
            ModuleDraft {
                name: "Existing".into(),
                enabled: false,
                source: ModuleSource::Path("modules/existing.sgmodule".into()),
                arguments: "region: us".into(),
                user_agent: "Test/1.0".into(),
            },
        )?;
        assert_eq!(
            d.catalog.control["mitm"]["modules"][0]["attachments"]["a.js"],
            "a.js"
        );
        assert_eq!(
            d.catalog.control["mitm"]["modules"][0]["arguments"]["region"],
            "us"
        );
        assert_eq!(d.catalog.control["mitm"]["modules"][0]["enabled"], false);

        toggle_module(&mut d.catalog, 0, true)?;
        assert_eq!(d.catalog.control["mitm"]["modules"][0]["enabled"], true);

        let compiled = d.compile(&ws)?;
        assert!(compiled["mitm"].get(DECRYPT_UNTRUSTED).is_none());
        assert_eq!(compiled["mitm"]["enable"], true);
        assert_eq!(compiled["mitm"]["h2"], true);
        assert_eq!(
            compiled["mitm"]["hostname"],
            json!(["*.example.com", "-secret.example.com"])
        );
        assert_eq!(
            compiled["mitm"]["hostname-disabled"],
            json!(["ignore.example.com"])
        );
        assert_eq!(
            compiled["mitm"]["module-policy"],
            json!({"PROXY": "节点选择"})
        );
        assert!(decrypt_untrusted(&d.catalog.control));

        let removed = remove_module(&mut d.catalog, 0)?;
        assert_eq!(removed, "Existing");
        assert!(modules(&d.catalog.control).is_empty());
        Ok(())
    }

    #[test]
    fn infer_module_name_and_safe_filename() {
        assert_eq!(
            infer_module_name("#!name=YouTube AdBlock\n#!desc=test\n[MITM]\n", "yt"),
            "YouTube AdBlock"
        );
        assert_eq!(
            infer_module_name("[MITM]\nhostname = a.com", "my-mod"),
            "my-mod"
        );
        assert_eq!(
            safe_module_filename("My Module (v2)!", "sgmodule"),
            "My-Module-v2.sgmodule"
        );
        assert_eq!(safe_module_filename("中文模块", ""), "module.sgmodule");
    }
}
