//! Clash Party's four YAML catalogues and the documents they reference.
//! Preserve unknown settings so users can go back to the Electron client.
pub mod aggregate;
pub mod backup;
pub mod compile;
pub mod core;
pub mod local;
pub mod mesh;
pub mod mitm;
mod removal;
pub mod rule_edits;
pub(crate) use removal::Removal;
pub mod subscription;
pub mod subscription_merge;
pub mod user_agent;
pub mod wireguard;

use crate::storage::{Changes, Workspace, checked_id};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashSet;

// These two sections can join an account, run scripts or record traffic.
// They belong to this device's control document, never to a profile or backup.
pub(super) const DEVICE_SECTIONS: [&str; 2] = ["mesh", "mitm"];

pub fn parse(text: &str) -> Result<Value> {
    let input = text.trim_start_matches('\u{feff}');
    let value: Value = serde_saphyr::from_str(input).map_err(|e| {
        if let Some(loc) = e.location() {
            anyhow::anyhow!(
                "YAML 格式错误，第 {} 行，第 {} 列",
                loc.line(),
                loc.column()
            )
        } else {
            anyhow::anyhow!("无法读取 YAML，请检查格式")
        }
    })?;
    ensure!(value.is_object(), "YAML 顶层必须是映射");
    Ok(value)
}

pub fn yaml(value: &Value) -> Result<String> {
    serde_saphyr::to_string(value).map_err(|_| anyhow::anyhow!("无法生成 YAML"))
}

pub fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

pub fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}

pub fn valid_name(name: &str) -> Result<&str> {
    let name = name.trim();
    ensure!(
        !name.is_empty() && name.chars().count() <= 160 && !name.contains(['\n', '\r']),
        "请输入有效名称"
    );
    Ok(name)
}

fn defaults() -> Value {
    json!({
        "core":core::ID,"controlDns":false,"lanDnsToSystem":true,"controlSniff":true,"enableTrafficLogger":true,
        "sysProxy":{"enable":false,"mode":"manual"},"mcpEnabled":false,"mcpAllowWrites":false,
        "mcpPort":28765,"appTheme":"system","subscriptionTimeout":30000,"autoStartCore":true,
        "silentStart":false,"loginSystemProxy":false,"loginTun":false,"uiIdleExit":"30s",
        "autoCloseConnection":true,"autoCloseConnectionOnlyGroup":true,"enableSmartOverride":false,"autoCheckUpdate":true,"skippedUpdateTag":"",
        "proxyDisplayOrder":"delay","hideUnavailableProxies":true
    })
}

pub fn recommended_dns() -> Value {
    json!({
        "enable": true,
        "ipv6": false,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "use-hosts": true,
        "use-system-hosts": true,
        "respect-rules": true,
        "fake-ip-filter": [
            "+.lan",
            "+.local",
            "+.home.arpa",
            "time.*.com",
            "ntp.*.com",
            "*.msftconnecttest.com",
            "*.msftncsi.com",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "+.market.xiaomi.com",
            "+.ts.net"
        ],
        "default-nameserver": [
            "223.5.5.5",
            "119.29.29.29"
        ],
        "nameserver": [
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query"
        ],
        "direct-nameserver": [
            "https://doh.pub/dns-query",
            "https://dns.alidns.com/dns-query"
        ],
        "proxy-server-nameserver": [
            "https://doh.pub/dns-query",
            "https://dns.alidns.com/dns-query"
        ],
        "fallback": []
    })
}

pub(crate) const CONTROL_FILE: &str = "concord.yaml";
const LEGACY_CONTROL_FILE: &str = "mihomo.yaml";
const TUN_DEVICE: &str = if cfg!(target_os = "macos") {
    "utun1500"
} else {
    "Concord"
};
const TUN_MTU: u16 = if cfg!(target_os = "macos") {
    9000
} else {
    1500
};

fn control_defaults() -> Value {
    json!({
        "mode":"rule","ipv6":true,"mixed-port":7890,"socks-port":7891,"port":7892,"redir-port":0,
        "tproxy-port":0,"allow-lan":false,"bind-address":"*","unified-delay":true,"tcp-concurrent":true,
        "log-level":"info","find-process-mode":"always","profile":{"store-selected":true,"store-fake-ip":true},
        "tun":{"enable":false,"stack":"mixed","auto-route":true,"auto-detect-interface":true,
           "auto-redirect":false,"device":TUN_DEVICE,
           "dns-hijack":["any:53"],"route-exclude-address":[],"mtu":TUN_MTU},
        "dns":recommended_dns(),
        "sniffer":{"enable":true,"parse-pure-ip":true,"force-dns-mapping":true,
          "override-destination":false,"sniff":{"HTTP":{"ports":[80,443],"override-destination":false},
             "TLS":{"ports":[443]}},
           "skip-domain":["+.push.apple.com"],"skip-dst-address":["91.105.192.0/23","91.108.4.0/22",
            "91.108.8.0/21","91.108.16.0/21","91.108.56.0/22","95.161.64.0/20",
            "149.154.160.0/20","185.76.151.0/24","2001:67c:4e8::/48","2001:b28:f23c::/47",
            "2001:b28:f23f::/48","2a0a:f280:203::/48"]}
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OverrideScope {
    None,
    Subscription,
    Global,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Profile,
    Override,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Catalog {
    pub app: Value,
    pub control: Value,
    pub profiles: Value,
    pub overrides: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Document {
    Profile(String),
    Override(String),
    Rules(String),
    GlobalRules,
    Control,
    App,
    Runtime,
}

#[derive(Clone)]
pub struct Draft {
    pub catalog: Catalog,
    pub changes: Changes,
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn migrate_sidebar(app: &mut Value) -> bool {
    let mut changed = false;
    if let Some(order) = app.get_mut("siderOrder").and_then(Value::as_array_mut) {
        let mut has_core = order.iter().any(|item| item == core::ID);
        order.retain_mut(|item| {
            if item != "mihomo" {
                return true;
            }
            changed = true;
            if has_core {
                return false;
            }
            *item = json!(core::ID);
            has_core = true;
            true
        });
    }
    if app["lastSelectedSiderCard"] == "mihomo" {
        app["lastSelectedSiderCard"] = json!(core::ID);
        changed = true;
    }
    changed
}

impl Catalog {
    pub fn load(ws: &Workspace) -> Result<Self> {
        Self::load_inner(ws, false)
    }

    pub(crate) fn load_for_service(ws: &Workspace) -> Result<Self> {
        Self::load_inner(ws, true)
    }

    fn load_inner(ws: &Workspace, persist_migrations: bool) -> Result<Self> {
        let load = |name: &str, mut d: Value| -> Result<Value> {
            if let Some(text) = ws.read(name)? {
                let v = parse(&text).with_context(|| format!("无法读取 {name}"))?;
                // Older Smart users inherited automatic group conversion. New
                // installations and Concord users keep the subscription's original groups.
                if name == "config.yaml"
                    && (v["core"] == "mihomo-smart" || v["enableSmartCore"] == true)
                {
                    d["enableSmartOverride"] = json!(true);
                }
                compile::merge(&mut d, v, false)?;
            }
            Ok(d)
        };
        let control_file = if ws.root.join(CONTROL_FILE).try_exists()? {
            CONTROL_FILE
        } else {
            LEGACY_CONTROL_FILE
        };
        let mut c = Self {
            app: load("config.yaml", defaults())?,
            control: load(control_file, control_defaults())?,
            profiles: load("profile.yaml", json!({"items":[]}))?,
            overrides: load("override.yaml", json!({"items":[]}))?,
        };
        compile::migrate_system_dns(&mut c.control);
        if control_file == LEGACY_CONTROL_FILE && c.control["tun"]["device"] == "Mihomo" {
            c.control["tun"]["device"] = json!(TUN_DEVICE);
        }
        if c.app["core"] != core::ID {
            c.app["core"] = json!(core::ID);
        }
        let sidebar_changed = migrate_sidebar(&mut c.app);
        c.migrate_sources();
        c.validate()?;
        if persist_migrations {
            let mut changes = Changes::new();
            if sidebar_changed {
                changes.insert("config.yaml".into(), Some(yaml(&c.app)?));
            }
            if control_file == LEGACY_CONTROL_FILE
                && ws.root.join(LEGACY_CONTROL_FILE).try_exists()?
            {
                changes.insert(CONTROL_FILE.into(), Some(yaml(&c.control)?));
            }
            let mut draft = c.draft();
            draft.migrate_subscription_rules(ws)?;
            draft.refresh_override_kinds(ws);
            draft.save_indices(&c)?;
            changes.extend(draft.changes);
            if !changes.is_empty() {
                ws.stage(&changes)?.commit()?;
            }
            c = draft.catalog;
        }
        Ok(c)
    }

    fn migrate_sources(&mut self) {
        // Old relative downloads only worked while the bundled server was
        // running. Keep the last YAML and its existing ID, overrides and rules.
        for index in [&mut self.profiles, &mut self.overrides] {
            if let Some(items) = index["items"].as_array_mut() {
                for item in items {
                    let Some(obj) = item.as_object_mut() else {
                        continue;
                    };
                    if obj.shift_remove("substore") == Some(Value::Bool(true))
                        && obj
                            .get("url")
                            .and_then(Value::as_str)
                            .is_some_and(|url| url.starts_with('/'))
                    {
                        obj.shift_remove("url");
                        obj.insert("type".into(), json!("local"));
                        obj.insert("autoUpdate".into(), json!(false));
                    }
                }
            }
        }
        if let Some(app) = self.app.as_object_mut() {
            app.retain(|key, _| {
                !key.starts_with("subStore")
                    && !matches!(
                        key.as_str(),
                        "substoreCardStatus"
                            | "useSubStore"
                            | "useCustomSubStore"
                            | "customSubStoreUrl"
                            | "useProxyInSubStore"
                    )
            });
        }
    }

    pub fn validate(&self) -> Result<()> {
        for index in [&self.profiles, &self.overrides] {
            let mut ids = HashSet::new();
            for item in index["items"].as_array().context("配置列表应为数组")? {
                let id = checked_id(string(item, "id"))?;
                ensure!(ids.insert(id.to_ascii_lowercase()), "配置标识重复");
                if let Some(ext) = item.get("ext") {
                    ensure!(
                        matches!(ext.as_str(), Some("js" | "yaml")),
                        "不支持的覆写格式"
                    );
                }
                if let Some(ids) = item.get("override") {
                    for ov in ids.as_array().context("覆写列表格式有误")? {
                        checked_id(ov.as_str().context("无效的覆写标识")?)?;
                    }
                }
            }
        }
        for item in self
            .items(Kind::Profile)
            .iter()
            .filter(|p| aggregate::is_aggregate(p))
        {
            aggregate::validate(self, &aggregate::sources(item)?)?;
        }
        for item in self.items(Kind::Profile) {
            if let Some(id) = item.get("ruleOverride") {
                let id = id.as_str().context("规则覆写绑定格式有误")?;
                ensure!(
                    rule_edits::bindable(self.item(Kind::Override, id)?),
                    "请选择本地 YAML 覆写"
                );
            }
        }
        if !self.current().is_empty() && self.current() != "default" {
            self.item(Kind::Profile, self.current())
                .context("当前订阅不存在")?;
        }
        ensure!(self.app["sysProxy"].is_object(), "系统代理配置应为映射");
        for key in ["tun", "dns", "sniffer"] {
            ensure!(self.control[key].is_object(), "{key} 应为映射");
        }
        ensure!(
            matches!(string(&self.control, "mode"), "rule" | "global" | "direct"),
            "无效的代理模式"
        );
        let mut ports = HashSet::new();
        for key in [
            "mixed-port",
            "port",
            "socks-port",
            "redir-port",
            "tproxy-port",
        ] {
            let p = self.control[key]
                .as_u64()
                .filter(|n| *n <= 65535)
                .with_context(|| format!("无效的 {key} 端口"))?;
            ensure!(p == 0 || ports.insert(p), "端口 {p} 被重复使用");
        }
        Ok(())
    }

    pub fn core(&self) -> &str {
        core::ID
    }

    pub fn has_profile(&self) -> bool {
        !matches!(self.current(), "" | "default")
            && self.item(Kind::Profile, self.current()).is_ok()
    }

    pub fn current(&self) -> &str {
        string(&self.profiles, "current")
    }
    pub fn items(&self, kind: Kind) -> &[Value] {
        array(
            match kind {
                Kind::Profile => &self.profiles,
                Kind::Override => &self.overrides,
            },
            "items",
        )
    }
    fn items_mut(&mut self, kind: Kind) -> &mut Vec<Value> {
        let index = match kind {
            Kind::Profile => &mut self.profiles,
            Kind::Override => &mut self.overrides,
        };
        index["items"].as_array_mut().expect("validated catalog")
    }

    pub fn item(&self, kind: Kind, id: &str) -> Result<&Value> {
        self.items(kind)
            .iter()
            .find(|i| i["id"] == id)
            .context("配置项不存在")
    }

    pub fn item_mut(&mut self, kind: Kind, id: &str) -> Result<&mut Value> {
        self.items_mut(kind)
            .iter_mut()
            .find(|i| i["id"] == id)
            .context("配置项不存在")
    }

    pub fn path(&self, doc: &Document) -> Result<String> {
        Ok(match doc {
            Document::Profile(id) => format!("profiles/{}.yaml", checked_id(id)?),
            Document::Override(id) => {
                let item = self.item(Kind::Override, id)?;
                let ext = if item["ext"] == "js" { "js" } else { "yaml" };
                format!("override/{}.{ext}", checked_id(id)?)
            }
            Document::GlobalRules => rule_edits::GLOBAL_PATH.into(),
            Document::Rules(id) => format!("rules/{}.yaml", checked_id(id)?),
            Document::Control => CONTROL_FILE.into(),
            Document::App => "config.yaml".into(),
            Document::Runtime => "work/config.yaml".into(),
        })
    }

    pub fn draft(&self) -> Draft {
        Draft {
            catalog: self.clone(),
            changes: Changes::new(),
        }
    }

    pub fn read(&self, ws: &Workspace, doc: &Document) -> Result<String> {
        match doc {
            Document::App => yaml(&self.app),
            Document::Control => yaml(&self.control),
            Document::Runtime => self.draft().compile(ws).and_then(|v| yaml(&v)),
            Document::Profile(id) if aggregate::is_aggregate(self.item(Kind::Profile, id)?) => {
                yaml(&self.draft().profile(ws, id)?)
            }
            Document::Rules(id) => self.draft().subscription_rule_text(ws, id),
            Document::GlobalRules => Ok(ws
                .read(&self.path(doc)?)?
                .unwrap_or_else(|| "prepend: []\nappend: []\ndelete: []\n".into())),
            _ => ws.read(&self.path(doc)?)?.context("未找到配置文件"),
        }
    }
}

impl Draft {
    pub fn file(&self, ws: &Workspace, path: &str) -> Result<Option<String>> {
        if let Some(s) = self.changes.get(path) {
            Ok(s.clone())
        } else {
            ws.read(path)
        }
    }

    pub fn save_indices(&mut self, before: &Catalog) -> Result<()> {
        migrate_sidebar(&mut self.catalog.app);
        self.catalog.validate()?;
        for (name, old, new) in [
            ("config.yaml", &before.app, &self.catalog.app),
            (CONTROL_FILE, &before.control, &self.catalog.control),
            ("profile.yaml", &before.profiles, &self.catalog.profiles),
            ("override.yaml", &before.overrides, &self.catalog.overrides),
        ] {
            if new != old {
                self.changes.insert(name.into(), Some(yaml(new)?));
            }
        }
        Ok(())
    }

    pub fn edit(&mut self, doc: &Document, text: String) -> Result<()> {
        ensure!(!text.trim().is_empty(), "内容不能为空");
        let path = self.catalog.path(doc)?;
        let v = if let Document::Profile(id) = doc {
            let item = self.catalog.item(Kind::Profile, id)?;
            ensure!(!aggregate::is_aggregate(item), "请通过「编辑聚合」修改来源");
            subscription::profile(&text, item)?
        } else if path.ends_with(".js") {
            compile::check_script(&text)?;
            Value::Null
        } else {
            parse(&text)?
        };
        match doc {
            Document::App => {
                let mut app = defaults();
                compile::merge(&mut app, v, false)?;
                self.catalog.app = app;
                return Ok(());
            }
            Document::Control => {
                let mut control = control_defaults();
                compile::merge(&mut control, v, false)?;
                compile::migrate_system_dns(&mut control);
                self.catalog.control = control;
                return Ok(());
            }
            Document::Runtime => bail!("运行配置只读"),
            Document::Profile(id) => {
                validate_profile(&v)?;
                self.catalog.item_mut(Kind::Profile, id)?["updated"] = json!(now());
            }
            Document::Override(id) => {
                if let Some(rules) = v.get(rule_edits::OVERRIDE_KEY) {
                    ensure!(rules.is_object(), "rule-overrides 应为映射");
                    compile::validate_rules(rules)?;
                }
                let item = self.catalog.item_mut(Kind::Override, id)?;
                item["updated"] = json!(now());
                item["ruleOnly"] = json!(
                    v.get(rule_edits::OVERRIDE_KEY).is_some()
                        && v.as_object().is_some_and(|o| o.len() == 1)
                );
                item["hasRules"] = json!(v.get(rule_edits::OVERRIDE_KEY).is_some());
            }
            Document::Rules(_) | Document::GlobalRules => compile::validate_rules(&v)?,
        }
        self.changes.insert(path, Some(text));
        Ok(())
    }

    pub fn add(&mut self, kind: Kind, mut item: Value, text: String) -> Result<String> {
        let name = valid_name(string(&item, "name"))?;
        item["name"] = json!(name);
        if item.get("type").is_none() {
            item["type"] = json!("local")
        }
        let id = uuid::Uuid::new_v4().to_string();
        item["id"] = json!(id);
        self.catalog.items_mut(kind).push(item);
        let doc = match kind {
            Kind::Profile => {
                if self.catalog.current().is_empty() || self.catalog.current() == "default" {
                    self.catalog.profiles["current"] = json!(id)
                }
                Document::Profile(id.clone())
            }
            Kind::Override => Document::Override(id.clone()),
        };
        self.edit(&doc, text)?;
        Ok(id)
    }

    pub fn remove(&mut self, kind: Kind, id: &str) -> Result<()> {
        let item = self.catalog.item(kind, id)?;
        let generated = kind == Kind::Profile && aggregate::is_aggregate(item);
        let doc = match kind {
            Kind::Profile => {
                if let Some(owner) = self.catalog.items(kind).iter().find(|p| {
                    aggregate::is_aggregate(p)
                        && aggregate::linked_ids(p).any(|source| source == id)
                }) {
                    bail!("请先从聚合订阅「{}」移除该来源", string(owner, "name"));
                }
                let rule_path = self.catalog.path(&Document::Rules(id.to_owned()))?;
                self.changes.insert(rule_path, None);
                Document::Profile(id.to_owned())
            }
            Kind::Override => {
                for item in self.catalog.items_mut(Kind::Profile) {
                    if item["ruleOverride"] == id {
                        item.as_object_mut().unwrap().shift_remove("ruleOverride");
                    }
                    if let Some(ids) = item.get_mut("override").and_then(Value::as_array_mut) {
                        ids.retain(|v| v != id)
                    }
                }
                Document::Override(id.to_owned())
            }
        };
        if !generated {
            self.changes.insert(self.catalog.path(&doc)?, None);
        }
        self.catalog.items_mut(kind).retain(|item| item["id"] != id);
        if kind == Kind::Profile && self.catalog.current() == id {
            self.catalog.profiles["current"] = self
                .catalog
                .items(kind)
                .first()
                .map(|i| i["id"].clone())
                .unwrap_or_default();
        }
        Ok(())
    }

    pub(crate) fn refresh_override_kinds(&mut self, ws: &Workspace) {
        let ids: Vec<_> = self
            .catalog
            .items(Kind::Override)
            .iter()
            .map(|item| string(item, "id").to_owned())
            .collect();
        for id in ids {
            let value = self
                .catalog
                .path(&Document::Override(id.clone()))
                .ok()
                .and_then(|path| self.file(ws, &path).ok().flatten())
                .and_then(|text| parse(&text).ok())
                .unwrap_or_default();
            if let Ok(item) = self.catalog.item_mut(Kind::Override, &id) {
                let has_rules =
                    item["ext"] != "js" && value.get(rule_edits::OVERRIDE_KEY).is_some();
                item["hasRules"] = json!(has_rules);
                item["ruleOnly"] =
                    json!(has_rules && value.as_object().is_some_and(|o| o.len() == 1));
            }
        }
    }

    pub fn override_scope(&mut self, id: &str, profile: &str, scope: OverrideScope) -> Result<()> {
        self.catalog.item(Kind::Override, id)?;
        if !profile.is_empty() && profile != "default" {
            self.attach(id, profile, scope == OverrideScope::Subscription)?;
        } else {
            ensure!(scope != OverrideScope::Subscription, "请先选择订阅");
        }
        self.catalog.item_mut(Kind::Override, id)?["global"] =
            json!(scope == OverrideScope::Global);
        Ok(())
    }

    pub fn attach(&mut self, id: &str, profile: &str, enabled: bool) -> Result<()> {
        self.catalog.item(Kind::Override, id)?;
        let item = self.catalog.item_mut(Kind::Profile, profile)?;
        let mut ids = array(item, "override").to_vec();
        ids.retain(|v| v != id);
        if enabled {
            ids.push(json!(id))
        }
        item["override"] = Value::Array(ids);
        Ok(())
    }

    pub fn reorder(&mut self, kind: Kind, id: &str, delta: isize) -> Result<()> {
        let items = self.catalog.items_mut(kind);
        let idx = items
            .iter()
            .position(|i| i["id"] == id)
            .context("配置项不存在")?;
        let next = idx.saturating_add_signed(delta).min(items.len() - 1);
        items.swap(idx, next);
        Ok(())
    }
}

pub fn validate_profile(value: &Value) -> Result<()> {
    ensure!(
        [
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "rules",
            "rule-providers",
            "listeners"
        ]
        .iter()
        .any(|k| value.get(k).is_some()),
        "需要 Clash 兼容的 YAML 配置，请检查订阅格式"
    );
    for key in ["proxies", "proxy-groups", "rules", "listeners"] {
        ensure!(
            value[key].is_null() || value[key].is_array(),
            "{key} 应为列表"
        );
    }
    for key in ["proxy-providers", "rule-providers"] {
        ensure!(
            value[key].is_null() || value[key].is_object(),
            "{key} 应为映射"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_migration_preserves_order_and_user_agent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let source = "siderOrder: [connection, mihomo, dns]\nlastSelectedSiderCard: mihomo\nuserAgent: mihomo.party";
        std::fs::write(ws.root.join("config.yaml"), source)?;
        let preview = Catalog::load(&ws)?;
        assert_eq!(ws.read("config.yaml")?.unwrap(), source);
        let app = parse(&preview.read(&ws, &Document::App)?)?;
        assert_eq!(app["siderOrder"], json!(["connection", "concord", "dns"]));
        assert_eq!(app["lastSelectedSiderCard"], "concord");
        assert_eq!(app["userAgent"], "mihomo.party");
        let catalog = Catalog::load_for_service(&ws)?;
        assert_eq!(parse(&ws.read("config.yaml")?.unwrap())?, app);
        let mut draft = catalog.draft();
        draft.edit(
            &Document::App,
            "siderOrder: [mihomo, dns, concord]\nlastSelectedSiderCard: proxy".into(),
        )?;
        draft.save_indices(&catalog)?;
        let saved = parse(draft.changes["config.yaml"].as_ref().unwrap())?;
        assert_eq!(saved["siderOrder"], json!(["dns", "concord"]));
        assert_eq!(saved["lastSelectedSiderCard"], "proxy");
        Ok(())
    }

    #[test]
    fn auto_close_connection_only_group_defaults_to_true_and_respects_false() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let fresh = Catalog::load(&ws)?;
        assert_eq!(fresh.app["autoCloseConnection"], json!(true));
        assert_eq!(fresh.app["autoCloseConnectionOnlyGroup"], json!(true));

        std::fs::write(
            ws.root.join("config.yaml"),
            "autoCloseConnection: true\nautoCloseConnectionOnlyGroup: false\n",
        )?;
        let overridden = Catalog::load(&ws)?;
        assert_eq!(overridden.app["autoCloseConnectionOnlyGroup"], json!(false));
        Ok(())
    }

    #[test]
    fn proxy_display_defaults_to_delay_and_hides_unavailable_and_respects_overrides() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let fresh = Catalog::load(&ws)?;
        assert_eq!(fresh.app["proxyDisplayOrder"], json!("delay"));
        assert_eq!(fresh.app["hideUnavailableProxies"], json!(true));

        std::fs::write(
            ws.root.join("config.yaml"),
            "proxyDisplayOrder: default\nhideUnavailableProxies: false\n",
        )?;
        let overridden = Catalog::load(&ws)?;
        assert_eq!(overridden.app["proxyDisplayOrder"], json!("default"));
        assert_eq!(overridden.app["hideUnavailableProxies"], json!(false));
        Ok(())
    }

    #[test]
    fn recommended_dns_uses_split_resolution_without_wildcard_fake_ip_filter() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let fresh = Catalog::load(&ws)?;
        assert_eq!(fresh.app["lanDnsToSystem"], json!(true));
        let dns = &fresh.control["dns"];
        assert_eq!(dns["respect-rules"], json!(true));
        assert_eq!(dns["use-hosts"], json!(true));
        assert_eq!(dns["use-system-hosts"], json!(true));
        assert_eq!(
            dns["nameserver"],
            json!(["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"])
        );
        assert_eq!(
            dns["direct-nameserver"],
            json!([
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query"
            ])
        );
        let filter = array(dns, "fake-ip-filter");
        assert!(!filter.iter().any(|v| v == "*"));
        assert!(filter.iter().any(|v| v == "+.home.arpa"));
        Ok(())
    }
}
