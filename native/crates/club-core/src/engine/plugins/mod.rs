//! Unified plugin subsystem for Clash Club:
//! 1. Right-click node plugins (built-in probes + custom QuickJS scripts).
//! 2. Provider (airport) plugins implementing `cpx-plugin/2` (`deploy/gateway/`).
//! 3. Override plugins (`defineOverridePlugin`) + built-in managed dynamic filter groups.
pub mod cpx;
pub mod mesl;
pub mod node;
pub mod overrides;

pub use overrides::{
    BUILTIN_DYNAMIC_FILTER, JS_OVERRIDE_CTX_TEMPLATE, JsPluginKind, ManagedOverrideInfo,
    OVERRIDE_PLUGIN_TEMPLATE, OverridePlugin, OverrideStage, detect_js_plugin_kind,
};

use crate::{
    config::OverrideScope,
    engine::{filter::FilterGroupStore, probe::ServiceId},
    storage::{Workspace, atomic_write},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

const STORE_FILE: &str = "plugins.json";
const KEY_DIR: &str = "plugin-keys";
const MAX_NODE_PLUGINS: usize = 64;
const MAX_PROVIDERS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BadgeTone {
    Neutral,
    Good,
    Warn,
    Danger,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Badge {
    pub label: String,
    pub tone: BadgeTone,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeExitInfo {
    pub ip: String,
    pub secondary_ipv6: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub network: Option<crate::engine::probe::Network>,
    pub risk: Option<crate::engine::probe::Risk>,
    pub operator: Option<String>,
    pub vpn: Option<bool>,
    pub proxy: Option<bool>,
    pub tor: Option<bool>,
    pub abuse: Option<bool>,
    pub listed: Option<bool>,
    pub delay_ms: i64,
    pub chains: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeServiceItem {
    #[serde(with = "crate::engine::probe::service_id::wire")]
    pub service_id: ServiceId,
    pub name: String,
    pub custom: bool,
    pub status_code: String,
    pub status_label: String,
    pub region: String,
    pub ip: String,
    pub delay_ms: i64,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePluginResult {
    pub plugin_id: String,
    pub plugin_name: String,
    pub proxy: String,
    pub title: String,
    pub badges: Vec<Badge>,
    pub rows: Vec<(String, String)>,
    pub exit: Option<NodeExitInfo>,
    pub services: Vec<NodeServiceItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLookup {
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub via: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePlugin {
    pub id: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub enabled: bool,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub lookup: Option<NodeLookup>,
    #[serde(default)]
    pub source: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderStatus {
    #[default]
    Pending,
    Active,
    NeedsRelogin,
}

impl ProviderStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "未登录",
            Self::Active => "已连接",
            Self::NeedsRelogin => "需重新登录",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayEndpoints {
    pub enroll: String,
    pub challenge: String,
    pub config: String,
    pub revoke: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPlugin {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub icon: String,
    pub login_url: String,
    #[serde(default)]
    pub discovery_urls: Vec<String>,
    #[serde(default)]
    pub provider_pub_key: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub endpoints: Option<GatewayEndpoints>,
    #[serde(default)]
    pub discovery_seq: u64,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub status: ProviderStatus,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSnapshot {
    pub node_plugins: Vec<NodePlugin>,
    pub providers: Vec<ProviderPlugin>,
    pub override_plugins: Vec<OverridePlugin>,
    pub dynamic_filter_enabled: bool,
    pub managed_overrides: Vec<ManagedOverrideInfo>,
    pub mesl_enabled: bool,
    pub mesl_logged_in: bool,
    pub mesl_email: String,
    pub mesl_anytls_client: String,
    pub profile_icons: BTreeMap<String, PathBuf>,
}

impl PluginSnapshot {
    pub fn enabled_node_plugins(&self) -> Vec<NodePlugin> {
        self.node_plugins
            .iter()
            .filter(|p| p.enabled)
            .cloned()
            .collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PluginAction {
    ToggleNodePlugin(String, bool),
    ImportNodePlugin(PathBuf),
    RemoveNodePlugin(String),
    RunNodePlugin {
        plugin_id: String,
        proxy: String,
    },
    ImportOverridePlugin(PathBuf),
    ImportJsPlugin(PathBuf),
    RemoveOverridePlugin(String),
    ToggleOverridePlugin(String, bool),
    SetOverridePluginScope {
        id: String,
        profile: String,
        scope: OverrideScope,
    },
    ToggleDynamicFilter(bool),
    PreviewManagedOverride(String),
    ImportProvider(PathBuf),
    LoginProvider(String),
    RefreshProvider(String),
    RemoveProvider(String),
    ToggleMesl(bool),
    SetMeslAnytlsClient(String),
    LogoutMesl,
    MeslLogin {
        profile_id: Option<String>,
        profile_name: String,
        email: String,
        password: String,
    },
    MeslVerify {
        profile_id: Option<String>,
        profile_name: String,
        ticket: String,
        kind: mesl::MeslChallengeKind,
        code: String,
    },
    MeslAddFromSession {
        profile_name: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    disabled_builtins: Vec<String>,
    #[serde(default)]
    custom_node_plugins: Vec<NodePlugin>,
    #[serde(default)]
    override_plugins: Vec<OverridePlugin>,
    #[serde(default)]
    providers: Vec<ProviderPlugin>,
    #[serde(default)]
    mesl_anytls_client: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PluginStore {
    disabled_builtins: HashSet<String>,
    custom_node_plugins: Vec<NodePlugin>,
    override_plugins: Vec<OverridePlugin>,
    providers: Vec<ProviderPlugin>,
    mesl_anytls_client: Option<String>,
}

impl PluginStore {
    pub fn load(ws: &Workspace) -> Self {
        let path = ws.root.join(STORE_FILE);
        let Ok(bytes) = fs::read(&path) else {
            return Self::default();
        };
        let Ok(data) = serde_json::from_slice::<Persisted>(&bytes) else {
            return Self::default();
        };
        Self {
            disabled_builtins: data.disabled_builtins.into_iter().collect(),
            custom_node_plugins: data.custom_node_plugins,
            override_plugins: data.override_plugins,
            providers: data.providers,
            mesl_anytls_client: data.mesl_anytls_client,
        }
    }

    pub fn save(&self, ws: &Workspace) -> Result<()> {
        let mut disabled: Vec<_> = self.disabled_builtins.iter().cloned().collect();
        disabled.sort();
        let data = Persisted {
            disabled_builtins: disabled,
            custom_node_plugins: self.custom_node_plugins.clone(),
            override_plugins: self.override_plugins.clone(),
            providers: self.providers.clone(),
            mesl_anytls_client: self.mesl_anytls_client.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&data)?;
        atomic_write(&ws.root.join(STORE_FILE), &bytes).context("无法保存插件配置")
    }

    pub fn mesl_anytls_client(&self) -> &str {
        self.mesl_anytls_client
            .as_deref()
            .unwrap_or(mesl::DEFAULT_ANYTLS_CLIENT_METADATA)
    }

    pub fn set_mesl_anytls_client(&mut self, value: String) -> Result<()> {
        let trimmed = value.trim();
        ensure!(
            trimmed.len() <= 128 && !trimmed.chars().any(char::is_control),
            "请输入有效的 AnyTLS 客户端标识（单行且不超过 128 个字符）"
        );
        self.mesl_anytls_client = Some(trimmed.to_owned());
        Ok(())
    }

    pub fn mesl_enabled(&self) -> bool {
        !self.disabled_builtins.contains(mesl::BUILTIN_MESL)
    }

    pub fn toggle_mesl(&mut self, enabled: bool) {
        if enabled {
            self.disabled_builtins.remove(mesl::BUILTIN_MESL);
        } else {
            self.disabled_builtins.insert(mesl::BUILTIN_MESL.to_owned());
        }
    }

    pub fn mesl_session_path(ws: &Workspace) -> PathBuf {
        ws.root.join(KEY_DIR).join("builtin-mesl.json")
    }

    pub fn profile_icon_path(ws: &Workspace, profile_id: &str) -> PathBuf {
        ws.root
            .join("profiles")
            .join(format!("{profile_id}.icon.png"))
    }

    pub fn scan_profile_icons(ws: &Workspace) -> BTreeMap<String, PathBuf> {
        let mut icons = BTreeMap::new();
        let Ok(entries) = fs::read_dir(ws.root.join("profiles")) else {
            return icons;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(id) = name.strip_suffix(".icon.png")
                && path.is_file()
            {
                icons.insert(id.to_owned(), path);
            }
        }
        icons
    }

    pub fn dynamic_filter_enabled(&self) -> bool {
        !self.disabled_builtins.contains(BUILTIN_DYNAMIC_FILTER)
    }

    pub fn toggle_dynamic_filter(&mut self, enabled: bool) {
        if enabled {
            self.disabled_builtins.remove(BUILTIN_DYNAMIC_FILTER);
        } else {
            self.disabled_builtins
                .insert(BUILTIN_DYNAMIC_FILTER.to_owned());
        }
    }

    pub fn override_plugins(&self) -> &[OverridePlugin] {
        &self.override_plugins
    }

    pub fn find_override_plugin(&self, id: &str) -> Option<&OverridePlugin> {
        self.override_plugins.iter().find(|p| p.id == id)
    }

    pub fn import_override_plugin(&mut self, path: &Path) -> Result<OverridePlugin> {
        let meta = fs::metadata(path).context("无法读取覆写插件文件")?;
        ensure!(
            meta.len() <= overrides::MAX_OVERRIDE_PLUGIN_BYTES as u64,
            "覆写插件文件不能超过 512 KiB"
        );
        let source = fs::read_to_string(path).context("无法读取覆写插件内容")?;
        self.import_override_source(&source)
    }

    pub fn import_override_source(&mut self, source: &str) -> Result<OverridePlugin> {
        let mut plugin = overrides::inspect_override_script(source)?;
        if let Some(existing) = self.override_plugins.iter_mut().find(|p| p.id == plugin.id) {
            // Preserve user's enabled toggle and scope when updating an existing override plugin.
            plugin.enabled = existing.enabled;
            plugin.global = existing.global;
            plugin.profile_ids = existing.profile_ids.clone();
            *existing = plugin.clone();
        } else {
            ensure!(
                self.override_plugins.len() < overrides::MAX_OVERRIDE_PLUGINS,
                "最多安装 {} 个自定义覆写插件",
                overrides::MAX_OVERRIDE_PLUGINS
            );
            self.override_plugins.push(plugin.clone());
        }
        Ok(plugin)
    }

    pub fn remove_override_plugin(&mut self, id: &str) -> Result<()> {
        ensure!(
            id != BUILTIN_DYNAMIC_FILTER,
            "内置动态筛选插件不可删除，请直接停用"
        );
        let before = self.override_plugins.len();
        self.override_plugins.retain(|p| p.id != id);
        ensure!(self.override_plugins.len() < before, "找不到该覆写插件");
        Ok(())
    }

    pub fn toggle_override_plugin(&mut self, id: &str, enabled: bool) -> Result<()> {
        if id == BUILTIN_DYNAMIC_FILTER {
            self.toggle_dynamic_filter(enabled);
            return Ok(());
        }
        let plugin = self
            .override_plugins
            .iter_mut()
            .find(|p| p.id == id)
            .context("找不到该覆写插件")?;
        plugin.enabled = enabled;
        Ok(())
    }

    pub fn set_override_plugin_scope(
        &mut self,
        id: &str,
        profile: &str,
        scope: OverrideScope,
    ) -> Result<()> {
        if id == BUILTIN_DYNAMIC_FILTER {
            match scope {
                OverrideScope::None => self.toggle_dynamic_filter(false),
                OverrideScope::Global | OverrideScope::Subscription => {
                    self.toggle_dynamic_filter(true)
                }
            }
            return Ok(());
        }
        let plugin = self
            .override_plugins
            .iter_mut()
            .find(|p| p.id == id)
            .context("找不到该覆写插件")?;
        plugin.set_scope(profile, scope)
    }

    pub fn managed_overrides(&self, filters: &FilterGroupStore) -> Vec<ManagedOverrideInfo> {
        let mut out = Vec::with_capacity(1 + self.override_plugins.len());
        let enabled_rules = filters.rules.iter().filter(|r| r.enabled).count();
        let total_rules = filters.rules.len();
        let summary = if total_rules == 0 {
            "尚未配置筛选规则".into()
        } else {
            format!("已启用 {enabled_rules} / {total_rules} 条筛选规则")
        };
        out.push(ManagedOverrideInfo {
            id: BUILTIN_DYNAMIC_FILTER.into(),
            name: "定时筛选代理组".into(),
            description: "根据定时服务解锁与 Google 送中探测结果自动维护动态筛选代理组".into(),
            builtin: true,
            enabled: self.dynamic_filter_enabled() && filters.enabled,
            stage: OverrideStage::Pre,
            global: true,
            profile_ids: Vec::new(),
            summary,
        });
        for plugin in &self.override_plugins {
            let scope_text = if plugin.global {
                "全局生效".into()
            } else if plugin.profile_ids.is_empty() {
                "未绑定订阅".into()
            } else {
                format!("已绑定 {} 个订阅", plugin.profile_ids.len())
            };
            out.push(ManagedOverrideInfo {
                id: plugin.id.clone(),
                name: plugin.name.clone(),
                description: plugin.description.clone(),
                builtin: false,
                enabled: plugin.enabled,
                stage: plugin.stage,
                global: plugin.global,
                profile_ids: plugin.profile_ids.clone(),
                summary: format!("{} · {scope_text}", plugin.stage.label()),
            });
        }
        out
    }

    pub fn snapshot(&self, ws: &Workspace) -> PluginSnapshot {
        let filters = FilterGroupStore::load(ws);
        self.snapshot_with_filters(ws, &filters)
    }

    pub fn snapshot_with_filters(
        &self,
        ws: &Workspace,
        filters: &FilterGroupStore,
    ) -> PluginSnapshot {
        let mut node_plugins: Vec<NodePlugin> = node::builtins()
            .into_iter()
            .map(|mut p| {
                p.enabled = !self.disabled_builtins.contains(&p.id);
                p
            })
            .collect();
        node_plugins.extend(self.custom_node_plugins.iter().cloned());
        let mesl_session = mesl::load_session(&Self::mesl_session_path(ws));
        PluginSnapshot {
            node_plugins,
            providers: self.providers.clone(),
            override_plugins: self.override_plugins.clone(),
            dynamic_filter_enabled: self.dynamic_filter_enabled(),
            managed_overrides: self.managed_overrides(filters),
            mesl_enabled: self.mesl_enabled(),
            mesl_logged_in: mesl_session
                .auth_data
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            mesl_email: mesl_session.email,
            mesl_anytls_client: self.mesl_anytls_client().to_owned(),
            profile_icons: Self::scan_profile_icons(ws),
        }
    }

    pub fn find_node_plugin(&self, id: &str) -> Option<NodePlugin> {
        if let Some(mut p) = node::builtins().into_iter().find(|p| p.id == id) {
            p.enabled = !self.disabled_builtins.contains(&p.id);
            return Some(p);
        }
        self.custom_node_plugins
            .iter()
            .find(|p| p.id == id)
            .cloned()
    }

    pub fn toggle_node_plugin(&mut self, id: &str, enabled: bool) -> Result<()> {
        if node::builtins().iter().any(|p| p.id == id) {
            if enabled {
                self.disabled_builtins.remove(id);
            } else {
                self.disabled_builtins.insert(id.to_owned());
            }
            return Ok(());
        }
        let plugin = self
            .custom_node_plugins
            .iter_mut()
            .find(|p| p.id == id)
            .context("找不到该节点插件")?;
        plugin.enabled = enabled;
        Ok(())
    }

    pub fn import_node_plugin(&mut self, path: &Path) -> Result<NodePlugin> {
        let meta = fs::metadata(path).context("无法读取节点插件文件")?;
        ensure!(meta.len() <= 512 * 1024, "节点插件文件不能超过 512 KiB");
        let source = fs::read_to_string(path).context("无法读取节点插件内容")?;
        let plugin = node::inspect_script(&source)?;
        if let Some(existing) = self
            .custom_node_plugins
            .iter_mut()
            .find(|p| p.id == plugin.id)
        {
            *existing = plugin.clone();
        } else {
            ensure!(
                self.custom_node_plugins.len() < MAX_NODE_PLUGINS,
                "最多安装 {MAX_NODE_PLUGINS} 个自定义节点插件"
            );
            self.custom_node_plugins.push(plugin.clone());
        }
        Ok(plugin)
    }

    pub fn remove_node_plugin(&mut self, id: &str) -> Result<()> {
        ensure!(
            !node::builtins().iter().any(|p| p.id == id),
            "内置节点插件不可删除，请直接停用"
        );
        let before = self.custom_node_plugins.len();
        self.custom_node_plugins.retain(|p| p.id != id);
        ensure!(self.custom_node_plugins.len() < before, "找不到该节点插件");
        Ok(())
    }

    pub fn provider(&self, id: &str) -> Option<&ProviderPlugin> {
        self.providers.iter().find(|p| p.id == id)
    }

    pub fn provider_mut(&mut self, id: &str) -> Option<&mut ProviderPlugin> {
        self.providers.iter_mut().find(|p| p.id == id)
    }

    pub fn provider_by_profile(&self, profile_id: &str) -> Option<&ProviderPlugin> {
        self.providers
            .iter()
            .find(|p| p.profile_id.as_deref() == Some(profile_id))
    }

    pub fn import_provider(&mut self, path: &Path) -> Result<ProviderPlugin> {
        let meta = fs::metadata(path).context("无法读取 .cpx 插件文件")?;
        ensure!(meta.len() <= 1024 * 1024, ".cpx 插件文件不能超过 1 MiB");
        let bytes = fs::read(path).context("无法读取 .cpx 插件内容")?;
        let parsed = cpx::parse_cpx(&bytes)?;
        if let Some(existing) = self
            .providers
            .iter_mut()
            .find(|p| p.login_url == parsed.login_url)
        {
            if existing.provider_pub_key.is_some() && parsed.provider_pub_key.is_none() {
                anyhow::bail!("不能降级移除已固定公钥的机场插件签名配置");
            }
            if existing.provider_pub_key != parsed.provider_pub_key {
                existing.gateway = None;
                existing.endpoints = None;
                existing.discovery_seq = 0;
            }
            existing.name = parsed.name;
            existing.description = parsed.description;
            existing.site = parsed.site;
            existing.icon = parsed.icon;
            existing.discovery_urls = parsed.discovery_urls;
            existing.provider_pub_key = parsed.provider_pub_key;
            return Ok(existing.clone());
        }
        ensure!(
            self.providers.len() < MAX_PROVIDERS,
            "最多安装 {MAX_PROVIDERS} 个机场插件"
        );
        self.providers.push(parsed.clone());
        Ok(parsed)
    }

    pub fn remove_provider(&mut self, id: &str) -> Option<ProviderPlugin> {
        let pos = self.providers.iter().position(|p| p.id == id)?;
        Some(self.providers.remove(pos))
    }

    pub fn key_path(ws: &Workspace, provider_id: &str) -> PathBuf {
        ws.root.join(KEY_DIR).join(format!("{provider_id}.key"))
    }
}

pub fn builtin_labels() -> BTreeMap<&'static str, &'static str> {
    BTreeMap::from([(node::BUILTIN_FULL, "节点状态检测")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesl_anytls_client_defaults_and_persists_empty_disable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;

        let mut store = PluginStore::load(&ws);
        assert_eq!(store.mesl_anytls_client(), "mihomo/v1.19.13");
        assert_eq!(store.snapshot(&ws).mesl_anytls_client, "mihomo/v1.19.13");

        store.set_mesl_anytls_client("  ".into())?;
        store.save(&ws)?;
        let reloaded = PluginStore::load(&ws);
        assert_eq!(reloaded.mesl_anytls_client(), "");

        let mut store = reloaded;
        store.set_mesl_anytls_client("mihomo/v1.19.20".into())?;
        store.save(&ws)?;
        assert_eq!(
            PluginStore::load(&ws).mesl_anytls_client(),
            "mihomo/v1.19.20"
        );
        assert!(store.set_mesl_anytls_client("bad\nline".into()).is_err());
        Ok(())
    }

    #[test]
    fn override_plugins_persist_scope_toggle_and_managed_overrides() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut store = PluginStore::load(&ws);
        assert!(store.dynamic_filter_enabled());

        let imported = store.import_override_source(OVERRIDE_PLUGIN_TEMPLATE)?;
        assert_eq!(imported.id, "override.ai-clean-group");
        store.set_override_plugin_scope(&imported.id, "prof-1", OverrideScope::Subscription)?;
        store.toggle_override_plugin(&imported.id, false)?;
        store.toggle_override_plugin(BUILTIN_DYNAMIC_FILTER, false)?;
        store.save(&ws)?;

        let mut reloaded = PluginStore::load(&ws);
        assert!(!reloaded.dynamic_filter_enabled());
        let found = reloaded.find_override_plugin(&imported.id).unwrap();
        assert!(!found.enabled);
        assert!(!found.global);
        assert_eq!(found.profile_ids, vec!["prof-1"]);
        assert_eq!(found.scope_for("prof-1"), OverrideScope::Subscription);
        assert_eq!(found.scope_for("prof-2"), OverrideScope::None);

        let mut filters = FilterGroupStore::default();
        filters.upsert(crate::engine::filter::FilterGroupRule::ai_clean_preset())?;
        let snap = reloaded.snapshot_with_filters(&ws, &filters);
        assert_eq!(snap.managed_overrides.len(), 2);
        assert_eq!(snap.managed_overrides[0].id, BUILTIN_DYNAMIC_FILTER);
        assert!(!snap.managed_overrides[0].enabled);
        assert_eq!(snap.managed_overrides[1].id, imported.id);

        assert!(
            reloaded
                .remove_override_plugin(BUILTIN_DYNAMIC_FILTER)
                .is_err()
        );
        reloaded.remove_override_plugin(&imported.id)?;
        assert!(reloaded.override_plugins().is_empty());
        Ok(())
    }
}
