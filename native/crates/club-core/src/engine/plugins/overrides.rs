//! Custom JavaScript Override Plugins (`defineOverridePlugin`) and Managed Override
//! descriptors (connecting built-in Dynamic Filter Proxy Groups + custom JS plugins
//! into the Overrides page and compilation pipeline).
use crate::config::{OverrideScope, string};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

pub const BUILTIN_DYNAMIC_FILTER: &str = "builtin:dynamic-filter";
pub const MAX_OVERRIDE_PLUGINS: usize = 32;
pub const MAX_OVERRIDE_PLUGIN_BYTES: usize = 512 * 1024;

/// Shared QuickJS bootstrap that enriches raw `ctx` JSON with sync read-only
/// `ctx.probe.get(name)` and `ctx.probe.filter(opts)` helpers and deeply freezes
/// the entire `ctx` object before handing it to `main(config, ctx)` or
/// `plugin.apply(config, ctx)`.
pub(crate) const JS_CTX_BOOTSTRAP: &str = r#"(function(raw) {
  function deepFreeze(obj) {
    if (!obj || (typeof obj !== 'object' && typeof obj !== 'function')) return obj;
    if (Object.isFrozen(obj)) return obj;
    Object.freeze(obj);
    for (const key of Object.keys(obj)) {
      deepFreeze(obj[key]);
    }
    return obj;
  }
  function normServiceId(rawId) {
    const s = String(rawId || '').trim().toLowerCase();
    if (s === 'disney-plus' || s === 'disney+') return 'disney';
    if (s === 'prime-video' || s === 'primevideo') return 'prime';
    return s;
  }
  function normCountry(rawCode) {
    return String(rawCode || '').trim().toUpperCase();
  }
  function servicePasses(id, entry, acceptReachable, maxAgeMs, nowMs) {
    if (!entry || typeof entry !== 'object') return false;
    if (maxAgeMs != null && typeof entry.checkedAt === 'number' && (nowMs - entry.checkedAt) > maxAgeMs) {
      return false;
    }
    const sup = String(entry.support || '').toLowerCase();
    if (sup === 'available') return true;
    if (sup === 'reachable') {
      return acceptReachable || id === 'google' || id === 'github' || id === 'antigravity';
    }
    return false;
  }
  const ctx = raw && typeof raw === 'object' ? raw : {};
  const probe = ctx.probe && typeof ctx.probe === 'object' ? ctx.probe : { updatedAt: 0, nodes: {}, services: [] };
  const nodes = probe.nodes && typeof probe.nodes === 'object' ? probe.nodes : {};
  probe.get = function(name) {
    const key = String(name || '');
    return Object.prototype.hasOwnProperty.call(nodes, key) ? nodes[key] : null;
  };
  probe.filter = function(opts) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const acceptReachable = typeof o.acceptReachable === 'boolean'
      ? o.acceptReachable
      : (typeof o.strict === 'boolean' ? !o.strict : false);
    const maxAgeMs = typeof o.maxAgeSec === 'number' && o.maxAgeSec > 0 ? o.maxAgeSec * 1000 : null;
    const nowMs = Date.now();
    const reqServices = Array.isArray(o.services) ? o.services.map(normServiceId).filter(Boolean) : [];
    const anyServices = Array.isArray(o.anyServices) ? o.anyServices.map(normServiceId).filter(Boolean) : [];
    const countries = Array.isArray(o.countries) ? o.countries.map(normCountry).filter(Boolean) : [];
    const excludeCountries = Array.isArray(o.excludeCountries) ? o.excludeCountries.map(normCountry).filter(Boolean) : [];
    const googleRegions = Array.isArray(o.googleRegions) ? o.googleRegions.map(normCountry).filter(Boolean) : [];
    const networks = Array.isArray(o.networks) ? o.networks.map(s => String(s || '').trim().toLowerCase()).filter(Boolean) : [];
    const matched = [];
    for (const name of Object.keys(nodes)) {
      const rec = nodes[name];
      if (!rec || typeof rec !== 'object') continue;
      if (maxAgeMs != null && typeof rec.testedAt === 'number' && (nowMs - rec.testedAt) > maxAgeMs) {
        continue;
      }
      if (o.noGoogleCn === true && rec.googleCn !== false) continue;
      if (o.excludeGoogleCn === true && rec.googleCn === true) continue;
      if (googleRegions.length > 0) {
        const gr = normCountry(rec.googleRegion);
        if (!gr || googleRegions.indexOf(gr) === -1) continue;
      }
      if (typeof o.maxDelayMs === 'number') {
        if (typeof rec.delayMs !== 'number' || rec.delayMs <= 0 || rec.delayMs > o.maxDelayMs) continue;
      }
      if (typeof o.maxRisk === 'number') {
        if (typeof rec.risk !== 'number' || rec.risk > o.maxRisk) continue;
      }
      if (typeof o.minPurity === 'number') {
        if (typeof rec.purity !== 'number' || rec.purity < o.minPurity) continue;
      }
      if (countries.length > 0) {
        const c = normCountry(rec.country);
        if (!c || countries.indexOf(c) === -1) continue;
      }
      if (excludeCountries.length > 0) {
        const c = normCountry(rec.country);
        if (c && excludeCountries.indexOf(c) !== -1) continue;
      }
      if (networks.length > 0) {
        const n = String(rec.network || '').toLowerCase();
        if (!n || networks.indexOf(n) === -1) continue;
      }
      const svcs = rec.services && typeof rec.services === 'object' ? rec.services : {};
      let ok = true;
      for (const sid of reqServices) {
        if (!servicePasses(sid, svcs[sid], acceptReachable, maxAgeMs, nowMs)) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      if (anyServices.length > 0) {
        let anyOk = false;
        for (const sid of anyServices) {
          if (servicePasses(sid, svcs[sid], acceptReachable, maxAgeMs, nowMs)) {
            anyOk = true;
            break;
          }
        }
        if (!anyOk) continue;
      }
      matched.push(name);
    }
    return matched;
  };
  ctx.probe = probe;
  return deepFreeze(ctx);
})"#;

/// Ready-to-import QuickJS Override Plugin template.
pub const OVERRIDE_PLUGIN_TEMPLATE: &str = r#"defineOverridePlugin({
  id: 'override.ai-clean-group',
  name: 'AI 干净节点自动分组',
  description: '基于本地探测缓存自动生成非 Google 送中且解锁 Gemini + ChatGPT 的代理组',
  stage: 'pre',
  apply(config, ctx) {
    const clean = ctx.probe.filter({
      noGoogleCn: true,
      services: ['gemini', 'chatgpt'],
      maxRisk: 40
    });
    if (clean.length === 0) return config;

    config['proxy-groups'] = Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [];
    const name = 'AI 干净节点';
    config['proxy-groups'] = config['proxy-groups'].filter(g => g && g.name !== name);
    config['proxy-groups'].unshift({
      name,
      type: 'url-test',
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      tolerance: 50,
      proxies: clean
    });
    return config;
  }
});
"#;

/// Ready-to-paste snippet for regular JS overrides using `main(config, ctx)`.
pub const JS_OVERRIDE_CTX_TEMPLATE: &str = r#"function main(config, ctx) {
  // ctx 为同步只读对象：ctx.profile / ctx.probe / ctx.plugins
  const clean = ctx.probe.filter({
    noGoogleCn: true,
    services: ['gemini', 'chatgpt', 'claude'],
    maxDelayMs: 600
  });
  if (clean.length > 0) {
    config['proxy-groups'] = config['proxy-groups'] || [];
    config['proxy-groups'].unshift({
      name: 'AI 优选',
      type: 'select',
      proxies: clean
    });
  }
  return config;
}
"#;

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverrideStage {
    #[default]
    Pre,
    Post,
}

impl OverrideStage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pre => "前置覆写",
            Self::Post => "后置覆写",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsPluginKind {
    Node,
    Override,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverridePlugin {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub stage: OverrideStage,
    #[serde(default = "default_true")]
    pub global: bool,
    #[serde(default)]
    pub profile_ids: Vec<String>,
    pub source: String,
}

impl OverridePlugin {
    pub fn applies_to_profile(&self, profile_id: &str) -> bool {
        self.enabled
            && (self.global
                || (!profile_id.is_empty() && self.profile_ids.iter().any(|p| p == profile_id)))
    }

    pub fn scope_for(&self, profile_id: &str) -> OverrideScope {
        if self.global {
            OverrideScope::Global
        } else if !profile_id.is_empty() && self.profile_ids.iter().any(|p| p == profile_id) {
            OverrideScope::Subscription
        } else {
            OverrideScope::None
        }
    }

    pub fn set_scope(&mut self, profile_id: &str, scope: OverrideScope) -> Result<()> {
        match scope {
            OverrideScope::Global => {
                self.global = true;
            }
            OverrideScope::Subscription => {
                ensure!(!profile_id.trim().is_empty(), "请先选择订阅");
                self.global = false;
                if !self.profile_ids.iter().any(|p| p == profile_id) {
                    self.profile_ids.push(profile_id.to_owned());
                }
            }
            OverrideScope::None => {
                self.global = false;
                if !profile_id.trim().is_empty() {
                    self.profile_ids.retain(|p| p != profile_id);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedOverrideInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub enabled: bool,
    pub stage: OverrideStage,
    pub global: bool,
    pub profile_ids: Vec<String>,
    pub summary: String,
}

/// Inspects a JS plugin file in a sandbox to detect whether it registers
/// `defineNodePlugin(...)` or `defineOverridePlugin(...)`.
pub fn detect_js_plugin_kind(source: &str) -> JsPluginKind {
    if source.len() > MAX_OVERRIDE_PLUGIN_BYTES {
        return JsPluginKind::Unknown;
    }
    let Ok(rt) = rquickjs::Runtime::new() else {
        return JsPluginKind::Unknown;
    };
    rt.set_memory_limit(16 * 1024 * 1024);
    rt.set_max_stack_size(256 * 1024);
    let deadline = Instant::now() + Duration::from_millis(500);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let Ok(ctx) = rquickjs::Context::full(&rt) else {
        return JsPluginKind::Unknown;
    };
    let kind: String = ctx
        .with(|c| -> rquickjs::Result<String> {
            c.eval::<(), _>(
                "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}});\
                 globalThis.__clubKind='unknown';\
                 globalThis.defineNodePlugin=function(s){globalThis.__clubKind='node';return s;};\
                 globalThis.defineOverridePlugin=function(s){globalThis.__clubKind='override';return s;};",
            )?;
            let _ = c.eval::<(), _>(source);
            c.globals().get("__clubKind")
        })
        .unwrap_or_default();
    match kind.as_str() {
        "node" => JsPluginKind::Node,
        "override" => JsPluginKind::Override,
        _ => JsPluginKind::Unknown,
    }
}

/// Validates a custom JS override plugin script and extracts its manifest metadata.
pub fn inspect_override_script(source: &str) -> Result<OverridePlugin> {
    ensure!(
        source.len() <= MAX_OVERRIDE_PLUGIN_BYTES,
        "覆写插件脚本不能超过 512 KiB"
    );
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
                 globalThis.__clubOverridePlugin=null;\
                 globalThis.defineOverridePlugin=function(spec){globalThis.__clubOverridePlugin=spec;return spec;};",
            )?;
            c.eval::<(), _>(source)?;
            let plugin: rquickjs::Object = c.globals().get("__clubOverridePlugin")?;
            let _apply: rquickjs::Function = plugin.get("apply")?;
            let meta: rquickjs::Value = c.eval(
                "(() => { const p = globalThis.__clubOverridePlugin; return { id: p.id || '', name: p.name || '', description: p.description || '', stage: p.stage || 'pre' }; })()",
            )?;
            let Some(encoded) = c.json_stringify(meta)? else {
                return Ok("{}".into());
            };
            encoded.to_string()
        })
        .map_err(|_| {
            anyhow::anyhow!("覆写插件脚本无效，请检查 defineOverridePlugin({{ id, name, apply }})")
        })?;
    let raw: Value = serde_json::from_str(&text).context("覆写插件元数据解析失败")?;
    let id = string(&raw, "id").trim().to_owned();
    let name = string(&raw, "name").trim().to_owned();
    let description = string(&raw, "description")
        .trim()
        .chars()
        .take(240)
        .collect::<String>();
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && !id.starts_with("builtin:")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "覆写插件 id 仅允许字母、数字、-、_、. 且不能以 builtin: 开头"
    );
    ensure!(
        !name.is_empty() && name.chars().count() <= 40,
        "覆写插件名称无效（需 1–40 个字符）"
    );
    let stage = match string(&raw, "stage").trim().to_ascii_lowercase().as_str() {
        "" | "pre" => OverrideStage::Pre,
        "post" => OverrideStage::Post,
        other => anyhow::bail!("覆写插件 stage 仅支持 'pre' 或 'post'，收到：{other}"),
    };
    Ok(OverridePlugin {
        id,
        name,
        description,
        enabled: true,
        stage,
        global: true,
        profile_ids: Vec::new(),
        source: source.to_owned(),
    })
}

/// Executes `plugin.apply(config, ctx)` in a bounded QuickJS sandbox with a deeply
/// frozen read-only `ctx` object (96 MiB mem, 512 KiB stack, 2s deadline).
pub fn run_override_plugin(source: &str, config: &Value, js_ctx: &Value) -> Result<Value> {
    ensure!(
        source.len() <= MAX_OVERRIDE_PLUGIN_BYTES,
        "覆写插件脚本超过 512 KiB"
    );
    let rt = rquickjs::Runtime::new().map_err(|_| anyhow::anyhow!("无法创建脚本环境"))?;
    rt.set_memory_limit(96 * 1024 * 1024);
    rt.set_max_stack_size(512 * 1024);
    let deadline = Instant::now() + Duration::from_secs(2);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| anyhow::anyhow!("无法初始化脚本环境"))?;
    let text = ctx
        .with(|c| -> rquickjs::Result<String> {
            c.eval::<(), _>(
                "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}});\
                 globalThis.__clubOverridePlugin=null;\
                 globalThis.defineOverridePlugin=function(spec){globalThis.__clubOverridePlugin=spec;return spec;};",
            )?;
            c.eval::<(), _>(source)?;
            let plugin: rquickjs::Object = c.globals().get("__clubOverridePlugin")?;
            let apply: rquickjs::Function = plugin.get("apply")?;
            let parsed_cfg: rquickjs::Value = c.json_parse(config.to_string())?;
            let parsed_ctx: rquickjs::Value = c.json_parse(js_ctx.to_string())?;
            let prepare_ctx: rquickjs::Function = c.eval(JS_CTX_BOOTSTRAP)?;
            let frozen_ctx: rquickjs::Value = prepare_ctx.call((parsed_ctx,))?;
            let result: rquickjs::Value = apply.call((parsed_cfg, frozen_ctx))?;
            let Some(encoded) = c.json_stringify(result)? else {
                return Ok(String::new());
            };
            encoded.to_string()
        })
        .map_err(|_| anyhow::anyhow!("覆写插件执行失败，请检查脚本、内存和执行时间"))?;
    let out: Value =
        serde_json::from_str(&text).context("覆写插件 apply(config, ctx) 需返回配置对象")?;
    ensure!(out.is_object(), "覆写插件需返回一个配置对象");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn override_plugin_template_inspects_detects_and_applies() -> Result<()> {
        assert_eq!(
            detect_js_plugin_kind(OVERRIDE_PLUGIN_TEMPLATE),
            JsPluginKind::Override
        );
        assert_eq!(
            detect_js_plugin_kind(super::super::node::REPUTATION_TEMPLATE),
            JsPluginKind::Node
        );
        assert_eq!(
            detect_js_plugin_kind("function main(c) { return c; }"),
            JsPluginKind::Unknown
        );

        let plugin = inspect_override_script(OVERRIDE_PLUGIN_TEMPLATE)?;
        assert_eq!(plugin.id, "override.ai-clean-group");
        assert_eq!(plugin.stage, OverrideStage::Pre);

        let base = json!({"proxies": [{"name": "JP-01"}], "proxy-groups": []});
        let js_ctx = json!({
            "profile": {"id": "p1", "name": "Demo"},
            "probe": {
                "updatedAt": 1000,
                "nodes": {
                    "JP-01": {
                        "name": "JP-01",
                        "testedAt": 1000,
                        "delayMs": 90,
                        "risk": 12,
                        "purity": 88,
                        "googleCn": false,
                        "googleRegion": "JP",
                        "services": {
                            "gemini": {"support": "available", "region": "JP"},
                            "chatgpt": {"support": "available", "region": "JP"}
                        }
                    },
                    "CN-01": {
                        "name": "CN-01",
                        "testedAt": 1000,
                        "delayMs": 60,
                        "risk": 10,
                        "googleCn": true,
                        "googleRegion": "CN",
                        "services": {
                            "gemini": {"support": "unsupported", "region": "CN"},
                            "chatgpt": {"support": "available", "region": "US"}
                        }
                    }
                },
                "services": []
            },
            "plugins": {"enabled": [], "dynamicGroups": []}
        });
        let out = run_override_plugin(OVERRIDE_PLUGIN_TEMPLATE, &base, &js_ctx)?;
        assert_eq!(out["proxy-groups"][0]["name"], "AI 干净节点");
        assert_eq!(out["proxy-groups"][0]["proxies"], json!(["JP-01"]));
        Ok(())
    }

    #[test]
    fn override_plugin_rejects_builtin_id_and_freezes_ctx() {
        let bad =
            "defineOverridePlugin({ id: 'builtin:hack', name: 'Bad', apply(c) { return c; } });";
        assert!(inspect_override_script(bad).is_err());

        let mutator = r#"defineOverridePlugin({
            id: 'test.freeze',
            name: 'Freeze Check',
            apply(config, ctx) {
                if (!Object.isFrozen(ctx) || !Object.isFrozen(ctx.probe) || !Object.isFrozen(ctx.probe.nodes)) {
                    throw new Error('not frozen');
                }
                try { ctx.profile.id = 'hacked'; } catch (_) {}
                config.seenId = ctx.profile.id;
                return config;
            }
        });"#;
        let out = run_override_plugin(
            mutator,
            &json!({}),
            &json!({"profile":{"id":"orig","name":"Orig"},"probe":{"updatedAt":0,"nodes":{},"services":[]},"plugins":{"enabled":[],"dynamicGroups":[]}}),
        )
        .unwrap();
        assert_eq!(out["seenId"], "orig");
    }
}
