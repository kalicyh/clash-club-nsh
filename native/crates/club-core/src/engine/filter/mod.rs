//! Dynamic Filter Proxy Groups: rule definitions, persistent runtime state,
//! and zero-bug Clash/Concord proxy-group injection (`proxies:` + `use:`/`filter:`).
pub mod runner;

use crate::{
    config::{array, string},
    engine::probe::{
        CustomServiceStore, Network, NodeFilterCriteria, NodeProbeCache, ServiceId, Target,
        is_internal_probe_group,
    },
    storage::{Workspace, atomic_write, read_limited},
};
use anyhow::{Context, Result, ensure};
use fancy_regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::OnceLock,
};

pub const FILTER_GROUPS_FILE: &str = "filter-groups.json";
pub const FILTER_STATE_FILE: &str = "filter-state.json";
pub const MAX_FILTER_GROUPS: usize = 32;
pub const MAX_STORE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_TEST_INTERVAL: u32 = 300;
pub const DEFAULT_TOLERANCE: u16 = 50;

const REGEX_BACKTRACK_LIMIT: usize = 100_000;
const REGEX_SIZE_LIMIT: usize = 512 * 1024;

const RESERVED_OUTBOUNDS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
    "TAILSCALE",
];

fn default_true() -> bool {
    true
}

fn default_interval_min() -> u32 {
    60
}

fn default_concurrency() -> u8 {
    6
}

fn default_cache_ttl_min() -> u32 {
    60
}

fn default_failed_recheck_min() -> u32 {
    1440
}

fn default_max_candidates() -> u16 {
    0
}

fn default_fail_threshold() -> u8 {
    2
}

fn default_debounce_secs() -> u32 {
    30
}

pub fn is_reserved_outbound(name: &str) -> bool {
    let trimmed = name.trim();
    RESERVED_OUTBOUNDS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

pub fn is_passthrough_outbound(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE"
    )
}

/// Detects common airport subscription metadata / notice pseudo-nodes.
pub fn is_info_node(name: &str) -> bool {
    static INFO_RE: OnceLock<Regex> = OnceLock::new();
    let re = INFO_RE.get_or_init(|| {
        RegexBuilder::new(
            r"(剩余流量|套餐到期|过期时间|到期时间|重置时间|重置日期|流量重置|可用流量|已用流量|官网|失联|续费|邀请|通知|客服|距离下次|(?i)\b(traffic|expire|expired|reset|remaining|quota|subscription|website|notice|support)\b)",
        )
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .delegate_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .expect("static info node regex")
    });
    re.is_match(name).unwrap_or(false)
}

pub(crate) fn compile_filter_regex(pattern: &str) -> Result<Regex> {
    let trimmed = pattern.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 512,
        "正则表达式不能为空且不能超过 512 字节"
    );
    RegexBuilder::new(trimmed)
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .delegate_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .with_context(|| format!("无效的正则表达式：{trimmed}"))
}

/// Escapes regex metacharacters AND backtick `` ` `` (`\x60`) because Concord's
/// `config/src/members.rs` splits group `filter` patterns on backticks.
pub fn escape_concord_filter_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '`' => out.push_str(r"\x60"),
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Builds a single exact-match anchored regex for Concord's `use:` + `filter:`
/// provider membership selector.
pub fn build_provider_filter_regex(names: &[String]) -> String {
    let parts: Vec<String> = names
        .iter()
        .map(|n| escape_concord_filter_literal(n))
        .collect();
    format!("^(?:{})$", parts.join("|"))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterGroupType {
    #[default]
    Select,
    UrlTest,
    Fallback,
    Smart,
    LoadBalance,
}

impl FilterGroupType {
    pub const ALL: [Self; 5] = [
        Self::Select,
        Self::UrlTest,
        Self::Fallback,
        Self::Smart,
        Self::LoadBalance,
    ];

    pub const fn as_clash_type(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::Smart => "smart",
            Self::LoadBalance => "load-balance",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Select => "手动选择",
            Self::UrlTest => "自动测速",
            Self::Fallback => "故障转移",
            Self::Smart => "智能选择",
            Self::LoadBalance => "负载均衡",
        }
    }

    pub const fn uses_health_test(self) -> bool {
        !matches!(self, Self::Select)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CandidateScope {
    #[default]
    AllNodes,
    Groups {
        #[serde(default)]
        names: Vec<String>,
    },
    Providers {
        #[serde(default)]
        names: Vec<String>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum EmptyFallbackPolicy {
    #[default]
    KeepLast,
    Target {
        name: String,
    },
    AllCandidates,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum GroupInsertPosition {
    #[default]
    Top,
    Bottom,
    After {
        group: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterGroupRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub profile_ids: Vec<String>,
    #[serde(default)]
    pub group_type: FilterGroupType,
    #[serde(default)]
    pub insert_position: GroupInsertPosition,
    #[serde(default)]
    pub attach_to_all_selectors: bool,
    #[serde(default)]
    pub attach_to_groups: Vec<String>,
    #[serde(default)]
    pub auto_route_services: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_interval: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default)]
    pub scope: CandidateScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_regex: Option<String>,
    #[serde(default = "default_true")]
    pub exclude_info_nodes: bool,
    #[serde(default = "default_true")]
    pub require_not_google_cn: bool,
    #[serde(default)]
    pub match_any_service: bool,
    #[serde(default)]
    pub services: Vec<ServiceId>,
    #[serde(default)]
    pub accept_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delay_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk: Option<u8>,
    #[serde(default)]
    pub allowed_networks: Vec<Network>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub allowed_google_regions: Vec<String>,
    #[serde(default = "default_interval_min")]
    pub interval_minutes: u32,
    #[serde(default)]
    pub run_on_start: bool,
    #[serde(default = "default_concurrency")]
    pub probe_concurrency: u8,
    #[serde(default = "default_cache_ttl_min")]
    pub cache_ttl_minutes: u32,
    #[serde(default = "default_failed_recheck_min")]
    pub failed_recheck_minutes: u32,
    #[serde(default = "default_max_candidates")]
    pub max_candidates: u16,
    #[serde(default = "default_fail_threshold")]
    pub fail_threshold: u8,
    #[serde(default = "default_debounce_secs")]
    pub min_apply_interval_secs: u32,
    #[serde(default)]
    pub empty_fallback: EmptyFallbackPolicy,
}

impl Default for FilterGroupRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            profile_ids: Vec::new(),
            group_type: FilterGroupType::Select,
            insert_position: GroupInsertPosition::Top,
            attach_to_all_selectors: false,
            attach_to_groups: Vec::new(),
            auto_route_services: false,
            test_url: None,
            test_interval: None,
            tolerance: None,
            icon: None,
            scope: CandidateScope::AllNodes,
            include_regex: None,
            exclude_regex: None,
            exclude_info_nodes: true,
            require_not_google_cn: true,
            match_any_service: false,
            services: Vec::new(),
            accept_reachable: false,
            max_delay_ms: None,
            max_risk: None,
            allowed_networks: Vec::new(),
            allowed_countries: Vec::new(),
            allowed_google_regions: Vec::new(),
            interval_minutes: default_interval_min(),
            run_on_start: false,
            probe_concurrency: default_concurrency(),
            cache_ttl_minutes: default_cache_ttl_min(),
            failed_recheck_minutes: default_failed_recheck_min(),
            max_candidates: default_max_candidates(),
            fail_threshold: default_fail_threshold(),
            min_apply_interval_secs: default_debounce_secs(),
            empty_fallback: EmptyFallbackPolicy::KeepLast,
        }
    }
}

fn dedup_strings(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

impl FilterGroupRule {
    /// Built-in recommended preset: "AI 严选" (non-Google-CN + Gemini + ChatGPT + Claude).
    pub fn ai_clean_preset() -> Self {
        Self {
            id: "ai-clean".into(),
            name: "AI 严选".into(),
            enabled: true,
            group_type: FilterGroupType::Select,
            insert_position: GroupInsertPosition::Top,
            auto_route_services: true,
            exclude_info_nodes: true,
            require_not_google_cn: true,
            match_any_service: false,
            services: vec![
                ServiceId::Builtin(Target::Gemini),
                ServiceId::Builtin(Target::ChatGpt),
                ServiceId::Builtin(Target::Claude),
            ],
            interval_minutes: 60,
            cache_ttl_minutes: default_cache_ttl_min(),
            failed_recheck_minutes: default_failed_recheck_min(),
            fail_threshold: 2,
            empty_fallback: EmptyFallbackPolicy::KeepLast,
            ..Self::default()
        }
    }

    pub fn normalize(mut self) -> Self {
        self.id = self.id.trim().to_owned();
        self.name = self.name.trim().to_owned();
        self.profile_ids = dedup_strings(self.profile_ids);
        self.attach_to_groups = dedup_strings(self.attach_to_groups);
        self.test_url = self
            .test_url
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.icon = self
            .icon
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.include_regex = self
            .include_regex
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.exclude_regex = self
            .exclude_regex
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.scope = match self.scope {
            CandidateScope::AllNodes => CandidateScope::AllNodes,
            CandidateScope::Groups { names } => CandidateScope::Groups {
                names: dedup_strings(names),
            },
            CandidateScope::Providers { names } => CandidateScope::Providers {
                names: dedup_strings(names),
            },
        };
        self.insert_position = match self.insert_position {
            GroupInsertPosition::After { group } => {
                let g = group.trim().to_owned();
                if g.is_empty() {
                    GroupInsertPosition::Top
                } else {
                    GroupInsertPosition::After { group: g }
                }
            }
            other => other,
        };
        self.empty_fallback = match self.empty_fallback {
            EmptyFallbackPolicy::Target { name } => EmptyFallbackPolicy::Target {
                name: name.trim().to_owned(),
            },
            other => other,
        };
        let mut seen_services = HashSet::new();
        self.services
            .retain(|id| !id.is_exit() && seen_services.insert(id.clone()));
        self.allowed_countries = dedup_strings(
            self.allowed_countries
                .into_iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .collect(),
        );
        self.allowed_google_regions = dedup_strings(
            self.allowed_google_regions
                .into_iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .collect(),
        );
        self
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 64
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "筛选规则 ID 仅允许 1–64 位字母、数字、-、_"
        );
        ensure!(
            !self.name.is_empty()
                && self.name.chars().count() <= 64
                && !self.name.chars().any(char::is_control),
            "代理组名称需为 1–64 个有效字符"
        );
        ensure!(
            !is_reserved_outbound(&self.name) && !is_internal_probe_group(&self.name),
            "代理组名称不能使用内核保留名称：{}",
            self.name
        );
        if let Some(pat) = &self.include_regex {
            compile_filter_regex(pat)?;
        }
        if let Some(pat) = &self.exclude_regex {
            compile_filter_regex(pat)?;
        }
        if let Some(url) = &self.test_url {
            let parsed = reqwest::Url::parse(url).context("测速 URL 格式无效")?;
            ensure!(
                matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
                "测速 URL 仅支持 HTTP/HTTPS 地址"
            );
        }
        if let Some(interval) = self.test_interval {
            ensure!(
                (10..=86_400).contains(&interval),
                "代理组测速间隔需在 10–86400 秒之间"
            );
        }
        if let Some(delay) = self.max_delay_ms {
            ensure!(
                (50..=30_000).contains(&delay),
                "延迟上限需在 50–30000 ms 之间"
            );
        }
        if let Some(risk) = self.max_risk {
            ensure!(risk <= 100, "最高风险分不能超过 100");
        }
        ensure!(
            self.interval_minutes == 0 || (5..=1440).contains(&self.interval_minutes),
            "定时筛选间隔需为 0（仅手动）或 5–1440 分钟"
        );
        ensure!(
            (1..=8).contains(&self.probe_concurrency),
            "探测并发数需在 1–8 之间"
        );
        ensure!(
            self.cache_ttl_minutes <= 1440,
            "缓存有效期不能超过 1440 分钟"
        );
        ensure!(
            self.failed_recheck_minutes <= 10_080,
            "被过滤节点复查间隔不能超过 10080 分钟（7 天）"
        );
        ensure!(
            self.max_candidates == 0 || (1..=2000).contains(&self.max_candidates),
            "最大候选节点数需为 0（不限）或 1–2000 之间"
        );
        ensure!(
            (1..=10).contains(&self.fail_threshold),
            "连续失败剔除阈值需在 1–10 次之间"
        );
        ensure!(
            self.min_apply_interval_secs <= 3600,
            "最小应用防抖间隔不能超过 3600 秒"
        );
        ensure!(
            self.services.iter().all(|s| !s.is_exit()),
            "筛选服务列表不能包含 exit"
        );
        if let EmptyFallbackPolicy::Target { name } = &self.empty_fallback {
            ensure!(
                !name.trim().is_empty() && name.trim() != self.name,
                "空集回退目标代理组无效或不能指向自身"
            );
        }
        if let GroupInsertPosition::After { group } = &self.insert_position {
            ensure!(
                !group.trim().is_empty() && group.trim() != self.name,
                "插入位置的目标代理组不能指向自身"
            );
        }
        ensure!(
            !self.attach_to_groups.iter().any(|g| g == &self.name),
            "不能将动态筛选代理组附加到其自身"
        );
        Ok(())
    }

    /// Services that must be probed to evaluate this rule. Automatically adds
    /// `Gemini` when `require_not_google_cn` or `allowed_google_regions` is set
    /// and neither `Gemini` nor `YouTube` is already selected.
    pub fn required_services(&self) -> Vec<ServiceId> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for id in &self.services {
            if !id.is_exit() && seen.insert(id.clone()) {
                out.push(id.clone());
            }
        }
        let needs_google_geo =
            self.require_not_google_cn || !self.allowed_google_regions.is_empty();
        let has_google_probe = out
            .iter()
            .any(|id| matches!(id, ServiceId::Builtin(Target::Gemini | Target::YouTube)));
        if needs_google_geo && !has_google_probe {
            out.push(ServiceId::Builtin(Target::Gemini));
        }
        out
    }

    pub fn needs_exit_probe(&self) -> bool {
        self.max_risk.is_some()
            || !self.allowed_networks.is_empty()
            || !self.allowed_countries.is_empty()
    }

    pub fn applies_to_profile(&self, profile_id: &str) -> bool {
        self.profile_ids.is_empty()
            || (!profile_id.is_empty() && self.profile_ids.iter().any(|p| p == profile_id))
    }

    pub fn to_criteria(&self) -> NodeFilterCriteria {
        let max_age_sec = (self.cache_ttl_minutes > 0)
            .then(|| u64::from(self.cache_ttl_minutes).saturating_mul(60));
        self.to_criteria_with_max_age(max_age_sec)
    }

    pub fn to_criteria_with_max_age(&self, max_age_sec: Option<u64>) -> NodeFilterCriteria {
        let (services, any_services) = if self.match_any_service {
            (Vec::new(), self.services.clone())
        } else {
            (self.services.clone(), Vec::new())
        };
        NodeFilterCriteria {
            no_google_cn: self.require_not_google_cn,
            exclude_google_cn: false,
            services,
            any_services,
            accept_reachable: self.accept_reachable,
            max_risk: self.max_risk,
            min_purity: None,
            max_delay_ms: self.max_delay_ms,
            allowed_countries: self.allowed_countries.clone(),
            excluded_countries: Vec::new(),
            allowed_google_regions: self.allowed_google_regions.clone(),
            allowed_networks: self.allowed_networks.clone(),
            max_age_sec,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedFilterGroups {
    #[serde(default = "store_version")]
    version: u8,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    rules: Vec<FilterGroupRule>,
}

fn store_version() -> u8 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterGroupStore {
    pub enabled: bool,
    pub rules: Vec<FilterGroupRule>,
}

impl Default for FilterGroupStore {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: Vec::new(),
        }
    }
}

fn slugify_rule_id(name: &str, existing: &[FilterGroupRule]) -> String {
    let mut base = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
        } else if matches!(ch, ' ' | '-' | '_') && !base.ends_with('-') && !base.is_empty() {
            base.push('-');
        }
        if base.len() >= 24 {
            break;
        }
    }
    let base = base.trim_matches('-');
    let prefix = if base.is_empty() { "filter" } else { base };
    if !existing.iter().any(|r| r.id == prefix) {
        return prefix.to_owned();
    }
    for n in 2..=999 {
        let candidate = format!("{prefix}-{n}");
        if !existing.iter().any(|r| r.id == candidate) {
            return candidate;
        }
    }
    format!("filter-{}", crate::config::now())
}

impl FilterGroupStore {
    pub fn load(ws: &Workspace) -> Self {
        Self::load_path(&ws.root.join(FILTER_GROUPS_FILE))
    }

    pub fn load_path(path: &Path) -> Self {
        let Ok(bytes) = read_limited(path, MAX_STORE_BYTES) else {
            return Self::default();
        };
        let Ok(persisted) = serde_json::from_slice::<PersistedFilterGroups>(&bytes) else {
            return Self::default();
        };
        let mut store = Self {
            enabled: persisted.enabled,
            rules: Vec::new(),
        };
        for rule in persisted.rules {
            let normalized = rule.normalize();
            if normalized.validate().is_ok()
                && !store
                    .rules
                    .iter()
                    .any(|r| r.id == normalized.id || r.name == normalized.name)
                && store.rules.len() < MAX_FILTER_GROUPS
            {
                store.rules.push(normalized);
            }
        }
        store
    }

    pub fn save(&self, ws: &Workspace) -> Result<()> {
        self.save_path(&ws.root.join(FILTER_GROUPS_FILE))
    }

    pub fn save_path(&self, path: &Path) -> Result<()> {
        let payload = PersistedFilterGroups {
            version: 1,
            enabled: self.enabled,
            rules: self.rules.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        ensure!(
            bytes.len() as u64 <= MAX_STORE_BYTES,
            "定时筛选规则配置文件过大"
        );
        atomic_write(path, &bytes).context("无法保存定时筛选规则配置")
    }

    pub fn rule(&self, id: &str) -> Option<&FilterGroupRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn active_for_profile(&self, profile_id: &str) -> Vec<&FilterGroupRule> {
        if !self.enabled {
            return Vec::new();
        }
        self.rules
            .iter()
            .filter(|r| r.enabled && r.applies_to_profile(profile_id))
            .collect()
    }

    pub fn toggle_global(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn toggle_rule(&mut self, id: &str, enabled: bool) -> Result<FilterGroupRule> {
        let rule = self
            .rules
            .iter_mut()
            .find(|r| r.id == id)
            .context("找不到该定时筛选规则")?;
        rule.enabled = enabled;
        Ok(rule.clone())
    }

    pub fn upsert(&mut self, rule: FilterGroupRule) -> Result<FilterGroupRule> {
        let mut rule = rule.normalize();
        if rule.id.is_empty() {
            rule.id = slugify_rule_id(&rule.name, &self.rules);
        }
        rule.validate()?;
        ensure!(
            !self
                .rules
                .iter()
                .any(|r| r.id != rule.id && r.name == rule.name),
            "已存在同名的定时筛选代理组：{}",
            rule.name
        );
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule.clone();
        } else {
            ensure!(
                self.rules.len() < MAX_FILTER_GROUPS,
                "最多添加 {MAX_FILTER_GROUPS} 条定时筛选代理组规则"
            );
            self.rules.push(rule.clone());
        }
        Ok(rule)
    }

    pub fn remove(&mut self, id: &str) -> Result<FilterGroupRule> {
        let pos = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .context("找不到该定时筛选规则")?;
        Ok(self.rules.remove(pos))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterRejectBucket {
    pub key: String,
    pub label: String,
    pub count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterGroupRuntimeState {
    #[serde(default)]
    pub matched_static: Vec<String>,
    #[serde(default)]
    pub matched_provider_nodes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub consecutive_failures: BTreeMap<String, u8>,
    #[serde(default)]
    pub last_run_at: i64,
    #[serde(default)]
    pub last_applied_at: i64,
    #[serde(default)]
    pub last_candidate_count: usize,
    #[serde(default)]
    pub total_scope_count: usize,
    #[serde(default)]
    pub reject_summary: Vec<FilterRejectBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub used_fallback: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_apply: bool,
}

impl FilterGroupRuntimeState {
    pub fn matched_count(&self) -> usize {
        self.matched_static.len()
            + self
                .matched_provider_nodes
                .values()
                .map(Vec::len)
                .sum::<usize>()
    }

    pub fn all_matched_names(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.matched_count());
        let mut seen = HashSet::new();
        for name in &self.matched_static {
            if seen.insert(name.as_str()) {
                out.push(name.clone());
            }
        }
        for nodes in self.matched_provider_nodes.values() {
            for name in nodes {
                if seen.insert(name.as_str()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterRunProgress {
    pub running: bool,
    pub completed: usize,
    pub total: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterGroupStatusSnapshot {
    pub rule_id: String,
    pub name: String,
    pub enabled: bool,
    pub matched_count: usize,
    pub matched_nodes: Vec<String>,
    pub candidate_count: usize,
    #[serde(default)]
    pub total_scope_count: usize,
    #[serde(default)]
    pub reject_summary: Vec<FilterRejectBucket>,
    pub last_run_at: i64,
    pub last_applied_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub used_fallback: bool,
    pub progress: FilterRunProgress,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileGroupMeta {
    pub name: String,
    pub kind: String,
    pub hidden: bool,
    pub leading_passthrough: bool,
}

impl ProfileGroupMeta {
    pub fn is_selector(&self) -> bool {
        self.kind.eq_ignore_ascii_case("select") || self.kind.eq_ignore_ascii_case("selector")
    }
}

pub fn extract_profile_meta(cfg: &Value) -> (Vec<ProfileGroupMeta>, Vec<String>) {
    let mut seen_groups = HashSet::new();
    let groups = array(cfg, "proxy-groups")
        .iter()
        .filter_map(|g| {
            let name = string(g, "name");
            if name.is_empty()
                || name.eq_ignore_ascii_case("GLOBAL")
                || is_internal_probe_group(name)
                || !seen_groups.insert(name.to_owned())
            {
                return None;
            }
            let leading_passthrough = array(g, "proxies")
                .first()
                .and_then(Value::as_str)
                .is_some_and(is_passthrough_outbound);
            Some(ProfileGroupMeta {
                name: name.to_owned(),
                kind: string(g, "type").to_owned(),
                hidden: g["hidden"] == true,
                leading_passthrough,
            })
        })
        .collect();
    let providers = cfg
        .get("proxy-providers")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    (groups, providers)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterGroupsSnapshot {
    pub enabled: bool,
    pub rules: Vec<FilterGroupRule>,
    pub statuses: BTreeMap<String, FilterGroupStatusSnapshot>,
    pub profile_groups: Vec<ProfileGroupMeta>,
    pub profile_providers: Vec<String>,
}

impl FilterGroupsSnapshot {
    pub fn status_by_group_name(&self, name: &str) -> Option<&FilterGroupStatusSnapshot> {
        self.statuses.values().find(|s| s.name == name)
    }

    pub fn rule_by_group_name(&self, name: &str) -> Option<&FilterGroupRule> {
        self.rules.iter().find(|r| r.name == name)
    }

    pub fn any_running(&self) -> bool {
        self.statuses.values().any(|s| s.progress.running)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedFilterState {
    #[serde(default = "store_version")]
    version: u8,
    #[serde(default)]
    profiles: BTreeMap<String, BTreeMap<String, FilterGroupRuntimeState>>,
}

#[derive(Clone, Debug, Default)]
pub struct FilterStateStore {
    profiles: BTreeMap<String, BTreeMap<String, FilterGroupRuntimeState>>,
}

impl FilterStateStore {
    pub fn load(ws: &Workspace) -> Self {
        Self::load_path(&ws.root.join(FILTER_STATE_FILE))
    }

    pub fn load_path(path: &Path) -> Self {
        let Ok(bytes) = read_limited(path, MAX_STORE_BYTES) else {
            return Self::default();
        };
        let Ok(persisted) = serde_json::from_slice::<PersistedFilterState>(&bytes) else {
            return Self::default();
        };
        Self {
            profiles: persisted.profiles,
        }
    }

    pub fn save(&self, ws: &Workspace) -> Result<()> {
        self.save_path(&ws.root.join(FILTER_STATE_FILE))
    }

    pub fn save_path(&self, path: &Path) -> Result<()> {
        let payload = PersistedFilterState {
            version: 1,
            profiles: self.profiles.clone(),
        };
        let bytes = serde_json::to_vec(&payload)?;
        ensure!(
            bytes.len() as u64 <= MAX_STORE_BYTES,
            "定时筛选状态文件过大"
        );
        atomic_write(path, &bytes).context("无法保存定时筛选运行状态")
    }

    pub fn get(&self, profile_id: &str, rule_id: &str) -> Option<&FilterGroupRuntimeState> {
        self.profiles.get(profile_id)?.get(rule_id)
    }

    pub fn set(&mut self, profile_id: &str, rule_id: &str, state: FilterGroupRuntimeState) {
        self.profiles
            .entry(profile_id.to_owned())
            .or_default()
            .insert(rule_id.to_owned(), state);
    }

    pub fn mark_applied(&mut self, profile_id: &str, rule_id: &str, at_ms: i64) {
        if let Some(state) = self
            .profiles
            .get_mut(profile_id)
            .and_then(|m| m.get_mut(rule_id))
        {
            state.last_applied_at = at_ms;
            state.pending_apply = false;
        }
    }

    /// Returns IDs of active rules for `profile_id` with unapplied membership updates
    /// whose `min_apply_interval_secs` debounce window has elapsed at `now_ms`.
    pub fn due_pending_apply_rules(
        &self,
        profile_id: &str,
        rules: &FilterGroupStore,
        now_ms: i64,
    ) -> Vec<String> {
        rules
            .active_for_profile(profile_id)
            .into_iter()
            .filter(|rule| {
                let Some(state) = self.get(profile_id, &rule.id) else {
                    return false;
                };
                if !state.pending_apply {
                    return false;
                }
                let debounce_ms = i64::from(rule.min_apply_interval_secs).saturating_mul(1000);
                now_ms.saturating_sub(state.last_applied_at) >= debounce_ms
            })
            .map(|r| r.id.clone())
            .collect()
    }

    /// Marks `extra_rule_id` (if given) and every active rule for `profile_id`
    /// currently flagged `pending_apply` as applied at `at_ms`.
    /// Returns `true` if any state entry was updated.
    pub fn mark_pending_applied(
        &mut self,
        profile_id: &str,
        rules: &FilterGroupStore,
        extra_rule_id: Option<&str>,
        at_ms: i64,
    ) -> bool {
        let mut changed = false;
        for rule in rules.active_for_profile(profile_id) {
            if let Some(state) = self
                .profiles
                .get_mut(profile_id)
                .and_then(|m| m.get_mut(&rule.id))
                && (state.pending_apply || extra_rule_id == Some(rule.id.as_str()))
            {
                state.last_applied_at = at_ms;
                state.pending_apply = false;
                changed = true;
            }
        }
        changed
    }

    pub fn remove_rule(&mut self, rule_id: &str) {
        self.profiles.retain(|_, map| {
            map.remove(rule_id);
            !map.is_empty()
        });
    }

    pub fn clear_profile(&mut self, profile_id: &str) {
        self.profiles.remove(profile_id);
    }

    pub fn snapshot(
        &self,
        profile_id: &str,
        rules: &FilterGroupStore,
        progress: &BTreeMap<String, FilterRunProgress>,
    ) -> FilterGroupsSnapshot {
        let mut statuses = BTreeMap::new();
        for rule in &rules.rules {
            let state = self.get(profile_id, &rule.id);
            let prog = progress.get(&rule.id).cloned().unwrap_or_default();
            let matched_nodes = state
                .map(FilterGroupRuntimeState::all_matched_names)
                .unwrap_or_default();
            statuses.insert(
                rule.id.clone(),
                FilterGroupStatusSnapshot {
                    rule_id: rule.id.clone(),
                    name: rule.name.clone(),
                    enabled: rules.enabled && rule.enabled && rule.applies_to_profile(profile_id),
                    matched_count: matched_nodes.len(),
                    matched_nodes,
                    candidate_count: state.map_or(0, |s| s.last_candidate_count),
                    total_scope_count: state.map_or(0, |s| s.total_scope_count),
                    reject_summary: state.map_or_else(Vec::new, |s| s.reject_summary.clone()),
                    last_run_at: state.map_or(0, |s| s.last_run_at),
                    last_applied_at: state.map_or(0, |s| s.last_applied_at),
                    last_error: state.and_then(|s| s.last_error.clone()),
                    used_fallback: state.is_some_and(|s| s.used_fallback),
                    progress: prog,
                },
            );
        }
        FilterGroupsSnapshot {
            enabled: rules.enabled,
            rules: rules.rules.clone(),
            statuses,
            profile_groups: Vec::new(),
            profile_providers: Vec::new(),
        }
    }
}

fn expand_profile_group_members(
    group_names: &[String],
    groups: &[Value],
    static_set: &HashSet<String>,
    provider_set: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut visited = HashSet::new();
    let mut stack: Vec<String> = group_names.iter().rev().cloned().collect();
    let mut nodes = Vec::new();
    let mut seen_nodes = HashSet::new();
    let mut providers = Vec::new();
    let mut seen_providers = HashSet::new();

    while let Some(gname) = stack.pop() {
        if !visited.insert(gname.clone()) {
            continue;
        }
        let Some(group) = groups.iter().find(|g| string(g, "name") == gname) else {
            continue;
        };
        if group["include-all"] == true || group["include-all-proxies"] == true {
            for s in static_set {
                if seen_nodes.insert(s.clone()) {
                    nodes.push(s.clone());
                }
            }
        }
        if group["include-all"] == true || group["include-all-providers"] == true {
            for p in provider_set {
                if seen_providers.insert(p.clone()) {
                    providers.push(p.clone());
                }
            }
        }
        for member in array(group, "proxies").iter().filter_map(Value::as_str) {
            if static_set.contains(member) {
                if seen_nodes.insert(member.to_owned()) {
                    nodes.push(member.to_owned());
                }
            } else if groups.iter().any(|g| string(g, "name") == member) {
                stack.push(member.to_owned());
            }
        }
        for prov in array(group, "use").iter().filter_map(Value::as_str) {
            if provider_set.contains(prov) && seen_providers.insert(prov.to_owned()) {
                providers.push(prov.to_owned());
            }
        }
    }
    (nodes, providers)
}

/// Generates Clash/Concord routing rules pointing `id`'s domains to `target`.
/// - Built-in services emit `DOMAIN-SUFFIX,<domain>,<target>`.
/// - Custom services parse `spec.url` host and, if a non-IP hostname, emit `DOMAIN,<host>,<target>`.
pub fn service_route_rules(
    id: &ServiceId,
    custom_services: Option<&CustomServiceStore>,
    target: &str,
) -> Vec<String> {
    let target = target.trim();
    if target.is_empty() {
        return Vec::new();
    }
    match id {
        ServiceId::Builtin(builtin) => {
            let domains: &[&str] = match builtin {
                Target::ChatGpt => &[
                    "openai.com",
                    "chatgpt.com",
                    "oaistatic.com",
                    "oaiusercontent.com",
                    "oai.ai",
                ],
                Target::Claude => &["anthropic.com", "claude.ai", "claude.com"],
                Target::Gemini => &[
                    "gemini.google.com",
                    "generativelanguage.googleapis.com",
                    "aistudio.google.com",
                    "makersuite.google.com",
                    "deepmind.com",
                    "deepmind.google",
                ],
                Target::Antigravity => &[
                    "daily-cloudcode-pa.googleapis.com",
                    "cloudcode-pa.googleapis.com",
                ],
                Target::YouTube => &["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"],
                Target::Netflix => &[
                    "netflix.com",
                    "netflix.net",
                    "nflxvideo.net",
                    "nflxso.net",
                    "nflxext.com",
                ],
                Target::Disney => &[
                    "disneyplus.com",
                    "disney-plus.net",
                    "dssott.com",
                    "bamgrid.com",
                ],
                Target::Prime => &["primevideo.com", "aiv-cdn.net", "aiv-delivery.net"],
                Target::Spotify => &["spotify.com", "scdn.co"],
                Target::TikTok => &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"],
                Target::Discord => &[
                    "discord.com",
                    "discord.gg",
                    "discordapp.com",
                    "discordapp.net",
                ],
                Target::GitHub => &["github.com", "githubusercontent.com", "githubassets.com"],
                Target::Google => &["google.com", "googleapis.com", "gstatic.com"],
                Target::Bilibili => &["bilibili.com", "bilivideo.com"],
                Target::Exit => &[],
            };
            domains
                .iter()
                .map(|domain| format!("DOMAIN-SUFFIX,{domain},{target}"))
                .collect()
        }
        ServiceId::Custom(slug) => {
            let Some(spec) = custom_services.and_then(|store| store.find_by_slug(slug)) else {
                return Vec::new();
            };
            let Ok(url) = reqwest::Url::parse(spec.url.trim()) else {
                return Vec::new();
            };
            match url.host() {
                Some(url::Host::Domain(domain)) => {
                    let host = domain.trim_end_matches('.').to_ascii_lowercase();
                    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
                        Vec::new()
                    } else {
                        vec![format!("DOMAIN,{host},{target}")]
                    }
                }
                _ => Vec::new(),
            }
        }
    }
}

fn is_selector_group_value(group: &Value) -> bool {
    let kind = string(group, "type");
    kind.eq_ignore_ascii_case("select") || kind.eq_ignore_ascii_case("selector")
}

fn attach_insert_index(proxies: &[Value]) -> usize {
    proxies
        .iter()
        .take_while(|v| v.as_str().is_some_and(is_passthrough_outbound))
        .count()
}

fn group_reaches(groups: &[Value], start: &str, target: &str) -> bool {
    let mut visited = HashSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        let Some(group) = groups.iter().find(|g| string(g, "name") == cur) else {
            continue;
        };
        for member in array(group, "proxies").iter().filter_map(Value::as_str) {
            if member == target {
                return true;
            }
            if groups.iter().any(|g| string(g, "name") == member) {
                stack.push(member);
            }
        }
    }
    false
}

/// Injects enabled dynamic filter proxy groups into a Clash/Concord profile document
/// using `proxies:` (for static nodes) and `use:` + anchored `filter:` (for provider nodes).
/// When `rule.auto_route_services` is enabled and `rule.services` is non-empty, also
/// prepends deduplicated service routing rules to `profile["rules"]`.
/// Returns the names of injected groups in insertion order.
pub fn apply_dynamic_filter_groups(
    profile: &mut Value,
    profile_id: &str,
    rules: &FilterGroupStore,
    states: &FilterStateStore,
    cache: &NodeProbeCache,
    custom_services: Option<&CustomServiceStore>,
) -> Result<Vec<String>> {
    let active = rules.active_for_profile(profile_id);
    if active.is_empty() {
        return Ok(Vec::new());
    }
    let Some(root) = profile.as_object_mut() else {
        return Ok(Vec::new());
    };

    let static_nodes: Vec<String> = array(&Value::Object(root.clone()), "proxies")
        .iter()
        .map(|p| string(p, "name"))
        .filter(|name| {
            !name.is_empty() && !is_reserved_outbound(name) && !is_internal_probe_group(name)
        })
        .map(str::to_owned)
        .collect();
    let static_set: HashSet<String> = static_nodes.iter().cloned().collect();

    let provider_names: Vec<String> = root
        .get("proxy-providers")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    let provider_set: HashSet<String> = provider_names.iter().cloned().collect();

    let groups_val = root
        .entry("proxy-groups")
        .or_insert_with(|| Value::Array(Vec::new()));
    if !groups_val.is_array() {
        *groups_val = Value::Array(Vec::new());
    }
    let groups = groups_val.as_array_mut().unwrap();

    let mut applied_names = Vec::new();
    let mut auto_route_rules = Vec::new();
    let mut top_cursor = 0usize;
    let now_ms = crate::config::now();
    let dynamic_group_names: HashSet<String> = rules.rules.iter().map(|r| r.name.clone()).collect();

    for rule in active {
        if static_set.contains(&rule.name) {
            // Avoid illegal name collision with an existing static proxy definition.
            continue;
        }
        let include_re = rule
            .include_regex
            .as_deref()
            .and_then(|p| compile_filter_regex(p).ok());
        let exclude_re = rule
            .exclude_regex
            .as_deref()
            .and_then(|p| compile_filter_regex(p).ok());
        let passes_name_filter = |name: &str| -> bool {
            if rule.exclude_info_nodes && is_info_node(name) {
                return false;
            }
            if let Some(re) = &include_re
                && !re.is_match(name).unwrap_or(false)
            {
                return false;
            }
            if let Some(re) = &exclude_re
                && re.is_match(name).unwrap_or(false)
            {
                return false;
            }
            true
        };

        let (scoped_static, scoped_providers) = match &rule.scope {
            CandidateScope::AllNodes => (static_nodes.clone(), provider_names.clone()),
            CandidateScope::Groups { names } => {
                expand_profile_group_members(names, groups, &static_set, &provider_set)
            }
            CandidateScope::Providers { names } => (
                Vec::new(),
                names
                    .iter()
                    .filter(|n| provider_set.contains(*n))
                    .cloned()
                    .collect(),
            ),
        };
        let eligible_static: Vec<String> = scoped_static
            .into_iter()
            .filter(|n| passes_name_filter(n))
            .collect();
        let eligible_static_set: HashSet<&str> =
            eligible_static.iter().map(String::as_str).collect();
        let scoped_provider_set: HashSet<&str> =
            scoped_providers.iter().map(String::as_str).collect();

        // Resolve matched members from persistent runtime state, falling back to
        // cache evaluation on static nodes if the rule has not run yet.
        let mut matched_static: Vec<String> = Vec::new();
        let mut matched_providers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(state) = states.get(profile_id, &rule.id) {
            for name in &state.matched_static {
                if eligible_static_set.contains(name.as_str()) {
                    matched_static.push(name.clone());
                }
            }
            for (prov, nodes) in &state.matched_provider_nodes {
                if scoped_provider_set.contains(prov.as_str()) && !nodes.is_empty() {
                    let filtered: Vec<String> = nodes
                        .iter()
                        .filter(|n| passes_name_filter(n))
                        .cloned()
                        .collect();
                    if !filtered.is_empty() {
                        matched_providers.insert(prov.clone(), filtered);
                    }
                }
            }
        } else {
            let criteria = rule.to_criteria_with_max_age(None);
            matched_static = cache.filter_nodes(profile_id, &eligible_static, &criteria, now_ms);
        }

        // Empty-set fallback handling so Concord never rejects an empty group.
        let mut final_static = matched_static;
        let mut final_use_providers: Vec<String> = matched_providers.keys().cloned().collect();
        let mut final_provider_filter: Option<String> = if !matched_providers.is_empty() {
            let mut all_pnodes = Vec::new();
            let mut seen = HashSet::new();
            for list in matched_providers.values() {
                for node in list {
                    if seen.insert(node.as_str()) {
                        all_pnodes.push(node.clone());
                    }
                }
            }
            Some(build_provider_filter_regex(&all_pnodes))
        } else {
            None
        };

        if final_static.is_empty() && final_use_providers.is_empty() {
            let existing_group_names: HashSet<&str> = groups
                .iter()
                .map(|g| string(g, "name"))
                .filter(|n| !n.is_empty())
                .collect();
            match &rule.empty_fallback {
                EmptyFallbackPolicy::Target { name }
                    if name != &rule.name
                        && (is_reserved_outbound(name)
                            || existing_group_names.contains(name.as_str())
                            || static_set.contains(name)) =>
                {
                    final_static.push(name.clone());
                }
                EmptyFallbackPolicy::KeepLast
                | EmptyFallbackPolicy::AllCandidates
                | EmptyFallbackPolicy::Target { .. } => {
                    if !eligible_static.is_empty() || !scoped_providers.is_empty() {
                        final_static = eligible_static.clone();
                        final_use_providers = scoped_providers.clone();
                        final_provider_filter = None;
                    } else {
                        final_static.push("DIRECT".into());
                    }
                }
            }
        }

        // Construct the Clash/Concord proxy-group entry.
        let mut group_obj = serde_json::Map::new();
        group_obj.insert("name".into(), json!(rule.name));
        group_obj.insert("type".into(), json!(rule.group_type.as_clash_type()));
        if !final_static.is_empty() {
            group_obj.insert("proxies".into(), json!(final_static));
        }
        if !final_use_providers.is_empty() {
            group_obj.insert("use".into(), json!(final_use_providers));
            if let Some(filter) = final_provider_filter {
                group_obj.insert("filter".into(), json!(filter));
            }
            if final_static.is_empty() {
                let fallback_proxy = match &rule.empty_fallback {
                    EmptyFallbackPolicy::Target { name }
                        if matches!(
                            name.trim().to_ascii_uppercase().as_str(),
                            "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
                        ) =>
                    {
                        name.trim()
                    }
                    _ => "DIRECT",
                };
                group_obj.insert("empty-fallback".into(), json!(fallback_proxy));
            }
        }
        if rule.group_type.uses_health_test() {
            group_obj.insert(
                "url".into(),
                json!(rule.test_url.as_deref().unwrap_or(DEFAULT_TEST_URL)),
            );
            group_obj.insert(
                "interval".into(),
                json!(rule.test_interval.unwrap_or(DEFAULT_TEST_INTERVAL)),
            );
            if matches!(
                rule.group_type,
                FilterGroupType::UrlTest | FilterGroupType::Smart
            ) {
                if let Some(tol) = rule.tolerance {
                    group_obj.insert("tolerance".into(), json!(tol));
                } else if rule.group_type == FilterGroupType::UrlTest {
                    group_obj.insert("tolerance".into(), json!(DEFAULT_TOLERANCE));
                }
            }
        }
        if let Some(icon) = &rule.icon {
            group_obj.insert("icon".into(), json!(icon));
        }
        let group_val = Value::Object(group_obj);

        // Remove any existing group with the exact same name before inserting to
        // guarantee zero duplicate proxy-group definitions.
        if let Some(prev_idx) = groups.iter().position(|g| string(g, "name") == rule.name) {
            groups.remove(prev_idx);
            if prev_idx < top_cursor {
                top_cursor = top_cursor.saturating_sub(1);
            }
        }

        match &rule.insert_position {
            GroupInsertPosition::Top => {
                let idx = top_cursor.min(groups.len());
                groups.insert(idx, group_val);
                top_cursor = idx + 1;
            }
            GroupInsertPosition::Bottom => {
                groups.push(group_val);
            }
            GroupInsertPosition::After { group } => {
                if let Some(pos) = groups.iter().position(|g| string(g, "name") == group) {
                    groups.insert(pos + 1, group_val);
                    if pos < top_cursor {
                        top_cursor += 1;
                    }
                } else {
                    groups.push(group_val);
                }
            }
        }

        // Optionally attach this dynamic filter group into existing selector groups
        // while avoiding cycles and never usurping leading DIRECT/REJECT defaults.
        let target_groups: Vec<String> = if rule.attach_to_all_selectors {
            groups
                .iter()
                .filter_map(|g| {
                    let gname = string(g, "name");
                    if gname.is_empty()
                        || gname == rule.name
                        || gname.eq_ignore_ascii_case("GLOBAL")
                        || is_internal_probe_group(gname)
                        || dynamic_group_names.contains(gname)
                        || g["hidden"] == true
                        || !is_selector_group_value(g)
                    {
                        return None;
                    }
                    Some(gname.to_owned())
                })
                .collect()
        } else {
            rule.attach_to_groups.clone()
        };

        for target_group in &target_groups {
            if target_group == &rule.name || group_reaches(groups, &rule.name, target_group) {
                continue;
            }
            let Some(host) = groups
                .iter_mut()
                .find(|g| string(g, "name") == target_group)
            else {
                continue;
            };
            let Some(host_obj) = host.as_object_mut() else {
                continue;
            };
            let proxies = host_obj
                .entry("proxies")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(list) = proxies.as_array_mut()
                && !list.iter().any(|v| v.as_str() == Some(rule.name.as_str()))
            {
                let idx = attach_insert_index(list);
                list.insert(idx, json!(rule.name));
            }
        }

        if rule.auto_route_services && !rule.services.is_empty() {
            for service_id in &rule.services {
                auto_route_rules.extend(service_route_rules(
                    service_id,
                    custom_services,
                    &rule.name,
                ));
            }
        }

        applied_names.push(rule.name.clone());
    }

    if !auto_route_rules.is_empty() {
        let rules_val = root
            .entry("rules")
            .or_insert_with(|| Value::Array(Vec::new()));
        if !rules_val.is_array() {
            *rules_val = Value::Array(Vec::new());
        }
        let existing = rules_val.as_array_mut().unwrap();
        let existing_set: HashSet<String> = existing
            .iter()
            .filter_map(Value::as_str)
            .map(|r| r.trim().to_owned())
            .collect();
        let mut seen_new = HashSet::new();
        let mut prepended = Vec::new();
        for line in auto_route_rules {
            if seen_new.insert(line.clone()) && !existing_set.contains(&line) {
                prepended.push(Value::String(line));
            }
        }
        if !prepended.is_empty() {
            prepended.append(existing);
            *existing = prepended;
        }
    }

    Ok(applied_names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::probe::{Report, Support};

    #[test]
    fn rule_validation_and_ai_preset() -> Result<()> {
        let preset = FilterGroupRule::ai_clean_preset();
        preset.validate()?;
        assert_eq!(preset.interval_minutes, 60);
        assert_eq!(preset.cache_ttl_minutes, 60);
        assert_eq!(preset.failed_recheck_minutes, 1440);
        assert_eq!(preset.max_candidates, 0);
        assert_eq!(preset.probe_concurrency, 6);
        assert!(preset.auto_route_services);
        assert!(!FilterGroupRule::default().auto_route_services);
        assert_eq!(
            preset.required_services(),
            vec![
                ServiceId::Builtin(Target::Gemini),
                ServiceId::Builtin(Target::ChatGpt),
                ServiceId::Builtin(Target::Claude),
            ]
        );
        assert!(!preset.needs_exit_probe());

        // Auto-adds Gemini when require_not_google_cn is true without Gemini/YouTube.
        let mut geo_only = FilterGroupRule {
            id: "geo-only".into(),
            name: "No CN".into(),
            require_not_google_cn: true,
            services: vec![ServiceId::Builtin(Target::ChatGpt)],
            ..Default::default()
        };
        assert_eq!(
            geo_only.required_services(),
            vec![
                ServiceId::Builtin(Target::ChatGpt),
                ServiceId::Builtin(Target::Gemini),
            ]
        );
        geo_only.max_risk = Some(25);
        assert!(geo_only.needs_exit_probe());

        // Validation guardrails.
        let mut bad = preset.clone();
        bad.name = "DIRECT".into();
        assert!(bad.validate().is_err());
        bad.name = "__club_probe_slot_0".into();
        assert!(bad.validate().is_err());
        bad.name = "OK".into();
        bad.interval_minutes = 3;
        assert!(bad.validate().is_err());
        bad.interval_minutes = 0;
        assert!(bad.validate().is_ok());
        bad.probe_concurrency = 0;
        assert!(bad.validate().is_err());
        bad.probe_concurrency = 9;
        assert!(bad.validate().is_err());
        bad.probe_concurrency = 8;
        assert!(bad.validate().is_ok());
        bad.probe_concurrency = 6;
        bad.max_candidates = 0;
        assert!(bad.validate().is_ok());
        bad.max_candidates = 60;
        assert!(bad.validate().is_ok());
        bad.max_candidates = 2000;
        assert!(bad.validate().is_ok());
        bad.max_candidates = 2001;
        assert!(bad.validate().is_err());
        bad.max_candidates = 0;
        bad.failed_recheck_minutes = 10_081;
        assert!(bad.validate().is_err());
        bad.failed_recheck_minutes = 0;
        assert!(bad.validate().is_ok());
        bad.failed_recheck_minutes = 10_080;
        assert!(bad.validate().is_ok());
        bad.failed_recheck_minutes = 1440;
        bad.include_regex = Some("[unclosed".into());
        assert!(bad.validate().is_err());

        // Legacy filter-groups.json without failedRecheckMinutes / autoRouteServices / maxCandidates.
        let legacy: FilterGroupRule = serde_json::from_str(r#"{"id":"legacy","name":"Legacy"}"#)?;
        assert_eq!(legacy.interval_minutes, 60);
        assert_eq!(legacy.cache_ttl_minutes, 60);
        assert_eq!(legacy.failed_recheck_minutes, 1440);
        assert_eq!(legacy.max_candidates, 0);
        assert_eq!(legacy.probe_concurrency, 6);
        assert!(!legacy.auto_route_services);
        // Existing saved rule with maxCandidates: 60 remains valid for backward compatibility.
        let legacy_capped: FilterGroupRule = serde_json::from_str(
            r#"{"id":"legacy-cap","name":"LegacyCap","maxCandidates":60,"probeConcurrency":4}"#,
        )?;
        assert_eq!(legacy_capped.max_candidates, 60);
        assert_eq!(legacy_capped.probe_concurrency, 4);
        legacy_capped.validate()?;
        Ok(())
    }

    #[test]
    fn info_node_and_backtick_escaping_work() {
        assert!(is_info_node("剩余流量：120 GB"));
        assert!(is_info_node("套餐到期：2026-12-31"));
        assert!(is_info_node("Traffic Reset: 5 days"));
        assert!(!is_info_node("JP-Tokyo-01 IEPL"));

        let filter = build_provider_filter_regex(&["US `A` (1.0)+[test]".into(), "JP|SG$".into()]);
        assert_eq!(filter, r"^(?:US \x60A\x60 \(1\.0\)\+\[test\]|JP\|SG\$)$");
        assert!(!filter.contains('`'));
        let re = compile_filter_regex(&filter).unwrap();
        assert!(re.is_match("US `A` (1.0)+[test]").unwrap());
        assert!(re.is_match("JP|SG$").unwrap());
        assert!(!re.is_match("JP|SG$2").unwrap());
    }

    #[test]
    fn apply_dynamic_filter_groups_handles_static_provider_attach_and_fallback() -> Result<()> {
        let mut store = FilterGroupStore::default();
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.attach_to_groups = vec!["Proxy".into()];
        rule.insert_position = GroupInsertPosition::Top;
        let saved = store.upsert(rule)?;

        let mut states = FilterStateStore::default();
        states.set(
            "prof1",
            &saved.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into(), "GoneNode".into()],
                matched_provider_nodes: BTreeMap::from([(
                    "AirportA".into(),
                    vec!["US `1` (VIP)".into()],
                )]),
                ..Default::default()
            },
        );

        let mut profile = json!({
            "proxies": [
                {"name": "JP-01", "type": "ss"},
                {"name": "HK-01", "type": "ss"},
                {"name": "剩余流量：100GB", "type": "ss"}
            ],
            "proxy-providers": {
                "AirportA": {"type": "http", "url": "https://example.com/sub"}
            },
            "proxy-groups": [
                {"name": "Proxy", "type": "select", "proxies": ["JP-01", "HK-01"]}
            ],
            "rules": ["MATCH,Proxy"]
        });

        let applied = apply_dynamic_filter_groups(
            &mut profile,
            "prof1",
            &store,
            &states,
            &NodeProbeCache::default(),
            None,
        )?;
        assert_eq!(applied, vec!["AI 严选"]);
        let groups = array(&profile, "proxy-groups");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "AI 严选");
        assert_eq!(groups[0]["proxies"], json!(["JP-01"]));
        assert_eq!(groups[0]["use"], json!(["AirportA"]));
        assert_eq!(groups[0]["filter"], json!(r"^(?:US \x601\x60 \(VIP\))$"));
        // Attached to Proxy at index 0.
        assert_eq!(groups[1]["proxies"][0], "AI 严选");

        // Empty-set fallback to Target when state has zero matches.
        let mut target_store = FilterGroupStore::default();
        let mut r2 = FilterGroupRule {
            id: "fallback-rule".into(),
            name: "Clean".into(),
            empty_fallback: EmptyFallbackPolicy::Target {
                name: "Proxy".into(),
            },
            insert_position: GroupInsertPosition::After {
                group: "Proxy".into(),
            },
            ..Default::default()
        };
        r2.services = vec![ServiceId::Builtin(Target::Claude)];
        target_store.upsert(r2)?;
        let mut p2 = json!({
            "proxies": [{"name": "JP-01", "type": "ss"}],
            "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["JP-01"]}],
            "rules": ["MATCH,Proxy"]
        });
        apply_dynamic_filter_groups(
            &mut p2,
            "prof1",
            &target_store,
            &FilterStateStore::default(),
            &NodeProbeCache::default(),
            None,
        )?;
        let g2 = array(&p2, "proxy-groups");
        assert_eq!(g2[1]["name"], "Clean");
        assert_eq!(g2[1]["proxies"], json!(["Proxy"]));

        // Cache fallback when no state exists yet.
        let mut cache = NodeProbeCache::default();
        let now = crate::config::now();
        cache.record_service(
            "prof1",
            "JP-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "prof1",
            "JP-01",
            ServiceId::Builtin(Target::Claude),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            now,
        );
        let mut p3 = json!({
            "proxies": [{"name": "JP-01", "type": "ss"}],
            "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["JP-01"]}],
        });
        apply_dynamic_filter_groups(
            &mut p3,
            "prof1",
            &target_store,
            &FilterStateStore::default(),
            &cache,
            None,
        )?;
        assert_eq!(array(&p3, "proxy-groups")[1]["proxies"], json!(["JP-01"]));
        Ok(())
    }

    #[test]
    fn filter_stores_persist_round_trip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = FilterGroupStore::default();
        let saved = store.upsert(FilterGroupRule::ai_clean_preset())?;
        store.save_path(&dir.path().join(FILTER_GROUPS_FILE))?;
        let reloaded = FilterGroupStore::load_path(&dir.path().join(FILTER_GROUPS_FILE));
        assert_eq!(reloaded.rules.len(), 1);
        assert_eq!(reloaded.rules[0].id, saved.id);

        let mut states = FilterStateStore::default();
        states.set(
            "prof1",
            &saved.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into()],
                last_run_at: 1234,
                ..Default::default()
            },
        );
        states.save_path(&dir.path().join(FILTER_STATE_FILE))?;
        let reloaded_states = FilterStateStore::load_path(&dir.path().join(FILTER_STATE_FILE));
        assert_eq!(
            reloaded_states
                .get("prof1", &saved.id)
                .unwrap()
                .matched_static,
            vec!["JP-01"]
        );
        Ok(())
    }

    #[test]
    fn pending_apply_debounce_persists_and_flushes_after_interval() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = FilterGroupStore::default();
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.min_apply_interval_secs = 600;
        let saved = store.upsert(rule)?;

        let mut states = FilterStateStore::default();
        let applied_at = 1_700_000_000_000i64;
        states.set(
            "prof1",
            &saved.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into()],
                last_run_at: applied_at + 30_000,
                last_applied_at: applied_at,
                pending_apply: true,
                ..Default::default()
            },
        );

        // Persists pending_apply across disk round-trip.
        let path = dir.path().join(FILTER_STATE_FILE);
        states.save_path(&path)?;
        let mut reloaded = FilterStateStore::load_path(&path);
        assert!(reloaded.get("prof1", &saved.id).unwrap().pending_apply);

        // Before min_apply_interval_secs elapses, rule is NOT yet due to flush.
        assert!(
            reloaded
                .due_pending_apply_rules("prof1", &store, applied_at + 599_999)
                .is_empty()
        );
        // Once min_apply_interval_secs elapses, rule IS due to flush.
        assert_eq!(
            reloaded.due_pending_apply_rules("prof1", &store, applied_at + 600_000),
            vec![saved.id.clone()]
        );

        // Flushing marks last_applied_at and clears pending_apply.
        assert!(reloaded.mark_pending_applied("prof1", &store, None, applied_at + 600_000));
        let st = reloaded.get("prof1", &saved.id).unwrap();
        assert!(!st.pending_apply);
        assert_eq!(st.last_applied_at, applied_at + 600_000);
        assert!(
            reloaded
                .due_pending_apply_rules("prof1", &store, applied_at + 1_200_000)
                .is_empty()
        );

        // Legacy filter-state.json without pendingApply / rejectSummary / totalScopeCount deserializes cleanly.
        let legacy: FilterGroupRuntimeState =
            serde_json::from_str(r#"{"matchedStatic":["JP-01"],"lastAppliedAt":100}"#)?;
        assert!(!legacy.pending_apply);
        assert!(legacy.reject_summary.is_empty());
        assert_eq!(legacy.total_scope_count, 0);
        Ok(())
    }

    #[test]
    fn auto_route_services_prepends_builtin_and_custom_rules_deduplicated() -> Result<()> {
        use crate::engine::probe::{CustomServiceSpec, HttpMethod, starter_presets};

        let mut custom_store = CustomServiceStore::default();
        let cursor = starter_presets()
            .into_iter()
            .find(|s| s.id == "cursor")
            .unwrap();
        custom_store.upsert(cursor)?;
        // Direct IP custom service must NOT emit a DOMAIN rule.
        let ip_spec = CustomServiceSpec {
            id: "raw-ip".into(),
            name: "RawIP".into(),
            enabled: true,
            icon: None,
            color: None,
            icon_label: None,
            url: "https://1.1.1.1/".into(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: 6000,
            max_body_kb: 16,
            follow_redirects: true,
            rules: Default::default(),
            parser_js: None,
        };
        custom_store.upsert(ip_spec)?;

        // Check service_route_rules directly for built-ins and custom services.
        let gpt_rules = service_route_rules(
            &ServiceId::Builtin(Target::ChatGpt),
            Some(&custom_store),
            "AI 严选",
        );
        assert!(gpt_rules.contains(&"DOMAIN-SUFFIX,openai.com,AI 严选".to_owned()));
        assert!(gpt_rules.contains(&"DOMAIN-SUFFIX,chatgpt.com,AI 严选".to_owned()));
        assert!(gpt_rules.contains(&"DOMAIN-SUFFIX,oai.ai,AI 严选".to_owned()));

        let cursor_rules = service_route_rules(
            &ServiceId::Custom("cursor".into()),
            Some(&custom_store),
            "AI 严选",
        );
        assert_eq!(cursor_rules, vec!["DOMAIN,api2.cursor.sh,AI 严选"]);
        assert!(
            service_route_rules(
                &ServiceId::Custom("raw-ip".into()),
                Some(&custom_store),
                "AI 严选"
            )
            .is_empty()
        );

        let mut store = FilterGroupStore::default();
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.services.push(ServiceId::Custom("cursor".into()));
        rule.services.push(ServiceId::Custom("raw-ip".into()));
        assert!(rule.auto_route_services);
        let saved = store.upsert(rule)?;

        let mut states = FilterStateStore::default();
        states.set(
            "p1",
            &saved.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into()],
                reject_summary: vec![FilterRejectBucket {
                    key: "google-cn".into(),
                    label: "已送中".into(),
                    count: 3,
                }],
                total_scope_count: 10,
                last_candidate_count: 10,
                ..Default::default()
            },
        );

        // Pre-seed one duplicate rule to verify deduplication against existing rules.
        let mut profile = json!({
            "proxies": [{"name": "JP-01", "type": "ss"}],
            "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["JP-01"]}],
            "rules": [
                "DOMAIN-SUFFIX,openai.com,AI 严选",
                "DOMAIN-SUFFIX,openai.com,Proxy",
                "MATCH,Proxy"
            ]
        });

        apply_dynamic_filter_groups(
            &mut profile,
            "p1",
            &store,
            &states,
            &NodeProbeCache::default(),
            Some(&custom_store),
        )?;

        let rules: Vec<&str> = array(&profile, "rules")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        // Prepended before MATCH,Proxy and before existing openai.com -> Proxy rule.
        assert!(rules.contains(&"DOMAIN-SUFFIX,gemini.google.com,AI 严选"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,chatgpt.com,AI 严选"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,anthropic.com,AI 严选"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,claude.ai,AI 严选"));
        assert!(rules.contains(&"DOMAIN,api2.cursor.sh,AI 严选"));
        assert_eq!(rules.last().copied(), Some("MATCH,Proxy"));
        // Existing exact duplicate "DOMAIN-SUFFIX,openai.com,AI 严选" appears only once.
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "DOMAIN-SUFFIX,openai.com,AI 严选")
                .count(),
            1
        );

        // When auto_route_services == false, profile["rules"] is untouched.
        let mut store_off = FilterGroupStore::default();
        let mut rule_off = FilterGroupRule::ai_clean_preset();
        rule_off.auto_route_services = false;
        store_off.upsert(rule_off)?;
        let mut p_off = json!({
            "proxies": [{"name": "JP-01", "type": "ss"}],
            "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["JP-01"]}],
            "rules": ["MATCH,Proxy"]
        });
        apply_dynamic_filter_groups(
            &mut p_off,
            "p1",
            &store_off,
            &states,
            &NodeProbeCache::default(),
            Some(&custom_store),
        )?;
        assert_eq!(p_off["rules"], json!(["MATCH,Proxy"]));

        // FilterStateStore::snapshot propagates reject_summary & total_scope_count.
        let snap = states.snapshot("p1", &store, &BTreeMap::new());
        let st = snap.statuses.get(&saved.id).unwrap();
        assert_eq!(st.total_scope_count, 10);
        assert_eq!(st.reject_summary.len(), 1);
        assert_eq!(st.reject_summary[0].key, "google-cn");
        assert_eq!(st.reject_summary[0].count, 3);
        Ok(())
    }

    #[test]
    fn attach_to_all_selectors_skips_auto_groups_cycles_and_preserves_direct_reject_head()
    -> Result<()> {
        let mut store = FilterGroupStore::default();
        let mut r1 = FilterGroupRule::ai_clean_preset();
        r1.attach_to_all_selectors = true;
        r1.auto_route_services = false;
        let saved1 = store.upsert(r1)?;

        // Second dynamic group also enabled with attach_to_all_selectors must not create a cycle.
        let mut r2 = FilterGroupRule {
            id: "stream".into(),
            name: "流媒体".into(),
            attach_to_all_selectors: true,
            services: vec![ServiceId::Builtin(Target::Netflix)],
            empty_fallback: EmptyFallbackPolicy::Target {
                name: "MESL".into(),
            },
            ..Default::default()
        };
        r2.require_not_google_cn = false;
        let saved2 = store.upsert(r2)?;

        let mut states = FilterStateStore::default();
        states.set(
            "p1",
            &saved1.id,
            FilterGroupRuntimeState {
                matched_static: vec!["JP-01".into()],
                ..Default::default()
            },
        );
        // saved2 has 0 matched nodes -> falls back to target "MESL", so attaching saved2 to MESL
        // would form a cycle and must be skipped.
        states.set("p1", &saved2.id, FilterGroupRuntimeState::default());

        let mut profile = json!({
            "proxies": [{"name": "JP-01", "type": "ss"}],
            "proxy-providers": {"AirportA": {"type": "http"}},
            "proxy-groups": [
                {"name": "MESL", "type": "select", "proxies": ["JP-01"]},
                {"name": "Apple", "type": "select", "proxies": ["DIRECT", "MESL"]},
                {"name": "Ads", "type": "select", "proxies": ["REJECT", "DIRECT", "MESL"]},
                {"name": "HiddenSel", "type": "select", "hidden": true, "proxies": ["JP-01"]},
                {"name": "Auto", "type": "url-test", "proxies": ["JP-01"], "url": "http://127.0.0.1", "interval": 300},
                {"name": "Fallback", "type": "fallback", "proxies": ["JP-01"], "url": "http://127.0.0.1", "interval": 300}
            ],
            "rules": ["MATCH,MESL"]
        });

        let (meta_groups, meta_providers) = extract_profile_meta(&profile);
        assert_eq!(meta_providers, vec!["AirportA"]);
        assert_eq!(meta_groups.len(), 6);
        assert!(!meta_groups[0].leading_passthrough);
        assert!(meta_groups[1].leading_passthrough);
        assert!(meta_groups[2].leading_passthrough);
        assert!(meta_groups[3].hidden);
        assert!(!meta_groups[4].is_selector());

        apply_dynamic_filter_groups(
            &mut profile,
            "p1",
            &store,
            &states,
            &NodeProbeCache::default(),
            None,
        )?;

        let find_proxies = |name: &str| -> Vec<String> {
            array(&profile, "proxy-groups")
                .iter()
                .find(|g| string(g, "name") == name)
                .map(|g| {
                    array(g, "proxies")
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap()
        };

        // MESL gets AI 严选 at index 0, and skips 流媒体 (cycle guard).
        assert_eq!(find_proxies("MESL"), vec!["AI 严选", "JP-01"]);
        // Apple keeps DIRECT at index 0, dynamic groups inserted right after DIRECT.
        let apple = find_proxies("Apple");
        assert_eq!(apple[0], "DIRECT");
        assert!(apple.contains(&"AI 严选".to_owned()));
        assert!(apple.contains(&"流媒体".to_owned()));
        // Ads keeps REJECT and DIRECT at head.
        let ads = find_proxies("Ads");
        assert_eq!(&ads[..2], ["REJECT", "DIRECT"]);
        assert!(ads.contains(&"AI 严选".to_owned()));
        // Hidden selector, auto groups, and other dynamic groups are untouched.
        assert_eq!(find_proxies("HiddenSel"), vec!["JP-01"]);
        assert_eq!(find_proxies("Auto"), vec!["JP-01"]);
        assert_eq!(find_proxies("Fallback"), vec!["JP-01"]);
        assert_eq!(find_proxies("AI 严选"), vec!["JP-01"]);
        assert_eq!(find_proxies("流媒体"), vec!["MESL"]);
        Ok(())
    }

    #[test]
    fn provider_only_dynamic_group_honors_builtin_empty_fallback_only() -> Result<()> {
        let mut store = FilterGroupStore::default();
        let mut r_reject = FilterGroupRule {
            id: "prov-reject".into(),
            name: "ProvReject".into(),
            empty_fallback: EmptyFallbackPolicy::Target {
                name: "REJECT".into(),
            },
            ..Default::default()
        };
        r_reject.require_not_google_cn = false;
        let saved_reject = store.upsert(r_reject)?;

        let mut r_group = FilterGroupRule {
            id: "prov-group".into(),
            name: "ProvGroup".into(),
            empty_fallback: EmptyFallbackPolicy::Target {
                name: "Proxy".into(),
            },
            ..Default::default()
        };
        r_group.require_not_google_cn = false;
        let saved_group = store.upsert(r_group)?;

        let mut states = FilterStateStore::default();
        for id in [&saved_reject.id, &saved_group.id] {
            states.set(
                "p1",
                id,
                FilterGroupRuntimeState {
                    matched_provider_nodes: BTreeMap::from([("AirA".into(), vec!["US-01".into()])]),
                    ..Default::default()
                },
            );
        }

        let mut profile = json!({
            "proxies": [],
            "proxy-providers": {"AirA": {"type": "http", "url": "https://example.com/sub"}},
            "proxy-groups": [{"name": "Proxy", "type": "select", "use": ["AirA"]}],
            "rules": ["MATCH,Proxy"]
        });

        apply_dynamic_filter_groups(
            &mut profile,
            "p1",
            &store,
            &states,
            &NodeProbeCache::default(),
            None,
        )?;
        let groups = array(&profile, "proxy-groups");
        let g_reject = groups
            .iter()
            .find(|g| string(g, "name") == "ProvReject")
            .unwrap();
        let g_group = groups
            .iter()
            .find(|g| string(g, "name") == "ProvGroup")
            .unwrap();
        assert_eq!(g_reject["empty-fallback"], json!("REJECT"));
        assert_eq!(g_group["empty-fallback"], json!("DIRECT"));
        Ok(())
    }
}
