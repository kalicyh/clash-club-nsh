//! Unified Service Registry: built-in service descriptors + user-defined custom
//! HTTP/QuickJS service probe specifications with strict SSRF & budget guardrails.
use super::{ServiceId, Target, executor, parse};
use crate::storage::{Workspace, atomic_write, read_limited};
use anyhow::{Context, Result, ensure};
use fancy_regex::{Regex, RegexBuilder};
use reqwest::{
    Url,
    header::{HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

pub const CUSTOM_SERVICES_FILE: &str = "custom-services.json";
pub const MAX_CUSTOM_SERVICES: usize = 64;
pub const MAX_CUSTOM_STORE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_PARSER_JS_BYTES: usize = 32 * 1024;
pub const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 8;
pub const MIN_TIMEOUT_MS: u32 = 1_000;
pub const MAX_TIMEOUT_MS: u32 = 15_000;
pub const DEFAULT_TIMEOUT_MS: u32 = 6_000;
pub const MAX_BODY_KB: u16 = 512;
pub const DEFAULT_MAX_BODY_KB: u16 = 64;
pub const REGEX_BACKTRACK_LIMIT: usize = 100_000;
pub const REGEX_SIZE_LIMIT: usize = 512 * 1024;

pub const CUSTOM_SERVICE_ICONS: &[&str] = &[
    "globe", "sparkle", "terminal", "play", "shield", "bolt", "cloud", "code",
];

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_max_body_kb() -> u16 {
    DEFAULT_MAX_BODY_KB
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Head,
    Post,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeMatchRules {
    #[serde(default)]
    pub available_statuses: Vec<u16>,
    #[serde(default)]
    pub restricted_statuses: Vec<u16>,
    #[serde(default)]
    pub unsupported_statuses: Vec<u16>,
    #[serde(default)]
    pub available_contains: Vec<String>,
    #[serde(default)]
    pub available_not_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_regex: Option<String>,
    #[serde(default)]
    pub restricted_contains: Vec<String>,
    #[serde(default)]
    pub unsupported_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_regex: Option<String>,
    #[serde(default)]
    pub blocked_regions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomServiceSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_label: Option<String>,
    pub url: String,
    #[serde(default)]
    pub method: HttpMethod,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_max_body_kb")]
    pub max_body_kb: u16,
    #[serde(default = "default_true")]
    pub follow_redirects: bool,
    #[serde(default)]
    pub rules: DeclarativeMatchRules,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser_js: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDescriptor {
    pub id: ServiceId,
    pub name: String,
    pub builtin: bool,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

pub(crate) fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0)
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

pub(crate) fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || s[0] == 0x2002
        || (s[0] & 0xff00) == 0xff00
}

pub(crate) fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

pub(crate) fn is_disallowed_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => is_private_ipv4(v4),
        Some(url::Host::Ipv6(v6)) => is_private_ipv6(v6),
        Some(url::Host::Domain(domain)) => {
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            host.is_empty()
                || host == "localhost"
                || host.ends_with(".localhost")
                || host.ends_with(".local")
                || host.ends_with(".internal")
                || host.ends_with(".home.arpa")
                || host.ends_with(".lan")
                || host.parse::<IpAddr>().is_ok_and(is_disallowed_ip)
        }
        None => true,
    }
}

pub fn validate_public_https_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 1024 && !trimmed.chars().any(char::is_control),
        "探测地址不能为空且长度不能超过 1024 字符"
    );
    let url = Url::parse(trimmed).context("请输入完整的 HTTPS 探测地址")?;
    ensure!(url.scheme() == "https", "自定义服务探测仅支持 HTTPS 地址");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "探测地址不能包含账号或密码"
    );
    ensure!(url.fragment().is_none(), "探测地址不能包含锚点 (#)");
    ensure!(
        !is_disallowed_host(&url),
        "探测地址不允许指向本机或内网地址"
    );
    Ok(url)
}

pub(crate) fn compile_bounded_regex(pattern: &str) -> Result<Regex> {
    let trimmed = pattern.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 512,
        "正则表达式不能为空且不能超过 512 字节"
    );
    RegexBuilder::new(trimmed)
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .delegate_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .with_context(|| format!("正则表达式无效：{trimmed}"))
}

fn valid_label(text: &str, max_chars: usize) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= max_chars
        && !trimmed.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn valid_hex_color(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_status_list(list: &[u16], field: &str) -> Result<()> {
    ensure!(list.len() <= 32, "{field} 最多配置 32 个状态码");
    ensure!(
        list.iter().all(|&code| (100..=599).contains(&code)),
        "{field} 中的 HTTP 状态码必须在 100–599 之间"
    );
    Ok(())
}

fn validate_contains_list(list: &[String], field: &str) -> Result<()> {
    ensure!(list.len() <= 16, "{field} 最多配置 16 个匹配项");
    for item in list {
        ensure!(
            !item.trim().is_empty() && item.len() <= 256,
            "{field} 的匹配关键词不能为空且不能超过 256 字节"
        );
    }
    Ok(())
}

impl DeclarativeMatchRules {
    pub fn validate(&self) -> Result<()> {
        validate_status_list(&self.available_statuses, "availableStatuses")?;
        validate_status_list(&self.restricted_statuses, "restrictedStatuses")?;
        validate_status_list(&self.unsupported_statuses, "unsupportedStatuses")?;
        validate_contains_list(&self.available_contains, "availableContains")?;
        validate_contains_list(&self.available_not_contains, "availableNotContains")?;
        validate_contains_list(&self.restricted_contains, "restrictedContains")?;
        validate_contains_list(&self.unsupported_contains, "unsupportedContains")?;
        for pat in [
            self.available_regex.as_deref(),
            self.unsupported_regex.as_deref(),
            self.region_regex.as_deref(),
            self.ip_regex.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !pat.trim().is_empty() {
                compile_bounded_regex(pat)?;
            }
        }
        if let Some(header) = self
            .region_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            HeaderName::from_bytes(header.as_bytes())
                .with_context(|| format!("无效的地区响应头名称：{header}"))?;
        }
        ensure!(
            self.blocked_regions.len() <= 64,
            "blockedRegions 最多配置 64 个国家/地区代码"
        );
        for region in &self.blocked_regions {
            ensure!(
                parse::normalize_country_code(region).is_some(),
                "无效的国家/地区代码：{region}"
            );
        }
        Ok(())
    }
}

impl CustomServiceSpec {
    pub fn service_id(&self) -> ServiceId {
        ServiceId::Custom(self.id.clone())
    }

    pub fn normalize(mut self) -> Self {
        self.id = self.id.trim().to_ascii_lowercase();
        if let Some(stripped) = self
            .id
            .strip_prefix(super::service_id::CUSTOM_SERVICE_PREFIX)
        {
            self.id = stripped.to_owned();
        }
        self.name = self.name.trim().to_owned();
        self.url = self.url.trim().to_owned();
        self.icon = self
            .icon
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        self.color = self
            .color
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.icon_label = self
            .icon_label
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.body = self.body.filter(|v| !v.is_empty());
        self.parser_js = self.parser_js.filter(|v| !v.trim().is_empty());
        self.rules.available_regex = self.rules.available_regex.filter(|v| !v.trim().is_empty());
        self.rules.unsupported_regex = self
            .rules
            .unsupported_regex
            .filter(|v| !v.trim().is_empty());
        self.rules.region_regex = self.rules.region_regex.filter(|v| !v.trim().is_empty());
        self.rules.region_header = self
            .rules
            .region_header
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        self.rules.ip_regex = self.rules.ip_regex.filter(|v| !v.trim().is_empty());
        self.rules.blocked_regions = self
            .rules
            .blocked_regions
            .into_iter()
            .filter_map(|r| parse::normalize_country_code(&r).or_else(|| Some(r.trim().to_owned())))
            .filter(|r| !r.is_empty())
            .collect();
        self
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            ServiceId::is_valid_custom_slug(&self.id),
            "自定义服务 ID 仅允许 1–48 位小写字母、数字、-、_，且不能与内置服务重名"
        );
        ensure!(
            valid_label(&self.name, 32),
            "自定义服务名称需为 1–32 个有效字符"
        );
        if let Some(icon) = &self.icon {
            ensure!(
                CUSTOM_SERVICE_ICONS.contains(&icon.as_str()),
                "不支持的服务图标类型：{icon}"
            );
        }
        if let Some(color) = &self.color {
            ensure!(
                valid_hex_color(color),
                "自定义服务颜色需为 #RRGGBB 十六进制格式"
            );
        }
        if let Some(label) = &self.icon_label {
            ensure!(
                valid_label(label, 4),
                "自定义服务图标短标需为 1–4 个有效字符"
            );
        }
        validate_public_https_url(&self.url)?;
        ensure!(
            self.headers.len() <= MAX_HEADERS,
            "自定义请求头最多配置 {MAX_HEADERS} 个"
        );
        for (name, value) in &self.headers {
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("无效的请求头名称：{name}"))?;
            ensure!(
                !matches!(
                    header_name.as_str(),
                    "host"
                        | "connection"
                        | "content-length"
                        | "transfer-encoding"
                        | "proxy-authorization"
                        | "upgrade"
                        | "te"
                        | "keep-alive"
                ),
                "请求头 {name} 不允许在自定义服务中覆盖"
            );
            HeaderValue::from_str(value).with_context(|| format!("无效的请求头值：{name}"))?;
        }
        if let Some(body) = &self.body {
            ensure!(
                self.method == HttpMethod::Post,
                "仅 POST 请求允许携带请求体"
            );
            ensure!(
                body.len() <= MAX_REQUEST_BODY_BYTES,
                "请求体大小不能超过 8 KiB"
            );
        }
        ensure!(
            (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms),
            "探测超时范围需在 {MIN_TIMEOUT_MS}–{MAX_TIMEOUT_MS} ms 之间"
        );
        ensure!(
            self.max_body_kb <= MAX_BODY_KB,
            "响应体读取上限不能超过 {MAX_BODY_KB} KiB"
        );
        self.rules.validate()?;
        if let Some(js) = &self.parser_js {
            ensure!(
                js.len() <= MAX_PARSER_JS_BYTES,
                "自定义解析脚本不能超过 32 KiB"
            );
            executor::validate_parser_js(js)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedStore {
    #[serde(default = "store_version")]
    version: u8,
    #[serde(default)]
    services: Vec<CustomServiceSpec>,
}

fn store_version() -> u8 {
    1
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomServiceStore {
    services: Vec<CustomServiceSpec>,
}

impl CustomServiceStore {
    pub fn load(ws: &Workspace) -> Self {
        Self::load_path(&ws.root.join(CUSTOM_SERVICES_FILE))
    }

    pub fn load_path(path: &Path) -> Self {
        let Ok(bytes) = read_limited(path, MAX_CUSTOM_STORE_BYTES) else {
            return Self::default();
        };
        let raw = serde_json::from_slice::<PersistedStore>(&bytes)
            .map(|p| p.services)
            .or_else(|_| serde_json::from_slice::<Vec<CustomServiceSpec>>(&bytes))
            .unwrap_or_default();
        let mut store = Self::default();
        for spec in raw {
            let normalized = spec.normalize();
            if normalized.validate().is_ok()
                && !store.services.iter().any(|s| s.id == normalized.id)
                && store.services.len() < MAX_CUSTOM_SERVICES
            {
                store.services.push(normalized);
            }
        }
        store
    }

    pub fn save(&self, ws: &Workspace) -> Result<()> {
        self.save_path(&ws.root.join(CUSTOM_SERVICES_FILE))
    }

    pub fn save_path(&self, path: &Path) -> Result<()> {
        let payload = PersistedStore {
            version: 1,
            services: self.services.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        ensure!(
            bytes.len() as u64 <= MAX_CUSTOM_STORE_BYTES,
            "自定义服务配置文件过大"
        );
        atomic_write(path, &bytes).context("无法保存自定义服务配置")
    }

    pub fn list(&self) -> &[CustomServiceSpec] {
        &self.services
    }

    pub fn enabled(&self) -> Vec<CustomServiceSpec> {
        self.services
            .iter()
            .filter(|s| s.enabled)
            .cloned()
            .collect()
    }

    pub fn find(&self, id: &ServiceId) -> Option<&CustomServiceSpec> {
        let slug = id.custom_slug()?;
        self.find_by_slug(slug)
    }

    pub fn find_by_slug(&self, slug: &str) -> Option<&CustomServiceSpec> {
        let key = slug
            .trim()
            .strip_prefix(super::service_id::CUSTOM_SERVICE_PREFIX)
            .unwrap_or(slug.trim());
        self.services.iter().find(|s| s.id == key)
    }

    pub fn upsert(&mut self, spec: CustomServiceSpec) -> Result<CustomServiceSpec> {
        let spec = spec.normalize();
        spec.validate()?;
        if let Some(existing) = self.services.iter_mut().find(|s| s.id == spec.id) {
            *existing = spec.clone();
        } else {
            ensure!(
                self.services.len() < MAX_CUSTOM_SERVICES,
                "最多添加 {MAX_CUSTOM_SERVICES} 个自定义服务"
            );
            self.services.push(spec.clone());
        }
        Ok(spec)
    }

    pub fn remove(&mut self, id: &str) -> Result<CustomServiceSpec> {
        let key = id
            .trim()
            .strip_prefix(super::service_id::CUSTOM_SERVICE_PREFIX)
            .unwrap_or(id.trim());
        let pos = self
            .services
            .iter()
            .position(|s| s.id == key)
            .context("找不到该自定义服务")?;
        Ok(self.services.remove(pos))
    }

    pub fn toggle(&mut self, id: &str, enabled: bool) -> Result<CustomServiceSpec> {
        let key = id
            .trim()
            .strip_prefix(super::service_id::CUSTOM_SERVICE_PREFIX)
            .unwrap_or(id.trim());
        let spec = self
            .services
            .iter_mut()
            .find(|s| s.id == key)
            .context("找不到该自定义服务")?;
        spec.enabled = enabled;
        Ok(spec.clone())
    }
}

pub fn all_descriptors(store: &CustomServiceStore) -> Vec<ServiceDescriptor> {
    let mut list: Vec<ServiceDescriptor> = Target::SERVICES
        .into_iter()
        .map(|target| ServiceDescriptor {
            id: ServiceId::Builtin(target),
            name: target.name().to_owned(),
            builtin: true,
            enabled: true,
            icon: None,
            color: None,
        })
        .collect();
    for spec in store.list() {
        list.push(ServiceDescriptor {
            id: spec.service_id(),
            name: spec.name.clone(),
            builtin: false,
            enabled: spec.enabled,
            icon: spec.icon.clone(),
            color: spec.color.clone(),
        });
    }
    list
}

/// Ready-to-use starter templates for the custom service creation modal.
pub fn starter_presets() -> Vec<CustomServiceSpec> {
    vec![
        CustomServiceSpec {
            id: "openai-api".into(),
            name: "OpenAI API".into(),
            enabled: true,
            icon: Some("sparkle".into()),
            color: Some("#10A37F".into()),
            icon_label: Some("OA".into()),
            url: "https://api.openai.com/compliance/cookie_requirements".into(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_body_kb: 16,
            follow_redirects: true,
            rules: DeclarativeMatchRules {
                available_statuses: vec![200],
                unsupported_contains: vec!["unsupported_country".into()],
                ..Default::default()
            },
            parser_js: None,
        },
        CustomServiceSpec {
            id: "cursor".into(),
            name: "Cursor".into(),
            enabled: true,
            icon: Some("terminal".into()),
            color: Some("#6366F1".into()),
            icon_label: Some("CU".into()),
            url: "https://api2.cursor.sh/".into(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_body_kb: 16,
            follow_redirects: true,
            rules: DeclarativeMatchRules {
                available_statuses: vec![200, 404, 405],
                restricted_statuses: vec![401, 403, 429],
                unsupported_statuses: vec![451],
                ..Default::default()
            },
            parser_js: None,
        },
        CustomServiceSpec {
            id: "perplexity".into(),
            name: "Perplexity".into(),
            enabled: true,
            icon: Some("bolt".into()),
            color: Some("#1FB8CD".into()),
            icon_label: Some("PX".into()),
            url: "https://www.perplexity.ai/cdn-cgi/trace".into(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_body_kb: 16,
            follow_redirects: true,
            rules: DeclarativeMatchRules {
                available_statuses: vec![200],
                region_regex: Some(r"(?m)^loc=([A-Za-z]{2})$".into()),
                ip_regex: Some(r"(?m)^ip=([^\r\n]+)$".into()),
                blocked_regions: vec!["CN".into(), "HK".into(), "MO".into(), "RU".into()],
                ..Default::default()
            },
            parser_js: None,
        },
        CustomServiceSpec {
            id: "steam".into(),
            name: "Steam Store".into(),
            enabled: true,
            icon: Some("play".into()),
            color: Some("#1B2838".into()),
            icon_label: Some("ST".into()),
            url: "https://store.steampowered.com/".into(),
            method: HttpMethod::Get,
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_body_kb: 64,
            follow_redirects: true,
            rules: DeclarativeMatchRules {
                available_statuses: vec![200],
                region_regex: Some(r#""country_code"\s*:\s*"([A-Za-z]{2})""#.into()),
                ..Default::default()
            },
            parser_js: None,
        },
    ]
}
