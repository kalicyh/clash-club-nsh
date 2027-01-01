//! Built-in MESL airport plugin: authenticates with MESL's account API
//! (email/password + 2FA / email device verification), calls `openSubscribe`
//! and `getSubscribe`, applies protocol-aware `flag` (default `tags,anytls`),
//! optionally stamps `client-metadata` on MESL AnyTLS nodes, validates the
//! YAML profile, and returns the refreshed URL + content.
use crate::{
    config::{
        self, array, string,
        subscription_merge::{self, MergeSource},
        yaml,
    },
    storage::atomic_write,
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::Path, time::Duration};

pub const BUILTIN_MESL: &str = "builtin:mesl";
pub const MATCH_HOST: &str = "em.mesl.cloud";
pub const LOGO_URL: &str = "https://panel.meslcloud.com/site/logo.png";

const API_BASE: &str = "https://client.meslapp.com/api/v1/";
const VERSION: &str = "2.0.7";
pub const USER_AGENT: &str = if cfg!(target_os = "macos") {
    "MeslClientFormacOS/v2.0.7"
} else if cfg!(target_os = "windows") {
    "MeslClientForWindows/v2.0.7"
} else {
    "MeslClientForLinux/v2.0.7"
};
pub const DEFAULT_FLAG: &str = "tags,anytls";
pub const DEFAULT_ANYTLS_CLIENT_METADATA: &str = "mihomo/v1.19.13";
const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOGO_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeslChallengeKind {
    TwoFactor,
    Email,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeslChallenge {
    pub profile_id: Option<String>,
    pub ticket: String,
    pub kind: MeslChallengeKind,
    pub prompt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeslLoginOutcome {
    Done(String),
    Challenge {
        ticket: String,
        kind: MeslChallengeKind,
        prompt: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MeslSession {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub auth_data: Option<String>,
}

pub fn matches_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw.trim()) else {
        return false;
    };
    url.host_str().is_some_and(|host| {
        let host = host.to_ascii_lowercase();
        host == "mesl.cloud"
            || host.ends_with(".mesl.cloud")
            || host == "meslapp.com"
            || host.ends_with(".meslapp.com")
            || host == "meslcloud.com"
            || host.ends_with(".meslcloud.com")
    })
}

fn generate_device_id() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("无法生成随机设备标识"))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub fn load_session(path: &Path) -> MeslSession {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn ensure_device_id(path: &Path) -> Result<MeslSession> {
    let mut session = load_session(path);
    if session.device_id.len() < 32 {
        session.device_id = generate_device_id()?;
        save_session(path, &session)?;
    }
    Ok(session)
}

pub fn save_session(path: &Path, session: &MeslSession) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(session)?;
    atomic_write(path, &bytes).context("无法保存 MESL 登录凭据")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

const MAX_API_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
struct AuthExpiredError(String);

impl std::fmt::Display for AuthExpiredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthExpiredError {}

pub fn is_auth_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<AuthExpiredError>())
}

fn http_client(timeout_secs: u64) -> Result<Client> {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .build()
        .context("无法初始化 HTTP 客户端")
}

async fn read_limited(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        ensure!(len <= max_bytes as u64, "响应体积超出限制");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(buf.len() + chunk.len() <= max_bytes, "响应体积超出限制");
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn api_request(
    client: &Client,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    auth: Option<&str>,
) -> Result<Value> {
    let url = format!("{API_BASE}{path}");
    let mut req = client
        .request(method, &url)
        .header("Accept", "application/json");
    if let Some(token) = auth {
        req = req.header("Authorization", token);
    }
    if let Some(payload) = body {
        let bytes = serde_json::to_vec(&payload)?;
        req = req.header("Content-Type", "application/json").body(bytes);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("请求 MESL 接口 {path} 失败，请检查网络连接"))?;
    let status = resp.status();
    let bytes = read_limited(resp, MAX_API_BYTES)
        .await
        .context("读取 MESL 响应失败")?;
    if !status.is_success() {
        let msg = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_owned))
            .filter(|m| !m.trim().is_empty());
        let text = if let Some(m) = msg {
            format!("{m}（HTTP {}）", status.as_u16())
        } else {
            format!("{path} 返回 HTTP {}", status.as_u16())
        };
        if matches!(status.as_u16(), 401 | 403) {
            return Err(AuthExpiredError(text).into());
        }
        bail!("{text}");
    }
    if path == "access/openSubscribe" && bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    let value: Value = serde_json::from_slice(&bytes).context("MESL 响应 JSON 格式异常")?;
    ensure!(value.is_object(), "MESL 响应格式异常");
    if value["success"] == false || value["data"] == false {
        let msg = value["message"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("请求被拒绝");
        bail!("{msg}");
    }
    Ok(value)
}

fn parse_login_outcome(result: &Value) -> Result<MeslLoginOutcome> {
    let data = result.get("data").and_then(Value::as_object);
    let field =
        |key: &str| -> Option<&Value> { data.and_then(|d| d.get(key)).or_else(|| result.get(key)) };
    if let Some(auth) = field("auth_data")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Ok(MeslLoginOutcome::Done(auth.to_owned()));
    }
    let ticket = field("ticket")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .context("登录未完成，未取得认证凭据或有效验证票据")?
        .to_owned();
    if field("two_factor").and_then(Value::as_str) == Some("verify") {
        return Ok(MeslLoginOutcome::Challenge {
            ticket,
            kind: MeslChallengeKind::TwoFactor,
            prompt: "请输入动态码或恢复码（2FA）".into(),
        });
    }
    if field("device_verify").and_then(Value::as_str) == Some("email") {
        return Ok(MeslLoginOutcome::Challenge {
            ticket,
            kind: MeslChallengeKind::Email,
            prompt: "请输入邮箱验证码".into(),
        });
    }
    bail!("遇到未支持的验证步骤，请先在官方客户端处理")
}

pub async fn login_start(email: &str, password: &str, device_id: &str) -> Result<MeslLoginOutcome> {
    let email = email.trim();
    ensure!(!email.is_empty(), "请输入 MESL 账号邮箱");
    ensure!(!password.is_empty(), "请输入 MESL 登录密码");
    let client = http_client(15)?;
    let result = api_request(
        &client,
        reqwest::Method::POST,
        "portal/auth/login",
        Some(json!({
            "email": email,
            "password": password,
            "two_factor": 1,
            "device_id": device_id,
            "device_name": "Clash Club",
            "platform": "cli",
            "app_version": VERSION,
        })),
        None,
    )
    .await?;
    parse_login_outcome(&result)
}

pub async fn login_verify(
    ticket: &str,
    kind: MeslChallengeKind,
    code: &str,
    device_id: &str,
) -> Result<MeslLoginOutcome> {
    let code = code.trim();
    ensure!(!code.is_empty(), "请输入验证码");
    let client = http_client(15)?;
    let (path, payload) = match kind {
        MeslChallengeKind::TwoFactor => (
            "portal/auth/twoFactor/verify",
            json!({
                "ticket": ticket,
                "device_id": device_id,
                "code": code,
            }),
        ),
        MeslChallengeKind::Email => (
            "portal/auth/deviceVerify",
            json!({
                "ticket": ticket,
                "code": code,
            }),
        ),
    };
    let result = api_request(&client, reqwest::Method::POST, path, Some(payload), None).await?;
    parse_login_outcome(&result)
}

pub fn flag_for_priority(protocol_priority: &[String]) -> &'static str {
    for proto in protocol_priority {
        match proto.as_str() {
            "anytls" => return "tags,anytls",
            "trojan" => return "tags",
            "ss" => return "tags,ss",
            _ => {}
        }
    }
    DEFAULT_FLAG
}

fn secondary_flag_for_priority(protocol_priority: &[String]) -> Option<&'static str> {
    if flag_for_priority(protocol_priority) != "tags,ss" {
        return None;
    }
    for proto in protocol_priority {
        match proto.as_str() {
            "anytls" => return Some("tags,anytls"),
            "trojan" => return Some("tags"),
            _ => {}
        }
    }
    None
}

pub fn apply_flag(raw: &str, flag: &str) -> Result<String> {
    let mut url = Url::parse(raw.trim()).context("MESL 返回的订阅地址无效")?;
    let host = url.host_str().context("订阅地址缺少主机名")?;
    let lower = host.to_ascii_lowercase();
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && lower != "localhost"
            && !lower.ends_with(".localhost")
            && host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .map(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .unwrap_or(true),
        "订阅地址必须是公网且无内嵌凭据的 HTTPS 地址"
    );
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != "flag")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }
    let query = match url.query() {
        Some(existing) if !existing.is_empty() => format!("{existing}&flag={flag}"),
        _ => format!("flag={flag}"),
    };
    url.set_query(Some(&query));
    Ok(url.into())
}

pub fn inject_anytls_client_metadata(yaml_text: &str, client_metadata: &str) -> Result<String> {
    let meta = client_metadata.trim();
    if meta.is_empty() {
        return Ok(yaml_text.to_owned());
    }
    let mut doc = config::parse(yaml_text)?;
    let mut changed = false;
    if let Some(proxies) = doc.get_mut("proxies").and_then(Value::as_array_mut) {
        for proxy in proxies {
            if string(proxy, "type").eq_ignore_ascii_case("anytls")
                && string(proxy, "client-metadata").trim().is_empty()
            {
                proxy["client-metadata"] = json!(meta);
                changed = true;
            }
        }
    }
    if changed {
        yaml(&doc)
    } else {
        Ok(yaml_text.to_owned())
    }
}

fn validate_yaml(content: &[u8]) -> Result<String> {
    ensure!(content.len() <= MAX_YAML_BYTES, "订阅配置超过 16 MiB");
    let stripped = content.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(content);
    let text = std::str::from_utf8(stripped).context("订阅配置不是有效的 UTF-8 文本")?;
    let has_proxies = text.lines().any(|line| {
        let rest = line.strip_prefix("proxies");
        rest.is_some_and(|r| r.trim_start_matches([' ', '\t']).starts_with(':'))
    });
    ensure!(
        has_proxies,
        "下载内容缺少 proxies 字段，请检查订阅状态和配置格式"
    );
    Ok(text.to_owned())
}

async fn download_flag_yaml(raw_url: &str, flag: &str) -> Result<(String, String)> {
    let final_url = apply_flag(raw_url, flag)?;
    let dl_client = http_client(30)?;
    let resp = dl_client
        .get(&final_url)
        .header("Accept", "text/yaml, application/yaml, */*")
        .send()
        .await
        .context("下载 MESL 订阅配置失败")?;
    ensure!(
        resp.status().is_success(),
        "下载 MESL 订阅失败，HTTP {}",
        resp.status().as_u16()
    );
    let bytes = read_limited(resp, MAX_YAML_BYTES)
        .await
        .context("读取 MESL 订阅内容失败")?;
    let yaml_text = validate_yaml(&bytes)?;
    Ok((final_url, yaml_text))
}

async fn fetch_subscribe_once(
    client: &Client,
    auth_data: &str,
    protocol_priority: &[String],
    client_metadata: &str,
) -> Result<(String, String)> {
    let sub_resp = api_request(
        client,
        reqwest::Method::GET,
        "access/getSubscribe",
        None,
        Some(auth_data),
    )
    .await
    .context("获取 MESL 订阅地址失败")?;

    let raw_url = sub_resp["data"]["subscribe_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("MESL 响应缺少 data.subscribe_url")?;

    let primary_flag = flag_for_priority(protocol_priority);
    let (final_url, mut yaml_text) = download_flag_yaml(raw_url, primary_flag).await?;

    // When `ss` is preferred first and a fallback protocol (`anytls`/`trojan`) is also listed,
    // backfill the handful of nodes that MESL omits from `flag=tags,ss`.
    if let Some(sec_flag) = secondary_flag_for_priority(protocol_priority)
        && let Ok((_, sec_yaml)) = download_flag_yaml(raw_url, sec_flag).await
        && let (Ok(primary_cfg), Ok(sec_cfg)) =
            (config::parse(&yaml_text), config::parse(&sec_yaml))
        && let Ok(outcome) = subscription_merge::merge_profiles(
            vec![
                MergeSource {
                    label: primary_flag.into(),
                    has_structure: !array(&primary_cfg, "proxy-groups").is_empty(),
                    config: primary_cfg,
                },
                MergeSource {
                    label: sec_flag.into(),
                    has_structure: !array(&sec_cfg, "proxy-groups").is_empty(),
                    config: sec_cfg,
                },
            ],
            protocol_priority,
            &[],
        )
        && let Ok(merged) = yaml(&outcome.config)
    {
        yaml_text = merged;
    }

    yaml_text = inject_anytls_client_metadata(&yaml_text, client_metadata)?;
    Ok((final_url, yaml_text))
}

/// First tries `getSubscribe` + download directly; if fetching or downloading
/// fails (e.g. temporary link closed/expired), calls `openSubscribe` and
/// retries `getSubscribe` + download. Never forwards panel `Authorization` to
/// the subscription host.
pub async fn open_and_fetch(
    auth_data: &str,
    protocol_priority: &[String],
    client_metadata: &str,
) -> Result<(String, String)> {
    let client = http_client(15)?;
    if let Ok(result) =
        fetch_subscribe_once(&client, auth_data, protocol_priority, client_metadata).await
    {
        return Ok(result);
    }

    api_request(
        &client,
        reqwest::Method::POST,
        "access/openSubscribe",
        None,
        Some(auth_data),
    )
    .await
    .context("开启 MESL 临时订阅失败")?;

    fetch_subscribe_once(&client, auth_data, protocol_priority, client_metadata).await
}

/// Best-effort download of MESL's panel logo for subscription card display.
pub async fn ensure_logo(path: &Path) {
    if path.is_file() {
        return;
    }
    let Ok(client) = http_client(8) else {
        return;
    };
    let Ok(resp) = client.get(LOGO_URL).send().await else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    let Ok(bytes) = read_limited(resp, MAX_LOGO_BYTES).await else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    if image::load_from_memory(&bytes).is_err() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = atomic_write(path, &bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_mesl_subscription_host_only() {
        assert!(matches_url("https://em.mesl.cloud/sub/abc?token=1"));
        assert!(matches_url("https://EM.MESL.CLOUD/api/v1/client/subscribe"));
        assert!(matches_url(
            "https://client.meslapp.com/s/abc?token=1&flag=tags"
        ));
        assert!(matches_url("https://panel.meslcloud.com/"));
        assert!(!matches_url("https://example.com/em.mesl.cloud"));
        assert!(!matches_url("https://fakemeslapp.com/sub"));
    }

    #[test]
    fn applies_protocol_flag_and_injects_scoped_anytls_client_metadata() -> Result<()> {
        assert_eq!(flag_for_priority(&[]), "tags,anytls");
        assert_eq!(flag_for_priority(&["anytls".into()]), "tags,anytls");
        assert_eq!(
            flag_for_priority(&["trojan".into(), "anytls".into()]),
            "tags"
        );
        assert_eq!(
            flag_for_priority(&["ss".into(), "anytls".into()]),
            "tags,ss"
        );
        assert_eq!(
            secondary_flag_for_priority(&["ss".into(), "anytls".into()]),
            Some("tags,anytls")
        );
        assert_eq!(secondary_flag_for_priority(&["anytls".into()]), None);

        assert_eq!(
            apply_flag("https://em.mesl.cloud/s/abc", DEFAULT_FLAG)?,
            "https://em.mesl.cloud/s/abc?flag=tags,anytls"
        );
        assert_eq!(
            apply_flag(
                "https://em.mesl.cloud/s/abc?token=1&flag=tags",
                "tags,anytls"
            )?,
            "https://em.mesl.cloud/s/abc?token=1&flag=tags,anytls"
        );
        assert!(apply_flag("http://em.mesl.cloud/s/abc", DEFAULT_FLAG).is_err());
        assert!(validate_yaml(b"\xef\xbb\xbfproxies:\n  - name: HK\n").is_ok());
        assert!(validate_yaml(b"port: 7890\n").is_err());

        let raw = "proxies:\n  - {name: HK, type: anytls, server: hk.example, port: 443, password: p}\n  - {name: JP, type: trojan, server: jp.example, port: 443, password: p}\nrules: ['MATCH,DIRECT']\n";
        let stamped = inject_anytls_client_metadata(raw, DEFAULT_ANYTLS_CLIENT_METADATA)?;
        let parsed = config::parse(&stamped)?;
        assert_eq!(parsed["proxies"][0]["client-metadata"], "mihomo/v1.19.13");
        assert!(parsed["proxies"][1].get("client-metadata").is_none());

        // Empty client-metadata leaves YAML untouched.
        assert_eq!(inject_anytls_client_metadata(raw, "")?, raw);
        Ok(())
    }
}
