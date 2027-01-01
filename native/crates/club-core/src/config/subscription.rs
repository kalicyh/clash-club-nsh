use super::{Catalog, Document, Draft, Kind, array, string, subscription_merge, user_agent};
use crate::storage::DOCUMENT_LIMIT;
use anyhow::{Context, Result, ensure};
use base64::{
    Engine, alphabet,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    },
};
use futures_util::{StreamExt, future::join_all};
use reqwest::{
    Client, RequestBuilder, Response,
    header::{AUTHORIZATION, HeaderMap, USER_AGENT},
};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};
use url::Url;

const ERROR_BODY_LIMIT: usize = 16 * 1024;
const ERROR_SNIPPET_CHARS: usize = 160;

const LENIENT_B64_CFG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const LENIENT_STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT_B64_CFG);
const LENIENT_URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT_B64_CFG);

/// Retain the encrypted document in the catalogue. Only the compiled
/// runtime configuration should contain decrypted values.
pub fn profile(text: &str, item: &Value) -> Result<Value> {
    let input = text.trim_start_matches('\u{feff}').trim_start();
    if !input.starts_with("-----BEGIN AGE ENCRYPTED FILE-----") {
        return super::parse(input);
    }
    let keys = string(item, "ageSecretKey")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|v| v.starts_with("AGE-SECRET-KEY-1") || v.starts_with("AGE-SECRET-KEY-PQ-1"))
        .take(16)
        .collect::<Vec<_>>()
        .join("\n");
    ensure!(!keys.is_empty(), "此订阅已使用 age 加密，请填写解密私钥");
    let ids = age::IdentityFile::from_buffer(keys.as_bytes())
        .map_err(|_| anyhow::anyhow!("age 私钥格式有误"))?
        .into_identities()
        .map_err(|_| anyhow::anyhow!("无法读取 age 私钥"))?;
    let decryptor = age::Decryptor::new_buffered(age::armor::ArmoredReader::new(input.as_bytes()))
        .map_err(|_| anyhow::anyhow!("age 加密数据格式有误"))?;
    let mut reader = decryptor
        .decrypt(ids.iter().map(|id| id.as_ref() as &dyn age::Identity))
        .map_err(|_| anyhow::anyhow!("age 解密失败，请核对私钥"))?
        .take(DOCUMENT_LIMIT + 1);
    let mut plain = String::new();
    reader
        .read_to_string(&mut plain)
        .map_err(|_| anyhow::anyhow!("age 数据解密失败"))?;
    ensure!(plain.len() as u64 <= DOCUMENT_LIMIT, "解密后的订阅文件过大");
    super::parse(&plain)
}

pub fn parse_url(s: &str) -> Result<Url> {
    let url = Url::parse(s.trim()).context("请输入完整的 HTTP 或 HTTPS 地址")?;
    ensure!(
        matches!(url.scheme(), "https" | "http") && url.host().is_some(),
        "仅支持 HTTP 和 HTTPS 订阅"
    );
    Ok(url)
}

/// Some subscription servers send a gzip or zlib body without setting
/// Content-Encoding. Match FlClash's `decompressUnlabeled` bounded to `limit`.
fn decompress_unlabeled(bytes: Vec<u8>, limit: u64) -> Result<Vec<u8>> {
    let decoded = match bytes.as_slice() {
        [0x1f, 0x8b, ..] => {
            let mut out = Vec::new();
            let res = flate2::read::GzDecoder::new(bytes.as_slice())
                .take(limit + 1)
                .read_to_end(&mut out);
            match res {
                Ok(_) => Some(out),
                Err(_) => None,
            }
        }
        [0x78, flags, ..] if ((0x78u16 << 8) | (*flags as u16)).is_multiple_of(31) => {
            let mut out = Vec::new();
            let res = flate2::read::ZlibDecoder::new(bytes.as_slice())
                .take(limit + 1)
                .read_to_end(&mut out);
            match res {
                Ok(_) => Some(out),
                Err(_) => None,
            }
        }
        _ => None,
    };
    if let Some(out) = decoded {
        ensure!(out.len() as u64 <= limit, "解压后的订阅文件过大");
        Ok(out)
    } else {
        Ok(bytes)
    }
}

pub async fn read_body(response: Response, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        response.status().is_success(),
        "服务器返回 HTTP {}",
        response.status().as_u16()
    );
    let mut stream = response.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.without_url())?;
        ensure!((out.len() + chunk.len()) as u64 <= limit, "下载文件过大");
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub struct UaResponse {
    pub label: String,
    pub text: String,
}

pub struct Download {
    pub item: Value,
    pub text: String,
    pub multi_responses: Vec<UaResponse>,
    pub failed_agents: Vec<String>,
}

enum FetchError {
    UaRejected(anyhow::Error),
    Fatal(anyhow::Error),
}

impl FetchError {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::UaRejected(e) | Self::Fatal(e) => e,
        }
    }
}

fn decompress_error_bytes(bytes: Vec<u8>) -> Vec<u8> {
    match bytes.as_slice() {
        [0x1f, 0x8b, ..] => {
            let mut out = Vec::new();
            let _ = flate2::read::GzDecoder::new(bytes.as_slice())
                .take(ERROR_BODY_LIMIT as u64)
                .read_to_end(&mut out);
            if out.is_empty() { bytes } else { out }
        }
        [0x78, flags, ..] if ((0x78u16 << 8) | (*flags as u16)).is_multiple_of(31) => {
            let mut out = Vec::new();
            let _ = flate2::read::ZlibDecoder::new(bytes.as_slice())
                .take(ERROR_BODY_LIMIT as u64)
                .read_to_end(&mut out);
            if out.is_empty() { bytes } else { out }
        }
        _ => bytes,
    }
}

async fn read_error_text(response: Response) -> String {
    let mut stream = response.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            break;
        };
        let remaining = ERROR_BODY_LIMIT.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= ERROR_BODY_LIMIT {
            break;
        }
    }
    if out.is_empty() {
        return String::new();
    }
    let decoded = decompress_error_bytes(out);
    String::from_utf8_lossy(&decoded).into_owned()
}

fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let head: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
        || head.starts_with("<title")
    {
        return true;
    }
    if head.starts_with("<!--") {
        let probe: String = trimmed
            .chars()
            .take(512)
            .collect::<String>()
            .to_ascii_lowercase();
        return probe.contains("<!doctype") || probe.contains("<html");
    }
    false
}

fn is_url_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\''
                | '<'
                | '>'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '`'
                | '，'
                | '。'
                | '；'
                | '：'
                | '！'
                | '？'
                | '（'
                | '）'
                | '【'
                | '】'
        )
}

fn is_value_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '`' | '，' | '；' | '）' | '】' | '。'
        )
}

fn redact_http_url(candidate: &str) -> String {
    let Ok(parsed) = Url::parse(candidate) else {
        return "[已脱敏链接]".to_owned();
    };
    let Some(host) = parsed.host_str() else {
        return "[已脱敏链接]".to_owned();
    };
    let mut safe = format!("{}://{host}", parsed.scheme());
    if let Some(port) = parsed.port() {
        safe.push(':');
        safe.push_str(&port.to_string());
    }
    let has_hidden_parts = (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some();
    if has_hidden_parts {
        safe.push_str("/…");
    } else if parsed.path() == "/" {
        safe.push('/');
    }
    safe
}

fn redact_urls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = input[cursor..].find("://") {
        let sep = cursor + rel;
        let mut scheme_start = sep;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        if scheme_start == sep || !bytes[scheme_start].is_ascii_alphabetic() {
            out.push_str(&input[cursor..sep + 3]);
            cursor = sep + 3;
            continue;
        }
        let body_start = sep + 3;
        let mut url_end = input.len();
        for (off, ch) in input[body_start..].char_indices() {
            if is_url_delimiter(ch) {
                url_end = body_start + off;
                break;
            }
        }
        let raw_candidate = &input[scheme_start..url_end];
        let trimmed = raw_candidate.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        let actual_end = scheme_start + trimmed.len();
        let scheme = input[scheme_start..sep].to_ascii_lowercase();

        out.push_str(&input[cursor..scheme_start]);
        if matches!(scheme.as_str(), "http" | "https") {
            out.push_str(&redact_http_url(trimmed));
        } else {
            out.push_str("[已脱敏链接]");
        }
        cursor = actual_end;
    }
    out.push_str(&input[cursor..]);

    // Also redact standalone percent-encoded HTTP(S) URLs (e.g. `https%3A%2F%2F...`).
    let mut final_out = String::with_capacity(out.len());
    let mut i = 0;
    let out_bytes = out.as_bytes();
    while i < out.len() {
        let is_boundary = i == 0 || !out_bytes[i - 1].is_ascii_alphanumeric();
        let matched_prefix = if is_boundary {
            ["https%3a%2f%2f", "http%3a%2f%2f"]
                .iter()
                .find(|prefix| {
                    out_bytes
                        .get(i..i + prefix.len())
                        .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix.as_bytes()))
                })
                .copied()
        } else {
            None
        };
        if let Some(prefix) = matched_prefix {
            let mut end = i + prefix.len();
            while end < out.len() {
                if out_bytes.get(end..end + 3).is_some_and(|s| {
                    s.eq_ignore_ascii_case(b"%26") || s.eq_ignore_ascii_case(b"%20")
                }) {
                    break;
                }
                let ch = out[end..].chars().next().unwrap();
                if is_url_delimiter(ch) || matches!(ch, '&' | ';' | ',') {
                    break;
                }
                end += ch.len_utf8();
            }
            final_out.push_str("[已脱敏链接]");
            i = end;
        } else {
            let ch = out[i..].chars().next().unwrap();
            final_out.push(ch);
            i += ch.len_utf8();
        }
    }
    final_out
}

fn redact_secret_pairs(input: &str) -> String {
    // Longest-first order avoids prefix shadowing (e.g. `access_token` vs `token`).
    const SECRET_KEYS: &[&str] = &[
        "refresh_token",
        "refresh-token",
        "authorization",
        "access_token",
        "access-token",
        "credentials",
        "credential",
        "auth_token",
        "auth-token",
        "secret_key",
        "secret-key",
        "set-cookie",
        "session_id",
        "sessionid",
        "signature",
        "password",
        "api_key",
        "api-key",
        "session",
        "apikey",
        "passwd",
        "secret",
        "cookie",
        "token2",
        "token",
        "auth",
        "pass",
        "pwd",
        "key",
        "sid",
        "sig",
        "jwt",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        let at_word_start = i == 0 || {
            let prev = bytes[i - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
        };
        let at_key_start = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();

        // Standalone `Bearer <token>` outside an `Authorization:` key.
        if at_word_start
            && bytes
                .get(i..i + 7)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer "))
        {
            let val_start = i + 7;
            let mut val_end = val_start;
            for (off, ch) in input[val_start..].char_indices() {
                if is_value_delimiter(ch) {
                    break;
                }
                val_end = val_start + off + ch.len_utf8();
            }
            if val_end > val_start {
                out.push_str(&input[i..val_start]);
                out.push_str("***");
                i = val_end;
                continue;
            }
        }

        // Standalone JWT (`eyJ<header>.<payload>.<sig>`).
        if at_word_start && bytes.get(i..i + 3) == Some(b"eyJ") {
            let mut end = i + 3;
            let mut dots = 0usize;
            while end < input.len() {
                let b = bytes[end];
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
                    end += 1;
                } else if b == b'.' {
                    dots += 1;
                    end += 1;
                } else {
                    break;
                }
            }
            if dots == 2 && end - i >= 24 {
                out.push_str("***");
                i = end;
                continue;
            }
        }

        if at_key_start
            && let Some(&key) = SECRET_KEYS.iter().find(|k| {
                bytes
                    .get(i..i + k.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(k.as_bytes()))
            })
        {
            let mut p = i + key.len();
            // Optional closing quote right after key name (e.g. `"token": "abc"`).
            if matches!(bytes.get(p), Some(b'"' | b'\'')) {
                p += 1;
            }
            while matches!(bytes.get(p), Some(b' ')) {
                p += 1;
            }
            let encoded_eq = bytes
                .get(p..p + 3)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"%3d"));
            let has_delim = encoded_eq || matches!(bytes.get(p), Some(b'=' | b':'));
            if has_delim {
                p += if encoded_eq { 3 } else { 1 };
                while matches!(bytes.get(p), Some(b' ')) {
                    p += 1;
                }
                let open_quote = match bytes.get(p) {
                    Some(&q @ (b'"' | b'\'')) => {
                        p += 1;
                        Some(q)
                    }
                    _ => None,
                };
                if key == "authorization" {
                    for scheme_prefix in [b"bearer ".as_slice(), b"basic ".as_slice()] {
                        if bytes
                            .get(p..p + scheme_prefix.len())
                            .is_some_and(|s| s.eq_ignore_ascii_case(scheme_prefix))
                        {
                            p += scheme_prefix.len();
                            break;
                        }
                    }
                }
                let val_start = p;
                let mut val_end = val_start;
                if let Some(q) = open_quote {
                    for (off, ch) in input[val_start..].char_indices() {
                        if ch == q as char {
                            break;
                        }
                        val_end = val_start + off + ch.len_utf8();
                    }
                } else {
                    while val_end < input.len() {
                        if encoded_eq
                            && bytes.get(val_end..val_end + 3).is_some_and(|s| {
                                s.eq_ignore_ascii_case(b"%26")
                                    || s.eq_ignore_ascii_case(b"%20")
                                    || s.eq_ignore_ascii_case(b"%3b")
                            })
                        {
                            break;
                        }
                        let ch = input[val_end..].chars().next().unwrap();
                        if is_value_delimiter(ch) {
                            break;
                        }
                        val_end += ch.len_utf8();
                    }
                }
                if val_end > val_start {
                    out.push_str(&input[i..val_start]);
                    out.push_str("***");
                    i = val_end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Sanitize and bound a raw server error snippet so tokens, queries, passwords,
/// and secret URL paths never leak into user-facing diagnostics.
pub(crate) fn redact_sensitive_text(raw: &str) -> String {
    let mut total_chars = 0usize;
    let mut bad_chars = 0usize;
    let mut normalized = String::with_capacity(raw.len().min(512));
    let mut pending_space = false;

    for ch in raw.trim_start_matches('\u{feff}').chars() {
        total_chars += 1;
        if ch == '\u{FFFD}' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) {
            bad_chars += 1;
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !normalized.is_empty();
            continue;
        }
        if pending_space {
            normalized.push(' ');
            pending_space = false;
        }
        normalized.push(ch);
        if normalized.len() >= 2048 {
            break;
        }
    }
    if total_chars == 0 || bad_chars * 5 > total_chars || normalized.is_empty() {
        return String::new();
    }

    let step1 = redact_urls(&normalized);
    let step2 = redact_secret_pairs(&step1);
    let trimmed = step2.trim();
    if trimmed.chars().count() <= ERROR_SNIPPET_CHARS {
        trimmed.to_owned()
    } else {
        let mut short: String = trimmed.chars().take(ERROR_SNIPPET_CHARS).collect();
        while short.ends_with(char::is_whitespace) {
            short.pop();
        }
        short.push('…');
        short
    }
}

fn extract_json_error(body: &str, status: u16) -> Option<String> {
    let trimmed = body.trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('{') || trimmed.len() > ERROR_BODY_LIMIT {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let obj = val.as_object()?;
    if [
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rules",
        "rule-providers",
        "listeners",
        "outbounds",
    ]
    .iter()
    .any(|k| obj.contains_key(*k))
    {
        return None;
    }
    let raw_msg =
        ["errmsg", "message", "error", "msg", "detail", "reason"]
            .iter()
            .find_map(|k| match obj.get(*k) {
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
                Some(Value::Object(inner)) => ["message", "msg", "detail", "reason"]
                    .iter()
                    .find_map(|ik| {
                        inner
                            .get(*ik)
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    }),
                _ => None,
            })?;
    let msg = redact_sensitive_text(raw_msg);
    if msg.is_empty() {
        return None;
    }
    let status_str = status.to_string();
    let code = ["errcode", "code", "status"]
        .iter()
        .find_map(|k| match obj.get(*k) {
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::String(s)) if !s.trim().is_empty() => Some(redact_sensitive_text(s)),
            _ => None,
        })
        .filter(|c| !c.is_empty() && c != &status_str && c.chars().count() <= 32);
    Some(if let Some(code) = code {
        format!("{code}: {msg}")
    } else {
        msg
    })
}

fn is_cloudflare_response(headers: &HeaderMap, body_lower: &str) -> bool {
    header(headers, "server").is_some_and(|s| s.to_ascii_lowercase().contains("cloudflare"))
        || headers.contains_key("cf-ray")
        || headers.contains_key("cf-mitigated")
        || body_lower.contains("/cdn-cgi/challenge-platform")
        || body_lower.contains("__cf_chl_")
        || body_lower.contains("window.__cf$cv$params")
        || body_lower.contains("cloudflare ray id")
}

fn is_proxy_or_vpn_blocked(body_lower: &str) -> bool {
    [
        "使用了代理或vpn",
        "使用了代理或 vpn",
        "使用代理或vpn",
        "关闭代理",
        "关闭 vpn",
        "关闭vpn",
        "代理或vpn",
        "proxy or vpn",
        "vpn or proxy",
        "disable your vpn",
        "disable your proxy",
        "turn off your vpn",
        "turn off vpn",
        "turn off proxy",
        "proxy detected",
        "vpn detected",
        "anonymous proxy",
    ]
    .iter()
    .any(|needle| body_lower.contains(needle))
}

fn is_waf_or_challenge_block(
    status: u16,
    headers: &HeaderMap,
    is_cf: bool,
    is_html: bool,
    body_lower: &str,
) -> bool {
    if headers.contains_key("cf-mitigated") {
        return true;
    }
    if status == 503 && is_cf {
        return [
            "just a moment",
            "cf-browser-verification",
            "/cdn-cgi/challenge-platform",
            "__cf_chl_",
        ]
        .iter()
        .any(|needle| body_lower.contains(needle));
    }
    if status != 403 {
        return false;
    }
    if is_cf {
        if is_html {
            return true;
        }
        return [
            "error code: 10",
            "error 1020",
            "error 1010",
            "just a moment",
            "attention required",
            "sorry, you have been blocked",
            "cf-browser-verification",
        ]
        .iter()
        .any(|needle| body_lower.contains(needle));
    }
    is_html
        && [
            "access denied",
            "web application firewall",
            "cloudfront",
            "akamai",
            "sucuri",
            "imperva",
            "incapsula",
            "ddos-guard",
            "aws waf",
            "request blocked",
            "you have been blocked",
            "禁止访问",
            "访问被拒绝",
            "请求被拒绝",
            "安全验证",
            "人机验证",
        ]
        .iter()
        .any(|needle| body_lower.contains(needle))
}

fn is_subconverter_source_error(status: u16, is_html: bool, body_lower: &str) -> bool {
    if !matches!(status, 400 | 422) || is_html {
        return false;
    }
    [
        "doesn't contain any valid node info",
        "does not contain any valid node info",
        "no nodes were found",
        "no valid node",
        "no proxies found",
        "failed to download",
        "unable to fetch",
        "could not download",
        "error downloading",
        "invalid url",
        "empty subscription",
        "invalid subscription",
        "未找到有效节点",
        "没有有效节点",
        "不含有效节点",
        "订阅转换失败",
        "获取订阅失败",
    ]
    .iter()
    .any(|needle| body_lower.contains(needle))
}

fn classify_http_error(status: u16, headers: &HeaderMap, body: &str) -> FetchError {
    let is_html = looks_like_html(body);
    let body_lower = body.to_ascii_lowercase();
    let is_cf = is_cloudflare_response(headers, &body_lower);

    // 1. Proxy / VPN exit IP block (e.g. Cloudflare custom WAF 403 page).
    if matches!(status, 403 | 451) && is_proxy_or_vpn_blocked(&body_lower) {
        let msg = if is_cf {
            format!(
                "服务器返回 HTTP {status}（Cloudflare WAF 拦截了当前代理/VPN 出口，请将订阅域名设为 DIRECT 或切换未受限的代理节点/User-Agent）"
            )
        } else {
            format!(
                "服务器返回 HTTP {status}（服务端拦截了当前代理/VPN 出口，请将订阅域名设为 DIRECT 或切换未受限的代理节点/User-Agent）"
            )
        };
        let err = anyhow::anyhow!(msg);
        return if status == 403 {
            FetchError::UaRejected(err)
        } else {
            FetchError::Fatal(err)
        };
    }

    // 2. Cloudflare or generic WAF / challenge block.
    if is_waf_or_challenge_block(status, headers, is_cf, is_html, &body_lower) {
        let msg = if status == 503 {
            "服务器返回 HTTP 503（触发 Cloudflare 安全验证，可尝试切换代理节点或将订阅域名设为 DIRECT）"
                .to_owned()
        } else if is_cf {
            format!(
                "服务器返回 HTTP {status}（触发 Cloudflare WAF/安全验证，可能是当前代理出口 IP 或 User-Agent 被拦截；可尝试切换代理节点、将订阅域名设为 DIRECT 或切换 User-Agent）"
            )
        } else {
            format!(
                "服务器返回 HTTP {status}（触发站点 WAF/访问限制，可能是当前代理出口 IP 或 User-Agent 被拦截；可尝试切换代理节点、将订阅域名设为 DIRECT 或切换 User-Agent）"
            )
        };
        let err = anyhow::anyhow!(msg);
        return if status == 403 {
            FetchError::UaRejected(err)
        } else {
            FetchError::Fatal(err)
        };
    }

    // 3. Subconverter source-link invalid / empty node list (400 / 422).
    if is_subconverter_source_error(status, is_html, &body_lower) {
        let snippet =
            extract_json_error(body, status).unwrap_or_else(|| redact_sensitive_text(body));
        let msg = if snippet.is_empty() {
            format!(
                "服务器返回 HTTP {status}（订阅转换服务无法从源链接获取有效节点，请检查源订阅链接是否失效或被限流）"
            )
        } else {
            format!(
                "服务器返回 HTTP {status}（订阅转换服务无法从源链接获取有效节点，请检查源订阅链接是否失效或被限流；摘要：{snippet}）"
            )
        };
        return FetchError::Fatal(anyhow::anyhow!(msg));
    }

    // 4. Rate limiting (429).
    if status == 429 {
        let prefix = if is_cf {
            "触发 Cloudflare 频率限制，请稍后重试或关闭多 UA 并发拉取"
        } else {
            "请求过于频繁，请稍后重试或关闭多 UA 并发拉取"
        };
        let snippet = if is_html {
            String::new()
        } else {
            extract_json_error(body, status).unwrap_or_else(|| redact_sensitive_text(body))
        };
        let msg = if snippet.is_empty() {
            format!("服务器返回 HTTP 429（{prefix}）")
        } else {
            format!("服务器返回 HTTP 429（{prefix}；摘要：{snippet}）")
        };
        return FetchError::Fatal(anyhow::anyhow!(msg));
    }

    // 5. Structured JSON error body.
    if let Some(detail) = extract_json_error(body, status) {
        let err = anyhow::anyhow!("服务器返回 HTTP {status}（{detail}）");
        return if matches!(status, 400 | 403 | 406 | 415 | 422) {
            FetchError::UaRejected(err)
        } else {
            FetchError::Fatal(err)
        };
    }

    // 6. Redacted plain-text error snippet (skip arbitrary HTML pages).
    if !is_html {
        let snippet = redact_sensitive_text(body);
        if !snippet.is_empty() {
            let err = anyhow::anyhow!("服务器返回 HTTP {status}（{snippet}）");
            return if matches!(status, 400 | 403 | 406 | 415 | 422) {
                FetchError::UaRejected(err)
            } else {
                FetchError::Fatal(err)
            };
        }
    }

    let err = anyhow::anyhow!("服务器返回 HTTP {status}");
    if matches!(status, 400 | 403 | 406 | 415 | 422) {
        FetchError::UaRejected(err)
    } else {
        FetchError::Fatal(err)
    }
}

async fn fetch_text_detailed(
    request: RequestBuilder,
) -> std::result::Result<(HeaderMap, String), FetchError> {
    let response = request.send().await.map_err(|e| {
        FetchError::Fatal(anyhow::Error::new(e.without_url()).context("订阅下载失败"))
    })?;
    let status = response.status();
    let headers = response.headers().clone();
    if !status.is_success() {
        let body = read_error_text(response).await;
        return Err(classify_http_error(status.as_u16(), &headers, &body));
    }
    let raw = read_body(response, DOCUMENT_LIMIT)
        .await
        .map_err(FetchError::Fatal)?;
    let body = decompress_unlabeled(raw, DOCUMENT_LIMIT).map_err(FetchError::Fatal)?;
    let text = String::from_utf8(body)
        .context("订阅不是 UTF-8 文本")
        .map_err(FetchError::Fatal)?;
    Ok((headers, text))
}

async fn fetch_text(request: RequestBuilder) -> Result<(HeaderMap, String)> {
    fetch_text_detailed(request)
        .await
        .map_err(FetchError::into_error)
}

/// Recognize only lists of standalone links. An embedded URL in YAML, a
/// provider's error page or a redirect must never replace a valid profile.
/// Note: Valid share links (e.g. `anytls://...#剩余流量: 100GB`) may carry `: `
/// or trailing `:` inside their fragment/query after `scheme://`.
pub(crate) fn link_text(text: &str) -> Option<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    let text = text.trim_start_matches('\u{feff}');
    let lines = if text.contains("://") {
        Cow::Borrowed(text)
    } else {
        if text.contains(':') || text.trim_start().starts_with("-----BEGIN AGE") {
            return None;
        }
        let compact = text.split_ascii_whitespace().collect::<String>();
        if compact.is_empty() {
            return None;
        }
        let raw = [&LENIENT_STANDARD, &LENIENT_URL_SAFE]
            .iter()
            .find_map(|codec| codec.decode(&compact).ok())?;
        let decoded = String::from_utf8(raw).ok()?;
        if !decoded.contains("://") {
            return None;
        }
        Cow::Owned(decoded)
    };
    let mut found = 0;
    let mut standalone = false;
    for line in lines
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.starts_with(['<', '{', '[']) {
            return None;
        }
        if let Some((scheme, body)) = line.split_once("://") {
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
            {
                let scheme = scheme.to_ascii_lowercase();
                if matches!(scheme.as_str(), "http" | "https") {
                    // Subscription webpages and source URLs are not HTTP proxies.
                    standalone |= body.contains('#') || body.contains('@');
                    let authority = body.split(['/', '?', '#']).next()?;
                    if !authority
                        .rsplit_once(':')
                        .is_some_and(|(_, port)| port.parse::<u16>().is_ok_and(|n| n != 0))
                        || body
                            .strip_prefix(authority)
                            .is_some_and(|tail| tail.starts_with('/') && tail != "/")
                    {
                        return None;
                    }
                } else {
                    standalone = true;
                }
                found += 1;
                continue;
            }
            // Contains `://` but does not start with a valid scheme (e.g. `url: https://...`).
            return None;
        }
        if line.contains(": ") || line.ends_with(':') {
            return None;
        }
    }
    (standalone || found > 1).then_some(lines)
}

/// Classify a fetched profile payload's quality for auto-UA fallback:
/// - 4: Full Clash YAML profile (with proxy-groups or rules, or age-encrypted)
/// - 3: Valid Clash YAML (e.g. proxies-only YAML)
/// - 2: Valid share-link list or convertible sing-box JSON / bare proxy array
/// - 1: Unusable / non-Clash payload (e.g. HTML error page or empty/unknown JSON)
fn profile_response_tier(text: &str, item: &Value) -> u8 {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return 1;
    }
    if trimmed.starts_with("-----BEGIN AGE ENCRYPTED FILE-----") {
        // Keep age-encrypted payloads intact so missing-key diagnostics stay accurate.
        return 4;
    }
    if link_text(text).is_some() {
        return 2;
    }
    if let Ok(val) = profile(text, item)
        && super::validate_profile(&val).is_ok()
    {
        let has_structure = !array(&val, "proxy-groups").is_empty()
            || !array(&val, "rules").is_empty()
            || val
                .get("proxy-providers")
                .is_some_and(|v| v.as_object().is_some_and(|m| !m.is_empty()));
        return if has_structure { 4 } else { 3 };
    }
    if subscription_merge::is_singbox_json(text)
        || subscription_merge::bare_proxy_list_to_profile(text).is_some()
    {
        return 2;
    }
    1
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|s| s.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn merge_headers(primary: &HeaderMap, fallback: &HeaderMap) -> HeaderMap {
    let mut out = primary.clone();
    for name in [
        "subscription-userinfo",
        "profile-web-page-url",
        "profile-update-interval",
    ] {
        if !out.contains_key(name)
            && let Some(val) = fallback.get(name)
        {
            out.insert(name, val.clone());
        }
    }
    out
}

fn read_metadata(item: &mut Value, headers: &HeaderMap) {
    if let Some(raw) = header(headers, "subscription-userinfo") {
        let mut extra = json!({});
        for field in raw.split(';') {
            if let Some((k, v)) = field.trim().split_once('=')
                && matches!(k, "upload" | "download" | "total" | "expire")
                && let Ok(v) = v.trim().parse::<u64>()
            {
                extra[k] = json!(v)
            }
        }
        item["extra"] = extra;
    }
    if let Some(s) = header(headers, "profile-web-page-url").filter(|s| parse_url(s).is_ok()) {
        item["home"] = json!(s)
    }
    if item["allowFixedInterval"] != true
        && let Some(hours) = header(headers, "profile-update-interval")
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|n| n.is_finite() && *n > 0.)
    {
        item["interval"] = json!((hours * 60.).ceil().clamp(1., 35791.) as u64);
    }
}

pub fn schedule(item: &Value) -> Option<i64> {
    if item["type"] != "remote" || item["autoUpdate"] != true || item["pluginId"].is_string() {
        return None;
    }
    let mins = item["interval"]
        .as_i64()
        .or_else(|| item["interval"].as_str()?.parse().ok())?;
    if mins <= 0 {
        return None;
    }
    Some(
        item["updated"]
            .as_i64()
            .unwrap_or_default()
            .saturating_add(mins.min(35791) * 60_000),
    )
}

impl Download {
    pub async fn fetch(c: &Catalog, kind: Kind, mut item: Value) -> Result<Self> {
        let url = parse_url(string(&item, "url"))?;
        let ms = item["updateTimeout"]
            .as_u64()
            .filter(|n| *n > 0)
            .map(|n| n.min(300) * 1000)
            .or_else(|| c.app["subscriptionTimeout"].as_u64())
            .unwrap_or(30000);
        let timeout = Duration::from_millis(ms.clamp(1000, 300_000));
        let mut builder = Client::builder()
            .no_proxy()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::limited(5));
        if item["useProxy"] == true {
            let port = c.control["mixed-port"]
                .as_u64()
                .filter(|p| *p > 0)
                .context("请先启用混合端口")?;
            builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
        }
        let client = builder.build()?;
        let build_request = |agent: &str| {
            let mut request = client.get(url.clone()).header(USER_AGENT, agent);
            if let Some(token) = item["authToken"].as_str().filter(|s| !s.is_empty()) {
                request = request.header(AUTHORIZATION, token);
            }
            request
        };

        // Multi-UA concurrent fetch mode for remote profiles.
        let multi_targets = if kind == Kind::Profile {
            user_agent::multi_agents(c, &item)
        } else {
            Vec::new()
        };
        if !multi_targets.is_empty() {
            let futures = multi_targets.into_iter().map(|(label, ua)| {
                let req = build_request(&ua);
                async move { (label, fetch_text(req).await) }
            });
            let results = join_all(futures).await;
            let mut merged_headers = HeaderMap::new();
            let mut multi_responses = Vec::new();
            let mut failed_agents = Vec::new();
            let mut first_err = None;
            for (label, res) in results {
                match res {
                    Ok((headers, text)) => {
                        merged_headers = merge_headers(&merged_headers, &headers);
                        multi_responses.push(UaResponse { label, text });
                    }
                    Err(err) => {
                        failed_agents.push(label);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if multi_responses.is_empty() {
                return Err(first_err.unwrap_or_else(|| anyhow::anyhow!("订阅下载失败")));
            }
            read_metadata(&mut item, &merged_headers);
            if string(&item, "name").trim().is_empty() {
                item["name"] = json!(url.host_str().unwrap_or("订阅"));
            }
            item["type"] = json!("remote");
            let text = multi_responses[0].text.clone();
            return Ok(Self {
                item,
                text,
                multi_responses,
                failed_agents,
            });
        }

        // Single-UA mode (default: FlClash v0.9.7 with smart fallback chain in auto mode).
        let custom_agent = user_agent::effective(c, &item);
        let default_ua = user_agent::default_agent();
        let primary_ua = custom_agent.as_deref().unwrap_or(&default_ua);
        let started = tokio::time::Instant::now();

        let (headers, text) = if kind == Kind::Profile && custom_agent.is_none() {
            let mut best: Option<(u8, HeaderMap, String)> = None;
            let mut first_err: Option<anyhow::Error> = None;

            match fetch_text_detailed(build_request(primary_ua)).await {
                Ok((h, t)) => {
                    let tier = profile_response_tier(&t, &item);
                    best = Some((tier, h, t));
                }
                Err(FetchError::UaRejected(err)) => first_err = Some(err),
                Err(FetchError::Fatal(err)) => return Err(err),
            }

            // In auto mode, if FlClash did not return a full Clash YAML profile (tier < 4),
            // fall back through Clash Party (clash.meta) and Mihomo within the timeout budget.
            // MESL hosts enforce a client UA whitelist at Cloudflare edge, so include MESL's
            // client UA when probing a MESL subscription URL directly.
            if best.as_ref().is_none_or(|(tier, _, _)| *tier < 4) {
                let mut fallbacks: Vec<String> =
                    user_agent::fallback_agents().into_iter().collect();
                if crate::engine::plugins::mesl::matches_url(url.as_str()) {
                    fallbacks.insert(0, crate::engine::plugins::mesl::USER_AGENT.to_owned());
                }
                for fallback in fallbacks {
                    let remaining = timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        break;
                    }
                    let Ok((cand_headers, cand_text)) =
                        fetch_text(build_request(&fallback).timeout(remaining)).await
                    else {
                        continue;
                    };
                    let cand_tier = profile_response_tier(&cand_text, &item);
                    match &best {
                        Some((best_tier, best_headers, _)) if cand_tier > *best_tier => {
                            let merged_h = merge_headers(&cand_headers, best_headers);
                            best = Some((cand_tier, merged_h, cand_text));
                        }
                        None => {
                            best = Some((cand_tier, cand_headers, cand_text));
                        }
                        _ => {}
                    }
                    if best.as_ref().is_some_and(|(tier, _, _)| *tier >= 4) {
                        break;
                    }
                }
            }

            match best {
                Some((_, h, t)) => (h, t),
                None => return Err(first_err.unwrap_or_else(|| anyhow::anyhow!("订阅下载失败"))),
            }
        } else {
            fetch_text(build_request(primary_ua)).await?
        };

        read_metadata(&mut item, &headers);
        if string(&item, "name").trim().is_empty() {
            item["name"] = json!(url.host_str().unwrap_or("订阅"))
        }
        item["type"] = json!("remote");
        Ok(Self {
            item,
            text,
            multi_responses: Vec::new(),
            failed_agents: Vec::new(),
        })
    }

    pub fn apply(self, draft: &mut Draft, kind: Kind) -> Result<String> {
        if let Some(id) = self.item["id"].as_str().map(str::to_owned) {
            *draft.catalog.item_mut(kind, &id)? = self.item;
            let doc = match kind {
                Kind::Profile => Document::Profile(id.clone()),
                Kind::Override => Document::Override(id.clone()),
            };
            draft.edit(&doc, self.text)?;
            Ok(id)
        } else {
            draft.add(kind, self.item, self.text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    #[test]
    fn link_detection_keeps_profiles_and_error_pages_out_and_accepts_anytls_fragments() {
        let raw = "trojan://test@127.0.0.1:443#A\ninvalid\nsocks5://127.0.0.1:1234";
        for encoded in [
            raw.to_string(),
            STANDARD.encode(raw),
            URL_SAFE_NO_PAD.encode(raw),
        ] {
            assert_eq!(link_text(&encoded).as_deref(), Some(raw));
        }
        // AnyTLS links with `: ` and trailing `:` inside #fragment must be accepted!
        let anytls_raw = "anytls://pw@hk.example:443?sni=hk.example#剩余流量: 100 GB\nanytls://pw@jp.example:8443#日本:";
        for encoded in [anytls_raw.to_string(), STANDARD.encode(anytls_raw)] {
            assert_eq!(link_text(&encoded).as_deref(), Some(anytls_raw));
        }
        for bad in [
            "proxies: []\nurl: https://example.invalid",
            "bad",
            "<html>\ntrojan://a@127.0.0.1:443",
            "https://example.invalid",
            "https://example.invalid:1234/error",
            "https://example.invalid:1234",
            "-----BEGIN AGE ENCRYPTED FILE-----",
        ] {
            assert!(link_text(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn unlabeled_gzip_decompresses_cleanly() -> Result<()> {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;
        let payload = b"proxies: []\nrules: ['MATCH,DIRECT']\n";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload)?;
        let gz = enc.finish()?;
        assert_eq!(decompress_unlabeled(gz, DOCUMENT_LIMIT)?, payload);
        assert_eq!(
            decompress_unlabeled(payload.to_vec(), DOCUMENT_LIMIT)?,
            payload
        );
        Ok(())
    }

    #[tokio::test]
    async fn retry_retains_first_valid_links_and_headers() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let c = Catalog::load(&ws)?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/feed", server.local_addr()?);
        let links = STANDARD.encode("socks5://127.0.0.1:9999#A");
        let first = links.clone();
        let task = tokio::spawn(async move {
            for (ua, body, quota) in [
                ("FlClash/v0.9.7", first.as_str(), 123),
                ("mihomo.party", "<html>error</html>", 9),
                ("Mihomo", "<html>error</html>", 8),
            ] {
                let (mut socket, _) = server.accept().await?;
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await?;
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains(ua), "expected {ua} in {req}");
                socket.write_all(format!("HTTP/1.1 200 OK\r\nSubscription-Userinfo: total={quota}\r\nConnection: close\r\n\r\n{body}").as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let d = Download::fetch(&c, Kind::Profile, json!({"url":url})).await?;
        assert_eq!(d.text, links);
        assert_eq!(d.item["extra"]["total"], 123);
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn auto_fallback_rescues_non_clash_primary_with_clash_party_profile() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let c = Catalog::load(&ws)?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/sub", server.local_addr()?);
        let task = tokio::spawn(async move {
            for (ua, body) in [
                ("FlClash/v0.9.7", "<html>unsupported</html>"),
                (
                    "mihomo.party",
                    "proxies:\n  - {name: HK, type: anytls, server: hk.example, port: 443, password: p}\nrules: ['MATCH,DIRECT']\n",
                ),
            ] {
                let (mut socket, _) = server.accept().await?;
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await?;
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains(ua), "expected {ua} in {req}");
                socket
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").as_bytes(),
                    )
                    .await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let d = Download::fetch(&c, Kind::Profile, json!({"url":url})).await?;
        assert!(d.text.contains("type: anytls"));
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn multi_ua_fetches_concurrently_and_tolerates_partial_failure() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let c = Catalog::load(&ws)?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/multi", server.local_addr()?);
        let task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = server.accept().await?;
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await?;
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("FlClash/v0.9.7") {
                    "HTTP/1.1 200 OK\r\nSubscription-Userinfo: total=500\r\nConnection: close\r\n\r\nproxies:\n  - {name: HK, type: anytls, server: hk.example, port: 8443, password: p}\nrules: ['MATCH,DIRECT']\n"
                } else if req.contains("mihomo.party") {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nproxies:\n  - {name: HK, type: trojan, server: hk.example, port: 443, password: p}\nrules: ['MATCH,DIRECT']\n"
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\nerr"
                };
                socket.write_all(resp.as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let d = Download::fetch(
            &c,
            Kind::Profile,
            json!({"url":url,"multiUserAgents":["flclash","clash-party","v2rayn"]}),
        )
        .await?;
        assert_eq!(d.multi_responses.len(), 2);
        assert_eq!(d.failed_agents, vec!["v2rayN".to_owned()]);
        assert_eq!(d.item["extra"]["total"], 500);
        task.await??;
        Ok(())
    }

    #[test]
    fn encrypted_yaml_roundtrip() -> Result<()> {
        use age::secrecy::ExposeSecret;
        let sk = age::pq::Identity::generate();
        let ciphertext =
            age::encrypt_and_armor(&sk.to_public(), b"rules: ['MATCH,DIRECT']").unwrap();
        assert!(profile(&ciphertext, &json!({})).is_err());
        let item = json!({"ageSecretKey":sk.to_string().expose_secret()});
        assert_eq!(profile(&ciphertext, &item)?["rules"][0], "MATCH,DIRECT");
        Ok(())
    }

    #[test]
    fn interval_and_quota() {
        let mut h = HeaderMap::new();
        h.insert(
            "subscription-userinfo",
            "upload=11; download=22; total=99; expire=0"
                .parse()
                .unwrap(),
        );
        h.insert("profile-update-interval", "1.5".parse().unwrap());
        let mut item = json!({"type":"remote","updated":1000});
        read_metadata(&mut item, &h);
        assert_eq!(item["extra"]["download"], 22);
        assert_eq!(schedule(&item), None);
        item["autoUpdate"] = json!(true);
        assert_eq!(schedule(&item), Some(5_401_000));
        assert!(parse_url("file:///tmp/test").is_err());
    }

    #[tokio::test]
    async fn remote_import_and_redacted_failures() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let mut draft = Catalog::load(&ws)?.draft();
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/example?token=private", server.local_addr()?);
        let task = tokio::spawn(async move {
            let (mut client, _) = server.accept().await.unwrap();
            let mut buf = [0; 2048];
            client.readable().await.unwrap();
            let len = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..len]).contains("FlClash/v0.9.7"));
            client.write_all(b"HTTP/1.1 200 OK\r\nProfile-Update-Interval: 6\r\nConnection: close\r\n\r\nproxies: []\nrules: ['MATCH,DIRECT']\n").await.unwrap();
        });
        let item = json!({"url":url,"name":"local test"});
        let d = Download::fetch(&draft.catalog, Kind::Profile, item.clone()).await?;
        assert_eq!(d.item["interval"], 360);
        d.apply(&mut draft, Kind::Profile)?;
        task.await?;
        let err = Download::fetch(&draft.catalog, Kind::Profile, item)
            .await
            .err()
            .unwrap();
        assert!(!format!("{err:#}").contains("private"));
        Ok(())
    }

    #[test]
    fn redact_sensitive_text_scrubs_urls_credentials_and_preserves_context() {
        let subconv = "The following link doesn't contain any valid node info: \
            https://api.xmancdn.com/osubscribe.php?token2=qme4d67q-secret&sip002=1";
        let redacted = redact_sensitive_text(subconv);
        assert_eq!(
            redacted,
            "The following link doesn't contain any valid node info: https://api.xmancdn.com/…"
        );
        assert!(!redacted.contains("qme4d67q"));
        assert!(!redacted.contains("token2"));
        assert!(!redacted.contains("osubscribe.php"));

        let mixed = "bad node trojan://pw-secret@jp.example:443#HK and \
            https://user:pass123@sub.example.com:8443/v1/priv?k=v. \
            Authorization: Bearer tok_live_999 x-api-key: sk-abc123 \
            token2%3DencSecret%26sip002%3D1 url=https%3A%2F%2Fa.b%2Fsub%3Ftoken%3Dzzz";
        let cleaned = redact_sensitive_text(mixed);
        assert!(cleaned.contains("[已脱敏链接]"));
        assert!(cleaned.contains("https://sub.example.com:8443/…."));
        assert!(cleaned.contains("Authorization: Bearer ***"));
        assert!(cleaned.contains("x-api-key: ***"));
        assert!(cleaned.contains("token2%3D***%26sip002%3D1"));
        for secret in [
            "pw-secret",
            "user:pass123",
            "priv",
            "tok_live_999",
            "sk-abc123",
            "encSecret",
            "zzz",
        ] {
            assert!(!cleaned.contains(secret), "leaked {secret} in {cleaned}");
        }

        // Plain prose containing sensitive words without assignment delimiters stays readable.
        assert_eq!(
            redact_sensitive_text("invalid credential, access_token is invalid or not latest"),
            "invalid credential, access_token is invalid or not latest"
        );

        // Standalone JWT is scrubbed.
        let jwt_msg = "rejected eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturePayload";
        assert_eq!(redact_sensitive_text(jwt_msg), "rejected ***");

        // Multi-byte UTF-8 truncation stays valid and bounded.
        let long = "订阅失败".repeat(80);
        let truncated = redact_sensitive_text(&long);
        assert!(truncated.ends_with('…'));
        assert!(truncated.chars().count() <= ERROR_SNIPPET_CHARS + 1);
    }

    #[test]
    fn classify_http_error_distinguishes_waf_proxy_block_and_subconverter_errors() {
        // 1. Cloudflare proxy/VPN 403 block page (e.g. api-huacloud.dev).
        let mut cf_headers = HeaderMap::new();
        cf_headers.insert("server", "cloudflare".parse().unwrap());
        cf_headers.insert("cf-ray", "9f0b1234567890ab-NRT".parse().unwrap());
        let proxy_block_html = "<!DOCTYPE html><html lang=\"zh-CN\"><head><title>403 禁止访问</title></head>\
            <body><h1>禁止访问</h1><p>使用了代理或VPN</p><p>请关闭代理 / VPN 后刷新页面重试</p></body></html>";
        let err = classify_http_error(403, &cf_headers, proxy_block_html);
        assert!(matches!(err, FetchError::UaRejected(_)));
        let msg = format!("{:#}", err.into_error());
        assert!(msg.contains("HTTP 403"));
        assert!(msg.contains("Cloudflare WAF 拦截了当前代理/VPN 出口"));
        assert!(msg.contains("DIRECT"));

        // 2. Cloudflare managed challenge 403.
        let mut chal_headers = cf_headers.clone();
        chal_headers.insert("cf-mitigated", "challenge".parse().unwrap());
        let err = classify_http_error(
            403,
            &chal_headers,
            "<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>",
        );
        assert!(matches!(err, FetchError::UaRejected(_)));
        let msg = format!("{:#}", err.into_error());
        assert!(msg.contains("Cloudflare WAF/安全验证"));

        // 3. Non-Cloudflare WAF 403 HTML.
        let err = classify_http_error(
            403,
            &HeaderMap::new(),
            "<html><head><title>403 ERROR</title></head><body>Generated by cloudfront (CloudFront). Access Denied.</body></html>",
        );
        assert!(matches!(err, FetchError::UaRejected(_)));
        let msg = format!("{:#}", err.into_error());
        assert!(msg.contains("站点 WAF/访问限制"));

        // 4. Origin JSON 403 behind Cloudflare proxy is NOT misclassified as WAF.
        let err = classify_http_error(
            403,
            &cf_headers,
            r#"{"code":403,"message":"invalid token=secret-val"}"#,
        );
        assert!(matches!(err, FetchError::UaRejected(_)));
        let msg = format!("{:#}", err.into_error());
        assert_eq!(msg, "服务器返回 HTTP 403（invalid token=***）");

        // 5. Subconverter invalid source link 400 -> Fatal + redacted host summary.
        let sub_err = classify_http_error(
            400,
            &cf_headers,
            "The following link doesn't contain any valid node info: \
             https://api.xmancdn.com/osubscribe.php?token2=qme4d67q-secret&sip002=1",
        );
        assert!(matches!(sub_err, FetchError::Fatal(_)));
        let msg = format!("{:#}", sub_err.into_error());
        assert!(msg.contains("HTTP 400"));
        assert!(msg.contains("订阅转换服务无法从源链接获取有效节点"));
        assert!(msg.contains("https://api.xmancdn.com/…"));
        assert!(!msg.contains("qme4d67q"));
        assert!(!msg.contains("token2"));

        // 6. Empty 503 preserves exact legacy message expected by desktop integration test.
        let empty_503 = classify_http_error(503, &HeaderMap::new(), "");
        assert!(matches!(empty_503, FetchError::Fatal(_)));
        assert_eq!(
            format!("{:#}", empty_503.into_error()),
            "服务器返回 HTTP 503"
        );

        // 7. Cloudflare 429 rate limit with JSON detail.
        let rl = classify_http_error(429, &cf_headers, r#"{"message":"too many requests"}"#);
        assert!(matches!(rl, FetchError::Fatal(_)));
        let msg = format!("{:#}", rl.into_error());
        assert!(msg.contains("Cloudflare 频率限制"));
        assert!(msg.contains("too many requests"));
    }

    #[tokio::test]
    async fn subconverter_400_stops_auto_ua_fallback_and_redacts_upstream_url() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let c = Catalog::load(&ws)?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/sub?target=clash", server.local_addr()?);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let (mut socket, _) = server.accept().await?;
            hits_task.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = socket.read(&mut buf).await?;
            let body = "The following link doesn't contain any valid node info: \
                https://api.xmancdn.com/osubscribe.php?token2=top-secret-token&sip002=1";
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nServer: cloudflare\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}"
                    )
                    .as_bytes(),
                )
                .await?;
            Ok::<_, std::io::Error>(())
        });

        let err = Download::fetch(&c, Kind::Profile, json!({"url": url}))
            .await
            .err()
            .expect("expected HTTP 400 failure");
        task.await??;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "should not retry other UAs on fatal subconverter 400"
        );
        let text = format!("{err:#}");
        assert!(text.contains("订阅转换服务无法从源链接获取有效节点"));
        assert!(text.contains("https://api.xmancdn.com/…"));
        assert!(!text.contains("top-secret-token"));
        assert!(!text.contains("token2"));
        Ok(())
    }

    #[tokio::test]
    async fn cloudflare_403_waf_still_allows_auto_ua_recovery_and_reports_summary_if_all_fail()
    -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let c = Catalog::load(&ws)?;

        // Case A: All UAs receive Cloudflare proxy/VPN 403 -> descriptive error returned, oversized body bounded.
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/blocked", server.local_addr()?);
        let padding = "<!-- pad -->".repeat(2000);
        let block_html = format!(
            "<!DOCTYPE html><html><head><title>403 禁止访问</title></head><body>使用了代理或VPN，请关闭代理 / VPN 后重试{padding}</body></html>"
        );
        let block_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = server.accept().await?;
                let mut buf = [0; 2048];
                let _ = socket.read(&mut buf).await?;
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n{block_html}"
                        )
                        .as_bytes(),
                    )
                    .await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let err = Download::fetch(&c, Kind::Profile, json!({"url": url}))
            .await
            .err()
            .expect("expected 403 failure");
        block_task.await??;
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP 403"));
        assert!(msg.contains("Cloudflare WAF 拦截了当前代理/VPN 出口"));

        // Case B: Primary UA gets Cloudflare 403, fallback UA succeeds -> rescued cleanly.
        let server2 = TcpListener::bind("127.0.0.1:0").await?;
        let url2 = format!("http://{}/ua-filter", server2.local_addr()?);
        let rescue_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = server2.accept().await?;
                let mut buf = [0; 2048];
                let n = socket.read(&mut buf).await?;
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("FlClash/v0.9.7") {
                    "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<!DOCTYPE html><html><title>403 禁止访问</title><body>使用了代理或VPN</body></html>"
                } else {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nproxies:\n  - {name: HK, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: p}\nrules: ['MATCH,DIRECT']\n"
                };
                socket.write_all(resp.as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let dl = Download::fetch(&c, Kind::Profile, json!({"url": url2})).await?;
        assert!(dl.text.contains("name: HK"));
        rescue_task.await??;
        Ok(())
    }
}
