//! `cpx-plugin/2` provider plugin protocol client, matching `deploy/gateway/` byte-for-byte.
use super::{GatewayEndpoints, ProviderPlugin, ProviderStatus};
use crate::{config::string, storage::atomic_write};
use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
};
use http_body_util::Full;
use hyper::{Request, Response, StatusCode, body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::oneshot, time::timeout};
use url::Url;

pub const OP_CONFIG: u8 = 1;
pub const OP_REVOKE: u8 = 2;
const DISCOVERY_SIGN_PREFIX: &[u8] = b"CPX2-DISCOVERY\0";
const DISCOVERY_MAX_PAYLOAD_BYTES: usize = 4096;
const CLIENT_ID: &str = "mihomo-party";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(180);

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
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

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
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

fn check_public_https(raw: &str, allow_path: bool) -> Result<Url> {
    let url = Url::parse(raw).context("无效的 HTTPS 地址")?;
    ensure!(url.scheme() == "https", "仅支持 HTTPS 地址");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "地址不能包含账号或密码"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "地址不能包含查询参数或锚点"
    );
    if !allow_path {
        ensure!(
            url.path().is_empty() || url.path() == "/",
            "发现源地址不能包含路径"
        );
    }
    let host = url.host_str().context("地址缺少主机名")?;
    let lower = host.to_ascii_lowercase();
    ensure!(
        lower != "localhost" && !lower.ends_with(".localhost"),
        "地址不能指向本地主机"
    );
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let private = match ip {
            IpAddr::V4(v4) => is_private_ipv4(v4),
            IpAddr::V6(v6) => is_private_ipv6(v6),
        };
        ensure!(!private, "地址不能指向私网或回环 IP");
    }
    Ok(url)
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

pub fn parse_cpx(bytes: &[u8]) -> Result<ProviderPlugin> {
    let root: Value = serde_json::from_slice(bytes).context(".cpx 文件不是有效的 JSON")?;
    let obj = root.as_object().context(".cpx 根对象无效")?;
    ensure!(string(&root, "magic") == "CPXF", ".cpx magic 字段无效");
    ensure!(root["v"] == 2, "仅支持 cpx-plugin v2");
    ensure!(
        string(&root, "spec") == "cpx-plugin/2",
        "仅支持 cpx-plugin/2 规范"
    );
    for key in obj.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "magic"
                    | "v"
                    | "spec"
                    | "loginUrl"
                    | "provider"
                    | "discoveryUrls"
                    | "providerPubKey"
            ),
            ".cpx 包含不支持的字段：{key}"
        );
    }
    let login_raw = string(&root, "loginUrl");
    let login_url = check_public_https(login_raw, true).context("loginUrl 无效")?;
    let login_origin = login_url.origin().ascii_serialization();

    let mut discovery_urls = Vec::new();
    if let Some(list) = obj.get("discoveryUrls") {
        let items = list.as_array().context("discoveryUrls 应为数组")?;
        ensure!(
            (1..=8).contains(&items.len()),
            "discoveryUrls 数量应在 1 到 8 之间"
        );
        let mut seen = HashSet::new();
        for item in items {
            let s = item.as_str().context("discoveryUrls 项应为字符串")?;
            let u = check_public_https(s, false).context("discoveryUrls 项无效")?;
            let origin = u.origin().ascii_serialization();
            ensure!(origin != login_origin, "discoveryUrls 不能与 loginUrl 同源");
            ensure!(seen.insert(origin.clone()), "discoveryUrls 包含重复项");
            discovery_urls.push(origin);
        }
    }

    let provider_pub_key = if let Some(v) = obj.get("providerPubKey") {
        let s = v.as_str().context("providerPubKey 应为字符串")?;
        let decoded = B64.decode(s).context("providerPubKey Base64 无效")?;
        ensure!(
            decoded.len() == 32,
            "providerPubKey 必须是 32 字节 Ed25519 公钥"
        );
        Some(s.to_owned())
    } else {
        None
    };

    let provider = obj
        .get("provider")
        .and_then(Value::as_object)
        .context(".cpx 缺少 provider 对象")?;
    for key in provider.keys() {
        ensure!(
            matches!(key.as_str(), "name" | "icon" | "site" | "description"),
            "provider 包含不支持的字段：{key}"
        );
    }
    let name = sanitize_text(
        provider.get("name").and_then(Value::as_str).unwrap_or(""),
        64,
    );
    ensure!(!name.is_empty(), "provider.name 不能为空");

    let icon = provider
        .get("icon")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if !icon.is_empty() {
        ensure!(icon.len() <= 65536, "provider.icon 超过 64 KiB 限制");
        ensure!(
            icon.starts_with("data:image/png;base64,")
                || icon.starts_with("data:image/jpeg;base64,")
                || icon.starts_with("data:image/webp;base64,"),
            "provider.icon 仅支持 PNG / JPEG / WebP Base64"
        );
    }

    let site = provider
        .get("site")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if !site.is_empty() {
        check_public_https(&site, true).context("provider.site 无效")?;
    }
    let description = sanitize_text(
        provider
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or(""),
        500,
    );

    Ok(ProviderPlugin {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_owned(),
        name,
        description,
        site,
        icon,
        login_url: login_raw.to_owned(),
        discovery_urls,
        provider_pub_key,
        gateway: None,
        endpoints: None,
        discovery_seq: 0,
        device_id: None,
        profile_id: None,
        status: ProviderStatus::Pending,
        updated_at: 0,
        last_error: None,
    })
}

/// Canonical sign input matching `deploy/gateway/src/crypto.mjs`:
/// `"CPX2" | u8 op | u8 len+deviceId | u8 len+nonceId | 32B nonce | u64be ts`
pub fn build_sign_input(
    op: u8,
    device_id: &str,
    nonce_id: &str,
    nonce: &[u8],
    ts: u64,
) -> Result<Vec<u8>> {
    let did = device_id.as_bytes();
    let nid = nonce_id.as_bytes();
    ensure!(
        did.len() <= 255 && nid.len() <= 255,
        "deviceId/nonceId 长度超出限制"
    );
    ensure!(nonce.len() == 32, "nonce 长度必须是 32 字节");
    let mut out = Vec::with_capacity(4 + 1 + 1 + did.len() + 1 + nid.len() + 32 + 8);
    out.extend_from_slice(b"CPX2");
    out.push(op);
    out.push(did.len() as u8);
    out.extend_from_slice(did);
    out.push(nid.len() as u8);
    out.extend_from_slice(nid);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ts.to_be_bytes());
    Ok(out)
}

pub fn verify_discovery_envelope(signed: &str, pub_key_b64: &str) -> Result<Vec<u8>> {
    let (payload_b64, sig_b64) = signed
        .split_once('.')
        .filter(|(_, rest)| !rest.contains('.'))
        .context("签名发现文档格式无效")?;
    let payload = B64
        .decode(payload_b64)
        .context("发现文档载荷 Base64 无效")?;
    ensure!(
        (1..=DISCOVERY_MAX_PAYLOAD_BYTES).contains(&payload.len()),
        "发现文档大小超出限制"
    );
    let sig = B64.decode(sig_b64).context("发现文档签名 Base64 无效")?;
    ensure!(sig.len() == 64, "Ed25519 签名长度无效");
    let pub_key = B64.decode(pub_key_b64).context("公钥 Base64 无效")?;
    ensure!(pub_key.len() == 32, "Ed25519 公钥长度无效");

    let mut msg = Vec::with_capacity(DISCOVERY_SIGN_PREFIX.len() + payload.len());
    msg.extend_from_slice(DISCOVERY_SIGN_PREFIX);
    msg.extend_from_slice(&payload);
    UnparsedPublicKey::new(&ED25519, &pub_key)
        .verify(&msg, &sig)
        .map_err(|_| anyhow::anyhow!("发现文档 Ed25519 签名校验失败"))?;
    Ok(payload)
}

#[derive(Clone, Debug)]
struct Discovery {
    gateway: String,
    endpoints: GatewayEndpoints,
    seq: u64,
}

fn parse_discovery_payload(doc: &Value, min_seq: u64) -> Result<Discovery> {
    let seq = doc["seq"].as_u64().unwrap_or(0);
    ensure!(seq >= min_seq, "发现文档序号回退，已拒绝");
    let gateway = doc["gateways"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .or_else(|| doc["gateway"].as_str())
        .context("发现文档缺少网关地址")?;
    let gw = check_public_https(gateway, false).context("发现文档网关地址无效")?;
    let ep = doc["endpoints"]
        .as_object()
        .context("发现文档缺少 endpoints")?;
    let endpoint = |k: &str| -> Result<String> {
        let p = ep
            .get(k)
            .and_then(Value::as_str)
            .with_context(|| format!("发现文档缺少 endpoints.{k}"))?;
        ensure!(p.starts_with('/'), "端点路径必须以 / 开头");
        Ok(p.to_owned())
    };
    Ok(Discovery {
        gateway: gw.origin().ascii_serialization(),
        endpoints: GatewayEndpoints {
            enroll: endpoint("enroll")?,
            challenge: endpoint("challenge")?,
            config: endpoint("config")?,
            revoke: endpoint("revoke")?,
        },
        seq,
    })
}

const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

struct PublicDnsResolver;

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            for addr in &addrs {
                let private = match addr.ip() {
                    IpAddr::V4(v4) => is_private_ipv4(v4),
                    IpAddr::V6(v6) => is_private_ipv6(v6),
                };
                if private {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "地址解析为私网或回环 IP",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .dns_resolver(Arc::new(PublicDnsResolver))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

async fn read_limited_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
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

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    payload: &Value,
) -> Result<reqwest::Response> {
    let body = serde_json::to_vec(payload)?;
    Ok(client
        .post(url)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await?)
}

async fn read_json(resp: reqwest::Response) -> Result<Value> {
    let bytes = read_limited_body(resp, MAX_JSON_BYTES).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn discover(client: &reqwest::Client, plugin: &ProviderPlugin) -> Result<Discovery> {
    let login_origin = Url::parse(&plugin.login_url)?
        .origin()
        .ascii_serialization();
    let mut origins = vec![login_origin];
    origins.extend(plugin.discovery_urls.iter().cloned());
    let mut last_err = None;
    for origin in origins {
        let url = format!("{origin}/.well-known/cpx-gateway");
        let resp = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = Some(anyhow::anyhow!("发现端点返回 HTTP {}", r.status().as_u16()));
                continue;
            }
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        let body: Value = match read_json(resp).await {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let payload = if let Some(pub_key) = &plugin.provider_pub_key {
            let Some(signed) = body["signed"].as_str() else {
                last_err = Some(anyhow::anyhow!("该插件要求签名发现文档"));
                continue;
            };
            match verify_discovery_envelope(signed, pub_key)
                .and_then(|bytes| Ok(serde_json::from_slice::<Value>(&bytes)?))
            {
                Ok(v) => v,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        } else {
            body
        };
        match parse_discovery_payload(&payload, plugin.discovery_seq) {
            Ok(d) => return Ok(d),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("无法发现机场网关")))
}

fn ensure_keypair(key_path: &Path) -> Result<Ed25519KeyPair> {
    if key_path.exists() {
        let bytes = fs::read(key_path).context("无法读取设备密钥")?;
        return Ed25519KeyPair::from_pkcs8(&bytes)
            .map_err(|_| anyhow::anyhow!("设备密钥格式损坏，请重新登录"));
    }
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("无法生成 Ed25519 设备密钥"))?;
    atomic_write(key_path, doc.as_ref()).context("无法保存设备密钥")?;
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| anyhow::anyhow!("无法加载生成的设备密钥"))
}

fn random_token_b64url(len: usize) -> Result<String> {
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("随机数生成失败"))?;
    Ok(B64URL.encode(buf))
}

async fn open_browser(url: String) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        {
            let status = std::process::Command::new("open").arg(&url).status()?;
            ensure!(status.success(), "无法打开系统浏览器");
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            use std::ffi::OsStr;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
            crate::engine::privilege::shell_execute_sync(
                "open",
                OsStr::new(&url),
                None,
                SW_SHOWNORMAL,
            )
            .map_err(|code| anyhow::anyhow!("无法打开系统浏览器（错误码 {code}）"))
        }
        #[cfg(target_os = "linux")]
        {
            let status = std::process::Command::new("xdg-open").arg(&url).status()?;
            ensure!(status.success(), "无法打开系统浏览器");
            Ok(())
        }
    })
    .await
    .context("打开系统浏览器任务中断")?
}

async fn wait_oauth_callback(listener: TcpListener, expected_state: String) -> Result<String> {
    let (tx, rx) = oneshot::channel::<String>();
    let tx = Arc::new(tokio::sync::Mutex::new(Some(tx)));
    let expected = Arc::new(expected_state);
    let server = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                res = listener.accept() => {
                    let Ok((stream, _)) = res else {
                        break;
                    };
                    if tasks.len() >= 16 {
                        continue;
                    }
                    let tx = tx.clone();
                    let expected = expected.clone();
                    tasks.spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let tx = tx.clone();
                            let expected = expected.clone();
                            async move {
                                if req.uri().path() != "/callback" {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::from_static(b"Not Found")))
                                            .unwrap(),
                                    );
                                }
                                let mut code = None;
                                let mut state = None;
                                if let Some(q) = req.uri().query() {
                                    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                                        match k.as_ref() {
                                            "code" => code = Some(v.into_owned()),
                                            "state" => state = Some(v.into_owned()),
                                            _ => {}
                                        }
                                    }
                                }
                                let valid = match (code, state) {
                                    (Some(c), Some(s)) if s == *expected && !c.is_empty() => Some(c),
                                    _ => None,
                                };
                                let ok = valid.is_some();
                                if let Some(c) = valid
                                    && let Some(sender) = tx.lock().await.take()
                                {
                                    let _ = sender.send(c);
                                }
                                let html = if ok {
                                    "<html><meta charset='utf-8'><body style='font-family:system-ui;padding:40px;text-align:center'><h2>登录成功</h2><p>可以关闭此页面并返回 Clash Club。</p></body></html>"
                                } else {
                                    "<html><meta charset='utf-8'><body style='font-family:system-ui;padding:40px;text-align:center'><h2>登录失败</h2><p>请返回 Clash Club 重试。</p></body></html>"
                                };
                                Ok(Response::builder()
                                    .status(if ok {
                                        StatusCode::OK
                                    } else {
                                        StatusCode::BAD_REQUEST
                                    })
                                    .header("content-type", "text/html; charset=utf-8")
                                    .body(Full::new(Bytes::from(html)))
                                    .unwrap())
                            }
                        });
                        let _ = timeout(
                            Duration::from_secs(10),
                            http1::Builder::new()
                                .keep_alive(false)
                                .timer(TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(5))
                                .serve_connection(TokioIo::new(stream), svc),
                        )
                        .await;
                    });
                }
            }
        }
    });
    let code = timeout(LOGIN_TIMEOUT, rx)
        .await
        .context("等待浏览器登录超时，请重试")?
        .context("登录回调中断")?;
    server.abort();
    Ok(code)
}

fn gateway_error(body: &Value, status: StatusCode) -> anyhow::Error {
    let code = string(body, "error");
    let msg = sanitize_text(string(body, "message"), 200);
    if !msg.is_empty() {
        return anyhow::anyhow!("{msg} ({code})");
    }
    match code {
        "device_revoked" | "revoked" => anyhow::anyhow!("设备授权已失效，请重新登录"),
        "device_limit" => anyhow::anyhow!("已达到账号设备数量上限"),
        "gateway_retired" => anyhow::anyhow!("当前网关已下线，正在尝试重新发现"),
        "clock_skew" => anyhow::anyhow!("本机系统时间偏差过大，请校准时间后重试"),
        _ => anyhow::anyhow!("网关请求失败（HTTP {} {code}）", status.as_u16()),
    }
}

pub fn is_revoked_error(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}");
    text.contains("device_revoked") || text.contains("revoked") || text.contains("授权已失效")
}

/// Full OAuth PKCE login + device enrollment + initial subscription fetch.
pub async fn login_and_fetch(plugin: &mut ProviderPlugin, key_path: &Path) -> Result<String> {
    let client = http_client()?;
    let disc = discover(&client, plugin).await?;
    plugin.gateway = Some(disc.gateway.clone());
    plugin.endpoints = Some(disc.endpoints.clone());
    plugin.discovery_seq = disc.seq;

    let keypair = ensure_keypair(key_path)?;
    let device_id = plugin
        .device_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let pub_key_b64 = B64.encode(keypair.public_key().as_ref());

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let verifier = random_token_b64url(32)?;
    let challenge = B64URL.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
    let state = random_token_b64url(24)?;

    let mut auth_url = check_public_https(&plugin.login_url, true).context("loginUrl 无效")?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &state)
        .append_pair("scope", "subscribe");
    open_browser(auth_url.to_string()).await?;

    let code = wait_oauth_callback(listener, state).await?;
    let enroll_url = format!("{}{}", disc.gateway, disc.endpoints.enroll);
    let resp = post_json(
        &client,
        &enroll_url,
        &json!({
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "client_id": CLIENT_ID,
            "deviceId": device_id,
            "devicePubKey": pub_key_b64,
        }),
    )
    .await
    .context("设备注册请求失败")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: Value = read_json(resp).await.unwrap_or_default();
        return Err(gateway_error(&body, status));
    }
    plugin.device_id = Some(device_id);
    plugin.status = ProviderStatus::Active;
    plugin.last_error = None;
    fetch_config(plugin, key_path).await
}

/// Fetches the latest subscription YAML via `/challenge` + Ed25519-signed `/config`.
pub async fn fetch_config(plugin: &mut ProviderPlugin, key_path: &Path) -> Result<String> {
    let client = http_client()?;
    if plugin.gateway.is_none() || plugin.endpoints.is_none() {
        let disc = discover(&client, plugin).await?;
        plugin.gateway = Some(disc.gateway);
        plugin.endpoints = Some(disc.endpoints);
        plugin.discovery_seq = disc.seq;
    }
    let gateway = plugin.gateway.clone().context("网关未初始化")?;
    let endpoints = plugin.endpoints.clone().context("网关端点未初始化")?;
    let device_id = plugin.device_id.clone().context("设备尚未登录")?;
    let keypair = ensure_keypair(key_path)?;

    let challenge_url = format!("{gateway}{}", endpoints.challenge);
    let resp = post_json(&client, &challenge_url, &json!({"deviceId": device_id}))
        .await
        .context("获取 challenge 失败")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: Value = read_json(resp).await.unwrap_or_default();
        if string(&body, "error") == "gateway_retired" {
            let disc = discover(&client, plugin).await?;
            plugin.gateway = Some(disc.gateway);
            plugin.endpoints = Some(disc.endpoints);
            plugin.discovery_seq = disc.seq;
            bail!("网关已切换，请重试更新");
        }
        return Err(gateway_error(&body, status));
    }
    let ch: Value = read_json(resp).await.context("challenge 响应无效")?;
    let nonce_id = string(&ch, "nonceId");
    let nonce_b64 = string(&ch, "nonce");
    let nonce = B64.decode(nonce_b64).context("challenge nonce 无效")?;
    let ts = now_ms() as u64;
    let sign_input = build_sign_input(OP_CONFIG, &device_id, nonce_id, &nonce, ts)?;
    let sig = B64.encode(keypair.sign(&sign_input).as_ref());

    let config_url = format!("{gateway}{}", endpoints.config);
    let resp = post_json(
        &client,
        &config_url,
        &json!({
            "deviceId": device_id,
            "nonceId": nonce_id,
            "nonce": nonce_b64,
            "ts": ts,
            "sig": sig,
        }),
    )
    .await
    .context("拉取机场配置失败")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: Value = read_json(resp).await.unwrap_or_default();
        return Err(gateway_error(&body, status));
    }
    if let Some(signed) = resp
        .headers()
        .get("x-cpx-discovery")
        .and_then(|h| h.to_str().ok())
        && let Some(pub_key) = &plugin.provider_pub_key
        && let Ok(bytes) = verify_discovery_envelope(signed, pub_key)
        && let Ok(doc) = serde_json::from_slice::<Value>(&bytes)
        && let Ok(disc) = parse_discovery_payload(&doc, plugin.discovery_seq)
    {
        plugin.gateway = Some(disc.gateway);
        plugin.endpoints = Some(disc.endpoints);
        plugin.discovery_seq = disc.seq;
    }
    let raw = read_limited_body(resp, MAX_CONFIG_BYTES)
        .await
        .context("读取订阅配置失败")?;
    let yaml = String::from_utf8(raw).context("订阅配置不是有效的 UTF-8 文本")?;
    plugin.updated_at = now_ms();
    plugin.status = ProviderStatus::Active;
    plugin.last_error = None;
    Ok(yaml)
}

/// Best-effort device unbind on plugin uninstall.
pub async fn revoke(plugin: &ProviderPlugin, key_path: &Path) {
    let (Some(gateway), Some(endpoints), Some(device_id)) =
        (&plugin.gateway, &plugin.endpoints, &plugin.device_id)
    else {
        return;
    };
    let Ok(client) = http_client() else {
        return;
    };
    let Ok(keypair) = ensure_keypair(key_path) else {
        return;
    };
    let Ok(resp) = post_json(
        &client,
        &format!("{gateway}{}", endpoints.challenge),
        &json!({"deviceId": device_id}),
    )
    .await
    else {
        return;
    };
    let Ok(ch) = read_json(resp).await else {
        return;
    };
    let nonce_id = string(&ch, "nonceId");
    let nonce_b64 = string(&ch, "nonce");
    let Ok(nonce) = B64.decode(nonce_b64) else {
        return;
    };
    let ts = now_ms() as u64;
    let Ok(input) = build_sign_input(OP_REVOKE, device_id, nonce_id, &nonce, ts) else {
        return;
    };
    let sig = B64.encode(keypair.sign(&input).as_ref());
    let _ = post_json(
        &client,
        &format!("{gateway}{}", endpoints.revoke),
        &json!({
            "deviceId": device_id,
            "nonceId": nonce_id,
            "nonce": nonce_b64,
            "ts": ts,
            "sig": sig,
        }),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cpx_validates_fields_and_rejects_private_hosts() -> Result<()> {
        let valid = json!({
            "magic": "CPXF",
            "v": 2,
            "spec": "cpx-plugin/2",
            "loginUrl": "https://panel.example.com/oauth/authorize",
            "discoveryUrls": ["https://backup.example.com"],
            "provider": {
                "name": "Example 机场",
                "site": "https://example.com",
                "description": "测试说明"
            }
        });
        let plugin = parse_cpx(&serde_json::to_vec(&valid)?)?;
        assert_eq!(plugin.name, "Example 机场");
        assert_eq!(plugin.discovery_urls, vec!["https://backup.example.com"]);

        let bad = json!({
            "magic": "CPXF",
            "v": 2,
            "spec": "cpx-plugin/2",
            "loginUrl": "https://127.0.0.1/oauth/authorize",
            "provider": {"name": "Bad"}
        });
        assert!(parse_cpx(&serde_json::to_vec(&bad)?).is_err());
        Ok(())
    }

    #[test]
    fn sign_input_and_discovery_envelope_verify_roundtrip() -> Result<()> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());

        let nonce = [7u8; 32];
        let input = build_sign_input(OP_CONFIG, "dev-1", "n-1", &nonce, 1_700_000_000_000)?;
        assert_eq!(&input[..4], b"CPX2");
        assert_eq!(input[4], OP_CONFIG);
        let sig = kp.sign(&input);
        UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref())
            .verify(&input, sig.as_ref())
            .unwrap();

        let payload = br#"{"spec":"cpx-plugin/2","seq":1,"gateways":["https://gw.example.com"],"endpoints":{"enroll":"/enroll","challenge":"/challenge","config":"/config","revoke":"/revoke"}}"#;
        let mut msg = DISCOVERY_SIGN_PREFIX.to_vec();
        msg.extend_from_slice(payload);
        let env_sig = kp.sign(&msg);
        let envelope = format!("{}.{}", B64.encode(payload), B64.encode(env_sig.as_ref()));
        let verified = verify_discovery_envelope(&envelope, &pub_b64)?;
        assert_eq!(verified, payload);
        assert!(verify_discovery_envelope(&format!("{envelope}x"), &pub_b64).is_err());
        Ok(())
    }
}
