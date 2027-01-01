//! Unified HTTPS service probe executor for Overview, Right-click Node Probe,
//! and Dynamic Filter Proxy Groups. All traffic flows exclusively through the
//! running core's proxy listener (never the OS default route).
use super::{
    Lookup, Report, Routes, ServiceId, Support, Target, node, parse,
    registry::{
        self, CustomServiceSpec, DeclarativeMatchRules, HttpMethod, compile_bounded_regex,
        is_disallowed_host, validate_public_https_url,
    },
};
use crate::engine::api::Api;
use anyhow::{Context, Result, ensure};
use hyper_util::client::legacy::connect::HttpInfo;
use reqwest::{
    Client, Method, Proxy, Url,
    header::{HeaderName, HeaderValue},
    redirect::Policy,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::time::timeout;

/// Browser UA matching Concord's `probe/mod.rs` so WAFs/CDNs do not strip pages
/// or block probes on non-browser client signatures.
pub const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

const DISNEY_AUTH: &str =
    "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84";
const CHATGPT_BLOCKED_REGIONS: &[&str] = &[
    "AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY", "VE",
];
const CLAUDE_BLOCKED_REGIONS: &[&str] =
    &["AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY"];
pub(crate) const GEMINI_BLOCKED_REGIONS: &[&str] =
    &["CN", "HK", "MO", "RU", "BY", "CU", "IR", "KP", "SY"];

const SMALL_MAX_BODY: usize = 32 * 1024;
const HTML_MAX_BODY: usize = 512 * 1024;
const SCAN_MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 3;

const JS_MEM_LIMIT: usize = 16 * 1024 * 1024;
const JS_STACK_LIMIT: usize = 256 * 1024;
const JS_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Default)]
pub struct RouteAttribution {
    pub api: Option<Api>,
    pub(super) lookup: Option<Lookup>,
}

impl RouteAttribution {
    pub fn with_api(api: Api) -> Self {
        Self {
            api: Some(api),
            lookup: None,
        }
    }
}

struct FetchedHttp {
    status: u16,
    final_url: String,
    headers: BTreeMap<String, String>,
    body: String,
    delay_ms: u32,
    node: Option<String>,
}

/// Builds a reqwest client strictly pinned to a local Concord proxy URL
/// (`http://127.0.0.1:<port>` or `http://user:pass@127.0.0.1:<port>`).
/// Enforces HTTPS-only, `no_proxy()`, browser UA, and per-hop SSRF validation.
pub fn build_proxy_client(
    proxy_url: &str,
    request_timeout: Duration,
    follow_redirects: bool,
) -> reqwest::Result<Client> {
    let redirect = if follow_redirects {
        Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() <= MAX_REDIRECT_HOPS
                && url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && !is_disallowed_host(url)
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    } else {
        Policy::none()
    };
    Client::builder()
        .no_proxy()
        .proxy(Proxy::all(proxy_url)?)
        .https_only(true)
        .redirect(redirect)
        .connect_timeout(request_timeout.min(Duration::from_secs(5)))
        .timeout(request_timeout)
        .user_agent(BROWSER_USER_AGENT)
        .build()
}

async fn resolve_outbound(
    source: Option<std::net::SocketAddr>,
    host: &str,
    route: Option<&RouteAttribution>,
) -> Option<String> {
    let route = route?;
    let source = source.filter(|addr| addr.ip().is_loopback())?;
    let host = host.to_owned();
    let api = route.api.clone();
    let lookup = route.lookup.clone();
    timeout(Duration::from_millis(450), async move {
        if let Some(rx) = lookup {
            return Routes::lookup(rx, source, &host).await;
        }
        let api = api?;
        let bytes = api
            .request(hyper::Method::GET, "/connections", None)
            .await
            .ok()?;
        tokio::task::spawn_blocking(move || {
            let connections = serde_json::from_slice(&bytes).ok()?;
            node(&connections, source, &host)
        })
        .await
        .ok()?
    })
    .await
    .ok()
    .flatten()
}

#[allow(clippy::too_many_arguments)]
async fn fetch_url(
    client: &Client,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    limit: usize,
    stop_marker: Option<&[u8]>,
    req_timeout: Option<Duration>,
    route: Option<&RouteAttribution>,
) -> reqwest::Result<FetchedHttp> {
    let started = Instant::now();
    let mut builder = client.request(method, url);
    if let Some(t) = req_timeout {
        builder = builder.timeout(t);
    }
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    if let Some(bytes) = body {
        builder = builder.body(bytes.to_vec());
    }
    let mut response = builder.send().await?;
    let delay_ms = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    let status = response.status().as_u16();
    let final_url = response.url().to_string();
    let host = response.url().host_str().unwrap_or_default().to_owned();
    let source = response
        .extensions()
        .get::<HttpInfo>()
        .map(HttpInfo::local_addr);
    let mut resp_headers = BTreeMap::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            resp_headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
        }
    }
    let outbound = resolve_outbound(source, &host, route).await;
    let mut data = Vec::new();
    while data.len() < limit {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        let prev = data.len();
        data.extend_from_slice(&chunk[..chunk.len().min(limit - prev)]);
        if let Some(needle) = stop_marker {
            let start = prev.saturating_sub(needle.len() + 24);
            if let Some(pos) = data[start..]
                .windows(needle.len())
                .position(|w| w == needle)
                && data.len() >= start + pos + needle.len() + 24
            {
                break;
            }
        }
    }
    Ok(FetchedHttp {
        status,
        final_url,
        headers: resp_headers,
        body: String::from_utf8_lossy(&data).into_owned(),
        delay_ms,
        node: outbound,
    })
}

fn error_report(err: &reqwest::Error) -> Report {
    Report {
        support: if err.is_timeout() {
            Support::Timeout
        } else {
            Support::Failed
        },
        ..Report::default()
    }
}

fn trace_value<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    body.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Single source of truth for Google GeoIP ("送中") derivation from Gemini and/or YouTube probes.
pub fn derive_google_cn(
    gemini: Option<&Report>,
    youtube: Option<&Report>,
) -> (Option<String>, Option<bool>) {
    let region = gemini
        .and_then(|r| r.country.as_deref())
        .and_then(parse::normalize_country_code)
        .or_else(|| {
            youtube
                .and_then(|r| r.country.as_deref())
                .and_then(parse::normalize_country_code)
        });
    let is_cn = region.as_deref().map(|code| code == "CN");
    (region, is_cn)
}

/// Combines direct `daily-cloudcode-pa.googleapis.com` reachability with Google GeoIP.
pub fn apply_google_geo_to_antigravity(
    report: &mut Report,
    google_region: Option<&str>,
    google_cn: Option<bool>,
) {
    if report.country.is_none()
        && let Some(region) = google_region.and_then(parse::normalize_country_code)
    {
        report.country = Some(region);
    }
    if google_cn == Some(true) || report.country.as_deref() == Some("CN") {
        report.support = Support::Unsupported;
        report.detail = Some("google-cn".into());
        return;
    }
    if let Some(region) = report.country.as_deref()
        && GEMINI_BLOCKED_REGIONS.contains(&region)
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
        return;
    }
    if report.support == Support::Reachable && report.country.is_some() {
        report.support = Support::Available;
    }
}

/// Lightweight Google GeoIP ("送中") probe using YouTube Premium first (~100-512 KiB)
/// with Gemini as fallback when YouTube omits a region marker.
pub async fn probe_google_geo(client: &Client) -> (Option<String>, Option<bool>) {
    let yt = probe_youtube(client, None).await;
    let (region, is_cn) = derive_google_cn(None, Some(&yt));
    if region.is_some() {
        return (region, is_cn);
    }
    let gem = probe_gemini(client, None).await;
    derive_google_cn(Some(&gem), Some(&yt))
}

async fn probe_chatgpt(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let first = match fetch_url(
        client,
        Method::GET,
        "https://chat.openai.com/cdn-cgi/trace",
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let trace_res =
        if (200..300).contains(&first.status) && trace_value(&first.body, "loc").is_some() {
            first
        } else {
            match fetch_url(
                client,
                Method::GET,
                "https://chatgpt.com/cdn-cgi/trace",
                &[],
                None,
                SMALL_MAX_BODY,
                None,
                None,
                route,
            )
            .await
            {
                Ok(alt) if (200..300).contains(&alt.status) => alt,
                _ => first,
            }
        };
    let mut report = parse::response(Target::ChatGpt, trace_res.status, &trace_res.body);
    report.delay_ms = Some(trace_res.delay_ms);
    report.status_code = Some(trace_res.status);
    report.node = trace_res.node;
    if let Some(code) = report.country.as_deref()
        && CHATGPT_BLOCKED_REGIONS.contains(&code)
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
        return report;
    }

    let (compliance, ios) = tokio::join!(
        fetch_url(
            client,
            Method::GET,
            "https://api.openai.com/compliance/cookie_requirements",
            &[],
            None,
            SMALL_MAX_BODY,
            None,
            None,
            None,
        ),
        fetch_url(
            client,
            Method::GET,
            "https://ios.chat.openai.com/",
            &[],
            None,
            SMALL_MAX_BODY,
            None,
            None,
            None,
        ),
    );
    if let Ok(web) = &compliance
        && web
            .body
            .to_ascii_lowercase()
            .contains("unsupported_country")
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
        return report;
    }
    if let Ok(ios_res) = &ios {
        let lower = ios_res.body.to_ascii_lowercase();
        if lower.contains("you may be connected to a disallowed isp") {
            report.support = Support::Restricted;
            report.detail = Some("disallowed-isp".into());
            return report;
        }
        if lower.contains("sorry, you have been blocked") {
            report.support = Support::Unsupported;
            report.detail = Some("blocked".into());
            return report;
        }
        if lower.contains("request is not allowed. please try again later.") {
            report.support = Support::Available;
            return report;
        }
    }
    if let Ok(web) = &compliance
        && (200..300).contains(&web.status)
        && report.country.is_some()
    {
        report.support = Support::Available;
    }
    report
}

async fn probe_claude(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let trace = match fetch_url(
        client,
        Method::GET,
        Target::Claude.url(),
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::Claude, trace.status, &trace.body);
    report.delay_ms = Some(trace.delay_ms);
    report.status_code = Some(trace.status);
    report.node = trace.node;
    if let Some(code) = report.country.as_deref()
        && CLAUDE_BLOCKED_REGIONS.contains(&code)
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
        return report;
    }
    if report.country.is_none() {
        return report;
    }
    if let Ok(login) = fetch_url(
        client,
        Method::GET,
        "https://claude.ai/login",
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        None,
    )
    .await
    {
        let lower = login.body.to_ascii_lowercase();
        if login.status == 451
            || lower.contains("app_unavailable")
            || lower.contains("unavailable in your")
            || lower.contains("unsupported_country")
        {
            report.support = Support::Unsupported;
            report.detail = Some("unsupported-region".into());
        } else if (200..400).contains(&login.status) {
            report.support = Support::Available;
        } else if matches!(login.status, 403 | 429) {
            report.support = Support::Restricted;
            report.detail = Some("waf-challenge".into());
        }
    } else if report.support == Support::Reachable {
        report.support = Support::Available;
    }
    report
}

async fn probe_gemini(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        Target::Gemini.url(),
        &[],
        None,
        SCAN_MAX_BODY,
        Some(b",2,1,200,\""),
        None,
        route,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::Gemini, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    if report.country.as_deref() == Some("CN") {
        report.support = Support::Unsupported;
        report.detail = Some("google-cn".into());
    } else if report
        .country
        .as_deref()
        .is_some_and(|c| GEMINI_BLOCKED_REGIONS.contains(&c))
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
    }
    report
}

async fn probe_youtube(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        Target::YouTube.url(),
        &[],
        None,
        HTML_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::YouTube, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    if report.country.as_deref() == Some("CN") {
        report.support = Support::Unsupported;
        report.detail = Some("google-cn".into());
    }
    report
}

async fn probe_antigravity(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        Target::Antigravity.url(),
        &[],
        None,
        0,
        None,
        None,
        route,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::Antigravity, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    report
}

#[derive(Deserialize)]
struct FastPayload {
    targets: Vec<FastTarget>,
}

#[derive(Deserialize)]
struct FastTarget {
    location: FastLocation,
}

#[derive(Deserialize)]
struct FastLocation {
    country: String,
}

async fn probe_netflix(client: &Client, route: Option<&RouteAttribution>) -> Report {
    const FAST_URL: &str = "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5";
    if let Ok(cdn) = fetch_url(
        client,
        Method::GET,
        FAST_URL,
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        if cdn.status == 403 {
            return Report {
                support: Support::Unsupported,
                status_code: Some(403),
                delay_ms: Some(cdn.delay_ms),
                detail: Some("blocked".into()),
                node: cdn.node,
                ..Report::default()
            };
        }
        if (200..300).contains(&cdn.status)
            && let Some(target) = serde_json::from_str::<FastPayload>(&cdn.body)
                .ok()
                .and_then(|p| p.targets.into_iter().next())
        {
            return Report {
                support: Support::Available,
                country: parse::normalize_country_code(&target.location.country),
                status_code: Some(cdn.status),
                delay_ms: Some(cdn.delay_ms),
                node: cdn.node,
                ..Report::default()
            };
        }
    }

    let first = match fetch_url(
        client,
        Method::GET,
        "https://www.netflix.com/title/81280792",
        &[],
        None,
        0,
        None,
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let second = match fetch_url(
        client,
        Method::GET,
        "https://www.netflix.com/title/70143836",
        &[],
        None,
        0,
        None,
        None,
        None,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let mut report = Report {
        delay_ms: Some(first.delay_ms),
        status_code: Some(first.status),
        node: first.node,
        ..Report::default()
    };
    if first.status == 404 && second.status == 404 {
        report.support = Support::Restricted;
        report.detail = Some("originals-only".into());
    } else if first.status == 403 || second.status == 403 {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
    } else if matches!(first.status, 200 | 301) || matches!(second.status, 200 | 301) {
        report.support = Support::Available;
        let loc = first.headers.get("location").unwrap_or(&first.final_url);
        if let Ok(parsed) = Url::parse(loc)
            && let Some(first_seg) = parsed.path_segments().and_then(|mut s| s.next())
            && !first_seg.eq_ignore_ascii_case("title")
            && let Some(raw_code) = first_seg.split('-').next()
        {
            report.country = parse::normalize_country_code(raw_code);
        }
    } else {
        report.support = parse::response(Target::Netflix, first.status, "").support;
    }
    report
}

async fn probe_disney(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let device = match fetch_url(
        client,
        Method::POST,
        "https://disney.api.edge.bamgrid.com/devices",
        &[
            ("authorization", DISNEY_AUTH),
            ("content-type", "application/json; charset=UTF-8"),
        ],
        Some(br#"{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}"#),
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let mut report = Report {
        delay_ms: Some(device.delay_ms),
        status_code: Some(device.status),
        node: device.node,
        ..Report::default()
    };
    if device.status == 403 {
        report.support = Support::Unsupported;
        report.detail = Some("blocked".into());
        return report;
    }
    let Some(assertion) = parse::json_string_field(&device.body, "assertion") else {
        report.support = Support::Failed;
        return report;
    };
    let form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&latitude=0&longitude=0&platform=browser&subject_token={}&subject_token_type=urn:bamtech:params:oauth:token-type:device",
        urlencoding::encode(assertion)
    );
    let token = match fetch_url(
        client,
        Method::POST,
        "https://disney.api.edge.bamgrid.com/token",
        &[
            ("authorization", DISNEY_AUTH),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Some(form.as_bytes()),
        SMALL_MAX_BODY,
        None,
        None,
        None,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    if token.body.contains("forbidden-location") || token.body.contains("403 ERROR") {
        report.support = Support::Unsupported;
        report.detail = Some("blocked".into());
        return report;
    }
    let Some(refresh) = parse::json_string_field(&token.body, "refresh_token") else {
        report.support = Support::Failed;
        return report;
    };
    let query = format!(
        r#"{{"query":"mutation refreshToken($input: RefreshTokenInput!) {{ refreshToken(refreshToken: $input) {{ activeSession {{ sessionId }} }} }}","variables":{{"input":{{"refreshToken":"{refresh}"}}}}}}"#
    );
    let session = match fetch_url(
        client,
        Method::POST,
        "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
        &[
            ("authorization", DISNEY_AUTH),
            ("content-type", "application/json"),
        ],
        Some(query.as_bytes()),
        SMALL_MAX_BODY,
        None,
        None,
        None,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    if session.body.is_empty() || session.status >= 400 {
        report.support = Support::Failed;
        return report;
    }
    let parsed = parse::response(Target::Disney, session.status, &session.body);
    report.country = parsed.country;
    if report.country.is_none() {
        report.support = Support::Unsupported;
    } else if session.body.contains("\"inSupportedLocation\":true") {
        report.support = Support::Available;
    } else if session.body.contains("\"inSupportedLocation\":false") {
        report.support = Support::Restricted;
        report.detail = Some("coming-soon".into());
    } else {
        report.support = parsed.support;
    }
    report
}

async fn probe_discord(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let meta = fetch_url(
        client,
        Method::GET,
        "https://discord.com/api/v9/auth/location-metadata",
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await;
    let meta_ok = meta.is_ok();
    let mut report = match meta {
        Ok(res) => {
            let mut r = Report {
                support: match res.status {
                    200..=299 => Support::Available,
                    401 | 403 | 429 => Support::Restricted,
                    451 => Support::Unsupported,
                    _ => Support::Failed,
                },
                delay_ms: Some(res.delay_ms),
                status_code: Some(res.status),
                node: res.node,
                ..Report::default()
            };
            if r.support == Support::Available {
                r.country = parse::json_string_field(&res.body, "country_code")
                    .and_then(parse::normalize_country_code);
            }
            r
        }
        Err(err) => error_report(&err),
    };
    if meta_ok
        && (report.country.is_none() || report.ip.is_none())
        && let Ok(trace) = fetch_url(
            client,
            Method::GET,
            Target::Discord.url(),
            &[],
            None,
            SMALL_MAX_BODY,
            None,
            None,
            route.filter(|_| report.node.is_none()),
        )
        .await
    {
        if report.delay_ms.is_none() {
            report.delay_ms = Some(trace.delay_ms);
        }
        if report.node.is_none() {
            report.node = trace.node;
        }
        if report.country.is_none() {
            report.country =
                trace_value(&trace.body, "loc").and_then(parse::normalize_country_code);
        }
        if report.ip.is_none() {
            report.ip = trace_value(&trace.body, "ip").and_then(parse::parse_public_ip);
        }
        if report.support == Support::Failed
            && (200..300).contains(&trace.status)
            && (report.ip.is_some() || report.country.is_some())
        {
            report.support = Support::Reachable;
        }
    }
    report
}

async fn probe_spotify(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        Target::Spotify.url(),
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::Spotify, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    if let Ok(final_url) = Url::parse(&res.final_url)
        && let Some(first) = final_url.path().trim_matches('/').split('/').next()
        && !first.is_empty()
        && first != "api"
        && let Some(raw_code) = first.split('-').next()
        && let Some(code) = parse::normalize_country_code(raw_code)
    {
        report.country = Some(code);
    }
    if matches!(res.status, 403 | 451) {
        report.support = Support::Unsupported;
    } else if (200..300).contains(&res.status) && report.support == Support::Reachable {
        report.support = Support::Available;
    }
    report
}

async fn probe_bilibili(client: &Client, route: Option<&RouteAttribution>) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        Target::Bilibili.url(),
        &[],
        None,
        SMALL_MAX_BODY,
        None,
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(Target::Bilibili, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    if report.support == Support::Reachable
        && matches!(report.country.as_deref(), Some("CN" | "HK" | "MO" | "TW"))
    {
        report.support = Support::Available;
    }
    report
}

async fn probe_simple_builtin(
    client: &Client,
    target: Target,
    route: Option<&RouteAttribution>,
) -> Report {
    let res = match fetch_url(
        client,
        Method::GET,
        target.url(),
        &[],
        None,
        target.limit(),
        target.stop_marker(),
        None,
        route,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return error_report(&err),
    };
    let mut report = parse::response(target, res.status, &res.body);
    report.delay_ms = Some(res.delay_ms);
    report.status_code = Some(res.status);
    report.node = res.node;
    if target == Target::GitHub && (200..300).contains(&res.status) {
        report.support = Support::Available;
    }
    if target == Target::TikTok
        && matches!(res.status, 200..=299)
        && report.support == Support::Reachable
    {
        let lower = res.body.to_ascii_lowercase();
        if lower.contains("access denied") || lower.contains("tiktok is not available") {
            report.support = Support::Unsupported;
        } else if report.country.is_some() {
            report.support = Support::Available;
        }
    }
    report
}

/// Executes a single built-in or custom service probe through `client`.
pub async fn probe_service(
    client: &Client,
    service_id: &ServiceId,
    custom_spec: Option<&CustomServiceSpec>,
    route: Option<&RouteAttribution>,
) -> Report {
    match service_id {
        ServiceId::Builtin(Target::Exit) => {
            super::lookup_exit(|url| async move {
                match fetch_url(
                    client,
                    Method::GET,
                    url,
                    &[],
                    None,
                    SMALL_MAX_BODY,
                    None,
                    None,
                    route,
                )
                .await
                {
                    Ok(res) => {
                        let mut report =
                            if url == Target::Exit.url() && (200..300).contains(&res.status) {
                                parse::ippure(&res.body).unwrap_or_default()
                            } else {
                                parse::response(Target::Exit, res.status, &res.body)
                            };
                        report.delay_ms = Some(res.delay_ms);
                        report.status_code = Some(res.status);
                        report.node = res.node;
                        report
                    }
                    Err(err) => error_report(&err),
                }
            })
            .await
        }
        ServiceId::Builtin(Target::ChatGpt) => probe_chatgpt(client, route).await,
        ServiceId::Builtin(Target::Claude) => probe_claude(client, route).await,
        ServiceId::Builtin(Target::Gemini) => probe_gemini(client, route).await,
        ServiceId::Builtin(Target::YouTube) => probe_youtube(client, route).await,
        ServiceId::Builtin(Target::Antigravity) => probe_antigravity(client, route).await,
        ServiceId::Builtin(Target::Netflix) => probe_netflix(client, route).await,
        ServiceId::Builtin(Target::Disney) => probe_disney(client, route).await,
        ServiceId::Builtin(Target::Discord) => probe_discord(client, route).await,
        ServiceId::Builtin(Target::Spotify) => probe_spotify(client, route).await,
        ServiceId::Builtin(Target::Bilibili) => probe_bilibili(client, route).await,
        ServiceId::Builtin(other) => probe_simple_builtin(client, *other, route).await,
        ServiceId::Custom(_) => match custom_spec {
            Some(spec) => probe_custom_service_with_route(client, spec, route).await,
            None => Report::default(),
        },
    }
}

/// Executes a custom service spec with SSRF protection, bounded response read,
/// cross-origin header stripping on redirects, and declarative or sandboxed JS parsing.
pub async fn probe_custom_service(client: &Client, spec: &CustomServiceSpec) -> Report {
    probe_custom_service_with_route(client, spec, None).await
}

async fn probe_custom_service_with_route(
    client: &Client,
    spec: &CustomServiceSpec,
    route: Option<&RouteAttribution>,
) -> Report {
    let Ok(initial_url) = validate_public_https_url(&spec.url) else {
        return Report {
            support: Support::Failed,
            detail: Some("invalid-url".into()),
            ..Report::default()
        };
    };
    let req_timeout = Duration::from_millis(u64::from(
        spec.timeout_ms
            .clamp(registry::MIN_TIMEOUT_MS, registry::MAX_TIMEOUT_MS),
    ));
    let limit = usize::from(spec.max_body_kb.min(registry::MAX_BODY_KB)) * 1024;
    let method = match spec.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
    };
    // Perform manual redirect following when custom headers are present or redirects
    // are disabled, so cross-origin hops never leak custom credentials and every hop
    // is SSRF-validated.
    let fetched = if !spec.headers.is_empty() || !spec.follow_redirects {
        fetch_custom_manual_redirects(
            client,
            method,
            initial_url,
            &spec.headers,
            spec.body.as_deref().map(str::as_bytes),
            limit,
            req_timeout,
            spec.follow_redirects,
            route,
        )
        .await
    } else {
        fetch_url(
            client,
            method,
            initial_url.as_str(),
            &[],
            spec.body.as_deref().map(str::as_bytes),
            limit,
            None,
            Some(req_timeout),
            route,
        )
        .await
    };
    let res = match fetched {
        Ok(res) => res,
        Err(err) => return error_report(&err),
    };
    let spec_owned = spec.clone();
    let status = res.status;
    let final_url = res.final_url;
    let headers = res.headers;
    let body = res.body;
    let delay_ms = res.delay_ms;
    let outbound = res.node;
    let mut report = if spec_owned.parser_js.is_some() {
        tokio::task::spawn_blocking(move || {
            evaluate_custom_response(&spec_owned, status, &final_url, &headers, &body, delay_ms)
        })
        .await
        .unwrap_or_default()
    } else {
        evaluate_custom_response(&spec_owned, status, &final_url, &headers, &body, delay_ms)
    };
    report.node = outbound;
    report
}

#[allow(clippy::too_many_arguments)]
async fn fetch_custom_manual_redirects(
    client: &Client,
    mut method: Method,
    mut current_url: Url,
    user_headers: &BTreeMap<String, String>,
    initial_body: Option<&[u8]>,
    limit: usize,
    req_timeout: Duration,
    follow_redirects: bool,
    route: Option<&RouteAttribution>,
) -> reqwest::Result<FetchedHttp> {
    let origin = current_url.origin();
    let mut send_headers = true;
    let mut body = initial_body;
    for hop in 0..=MAX_REDIRECT_HOPS {
        let header_pairs: Vec<(&str, &str)> = if send_headers {
            user_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect()
        } else {
            Vec::new()
        };
        let fetched = fetch_url(
            client,
            method.clone(),
            current_url.as_str(),
            &header_pairs,
            body,
            limit,
            None,
            Some(req_timeout),
            if hop == 0 { route } else { None },
        )
        .await?;
        let is_redirect = matches!(fetched.status, 301 | 302 | 303 | 307 | 308);
        if !follow_redirects || !is_redirect || hop == MAX_REDIRECT_HOPS {
            return Ok(fetched);
        }
        let Some(loc) = fetched.headers.get("location") else {
            return Ok(fetched);
        };
        let Ok(next_url) = current_url.join(loc) else {
            return Ok(fetched);
        };
        if validate_public_https_url(next_url.as_str()).is_err() {
            return Ok(fetched);
        }
        if next_url.origin() != origin {
            send_headers = false;
        }
        if !matches!(fetched.status, 307 | 308) && method != Method::GET && method != Method::HEAD {
            method = Method::GET;
            body = None;
        }
        current_url = next_url;
    }
    unreachable!()
}

/// Pure evaluation of a fetched custom service response (used by both live probes
/// and deterministic unit tests).
pub fn evaluate_custom_response(
    spec: &CustomServiceSpec,
    status: u16,
    final_url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    delay_ms: u32,
) -> Report {
    if let Some(script) = spec.parser_js.as_deref().filter(|s| !s.trim().is_empty()) {
        return match run_parser_js(script, status, final_url, headers, body, delay_ms) {
            Ok(mut report) => {
                report.status_code = Some(status);
                report.delay_ms = Some(delay_ms);
                report
            }
            Err(_) => Report {
                support: Support::Failed,
                status_code: Some(status),
                delay_ms: Some(delay_ms),
                detail: Some("parser-error".into()),
                ..Report::default()
            },
        };
    }
    let mut report = evaluate_declarative(&spec.rules, status, headers, body);
    report.status_code = Some(status);
    report.delay_ms = Some(delay_ms);
    report
}

fn contains_any_ci(haystack_lower: &str, needles: &[String]) -> bool {
    needles
        .iter()
        .any(|n| haystack_lower.contains(&n.to_ascii_lowercase()))
}

fn regex_matches(pattern: Option<&str>, text: &str) -> bool {
    let Some(pat) = pattern.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    compile_bounded_regex(pat)
        .ok()
        .and_then(|re| re.is_match(text).ok())
        .unwrap_or(false)
}

fn regex_capture_1(pattern: Option<&str>, text: &str) -> Option<String> {
    let pat = pattern.map(str::trim).filter(|s| !s.is_empty())?;
    let re = compile_bounded_regex(pat).ok()?;
    let caps = re.captures(text).ok()??;
    caps.get(1)
        .or_else(|| caps.get(0))
        .map(|m| m.as_str().trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn evaluate_declarative(
    rules: &DeclarativeMatchRules,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> Report {
    let mut report = Report::default();

    // Extract region (header takes priority if matched, then regex).
    if let Some(hdr) = rules
        .region_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(val) = headers.get(&hdr.to_ascii_lowercase())
    {
        report.country = parse::normalize_country_code(val);
    }
    if report.country.is_none()
        && let Some(matched) = regex_capture_1(rules.region_regex.as_deref(), body)
    {
        report.country = parse::normalize_country_code(&matched);
    }
    if let Some(matched_ip) = regex_capture_1(rules.ip_regex.as_deref(), body) {
        report.ip = parse::parse_public_ip(&matched_ip);
    }

    let lower = body.to_ascii_lowercase();

    // Priority 1: Explicit unsupported signals (region, body, regex, status).
    if let Some(code) = report.country.as_deref()
        && rules.blocked_regions.iter().any(|b| {
            parse::normalize_country_code(b)
                .as_deref()
                .is_some_and(|n| n == code)
        })
    {
        report.support = Support::Unsupported;
        report.detail = Some("unsupported-region".into());
        return report;
    }
    if (!rules.unsupported_contains.is_empty()
        && contains_any_ci(&lower, &rules.unsupported_contains))
        || regex_matches(rules.unsupported_regex.as_deref(), body)
        || rules.unsupported_statuses.contains(&status)
    {
        report.support = Support::Unsupported;
        return report;
    }

    // Priority 2: Explicit restricted signals.
    if (!rules.restricted_contains.is_empty()
        && contains_any_ci(&lower, &rules.restricted_contains))
        || rules.restricted_statuses.contains(&status)
    {
        report.support = Support::Restricted;
        return report;
    }

    // Priority 3: Available rules.
    let status_ok = if rules.available_statuses.is_empty() {
        (200..300).contains(&status)
    } else {
        rules.available_statuses.contains(&status)
    };
    if !status_ok {
        report.support = match status {
            401 | 403 | 429 => Support::Restricted,
            451 => Support::Unsupported,
            _ => Support::Failed,
        };
        return report;
    }
    if !rules.available_not_contains.is_empty()
        && contains_any_ci(&lower, &rules.available_not_contains)
    {
        report.support = Support::Unsupported;
        return report;
    }
    let has_body_requirement = !rules.available_contains.is_empty()
        || rules
            .available_regex
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    if has_body_requirement {
        let matched_contains = rules.available_contains.is_empty()
            || contains_any_ci(&lower, &rules.available_contains);
        let matched_regex = rules
            .available_regex
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .is_none_or(|p| regex_matches(Some(p), body));
        report.support = if matched_contains && matched_regex {
            Support::Available
        } else {
            Support::Failed
        };
    } else {
        report.support = Support::Available;
    }
    report
}

/// Validates that a custom parser script compiles and defines `function parse(res)`.
pub fn validate_parser_js(script: &str) -> Result<()> {
    ensure!(
        script.len() <= registry::MAX_PARSER_JS_BYTES,
        "自定义解析脚本超过 32 KiB"
    );
    let rt = rquickjs::Runtime::new().map_err(|_| anyhow::anyhow!("无法创建脚本环境"))?;
    rt.set_memory_limit(JS_MEM_LIMIT);
    rt.set_max_stack_size(JS_STACK_LIMIT);
    let deadline = Instant::now() + JS_TIMEOUT;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| anyhow::anyhow!("无法初始化脚本环境"))?;
    ctx.with(|c| -> rquickjs::Result<()> {
        c.eval::<(), _>(
            "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}});",
        )?;
        c.eval::<(), _>(script)?;
        let _parse_fn: rquickjs::Function = c.globals().get("parse")?;
        Ok(())
    })
    .map_err(|_| anyhow::anyhow!("自定义解析脚本必须定义 function parse(res) 且不能超时"))
}

fn sanitize_detail(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(40)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn parse_support_str(raw: &str) -> Option<Support> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "available" | "ok" | "yes" => Some(Support::Available),
        "reachable" => Some(Support::Reachable),
        "restricted" | "limited" => Some(Support::Restricted),
        "unsupported" | "blocked" | "no" => Some(Support::Unsupported),
        "timeout" => Some(Support::Timeout),
        "failed" | "error" => Some(Support::Failed),
        _ => None,
    }
}

fn run_parser_js(
    script: &str,
    status: u16,
    final_url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    delay_ms: u32,
) -> Result<Report> {
    let rt = rquickjs::Runtime::new().map_err(|_| anyhow::anyhow!("无法创建脚本环境"))?;
    rt.set_memory_limit(JS_MEM_LIMIT);
    rt.set_max_stack_size(JS_STACK_LIMIT);
    let deadline = Instant::now() + JS_TIMEOUT;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > deadline)));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| anyhow::anyhow!("无法初始化脚本环境"))?;
    let parsed_json = serde_json::from_str::<Value>(body).ok();
    let input = json!({
        "status": status,
        "url": final_url,
        "headers": headers,
        "body": body,
        "json": parsed_json,
        "delayMs": delay_ms,
    });
    let text = ctx
        .with(|c| -> rquickjs::Result<String> {
            c.eval::<(), _>(
                "globalThis.console=Object.freeze({log(){},info(){},debug(){},warn(){},error(){}});",
            )?;
            c.eval::<(), _>(script)?;
            let parse_fn: rquickjs::Function = c.globals().get("parse")?;
            let arg: rquickjs::Value = c.json_parse(input.to_string())?;
            let freeze: rquickjs::Function = c.eval(
                "(function deepFreeze(obj){if(!obj||(typeof obj!=='object'&&typeof obj!=='function'))return obj;if(Object.isFrozen(obj))return obj;Object.freeze(obj);for(const key of Object.keys(obj)){deepFreeze(obj[key]);}return obj;})",
            )?;
            let frozen: rquickjs::Value = freeze.call((arg,))?;
            let result: rquickjs::Value = parse_fn.call((frozen,))?;
            let Some(encoded) = c.json_stringify(result)? else {
                return Ok("{}".into());
            };
            encoded.to_string()
        })
        .map_err(|_| anyhow::anyhow!("自定义解析脚本执行失败或超时"))?;
    let out: Value = serde_json::from_str(&text).context("解析脚本需返回对象")?;
    ensure!(out.is_object(), "解析脚本需返回对象");
    let support = out
        .get("support")
        .or_else(|| out.get("status"))
        .and_then(Value::as_str)
        .and_then(parse_support_str)
        .unwrap_or(Support::Failed);
    let country = out
        .get("region")
        .or_else(|| out.get("country"))
        .and_then(Value::as_str)
        .and_then(parse::normalize_country_code);
    let ip: Option<IpAddr> = out
        .get("ip")
        .and_then(Value::as_str)
        .and_then(parse::parse_public_ip);
    let detail = out
        .get("detail")
        .and_then(Value::as_str)
        .and_then(sanitize_detail);
    Ok(Report {
        support,
        country,
        ip,
        detail,
        ..Report::default()
    })
}
