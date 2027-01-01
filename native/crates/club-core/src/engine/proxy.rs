//! Only release a proxy we enabled or resumed on our verified listener.
//! A different proxy is left alone, even on shutdown.
use crate::config::{Catalog, array, string};
use anyhow::{Context, Result, ensure};
use std::sync::Arc;
#[cfg(all(target_os = "macos", not(test)))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::{net::TcpListener, sync::Semaphore, task::JoinHandle, time::timeout};

#[derive(Clone, PartialEq, Debug)]
enum Setting {
    Off,
    Manual(u16),
    Pac(String),
    Other,
}

pub struct Lease {
    setting: Setting,
    resume: bool,
    #[cfg(any(not(target_os = "macos"), test))]
    previous: Setting,
    #[cfg(any(not(target_os = "macos"), test))]
    previous_bypass: Vec<String>,
    #[cfg(all(target_os = "macos", not(test)))]
    applied: AtomicBool,
    server: Option<JoinHandle<()>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort()
        }
    }
}

const DEFAULT_PAC_SCRIPT: &str = r#"function FindProxyForURL(url, host) {
  if (
    isPlainHostName(host) ||
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    shExpMatch(host, "*.local") ||
    shExpMatch(host, "*.localhost") ||
    shExpMatch(host, "127.*") ||
    shExpMatch(host, "10.*") ||
    shExpMatch(host, "192.168.*") ||
    shExpMatch(host, "169.254.*") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) {
    return "DIRECT";
  }
  return "PROXY 127.0.0.1:%mixed-port%; SOCKS5 127.0.0.1:%mixed-port%; DIRECT";
}"#;

#[cfg(any(windows, test))]
const WINDOWS_DEFAULT_BYPASS: &[&str] = &[
    "localhost",
    "127.*",
    "10.*",
    "172.16.*",
    "172.17.*",
    "172.18.*",
    "172.19.*",
    "172.20.*",
    "172.21.*",
    "172.22.*",
    "172.23.*",
    "172.24.*",
    "172.25.*",
    "172.26.*",
    "172.27.*",
    "172.28.*",
    "172.29.*",
    "172.30.*",
    "172.31.*",
    "192.168.*",
    "*.local",
    "<local>",
];

/// Converts cross-platform proxy bypass entries (including IPv4 CIDR ranges
/// like `192.168.0.0/16` or accidental URL prefixes/trailing slashes) into a
/// semicolon-separated WinINet `ProxyOverride` string.
#[cfg(any(windows, test))]
fn windows_bypass_string(bypass: &[&str]) -> String {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |entry: String| {
        if !entry.is_empty() && seen.insert(entry.to_ascii_lowercase()) {
            out.push(entry);
        }
    };
    for raw in bypass {
        let mut entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((_, rest)) = entry.split_once("://") {
            entry = rest;
        }
        entry = entry.trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        if let Ok(net) = entry.parse::<ipnet::Ipv4Net>() {
            let net = net.trunc();
            let [a, b, c, _] = net.network().octets();
            match net.prefix_len() {
                32 => push(net.network().to_string()),
                24 => push(format!("{a}.{b}.{c}.*")),
                16 => push(format!("{a}.{b}.*")),
                8 => push(format!("{a}.*")),
                p if (9..=15).contains(&p) => {
                    let count = 1u16 << (16 - p);
                    if count <= 32 {
                        for offset in 0..count {
                            push(format!("{a}.{}.*", u16::from(b) + offset));
                        }
                    } else {
                        push(entry.to_owned());
                    }
                }
                _ => push(entry.to_owned()),
            }
            continue;
        }
        // Strip path suffix on hostname entries so WinINet never rejects them with ERROR_INVALID_PARAMETER.
        if let Some((host, _)) = entry.split_once('/') {
            entry = host.trim();
        }
        push(entry.to_owned());
    }
    out.join(";")
}

fn pac_script(c: &Catalog, port: u16) -> String {
    let raw = string(&c.app["sysProxy"], "pacScript");
    let raw = if raw.is_empty() {
        DEFAULT_PAC_SCRIPT
    } else {
        raw
    };
    raw.replace("%mixed-port%", &port.to_string())
}

async fn serve_pac(body: String) -> Result<(String, JoinHandle<()>)> {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::{
        Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
    };
    use hyper_util::rt::TokioIo;
    let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
    let url = format!("http://{}/pac", socket.local_addr()?);
    let body = Bytes::from(body);
    let permits = Arc::new(Semaphore::new(32));
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = match socket.accept().await {
                Ok(conn) => conn,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                continue;
            };
            let bytes = body.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let service = service_fn(move |req: Request<Incoming>| {
                    let bytes = bytes.clone();
                    async move {
                        let mut response = Response::new(Full::new(Bytes::new()));
                        if req.method() == hyper::Method::GET && req.uri().path() == "/pac" {
                            response.headers_mut().insert(
                                "Content-Type",
                                hyper::header::HeaderValue::from_static(
                                    "application/x-ns-proxy-autoconfig",
                                ),
                            );
                            *response.body_mut() = Full::new(bytes);
                        } else {
                            *response.status_mut() = StatusCode::NOT_FOUND;
                        }
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                let _ = timeout(
                    Duration::from_secs(2),
                    http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service),
                )
                .await;
            });
        }
    });
    Ok((url, task))
}

fn mixed_port(c: &Catalog) -> Result<u16> {
    c.control["mixed-port"]
        .as_u64()
        .filter(|v| *v > 0 && *v <= 65535)
        .map(|port| port as u16)
        .context("请先启用混合端口")
}

fn can_replace(current: &Setting, interactive: bool) -> Result<()> {
    ensure!(
        *current == Setting::Off || (interactive && !matches!(current, Setting::Other)),
        "系统代理设置已变更，请检查系统网络设置"
    );
    Ok(())
}

#[cfg(any(not(target_os = "macos"), test))]
fn parse_loopback_pac_addr(url: &str) -> Option<std::net::SocketAddr> {
    let parsed = url::Url::parse(url).ok()?;
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.path() != "/pac"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let port = parsed.port().filter(|p| *p != 0)?;
    Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
}

#[cfg(target_os = "windows")]
fn windows_has_ipv4_loopback_listener(port: u16) -> std::result::Result<bool, u32> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCPROW_LH, MIB_TCPTABLE,
        },
    };

    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast::<MIB_TCPTABLE>()
        };
        // SAFETY: `ptr` is either null (for size query) or points to an 8-byte-aligned
        // buffer of at least `size` bytes.
        match unsafe { GetTcpTable(ptr, &mut size, 0) } {
            NO_ERROR => {
                if buf.is_empty() || (size as usize) < std::mem::size_of::<u32>() {
                    return Ok(false);
                }
                let table = buf.as_ptr().cast::<MIB_TCPTABLE>();
                // SAFETY: `GetTcpTable` succeeded and initialized `dwNumEntries` and
                // the following `MIB_TCPROW_LH` entries within `buf`.
                let count = unsafe { (*table).dwNumEntries } as usize;
                let header = std::mem::offset_of!(MIB_TCPTABLE, table);
                let cap_bytes = buf.len() * std::mem::size_of::<u64>();
                let max_rows =
                    cap_bytes.saturating_sub(header) / std::mem::size_of::<MIB_TCPROW_LH>();
                let len = count.min(max_rows);
                if len == 0 {
                    return Ok(false);
                }
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        (&raw const (*table).table).cast::<MIB_TCPROW_LH>(),
                        len,
                    )
                };
                return Ok(rows.iter().any(|row| {
                    // SAFETY: `State` and `dwState` occupy the same 32-bit union slot.
                    let state = unsafe { row.Anonymous.State };
                    if state != MIB_TCP_STATE_LISTEN {
                        return false;
                    }
                    if u16::from_be(row.dwLocalPort as u16) != port {
                        return false;
                    }
                    let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    ip.is_loopback() || ip.is_unspecified()
                }));
            }
            ERROR_NO_DATA => return Ok(false),
            ERROR_INSUFFICIENT_BUFFER => {
                let bytes = (size as usize).saturating_add(256);
                let words = bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
                buf.resize(words, 0);
                let Ok(new_size) = u32::try_from(buf.len() * std::mem::size_of::<u64>()) else {
                    return Err(ERROR_INSUFFICIENT_BUFFER);
                };
                size = new_size;
            }
            other => return Err(other),
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

#[cfg(target_os = "windows")]
fn windows_has_ipv6_loopback_listener(port: u16) -> std::result::Result<bool, u32> {
    use std::net::Ipv6Addr;
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_NOT_SUPPORTED, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetTcp6Table, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW, MIB_TCP6TABLE,
        },
    };

    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast::<MIB_TCP6TABLE>()
        };
        // SAFETY: `ptr` is either null (for size query) or points to an 8-byte-aligned
        // buffer of at least `size` bytes.
        match unsafe { GetTcp6Table(ptr, &mut size, 0) } {
            NO_ERROR => {
                if buf.is_empty() || (size as usize) < std::mem::size_of::<u32>() {
                    return Ok(false);
                }
                let table = buf.as_ptr().cast::<MIB_TCP6TABLE>();
                // SAFETY: `GetTcp6Table` succeeded and initialized `dwNumEntries` and
                // the following `MIB_TCP6ROW` entries within `buf`.
                let count = unsafe { (*table).dwNumEntries } as usize;
                let header = std::mem::offset_of!(MIB_TCP6TABLE, table);
                let cap_bytes = buf.len() * std::mem::size_of::<u64>();
                let max_rows =
                    cap_bytes.saturating_sub(header) / std::mem::size_of::<MIB_TCP6ROW>();
                let len = count.min(max_rows);
                if len == 0 {
                    return Ok(false);
                }
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        (&raw const (*table).table).cast::<MIB_TCP6ROW>(),
                        len,
                    )
                };
                return Ok(rows.iter().any(|row| {
                    if row.State != MIB_TCP_STATE_LISTEN {
                        return false;
                    }
                    if u16::from_be(row.dwLocalPort as u16) != port {
                        return false;
                    }
                    // SAFETY: `IN6_ADDR_0::Byte` is always valid to read as `[u8; 16]`.
                    let ip = Ipv6Addr::from(unsafe { row.LocalAddr.u.Byte });
                    ip.is_unspecified()
                        || ip
                            .to_ipv4_mapped()
                            .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
                }));
            }
            ERROR_NO_DATA | ERROR_NOT_SUPPORTED => return Ok(false),
            ERROR_INSUFFICIENT_BUFFER => {
                let bytes = (size as usize).saturating_add(256);
                let words = bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
                buf.resize(words, 0);
                let Ok(new_size) = u32::try_from(buf.len() * std::mem::size_of::<u64>()) else {
                    return Err(ERROR_INSUFFICIENT_BUFFER);
                };
                size = new_size;
            }
            other => return Err(other),
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

#[cfg(target_os = "windows")]
fn windows_has_loopback_tcp_listener(port: u16) -> std::result::Result<bool, u32> {
    if windows_has_ipv4_loopback_listener(port)? {
        return Ok(true);
    }
    windows_has_ipv6_loopback_listener(port)
}

#[cfg(any(not(target_os = "macos"), test))]
async fn is_dead_loopback_pac(url: &str) -> bool {
    let Some(addr) = parse_loopback_pac_addr(url) else {
        return false;
    };
    #[cfg(target_os = "windows")]
    {
        // Windows TCP loopback `connect()` retries SYN packets for ~2s before
        // returning `WSAECONNREFUSED`, so query the local TCP listen tables
        // directly for instant detection and only fall back to a generous
        // connect timeout if the IP Helper call fails.
        let port = addr.port();
        if let Ok(Ok(listening)) =
            tokio::task::spawn_blocking(move || windows_has_loopback_tcp_listener(port)).await
        {
            return !listening;
        }
        matches!(
            timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await,
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused
        )
    }
    #[cfg(not(target_os = "windows"))]
    matches!(
        timeout(Duration::from_millis(500), tokio::net::TcpStream::connect(addr)).await,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

async fn checked_current(c: &Catalog, interactive: bool) -> Result<Setting> {
    let current = platform::current().await?;
    // Desktop settings can survive logout or an unclean shutdown. Resume an
    // exact manual loopback match, or clear a dead loopback PAC server left
    // behind on an ephemeral port. On macOS the network service owns settings.
    #[cfg(not(target_os = "macos"))]
    if !interactive {
        if c.app["sysProxy"]["mode"] == "manual" && current == Setting::Manual(mixed_port(c)?) {
            return Ok(current);
        }
        if let Setting::Pac(ref url) = current
            && is_dead_loopback_pac(url).await
        {
            let _ = platform::set(&Setting::Off, &[]).await;
            return Ok(Setting::Off);
        }
    }
    let _ = c;
    can_replace(&current, interactive)?;
    Ok(current)
}

impl Lease {
    pub(super) async fn preflight(c: &Catalog, interactive: bool) -> Result<()> {
        mixed_port(c)?;
        #[cfg(not(target_os = "macos"))]
        checked_current(c, interactive).await?;
        #[cfg(target_os = "macos")]
        {
            #[cfg(test)]
            if TEST_PROXY.try_with(|_| ()).is_ok() {
                return Ok(());
            }
            super::network::ensure_service(interactive).await?;
        }
        Ok(())
    }

    pub(super) async fn prepare(c: &Catalog, interactive: bool) -> Result<Self> {
        let port = mixed_port(c)?;
        let previous = checked_current(c, interactive).await?;
        #[cfg(any(not(target_os = "macos"), test))]
        let previous_bypass = if matches!(previous, Setting::Manual(_)) {
            platform::current_bypass().await
        } else {
            Vec::new()
        };
        let (setting, server) = if c.app["sysProxy"]["mode"] == "auto" {
            let (url, server) = serve_pac(pac_script(c, port)).await?;
            (Setting::Pac(url), Some(server))
        } else {
            (Setting::Manual(port), None)
        };
        Ok(Self {
            resume: !interactive && previous == setting,
            setting,
            #[cfg(any(not(target_os = "macos"), test))]
            previous,
            #[cfg(any(not(target_os = "macos"), test))]
            previous_bypass,
            #[cfg(all(target_os = "macos", not(test)))]
            applied: AtomicBool::new(false),
            server,
        })
    }

    pub fn apply(&self, c: &Catalog) -> impl Future<Output = Result<()>> + '_ {
        let bypass = array(&c.app["sysProxy"], "bypass")
            .iter()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        async move {
            let bypass: Vec<_> = bypass.iter().map(String::as_str).collect();
            #[cfg(windows)]
            let default: &[&str] = WINDOWS_DEFAULT_BYPASS;
            #[cfg(not(windows))]
            let default: &[&str] = &[
                "localhost",
                "127.0.0.1",
                "192.168.0.0/16",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "*.local",
                "<local>",
            ];
            // Manual and PAC are separate OS flags. Clear the old mode only
            // when switching modes, after verifying the new listener.
            #[cfg(not(target_os = "macos"))]
            if matches!(
                (&self.previous, &self.setting),
                (Setting::Pac(_), Setting::Manual(_)) | (Setting::Manual(_), Setting::Pac(_))
            ) {
                platform::set(&Setting::Off, &[]).await?;
            }
            let bypass: &[&str] = if bypass.is_empty() { default } else { &bypass };
            let mut timing = super::timing::Timing::start();
            // Preserve the existing bypass list when resuming a verified listener.
            if !self.resume {
                platform::set(&self.setting, bypass).await?;
                #[cfg(all(target_os = "macos", not(test)))]
                self.applied.store(true, Ordering::Release);
            }
            timing.mark("proxy.apply");
            #[cfg(target_os = "macos")]
            platform::verify_state(&self.setting, true).await?;
            #[cfg(not(target_os = "macos"))]
            ensure!(
                platform::current().await? == self.setting,
                "系统未应用代理设置"
            );
            timing.mark("proxy.confirm");
            Ok(())
        }
    }

    pub async fn release(&self) -> Result<()> {
        let mut timing = super::timing::Timing::start();
        // The daemon restores each owned field, even if the active interface changed.
        #[cfg(any(not(target_os = "macos"), test))]
        if platform::current().await? != self.setting {
            return Ok(());
        }
        {
            platform::set(&Setting::Off, &[]).await?;
            timing.mark("proxy.release");
            #[cfg(target_os = "macos")]
            platform::verify_state(&self.setting, false).await?;
            timing.mark("proxy.restore");
        }
        Ok(())
    }

    pub async fn rollback(&self) -> Result<()> {
        #[cfg(all(target_os = "macos", not(test)))]
        if !self.applied.load(Ordering::Acquire) {
            return Ok(());
        }
        #[cfg(any(not(target_os = "macos"), test))]
        if self.previous == self.setting {
            return Ok(());
        }
        self.release().await?;
        #[cfg(any(not(target_os = "macos"), test))]
        if self.previous != Setting::Off && platform::current().await? == Setting::Off {
            let bypass: Vec<&str> = self.previous_bypass.iter().map(String::as_str).collect();
            platform::set(&self.previous, &bypass).await?;
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
tokio::task_local! {
    static TEST_PROXY: std::cell::RefCell<Setting>;
}

#[cfg(all(test, target_os = "macos"))]
pub(super) async fn with_test_proxy<F: Future>(test: F) -> F::Output {
    TEST_PROXY.scope(Setting::Manual(8000).into(), test).await
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    // configd updates the effective proxy after accepting the new preferences.
    pub(super) async fn verify_state(ours: &Setting, enable: bool) -> Result<()> {
        #[cfg(not(test))]
        if enable && crate::engine::network::primary_interface().is_none() {
            // When offline or routed through a VPN primary service, SCPreferences
            // already persisted our settings to enabled physical services while
            // State:/Network/Global/Proxies reflects no managed primary interface.
            return Ok(());
        }
        for wait in [0, 25, 50, 100, 150, 250, 400] {
            if wait != 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            if (current().await? == *ours) == enable {
                return Ok(());
            }
        }
        anyhow::bail!("系统未应用代理设置，请检查 macOS 网络设置")
    }

    pub(super) fn parse(value: &serde_json::Value) -> Setting {
        match value["op"].as_str() {
            Some("off") => Setting::Off,
            Some("manual") => value["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .map_or(Setting::Other, Setting::Manual),
            Some("pac") => value["url"]
                .as_str()
                .map_or(Setting::Other, |s| Setting::Pac(s.to_owned())),
            _ => Setting::Other,
        }
    }

    pub(super) async fn current() -> Result<Setting> {
        #[cfg(test)]
        if let Ok(current) = TEST_PROXY.try_with(|v| v.borrow().clone()) {
            return Ok(current);
        }
        Ok(parse(&crate::engine::network::current().await?))
    }

    #[cfg(test)]
    pub(super) async fn current_bypass() -> Vec<String> {
        Vec::new()
    }

    #[cfg(test)]
    pub(super) async fn set(to: &Setting, _: &[&str]) -> Result<()> {
        TEST_PROXY
            .try_with(|v| v.replace(to.clone()))
            .map(drop)
            .context("unit tests must use an isolated system proxy")
    }

    #[cfg(not(test))]
    pub(super) async fn set(to: &Setting, bypass: &[&str]) -> Result<()> {
        use serde_json::json;
        let request = match to {
            Setting::Manual(p) => json!({"op":"manual","port":p,"bypass":bypass}),
            Setting::Pac(url) => json!({"op":"pac","url":url}),
            Setting::Off => json!({"op":"off"}),
            Setting::Other => anyhow::bail!("不能更改其他系统代理"),
        };
        crate::engine::network::apply(request).await
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) use platform::with_test_proxy;

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    #[cfg(test)]
    tokio::task_local! {
        static TEST_SETTINGS: tempfile::TempDir;
    }

    #[cfg(test)]
    pub(in crate::engine) async fn with_test_proxy<F: Future<Output = Result<()>>>(
        port: u16,
        test: F,
    ) -> Result<()> {
        TEST_SETTINGS
            .scope(tempfile::tempdir()?, async {
                set(&Setting::Manual(port), &["keep.local"]).await?;
                test.await?;
                assert_eq!(current().await?, Setting::Off);
                assert_eq!(g(&["get", ROOT, "ignore-hosts"]).await?, "['keep.local']");
                Ok(())
            })
            .await
    }

    async fn g(args: &[&str]) -> Result<String> {
        let mut command = tokio::process::Command::new("gsettings");
        #[cfg(test)]
        command.env("GSETTINGS_BACKEND", "keyfile").env(
            "XDG_CONFIG_HOME",
            TEST_SETTINGS
                .try_with(|dir| dir.path().to_owned())
                .context("unit tests must use isolated GNOME settings")?,
        );
        let output = command.args(args).output().await?;
        ensure!(output.status.success(), "无法更新 GNOME 代理");
        Ok(String::from_utf8(output.stdout)?
            .trim()
            .trim_matches('\'')
            .into())
    }
    const ROOT: &str = "org.gnome.system.proxy";
    pub(super) async fn current() -> Result<Setting> {
        match g(&["get", ROOT, "mode"]).await?.as_str() {
            "none" => Ok(Setting::Off),
            "auto" => Ok(Setting::Pac(g(&["get", ROOT, "autoconfig-url"]).await?)),
            "manual" => {
                let mut port = None;
                for kind in ["http", "https", "socks"] {
                    let key = format!("{ROOT}.{kind}");
                    if g(&["get", &key, "host"]).await? != "127.0.0.1" {
                        return Ok(Setting::Other);
                    }
                    let p = g(&["get", &key, "port"]).await?.parse::<u16>()?;
                    if port.is_some_and(|v| v != p) {
                        return Ok(Setting::Other);
                    }
                    port = Some(p);
                }
                Ok(Setting::Manual(port.context("未读取到端口")?))
            }
            _ => Ok(Setting::Other),
        }
    }
    pub(super) async fn current_bypass() -> Vec<String> {
        let Ok(raw) = g(&["get", ROOT, "ignore-hosts"]).await else {
            return Vec::new();
        };
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        trimmed
            .split(',')
            .map(|part| part.trim().trim_matches('\'').trim_matches('"').to_owned())
            .filter(|part| !part.is_empty())
            .collect()
    }
    pub(super) async fn set(to: &Setting, bypass: &[&str]) -> Result<()> {
        let mode = match to {
            Setting::Manual(p) => {
                for kind in ["http", "https", "socks"] {
                    let key = format!("{ROOT}.{kind}");
                    g(&["set", &key, "host", "127.0.0.1"]).await?;
                    g(&["set", &key, "port", &p.to_string()]).await?;
                }
                g(&["set", ROOT, "ignore-hosts", &serde_json::to_string(bypass)?]).await?;
                "manual"
            }
            Setting::Pac(url) => {
                g(&["set", ROOT, "autoconfig-url", url]).await?;
                "auto"
            }
            Setting::Off => "none",
            Setting::Other => anyhow::bail!("无法修改系统代理"),
        };
        g(&["set", ROOT, "mode", mode]).await?;
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{ffi::OsStr, iter::once, mem::size_of, os::windows::ffi::OsStrExt};
    use windows_registry::CURRENT_USER;
    use windows_sys::Win32::{
        Foundation::GetLastError,
        Networking::WinInet::{
            INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
            INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
            INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
            INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
            INTERNET_PER_CONN_PROXY_SERVER, InternetSetOptionW, PROXY_TYPE_AUTO_PROXY_URL,
            PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
        },
        UI::WindowsAndMessaging::{
            HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
        },
    };
    const KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(once(0)).collect()
    }

    pub(super) async fn current() -> Result<Setting> {
        let Ok(key) = CURRENT_USER.open(KEY) else {
            return Ok(Setting::Off);
        };
        let url = key.get_string("AutoConfigURL").unwrap_or_default();
        let manual = key.get_u32("ProxyEnable").unwrap_or_default() != 0;
        if !url.is_empty() {
            return Ok(if manual {
                Setting::Other
            } else {
                Setting::Pac(url)
            });
        }
        if !manual {
            return Ok(Setting::Off);
        }
        Ok(key
            .get_string("ProxyServer")
            .unwrap_or_default()
            .strip_prefix("127.0.0.1:")
            .and_then(|s| s.parse().ok())
            .map_or(Setting::Other, Setting::Manual))
    }

    pub(super) async fn current_bypass() -> Vec<String> {
        let Ok(key) = CURRENT_USER.open(KEY) else {
            return Vec::new();
        };
        key.get_string("ProxyOverride")
            .unwrap_or_default()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn apply_per_connection(to: &Setting, bypass: &str) -> Result<()> {
        let mut empty = wide_nul("");
        let mut server = Vec::new();
        let mut override_list = Vec::new();
        let mut pac_url = Vec::new();
        let mut options = Vec::with_capacity(4);
        match to {
            Setting::Manual(port) => {
                server = wide_nul(&format!("127.0.0.1:{port}"));
                override_list = wide_nul(bypass);
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_FLAGS,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        dwValue: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                    },
                });
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_PROXY_SERVER,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        pszValue: server.as_mut_ptr(),
                    },
                });
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        pszValue: override_list.as_mut_ptr(),
                    },
                });
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        pszValue: empty.as_mut_ptr(),
                    },
                });
            }
            Setting::Pac(url) => {
                pac_url = wide_nul(url);
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_FLAGS,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        dwValue: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
                    },
                });
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        pszValue: pac_url.as_mut_ptr(),
                    },
                });
            }
            Setting::Off => {
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_FLAGS,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        dwValue: PROXY_TYPE_DIRECT,
                    },
                });
                options.push(INTERNET_PER_CONN_OPTIONW {
                    dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
                    Value: INTERNET_PER_CONN_OPTIONW_0 {
                        pszValue: empty.as_mut_ptr(),
                    },
                });
            }
            Setting::Other => anyhow::bail!("无法修改系统代理"),
        }
        let list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: std::ptr::null_mut(),
            dwOptionCount: options.len() as u32,
            dwOptionError: 0,
            pOptions: options.as_mut_ptr(),
        };
        // SAFETY: `list`, `options`, and all UTF-16 string buffers outlive the WinINet call.
        let ok = unsafe {
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                std::ptr::from_ref(&list).cast(),
                list.dwSize,
            )
        };
        if ok == 0 {
            // SAFETY: GetLastError reads the last Win32 error code for this thread.
            let code = unsafe { GetLastError() };
            anyhow::bail!("无法更新 Windows 系统代理（错误码 {code}）");
        }
        // Keep the UTF-16 string buffers alive until after InternetSetOptionW returns.
        let _ = (&server, &override_list, &pac_url, &empty);
        if matches!(to, Setting::Off | Setting::Manual(_))
            && let Ok(key) = CURRENT_USER.create(KEY)
            && key.get_string("AutoConfigURL").is_ok()
        {
            let _ = key.remove_value("AutoConfigURL");
        }
        for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            // SAFETY: both process-wide WinINet notifications take no data.
            unsafe {
                InternetSetOptionW(std::ptr::null(), option, std::ptr::null(), 0);
            }
        }
        let topic = wide_nul("Internet Settings");
        let mut _result = 0usize;
        // SAFETY: Best-effort broadcast with abort-if-hung timeout so browsers/shell refresh.
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                topic.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                500,
                &mut _result,
            );
        }
        Ok(())
    }

    pub(super) async fn set(to: &Setting, bypass: &[&str]) -> Result<()> {
        let to = to.clone();
        let bypass = windows_bypass_string(bypass);
        tokio::task::spawn_blocking(move || apply_per_connection(&to, &bypass))
            .await
            .context("更新系统代理任务中断")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn detects_local_and_unmanaged_proxy_settings() {
        use serde_json::json;
        assert_eq!(
            platform::parse(&json!({"op":"manual","port":7890})),
            Setting::Manual(7890)
        );
        assert_eq!(
            platform::parse(&json!({"op":"manual","port":65536})),
            Setting::Other
        );
        assert_eq!(platform::parse(&json!({"op":"other"})), Setting::Other);
        assert_eq!(platform::parse(&json!({"op":"off"})), Setting::Off);
    }
    #[test]
    fn only_an_explicit_switch_can_replace_an_existing_local_proxy() {
        for interactive in [false, true] {
            assert!(can_replace(&Setting::Off, interactive).is_ok());
            assert!(can_replace(&Setting::Other, interactive).is_err());
            for current in [
                Setting::Manual(7890),
                Setting::Pac("http://127.0.0.1:8080/pac".into()),
            ] {
                assert_eq!(can_replace(&current, interactive).is_ok(), interactive);
            }
        }
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn rollback_preserves_existing_and_subsequently_changed_settings() -> Result<()> {
        with_test_proxy(async {
            let mut lease = Lease {
                resume: false,
                previous: Setting::Manual(8000),
                previous_bypass: Vec::new(),
                setting: Setting::Manual(8000),
                server: None,
            };
            lease.rollback().await?;
            assert_eq!(platform::current().await?, lease.previous);
            lease.setting = Setting::Pac("http://127.0.0.1:8080/pac".into());
            platform::set(&lease.setting, &[]).await?;
            lease.rollback().await?;
            assert_eq!(platform::current().await?, lease.previous);
            platform::set(&Setting::Manual(8111), &[]).await?;
            lease.rollback().await?;
            assert_eq!(platform::current().await?, Setting::Manual(8111));
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn serves_pac_on_loopback_only() -> Result<()> {
        let (url, server) = serve_pac("test".into()).await?;
        let http = reqwest::Client::builder().no_proxy().build()?;
        assert_eq!(http.get(&url).send().await?.text().await?, "test");
        assert_eq!(
            http.get(url.replace("/pac", "/other"))
                .send()
                .await?
                .status(),
            404
        );
        server.abort();
        Ok(())
    }

    #[test]
    fn windows_bypass_converts_cidrs_and_strips_invalid_url_parts() {
        for entry in WINDOWS_DEFAULT_BYPASS {
            assert!(!entry.contains('/'), "WinINet rejects CIDR: {entry}");
        }
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"127.*"));
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"10.*"));
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"172.16.*"));
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"172.31.*"));
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"192.168.*"));
        assert!(WINDOWS_DEFAULT_BYPASS.contains(&"<local>"));

        let converted = windows_bypass_string(&[
            "192.168.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "127.0.0.0/8",
            "192.168.1.0/24",
            "1.2.3.4/32",
            "https://bilibili.com/",
            "http://example.com/sub/path",
            "localhost",
            "LOCALHOST",
            "  ",
        ]);
        let parts: Vec<&str> = converted.split(';').collect();
        assert!(parts.contains(&"192.168.*"));
        assert!(parts.contains(&"10.*"));
        assert!(parts.contains(&"172.16.*"));
        assert!(parts.contains(&"172.31.*"));
        assert!(parts.contains(&"127.*"));
        assert!(parts.contains(&"192.168.1.*"));
        assert!(parts.contains(&"1.2.3.4"));
        assert!(parts.contains(&"bilibili.com"));
        assert!(parts.contains(&"example.com"));
        assert_eq!(
            parts
                .iter()
                .filter(|p| p.eq_ignore_ascii_case("localhost"))
                .count(),
            1
        );
    }

    #[test]
    fn default_pac_script_bypasses_local_and_private_hosts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = crate::storage::Workspace::open(dir.path().into())?;
        let catalog = Catalog::load(&ws)?;
        let script = pac_script(&catalog, 7890);
        assert!(script.contains("isPlainHostName(host)"));
        assert!(script.contains("localhost"));
        assert!(script.contains("127.0.0.1"));
        assert!(script.contains("192.168.*"));
        assert!(script.contains("10.*"));
        assert!(script.contains("PROXY 127.0.0.1:7890; SOCKS5 127.0.0.1:7890; DIRECT"));
        Ok(())
    }

    #[tokio::test]
    async fn detects_dead_vs_live_loopback_pac_servers() -> Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let url = format!("http://127.0.0.1:{port}/pac");
        assert!(parse_loopback_pac_addr(&url).is_some());
        assert!(!is_dead_loopback_pac(&url).await);
        drop(listener);
        assert!(is_dead_loopback_pac(&url).await);

        for other in [
            "https://127.0.0.1:8080/pac",
            "http://example.com:8080/pac",
            "http://127.0.0.1:8080/other",
            "http://127.0.0.1:0/pac",
        ] {
            assert!(parse_loopback_pac_addr(other).is_none());
            assert!(!is_dead_loopback_pac(other).await);
        }
        Ok(())
    }
}
