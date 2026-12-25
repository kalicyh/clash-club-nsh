//! Read-only dashboard probes. Only fixed public HTTPS destinations, through
//! the running core's HTTP listener. Never retry via the OS default route.
mod parse;
mod selected;
use super::{
    api::{Api, Connections},
    events::Event,
};
use futures_util::{StreamExt, stream};
use hyper_util::client::legacy::connect::HttpInfo;
use reqwest::{Client, Proxy, redirect::Policy};
pub(super) use selected::selected;
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::timeout,
};

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    #[serde(skip)]
    Exit,
    ChatGpt,
    Claude,
    Discord,
    Bilibili,
    Google,
    GitHub,
    YouTube,
    Gemini,
    Antigravity,
    Netflix,
    Disney,
    Prime,
    Spotify,
    TikTok,
}

impl Target {
    pub const SERVICES: [Self; 14] = [
        Self::GitHub,
        Self::ChatGpt,
        Self::Gemini,
        Self::Claude,
        Self::Antigravity,
        Self::Google,
        Self::Bilibili,
        Self::Spotify,
        Self::YouTube,
        Self::TikTok,
        Self::Discord,
        Self::Netflix,
        Self::Disney,
        Self::Prime,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Exit => "出口 IP",
            Self::ChatGpt => "ChatGPT",
            Self::Claude => "Claude",
            Self::Discord => "Discord",
            Self::Bilibili => "Bilibili",
            Self::Google => "Google",
            Self::GitHub => "GitHub",
            Self::YouTube => "YouTube",
            Self::Gemini => "Gemini",
            Self::Antigravity => "Antigravity",
            Self::Netflix => "Netflix",
            Self::Disney => "Disney+",
            Self::Prime => "Prime Video",
            Self::Spotify => "Spotify",
            Self::TikTok => "TikTok",
        }
    }

    pub(in crate::engine) fn url(self) -> &'static str {
        match self {
            Self::Exit => "https://my.ippure.com/v1/info",
            Self::ChatGpt => "https://chat.openai.com/cdn-cgi/trace",
            Self::Claude => "https://claude.ai/cdn-cgi/trace",
            Self::Discord => "https://discord.com/cdn-cgi/trace",
            Self::Bilibili => "https://api.bilibili.com/x/web-interface/zone",
            Self::Google => "https://www.google.com/generate_204",
            Self::GitHub => "https://github.com/",
            Self::YouTube => "https://www.youtube.com/premium?hl=en",
            Self::Gemini => "https://gemini.google.com/",
            Self::Antigravity => "https://daily-cloudcode-pa.googleapis.com/",
            Self::Netflix => "https://www.netflix.com/title/81280792",
            Self::Disney => "https://www.disneyplus.com/",
            Self::Prime => "https://www.primevideo.com/",
            Self::Spotify => {
                "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json"
            }
            Self::TikTok => "https://www.tiktok.com/",
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Google | Self::GitHub | Self::Antigravity => 0,
            Self::Exit
            | Self::Bilibili
            | Self::ChatGpt
            | Self::Claude
            | Self::Discord
            | Self::Spotify => 32 * 1024,
            // Gemini's region marker sits past 800 KiB; Prime Video's can exceed 4 MiB.
            // Both stop streaming early as soon as `stop_marker()` is matched.
            Self::Gemini | Self::Prime => 8 * 1024 * 1024,
            _ => 512 * 1024,
        }
    }

    fn stop_marker(self) -> Option<&'static [u8]> {
        match self {
            Self::Gemini => Some(b",2,1,200,\""),
            Self::Prime => Some(b"\"currentTerritory\":\""),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Support {
    Available,
    Reachable,
    Restricted,
    Unsupported,
    Timeout,
    #[default]
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Business,
    Hosting,
    Residential,
    Mobile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    IpPure(u8),
    Estimated(u8),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub support: Support,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub ip: Option<IpAddr>,
    pub network: Option<Network>,
    pub risk: Option<Risk>,
    pub secondary_ipv6: Option<std::net::Ipv6Addr>,
    pub node: Option<String>,
}

#[derive(Clone)]
pub struct Request {
    pub id: u64,
    pub targets: Vec<Target>,
    pub pid: u32,
    pub revision: u64,
}

// Preserve the mixed listener's process and inbound rules. The built-in
// probes dial as INNER, which can select a different route for the same host.
#[derive(Default)]
pub(super) struct Routes(VecDeque<(SocketAddr, String, String)>);
type Lookup = watch::Receiver<Routes>;
impl Routes {
    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn observe(&mut self, c: &super::api::Connection) -> bool {
        let m = &c.metadata;
        let Some(ip) = m
            .source_ip
            .parse::<IpAddr>()
            .ok()
            .map(|v| v.to_canonical())
            .filter(IpAddr::is_loopback)
        else {
            return false;
        };
        let Ok(port) = m.source_port.parse::<u16>() else {
            return false;
        };
        let Some(node) = c.chains.first().filter(|n| !n.is_empty()) else {
            return false;
        };
        if m.host.is_empty() {
            return false;
        }
        if self.0.len() == 64 {
            self.0.pop_front();
        }
        self.0
            .push_back((SocketAddr::new(ip, port), m.host.clone(), node.clone()));
        true
    }
    async fn lookup(mut rx: Lookup, source: SocketAddr, host: &str) -> Option<String> {
        loop {
            if let Some((_, _, node)) = rx
                .borrow_and_update()
                .0
                .iter()
                .rev()
                .find(|(addr, h, _)| *addr == source && h.eq_ignore_ascii_case(host))
            {
                return Some(node.clone());
            }
            rx.changed().await.ok()?;
        }
    }
}
#[derive(Default)]
pub(super) struct Worker {
    id: u64,
    queue: Option<mpsc::UnboundedSender<(Target, Option<Lookup>)>>,
    tasks: JoinSet<()>,
    #[cfg(target_os = "macos")]
    last_path: Option<std::time::Instant>,
    #[cfg(not(target_os = "macos"))]
    last_path: Option<(std::time::Instant, [Option<IpAddr>; 2])>,
}

impl Worker {
    #[cfg(target_os = "macos")]
    pub fn network_changed(&mut self) -> bool {
        if !super::network::path_changed() {
            return false;
        }
        if self
            .last_path
            .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
        {
            return false;
        }
        self.last_path = Some(std::time::Instant::now());
        true
    }

    #[cfg(not(target_os = "macos"))]
    pub fn network_changed(&mut self) -> bool {
        if self
            .last_path
            .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(10))
        {
            return false;
        }
        // UDP connect asks the OS for the source address without sending a datagram.
        fn source(bind: &str, dest: &str) -> Option<IpAddr> {
            let socket = std::net::UdpSocket::bind(bind).ok()?;
            socket.connect(dest).ok()?;
            Some(socket.local_addr().ok()?.ip())
        }
        let path = [
            source("0.0.0.0:0", "192.0.2.1:443"),
            source("[::]:0", "[2001:db8::1]:443"),
        ];
        self.last_path
            .replace((std::time::Instant::now(), path))
            .is_some_and(|(_, old)| old != path)
    }

    pub fn cancel(&mut self) {
        self.queue = None;
        self.tasks.abort_all();
    }

    pub fn start(
        &mut self,
        request: Request,
        runtime: Option<(Api, u16)>,
        events: mpsc::Sender<Event>,
        routes: Option<Lookup>,
    ) {
        let Request { id, targets, .. } = request;
        // Expanding the sheet while the first cards are still loading adds
        // work to the same four slots and shares one native TLS root store.
        if runtime.is_some()
            && self.id == id
            && let Some(tx) = &self.queue
            && !tx.is_closed()
        {
            for target in targets {
                let _ = tx.send((target, routes.clone()));
            }
            return;
        }
        self.cancel();
        self.id = id;
        while self.tasks.try_join_next().is_some() {}
        let (tx, mut rx) = mpsc::unbounded_channel();
        for target in targets {
            let _ = tx.send((target, routes.clone()));
        }
        self.queue = runtime.is_some().then_some(tx);
        self.tasks.spawn(async move {
            // Reading native certificate roots can block. Never do that on
            // the single service thread that also handles network switches.
            let ctx = if let Some((api, port)) = runtime {
                tokio::task::spawn_blocking(move || client(port))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|client| (client, api))
            } else {
                None
            };
            let mut results = stream::poll_fn(move |cx| rx.poll_recv(cx))
                .map(|(target, lookup)| {
                    let ctx = ctx.as_ref();
                    async move {
                        let report = match ctx {
                            Some((client, api)) => check(client, api, target, lookup).await,
                            None => Report::default(),
                        };
                        (target, report)
                    }
                })
                .buffer_unordered(4);
            while let Some((target, report)) = results.next().await {
                if events.send(Event::Probe(id, target, report)).await.is_err() {
                    break;
                }
            }
        });
    }
}

fn client(port: u16) -> reqwest::Result<Client> {
    Client::builder()
        .no_proxy()
        .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?)
        .https_only(true)
        .redirect(Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() <= 3
                && url.scheme() == "https"
                && url.port().is_none()
                && attempt
                    .previous()
                    .first()
                    .is_some_and(|first| first.host() == url.host())
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(7))
        .user_agent(concat!("ClashPartyNative/", env!("CLASH_CLUB_VERSION")))
        .build()
}

// Match our exact CONNECT socket, not another user's connection to the same
// site. The destination IP in /connections is the server, never the exit IP.
fn node(connections: &Connections, source: std::net::SocketAddr, host: &str) -> Option<String> {
    connections
        .connections
        .iter()
        .find(|c| {
            c.metadata.host.eq_ignore_ascii_case(host)
                && c.metadata.source_port.parse::<u16>().ok() == Some(source.port())
                && c.metadata
                    .source_ip
                    .parse::<IpAddr>()
                    .ok()
                    .is_some_and(|ip| ip.to_canonical() == source.ip())
        })?
        .chains
        .first()
        .filter(|v| !v.is_empty())
        .cloned()
}

async fn request(
    client: &Client,
    api: &Api,
    target: Target,
    url: &'static str,
    lookup: Option<Lookup>,
) -> reqwest::Result<Report> {
    let mut response = client.get(url).send().await?;
    let status = response.status().as_u16();
    let source = response
        .extensions()
        .get::<HttpInfo>()
        .map(HttpInfo::local_addr);
    let outbound = if let Some(source) = source.filter(|addr| addr.ip().is_loopback()) {
        let host = response.url().host_str().unwrap_or_default().to_owned();
        timeout(Duration::from_millis(450), async {
            if let Some(rx) = lookup {
                return Routes::lookup(rx, source, &host).await;
            }
            // The private controller may return thousands of connections. Do
            // not deserialize that list on the single network-switch thread.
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
    } else {
        None
    };
    let mut data = Vec::new();
    let limit = target.limit();
    let marker = target.stop_marker();
    while data.len() < limit {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        let prev = data.len();
        data.extend_from_slice(&chunk[..chunk.len().min(limit - prev)]);
        if let Some(needle) = marker {
            let start = prev.saturating_sub(needle.len() + 16);
            if let Some(pos) = data[start..]
                .windows(needle.len())
                .position(|w| w == needle)
                && data.len() >= start + pos + needle.len() + 16
            {
                break;
            }
        }
    }
    let body = String::from_utf8_lossy(&data);
    let mut report =
        if target == Target::Exit && url == target.url() && (200..300).contains(&status) {
            parse::ippure(&body).unwrap_or_default()
        } else {
            parse::response(target, status, &body)
        };
    report.node = outbound;
    Ok(report)
}

pub(in crate::engine) fn parse_exit_response(url: &str, body: &str) -> Option<Report> {
    if url == Target::Exit.url() {
        parse::ippure(body)
    } else {
        let report = parse::response(Target::Exit, 200, body);
        report.ip.is_some().then_some(report)
    }
}

pub(in crate::engine) const EXIT_BACKUPS: [&str; 3] = [
    "https://api.ipapi.is/",
    "https://iplocate.io/api/lookup/",
    "https://api.ipquery.io/?format=json",
];

pub(in crate::engine) async fn lookup_exit<F: Future<Output = Report>>(
    query: impl Fn(&'static str) -> F,
) -> Report {
    // Each host sees only its own request. Smart routing can change both the
    // address family and the outbound node between consecutive lookups.
    let mut observations = vec![query(Target::Exit.url()).await];
    let mut result = observations[0].clone();
    for url in EXIT_BACKUPS {
        // If two sources disagree, allow the next one to break the tie.
        let conflict = observations.iter().any(|r| {
            r.ip == result.ip
                && ((r.city.is_some() && r.city != result.city)
                    || (r.region.is_some() && r.region != result.region))
                && (r.country.is_none() || r.country == result.country)
        });
        if !conflict
            && result.ip.is_some_and(|ip| ip.is_ipv4())
            && result.country.is_some()
            && result.city.is_some()
            && result.network.is_some()
            && result.risk.is_some()
            && (result.region.is_some() || result.country.as_deref() != Some("CN"))
        {
            break;
        }
        if let Ok(extra) = timeout(Duration::from_secs(4), query(url)).await
            && extra.ip.is_some()
        {
            observations.push(extra);
            result = parse::combine(&observations);
        }
    }
    result
}

async fn check(client: &Client, api: &Api, target: Target, lookup: Option<Lookup>) -> Report {
    let query = |url| {
        let lookup = lookup.clone();
        async move {
            match request(client, api, target, url, lookup).await {
                Ok(report) => report,
                Err(e) if e.is_timeout() => Report {
                    support: Support::Timeout,
                    ..Report::default()
                },
                Err(_) => Report::default(),
            }
        }
    };
    if target == Target::Exit {
        return lookup_exit(query).await;
    }
    let mut result = query(target.url()).await;
    if target == Target::ChatGpt && matches!(result.support, Support::Failed | Support::Timeout) {
        let alternate = query("https://chatgpt.com/cdn-cgi/trace").await;
        if alternate.support != Support::Failed {
            result = alternate;
        }
    }
    result
}

#[cfg(test)]
mod tests;
