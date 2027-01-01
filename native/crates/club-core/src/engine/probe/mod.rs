//! Read-only dashboard probes and unified per-node service probe engine.
//! Only public HTTPS destinations, routed strictly through the running core's
//! proxy listeners. Never retry via the OS default route.
pub mod cache;
pub mod executor;
pub(crate) mod parse;
pub mod pool;
pub mod purity;
pub mod registry;
mod selected;
pub mod service_id;

pub use cache::{
    ExitProbeRecord, NodeFilterCriteria, NodeProbeCache, NodeProbeRecord, ServiceProbeRecord,
};
pub use pool::{
    NodeProbeResult, PROBE_LISTENER_PREFIX, PROBE_SLOT_PREFIX, ProbePool, ProbeSlotSpec,
    SLOT_COUNT, SlotLease, is_internal_probe_group, is_internal_probe_listener,
};
pub use registry::{
    CUSTOM_SERVICE_ICONS, CustomServiceSpec, CustomServiceStore, DeclarativeMatchRules, HttpMethod,
    ServiceDescriptor, all_descriptors, starter_presets, validate_public_https_url,
};
pub use service_id::ServiceId;

use super::{
    api::{Api, Connections},
    events::Event,
};
use futures_util::{StreamExt, stream};
pub(super) use selected::selected;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::timeout,
};

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, serde::Serialize, serde::Deserialize,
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

    pub const fn id_str(self) -> &'static str {
        match self {
            Self::Exit => "exit",
            Self::ChatGpt => "chatgpt",
            Self::Claude => "claude",
            Self::Discord => "discord",
            Self::Bilibili => "bilibili",
            Self::Google => "google",
            Self::GitHub => "github",
            Self::YouTube => "youtube",
            Self::Gemini => "gemini",
            Self::Antigravity => "antigravity",
            Self::Netflix => "netflix",
            Self::Disney => "disney",
            Self::Prime => "prime",
            Self::Spotify => "spotify",
            Self::TikTok => "tiktok",
        }
    }

    pub fn from_id_str(raw: &str) -> Option<Self> {
        match raw {
            "chatgpt" => Some(Self::ChatGpt),
            "claude" => Some(Self::Claude),
            "discord" => Some(Self::Discord),
            "bilibili" => Some(Self::Bilibili),
            "google" => Some(Self::Google),
            "github" => Some(Self::GitHub),
            "youtube" => Some(Self::YouTube),
            "gemini" => Some(Self::Gemini),
            "antigravity" => Some(Self::Antigravity),
            "netflix" => Some(Self::Netflix),
            "disney" => Some(Self::Disney),
            "prime" => Some(Self::Prime),
            "spotify" => Some(Self::Spotify),
            "tiktok" => Some(Self::TikTok),
            _ => None,
        }
    }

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

    pub(super) fn limit(self) -> usize {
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

    pub(super) fn stop_marker(self) -> Option<&'static [u8]> {
        match self {
            Self::Gemini => Some(b",2,1,200,\""),
            Self::Prime => Some(b"\"currentTerritory\":\""),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Support {
    Available,
    Reachable,
    Restricted,
    Unsupported,
    Timeout,
    #[default]
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Business,
    Hosting,
    Residential,
    Mobile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RiskLevel {
    VeryClean,
    Clean,
    Neutral,
    LowRisk,
    MediumRisk,
    HighRisk,
}

impl RiskLevel {
    pub fn from_risk(risk: u8) -> Self {
        match risk {
            0..15 => Self::VeryClean,
            15..25 => Self::Clean,
            25..40 => Self::Neutral,
            40..50 => Self::LowRisk,
            50..70 => Self::MediumRisk,
            _ => Self::HighRisk,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VeryClean => "极度纯净",
            Self::Clean => "纯净",
            Self::Neutral => "中性",
            Self::LowRisk => "轻度风险",
            Self::MediumRisk => "中度风险",
            Self::HighRisk => "极度风险",
        }
    }

    pub fn color(self) -> u32 {
        match self {
            Self::VeryClean => 0x166534ff,
            Self::Clean => 0x269444ff,
            Self::Neutral => 0x9acb19ff,
            Self::LowRisk => 0xeab308ff,
            Self::MediumRisk => 0xf97316ff,
            Self::HighRisk => 0xdc2626ff,
        }
    }

    pub fn is_clean(self) -> bool {
        matches!(self, Self::VeryClean | Self::Clean)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Risk {
    IpPure(u8),
    Estimated(u8),
}

impl Risk {
    pub fn value(self) -> u8 {
        match self {
            Self::IpPure(v) | Self::Estimated(v) => v.min(100),
        }
    }

    pub fn purity(self) -> u8 {
        100 - self.value()
    }

    pub fn level(self) -> RiskLevel {
        RiskLevel::from_risk(self.value())
    }

    pub fn is_estimated(self) -> bool {
        matches!(self, Self::Estimated(_))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Report {
    pub support: Support,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub ip: Option<IpAddr>,
    pub network: Option<Network>,
    pub risk: Option<Risk>,
    pub secondary_ipv6: Option<std::net::Ipv6Addr>,
    pub operator: Option<String>,
    pub vpn: Option<bool>,
    pub proxy: Option<bool>,
    pub tor: Option<bool>,
    pub abuse: Option<bool>,
    pub listed: Option<bool>,
    pub node: Option<String>,
    pub delay_ms: Option<u32>,
    pub status_code: Option<u16>,
    pub detail: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ServiceRequest {
    pub id: u64,
    #[serde(with = "service_id::wire::vec")]
    pub targets: Vec<ServiceId>,
    pub pid: u32,
    pub revision: u64,
}

// Preserve the mixed listener's process and inbound rules. The built-in
// probes dial as INNER, which can select a different route for the same host.
#[derive(Default)]
pub(super) struct Routes(VecDeque<(SocketAddr, String, String)>);
pub(super) type Lookup = watch::Receiver<Routes>;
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
    pub(super) async fn lookup(mut rx: Lookup, source: SocketAddr, host: &str) -> Option<String> {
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
    queue: Option<mpsc::UnboundedSender<(ServiceId, Option<Lookup>)>>,
    tasks: JoinSet<()>,
    last_path: Option<std::time::Instant>,
}

impl Worker {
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

    pub fn cancel(&mut self) {
        self.queue = None;
        self.tasks.abort_all();
    }

    /// Extensible `ServiceId`-based probe worker supporting both the 14 built-in
    /// services and user-defined custom services through the running core's
    /// mixed listener.
    pub fn start_services(
        &mut self,
        request: ServiceRequest,
        runtime: Option<(Api, u16)>,
        custom_services: Arc<BTreeMap<ServiceId, CustomServiceSpec>>,
        events: mpsc::Sender<Event>,
        routes: Option<Lookup>,
    ) {
        let ServiceRequest { id, targets, .. } = request;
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
                tokio::task::spawn_blocking(move || {
                    let proxy_url = format!("http://127.0.0.1:{port}");
                    let follow =
                        executor::build_proxy_client(&proxy_url, Duration::from_secs(8), true)?;
                    let no_redir =
                        executor::build_proxy_client(&proxy_url, Duration::from_secs(8), false)?;
                    Ok::<_, reqwest::Error>((follow, no_redir))
                })
                .await
                .ok()
                .and_then(Result::ok)
                .map(|(follow, no_redir)| (follow, no_redir, api))
            } else {
                None
            };
            let mut results = stream::poll_fn(move |cx| rx.poll_recv(cx))
                .map(|(service_id, lookup)| {
                    let ctx = ctx.as_ref();
                    let custom_services = Arc::clone(&custom_services);
                    async move {
                        let report = match ctx {
                            Some((follow, no_redir, api)) => {
                                let spec = custom_services.get(&service_id);
                                let chosen = match spec {
                                    Some(s) if !s.follow_redirects || !s.headers.is_empty() => {
                                        no_redir
                                    }
                                    _ => follow,
                                };
                                let route = executor::RouteAttribution {
                                    api: Some(api.clone()),
                                    lookup,
                                };
                                executor::probe_service(chosen, &service_id, spec, Some(&route))
                                    .await
                            }
                            None => Report::default(),
                        };
                        (service_id, report)
                    }
                })
                .buffer_unordered(4);
            while let Some((service_id, report)) = results.next().await {
                if events
                    .send(Event::Probe(id, service_id, report))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
}

// Match our exact CONNECT socket, not another user's connection to the same
// site. The destination IP in /connections is the server, never the exit IP.
pub(super) fn node(
    connections: &Connections,
    source: std::net::SocketAddr,
    host: &str,
) -> Option<String> {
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
    lookup_exit_with(false, query).await
}

pub(in crate::engine) async fn lookup_exit_with<F: Future<Output = Report>>(
    stop_on_score: bool,
    query: impl Fn(&'static str) -> F,
) -> Report {
    // Each host sees only its own request. Smart routing can change both the
    // address family and the outbound node between consecutive lookups.
    let mut observations = vec![query(Target::Exit.url()).await];
    let mut result = observations[0].clone();
    for url in EXIT_BACKUPS {
        if stop_on_score && result.ip.is_some() && result.risk.is_some() {
            break;
        }
        // If two sources disagree, allow the next one to break the tie.
        let conflict = observations.iter().any(|r| {
            r.ip == result.ip
                && ((r.city.is_some() && r.city != result.city)
                    || (r.region.is_some() && r.region != result.region))
                && (r.country.is_none() || r.country == result.country)
        });
        if !stop_on_score
            && !conflict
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

#[cfg(test)]
mod tests;
