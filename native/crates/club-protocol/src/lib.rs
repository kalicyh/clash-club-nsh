//! Local IPC protocol between the resident `clash-club` daemon and ephemeral
//! `clash-club-ui` processes.
//!
//! Framing: `[u32 little-endian payload length][UTF-8 JSON payload]`, capped at
//! [`MAX_FRAME_BYTES`] (32 MiB). Every connection must authenticate with a
//! per-daemon-session 256-bit random token checked in constant time, in
//! addition to OS peer-UID / local-only pipe enforcement.
pub mod transport;

use anyhow::{Context, Result, bail, ensure};
use club_core::engine::{
    api::{RouteGroup, Speed, Summary},
    events::{Action, Event, LOG_HISTORY, Log, Page, Status, page_wire},
    filter::FilterGroupsSnapshot,
    mitm::CaStatus,
    plugins::PluginSnapshot,
    portrait::Portrait,
    probe::CustomServiceSpec,
    update::State as UpdateState,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub const SPEED_HISTORY_CAP: usize = 160;
const SESSION_TOKEN_BYTES: usize = 32;

/// Generates a 256-bit CSPRNG session token formatted as 64 lowercase hex chars.
pub fn generate_session_token() -> Result<String> {
    let mut bytes = [0u8; SESSION_TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("无法生成 IPC 会话令牌"))?;
    let mut hex = String::with_capacity(SESSION_TOKEN_BYTES * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Constant-time comparison of presented IPC session tokens.
pub fn verify_session_token(expected: &str, presented: &str) -> bool {
    let expected = expected.as_bytes();
    let presented = presented.as_bytes();
    !expected.is_empty()
        && expected.len() == presented.len()
        && bool::from(expected.ct_eq(presented))
}

/// Full daemon state snapshot sent in [`ServerMsg::Welcome`] so a freshly
/// spawned UI process renders immediately with zero blank state.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct BootstrapSnapshot {
    pub status: Option<Status>,
    pub themes: Option<Arc<club_core::themes::Store>>,
    pub plugins: Option<Arc<PluginSnapshot>>,
    pub profile_icons: HashMap<String, PathBuf>,
    pub custom_services: Arc<Vec<CustomServiceSpec>>,
    pub filter_groups: Option<Arc<FilterGroupsSnapshot>>,
    pub portrait: Option<Arc<Portrait>>,
    pub app_update: UpdateState,
    pub mitm_ca: CaStatus,
    pub logs: VecDeque<Log>,
    pub speed: Speed,
    pub summary: Summary,
    pub history: VecDeque<u64>,
    pub approval: Option<(u64, String)>,
    pub diagnostics: Vec<String>,
    pub preflight: String,
    pub routes: Option<(Option<RouteGroup>, u64)>,
    pub busy: bool,
    #[serde(with = "page_wire::option", default)]
    pub initial_page: Option<Page>,
}

impl BootstrapSnapshot {
    /// Applies a live `club-core` [`Event`] to keep the daemon's cached
    /// bootstrap mirror up to date even while no UI process is running.
    pub fn apply_event(&mut self, event: &Event) {
        match event {
            Event::Ready(status) => {
                if status.pid.is_none() {
                    self.speed = Speed::default();
                    self.summary = Summary::default();
                    self.routes = None;
                }
                self.status = Some(status.clone());
            }
            Event::Themes(store) => {
                self.themes = Some(Arc::clone(store));
            }
            Event::Plugins(snapshot) => {
                self.profile_icons = snapshot
                    .profile_icons
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                self.plugins = Some(Arc::clone(snapshot));
            }
            Event::ProfileIcons(icons) => {
                self.profile_icons = icons.clone();
            }
            Event::CustomServices(services) => {
                self.custom_services = Arc::clone(services);
            }
            Event::FilterGroups(groups) => {
                self.filter_groups = Some(Arc::clone(groups));
            }
            Event::Portrait(portrait) => {
                self.portrait = Some(Arc::clone(portrait));
            }
            Event::AppUpdate(update) => {
                self.app_update = update.clone();
            }
            Event::MitmCa(ca) => {
                self.mitm_ca = ca.clone();
            }
            Event::Approval(approval) => {
                self.approval = approval.clone();
            }
            Event::Diagnostics(lines) => {
                self.diagnostics = lines.clone();
            }
            Event::Preflight(report) => {
                self.preflight = report.clone();
            }
            Event::Routes(group, selection) => {
                self.routes = Some((group.clone(), *selection));
            }
            Event::Summary(summary) => {
                self.summary = *summary;
            }
            Event::Speed(speed) => {
                self.speed = *speed;
                if self.history.len() >= SPEED_HISTORY_CAP {
                    self.history.pop_front();
                }
                self.history.push_back(speed.down);
            }
            Event::Log(line) => {
                if self.logs.len() >= LOG_HISTORY {
                    self.logs.pop_front();
                }
                self.logs.push_back(line.clone());
            }
            Event::LogHistory(history) => {
                self.logs = history.clone();
                while self.logs.len() > LOG_HISTORY {
                    self.logs.pop_front();
                }
            }
            Event::Busy(busy) => {
                self.busy = *busy;
            }
            _ => {}
        }
    }
}

/// Messages sent from a UI client (or second-instance activator) to `club-daemon`.
#[derive(Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    Hello {
        protocol_version: u32,
        token: String,
        #[serde(with = "page_wire::option")]
        page: Option<Page>,
        client_pid: u32,
    },
    /// Lightweight single-instance wakeup sent by a second `clash-club` launch.
    Wake {
        protocol_version: u32,
        token: String,
        #[serde(with = "page_wire::option")]
        page: Option<Page>,
    },
    Action {
        action: Box<Action>,
        ticket: Option<u64>,
    },
    ViewHint {
        #[serde(with = "page_wire::option")]
        page: Option<Page>,
    },
    WindowClosed,
    WindowVisible,
    QuitApp,
    Ping {
        seq: u64,
    },
}

/// Messages sent from `club-daemon` to a connected UI client (or activator).
#[derive(Clone, Serialize, Deserialize)]
pub enum ServerMsg {
    Welcome {
        protocol_version: u32,
        daemon_pid: u32,
        snapshot: Box<BootstrapSnapshot>,
    },
    WakeAck,
    Event(Box<Event>),
    FocusWindow {
        #[serde(with = "page_wire::option")]
        page: Option<Page>,
    },
    ShutdownNow,
    Pong {
        seq: u64,
    },
    Rejected {
        reason: String,
    },
}

/// Writes one length-prefixed binary frame: `[u32 LE len][payload]`.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    ensure!(
        payload.len() <= MAX_FRAME_BYTES,
        "IPC 帧超出上限 ({} > {} bytes)",
        payload.len(),
        MAX_FRAME_BYTES
    );
    let len = u32::try_from(payload.len()).context("IPC 帧长度溢出")?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one length-prefixed binary frame. Returns `Ok(None)` on clean EOF at a
/// frame boundary, and an error on truncated frames or oversized lengths.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = reader.read(&mut header[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            bail!("IPC 帧头截断");
        }
        read += n;
    }
    let len = u32::from_le_bytes(header) as usize;
    ensure!(len > 0, "IPC 帧长度为 0");
    ensure!(
        len <= MAX_FRAME_BYTES,
        "IPC 帧超出上限 ({len} > {MAX_FRAME_BYTES} bytes)"
    );
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.context("IPC 帧体截断")?;
    Ok(Some(buf))
}

/// Serializes and sends a framed JSON protocol message.
pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("序列化 IPC 消息失败")?;
    write_frame(writer, &payload).await
}

/// Reads and deserializes the next framed JSON protocol message.
pub async fn read_msg<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let Some(bytes) = read_frame(reader).await? else {
        return Ok(None);
    };
    let msg = serde_json::from_slice(&bytes).context("反序列化 IPC 消息失败")?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use club_core::engine::{
        api::{Connection, Proxies},
        diagnostics::{DnsBatch, DnsIndex},
        probe::{Report, ServiceId, ServiceRequest, Support, Target},
    };
    use serde_json::json;

    #[test]
    fn session_token_generation_and_verification() {
        let a = generate_session_token().unwrap();
        let b = generate_session_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(verify_session_token(&a, &a));
        assert!(!verify_session_token(&a, &b));
        assert!(!verify_session_token(&a, ""));
        assert!(!verify_session_token("", ""));
    }

    #[tokio::test]
    async fn framed_messages_roundtrip_all_special_wire_types() -> Result<()> {
        let (mut client_io, mut server_io) = tokio::io::duplex(128 * 1024);

        // 1. Page::Custom(3), Page::MitmModules, Page::TailscaleStatus, Page::ThemeSettings
        for page in [
            Some(Page::Custom(3)),
            Some(Page::MitmModules),
            Some(Page::TailscaleStatus),
            Some(Page::ThemeSettings),
            Some(Page::Proxies),
            None,
        ] {
            let msg = ClientMsg::ViewHint { page };
            write_msg(&mut client_io, &msg).await?;
            let decoded: ClientMsg = read_msg(&mut server_io).await?.unwrap();
            match decoded {
                ClientMsg::ViewHint { page: got } => assert_eq!(got, page),
                _ => panic!("unexpected variant"),
            }
        }

        // 2. ServiceId::EXIT in Action::Probe and Event::Probe
        let probe_action = ClientMsg::Action {
            action: Box::new(Action::Probe(ServiceRequest {
                id: 7,
                targets: vec![
                    ServiceId::EXIT,
                    ServiceId::builtin(Target::ChatGpt),
                    ServiceId::custom("my-service")?,
                ],
                pid: 42,
                revision: 9,
            })),
            ticket: Some(99),
        };
        write_msg(&mut client_io, &probe_action).await?;
        let decoded: ClientMsg = read_msg(&mut server_io).await?.unwrap();
        match decoded {
            ClientMsg::Action { action, ticket } => {
                assert_eq!(ticket, Some(99));
                match *action {
                    Action::Probe(req) => {
                        assert_eq!(req.id, 7);
                        assert_eq!(req.targets[0], ServiceId::EXIT);
                        assert_eq!(req.targets[1], ServiceId::builtin(Target::ChatGpt));
                        assert_eq!(req.targets[2], ServiceId::custom("my-service")?);
                    }
                    _ => panic!("expected Action::Probe"),
                }
            }
            _ => panic!("expected ClientMsg::Action"),
        }

        // 3. Event::Probe with EXIT, Event::RefreshFailed with TailscaleStatus,
        //    Event::DnsActivity with Instant preservation, Event::Proxies with
        //    pending_members and preview_order, Event::Connections with diagnostics.
        let mut batch = DnsBatch::default();
        batch.push(&json!({"id": 101, "type": "A", "cached": true, "delay": 3}));
        let mut proxies: Proxies = serde_json::from_value(json!({
            "proxies": {
                "GroupA": {"type": "Selector", "all": ["Node1"], "now": "Node1"}
            }
        }))?;
        proxies.proxies.get_mut("GroupA").unwrap().pending_members = true;
        let conn = Connection {
            id: "1".into(),
            diagnostics: club_core::engine::diagnostics::connection(&json!({
                "ruleIndex": 4,
                "timing": {"dnsStart": 100, "dnsEnd": 600},
                "dnsQueries": [101]
            })),
            ..Default::default()
        };

        let server_msgs = vec![
            ServerMsg::Event(Box::new(Event::Probe(
                7,
                ServiceId::EXIT,
                Report {
                    support: Support::Available,
                    country: Some("JP".into()),
                    ..Default::default()
                },
            ))),
            ServerMsg::Event(Box::new(Event::RefreshFailed(
                Page::TailscaleStatus,
                "boom".into(),
            ))),
            ServerMsg::Event(Box::new(Event::DnsActivity(batch))),
            ServerMsg::Event(Box::new(Event::Proxies(Arc::new(proxies)))),
            ServerMsg::Event(Box::new(Event::Connections(Arc::new(
                club_core::engine::api::Connections {
                    connections: vec![conn],
                    ..Default::default()
                },
            )))),
            ServerMsg::FocusWindow {
                page: Some(Page::Custom(5)),
            },
        ];

        for msg in server_msgs {
            write_msg(&mut server_io, &msg).await?;
        }

        // Verify each received message
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::Event(ev) => match *ev {
                Event::Probe(id, sid, report) => {
                    assert_eq!(id, 7);
                    assert_eq!(sid, ServiceId::EXIT);
                    assert_eq!(report.country.as_deref(), Some("JP"));
                }
                _ => panic!("expected Event::Probe"),
            },
            _ => panic!("expected ServerMsg::Event"),
        }
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::Event(ev) => match *ev {
                Event::RefreshFailed(page, err) => {
                    assert_eq!(page, Page::TailscaleStatus);
                    assert_eq!(err, "boom");
                }
                _ => panic!("expected Event::RefreshFailed"),
            },
            _ => panic!("expected ServerMsg::Event"),
        }
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::Event(ev) => match *ev {
                Event::DnsActivity(batch) => {
                    let mut idx = DnsIndex::default();
                    idx.extend(batch);
                    assert!(!idx.is_empty());
                    assert!(idx.recent().contains("#101"));
                }
                _ => panic!("expected Event::DnsActivity"),
            },
            _ => panic!("expected ServerMsg::Event"),
        }
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::Event(ev) => match *ev {
                Event::Proxies(p) => {
                    assert!(p.proxies["GroupA"].pending_members);
                }
                _ => panic!("expected Event::Proxies"),
            },
            _ => panic!("expected ServerMsg::Event"),
        }
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::Event(ev) => match *ev {
                Event::Connections(c) => {
                    let mut text = String::new();
                    c.connections[0]
                        .diagnostics
                        .append(&mut text, &DnsIndex::default());
                    assert!(text.contains("规则序号    5"));
                    assert!(text.contains("0.50 ms"));
                }
                _ => panic!("expected Event::Connections"),
            },
            _ => panic!("expected ServerMsg::Event"),
        }
        match read_msg::<_, ServerMsg>(&mut client_io).await?.unwrap() {
            ServerMsg::FocusWindow { page } => assert_eq!(page, Some(Page::Custom(5))),
            _ => panic!("expected FocusWindow"),
        }

        // Strict ServiceId still rejects "exit" for saved themes/filter-groups JSON.
        assert!(serde_json::to_string(&ServiceId::EXIT).is_err());
        assert!(serde_json::from_str::<ServiceId>("\"exit\"").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn oversized_frame_header_is_rejected() {
        let (mut tx, mut rx) = tokio::io::duplex(64);
        let bad_len = (MAX_FRAME_BYTES as u32) + 1;
        tx.write_all(&bad_len.to_le_bytes()).await.unwrap();
        let err = read_frame(&mut rx).await.unwrap_err();
        assert!(err.to_string().contains("超出上限"));
    }

    #[test]
    fn bootstrap_snapshot_tracks_speed_and_logs() {
        let mut snap = BootstrapSnapshot::default();
        for i in 0..(SPEED_HISTORY_CAP + 10) {
            snap.apply_event(&Event::Speed(Speed {
                up: i as u64,
                down: (i * 2) as u64,
            }));
        }
        assert_eq!(snap.history.len(), SPEED_HISTORY_CAP);
        assert_eq!(
            *snap.history.back().unwrap(),
            ((SPEED_HISTORY_CAP + 9) * 2) as u64
        );

        for i in 0..(LOG_HISTORY + 5) {
            snap.apply_event(&Event::Log(Log {
                time: "00:00:00".into(),
                level: "info".into(),
                text: format!("line {i}"),
            }));
        }
        assert_eq!(snap.logs.len(), LOG_HISTORY);
        assert_eq!(
            snap.logs.back().unwrap().text,
            format!("line {}", LOG_HISTORY + 4)
        );
    }
}
