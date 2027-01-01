//! Client-side local IPC bridge connecting `clash-club-ui` to `club-daemon`,
//! plus [`ServiceLink`] so `ui::State` works seamlessly in both Remote daemon
//! mode and InProcess test/standalone mode.
use anyhow::{Context, Result, bail};
use club_core::engine::{
    events::{Action, Event, Page},
    service::Client,
};
use club_protocol::{
    BootstrapSnapshot, ClientMsg, PROTOCOL_VERSION, ServerMsg, read_msg,
    transport::{connect, read_session_files},
    write_msg,
};
use std::{io::BufRead, path::Path, sync::OnceLock, time::Duration};
use tokio::sync::{mpsc, watch};

#[derive(Clone, Debug)]
pub struct IpcConfig {
    pub endpoint: String,
    pub token: String,
}

static IPC_CONFIG: OnceLock<Option<IpcConfig>> = OnceLock::new();

/// Parses `--ipc`, `--ipc-token-stdin`, `--ipc-key`, and `--standalone` from
/// CLI arguments once at startup (before NSH enters the GUI event loop).
pub fn init_from_args() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--standalone") {
        let _ = IPC_CONFIG.set(None);
        return false;
    }

    let mut endpoint: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut token_stdin = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ipc" => {
                if let Some(val) = args.get(i + 1) {
                    endpoint = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--ipc-key" => {
                if let Some(val) = args.get(i + 1) {
                    key_path = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            "--ipc-token-stdin" => {
                token_stdin = true;
            }
            _ => {}
        }
        i += 1;
    }

    let cfg = if let Some(ep) = endpoint {
        let token = if token_stdin {
            read_token_from_stdin().unwrap_or_default()
        } else if let Some(path) = key_path {
            std::fs::read_to_string(path)
                .map(|s| s.trim().to_owned())
                .unwrap_or_default()
        } else {
            club_core::storage::data_dir()
                .ok()
                .and_then(|dir| read_session_files(&dir).ok())
                .map(|(_, tok)| tok)
                .unwrap_or_default()
        };
        if !token.is_empty() {
            Some(IpcConfig {
                endpoint: ep,
                token,
            })
        } else {
            None
        }
    } else {
        // Opportunistically attach to a running daemon if launched directly.
        club_core::storage::data_dir()
            .ok()
            .and_then(|dir| discover_running_daemon(&dir))
    };

    let remote = cfg.is_some();
    let _ = IPC_CONFIG.set(cfg);
    remote
}

fn read_token_from_stdin() -> Option<String> {
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line).ok()?;
    let trimmed = line.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn discover_running_daemon(data_dir: &Path) -> Option<IpcConfig> {
    let (endpoint, token) = read_session_files(data_dir).ok()?;
    // Probe whether the socket is actively listening so standalone launches
    // without a running daemon cleanly fall back to InProcess mode.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let reachable = rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(250), connect(&endpoint))
            .await
            .is_ok_and(|res| res.is_ok())
    });
    reachable.then_some(IpcConfig { endpoint, token })
}

pub fn config() -> Option<IpcConfig> {
    IPC_CONFIG.get().and_then(Clone::clone)
}

pub fn is_remote_mode() -> bool {
    config().is_some()
}

pub enum IpcIncoming {
    Event(Box<Event>),
    FocusWindow(Option<Page>),
    ShutdownNow,
    Disconnected,
}

#[derive(Clone)]
pub struct IpcClient {
    out: mpsc::Sender<ClientMsg>,
    closed: watch::Receiver<bool>,
}

impl IpcClient {
    /// Connects to `club-daemon`, completes the authenticated `Hello`/`Welcome`
    /// handshake synchronously (bounded to 5s), and starts a lightweight
    /// background reader/writer thread.
    pub fn connect(
        cfg: IpcConfig,
        initial_page: Option<Page>,
    ) -> Result<(Self, BootstrapSnapshot, mpsc::Receiver<IpcIncoming>)> {
        let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(128);
        let (in_tx, in_rx) = mpsc::channel::<IpcIncoming>(128);
        let (closed_tx, closed_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<BootstrapSnapshot>>();

        std::thread::Builder::new()
            .name("club-ipc".into())
            .spawn(move || {
                let run = || -> Result<()> {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(async move {
                        let stream = match tokio::time::timeout(
                            Duration::from_secs(5),
                            connect(&cfg.endpoint),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(e)) => {
                                let _ = ready_tx.send(Err(e));
                                return Ok(());
                            }
                            Err(_) => {
                                let _ = ready_tx.send(Err(anyhow::anyhow!("连接守护进程超时")));
                                return Ok(());
                            }
                        };
                        let (mut reader, mut writer) = tokio::io::split(stream);
                        let hello = ClientMsg::Hello {
                            protocol_version: PROTOCOL_VERSION,
                            token: cfg.token,
                            page: initial_page,
                            client_pid: std::process::id(),
                        };
                        if let Err(e) = write_msg(&mut writer, &hello).await {
                            let _ = ready_tx.send(Err(e));
                            return Ok(());
                        }
                        let welcome = match tokio::time::timeout(
                            Duration::from_secs(5),
                            read_msg::<_, ServerMsg>(&mut reader),
                        )
                        .await
                        {
                            Ok(Ok(Some(ServerMsg::Welcome {
                                protocol_version,
                                snapshot,
                                ..
                            }))) => {
                                if protocol_version != PROTOCOL_VERSION {
                                    let _ = ready_tx.send(Err(anyhow::anyhow!(
                                        "守护进程协议版本不匹配 ({protocol_version} != {PROTOCOL_VERSION})"
                                    )));
                                    return Ok(());
                                }
                                *snapshot
                            }
                            Ok(Ok(Some(ServerMsg::Rejected { reason }))) => {
                                let _ = ready_tx.send(Err(anyhow::anyhow!(reason)));
                                return Ok(());
                            }
                            Ok(Ok(_)) => {
                                let _ = ready_tx.send(Err(anyhow::anyhow!("守护进程握手响应异常")));
                                return Ok(());
                            }
                            Ok(Err(e)) => {
                                let _ = ready_tx.send(Err(e));
                                return Ok(());
                            }
                            Err(_) => {
                                let _ = ready_tx.send(Err(anyhow::anyhow!("等待守护进程握手超时")));
                                return Ok(());
                            }
                        };
                        let _ = ready_tx.send(Ok(welcome));

                        let writer_task = tokio::spawn(async move {
                            while let Some(msg) = out_rx.recv().await {
                                if write_msg(&mut writer, &msg).await.is_err() {
                                    break;
                                }
                            }
                        });

                        loop {
                            match read_msg::<_, ServerMsg>(&mut reader).await {
                                Ok(Some(ServerMsg::Event(event))) => {
                                    if in_tx.send(IpcIncoming::Event(event)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(Some(ServerMsg::FocusWindow { page })) => {
                                    if in_tx.send(IpcIncoming::FocusWindow(page)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(Some(ServerMsg::ShutdownNow)) => {
                                    let _ = in_tx.send(IpcIncoming::ShutdownNow).await;
                                    break;
                                }
                                Ok(Some(ServerMsg::Pong { .. } | ServerMsg::WakeAck)) => {}
                                Ok(Some(ServerMsg::Welcome { .. } | ServerMsg::Rejected { .. })) => {
                                    break;
                                }
                                Ok(None) | Err(_) => {
                                    let _ = in_tx.send(IpcIncoming::Disconnected).await;
                                    break;
                                }
                            }
                        }
                        writer_task.abort();
                        Ok(())
                    })
                };
                let _ = run();
                let _ = closed_tx.send(true);
            })
            .context("无法启动 IPC 客户端线程")?;

        let snapshot = match ready_rx.recv() {
            Ok(Ok(snap)) => snap,
            Ok(Err(err)) => return Err(err),
            Err(_) => bail!("IPC 客户端握手线程异常终止"),
        };
        Ok((
            Self {
                out: out_tx,
                closed: closed_rx,
            },
            snapshot,
            in_rx,
        ))
    }

    pub fn dispatch(&self, action: Action, ticket: Option<u64>) -> Result<()> {
        self.out
            .try_send(ClientMsg::Action {
                action: Box::new(action),
                ticket,
            })
            .map_err(|_| anyhow::anyhow!("后台守护进程正忙或已断开连接"))
    }

    pub fn send_msg(&self, msg: ClientMsg) {
        let _ = self.out.try_send(msg);
    }

    pub async fn wait_closed(&self, timeout: Duration) {
        let mut rx = self.closed.clone();
        let _ = tokio::time::timeout(timeout, rx.wait_for(|done| *done)).await;
    }
}

/// Unified handle bridging `ui::State` to either an in-process `club-core`
/// [`Client`] (tests / standalone dev) or a remote `club-daemon` [`IpcClient`].
#[derive(Clone)]
pub enum ServiceLink {
    InProcess(Client),
    Remote(IpcClient),
}

impl ServiceLink {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }

    pub fn send(&self, cmd: Action) -> Result<()> {
        self.dispatch(cmd, None)
    }

    pub fn dispatch(&self, cmd: Action, ticket: Option<u64>) -> Result<()> {
        match self {
            Self::InProcess(c) => c.dispatch(cmd, ticket),
            Self::Remote(r) => r.dispatch(cmd, ticket),
        }
    }

    pub fn notify_window_closed(&self) {
        if let Self::Remote(r) = self {
            r.send_msg(ClientMsg::WindowClosed);
        }
    }

    pub fn notify_window_visible(&self) {
        if let Self::Remote(r) = self {
            r.send_msg(ClientMsg::WindowVisible);
        }
    }

    /// Explicitly requests full application quit (stops Concord, releases
    /// proxy/TUN, and terminates the daemon in Remote mode).
    pub async fn quit_app(&self) {
        match self {
            Self::InProcess(c) => c.shutdown().await,
            Self::Remote(r) => {
                r.send_msg(ClientMsg::QuitApp);
                r.wait_closed(Duration::from_secs(4)).await;
            }
        }
    }

    /// Called when the UI process itself is exiting. In Remote mode, exits
    /// silently without shutting down `club-daemon` so background proxy keeps
    /// running.
    pub async fn detach_or_shutdown(&self) {
        if let Self::InProcess(c) = self {
            c.shutdown().await;
        }
    }
}
