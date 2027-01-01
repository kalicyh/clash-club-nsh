//! Resident daemon coordinator bridging `club_core::engine::service`,
//! local IPC clients (`club-protocol`), native OS tray, and [`UiSupervisor`].
use crate::{
    supervisor::{IdleExitPolicy, UiSupervisor},
    tray::{TrayCommand, TrayHandle, TrayState, format_tray_speed},
};
use anyhow::Result;
use club_core::engine::{
    events::{Action, Change, Event, Page},
    service::Client,
};
use club_protocol::{
    BootstrapSnapshot, ClientMsg, PROTOCOL_VERSION, ServerMsg, generate_session_token, read_msg,
    transport::{
        IpcListener, IpcStream, cleanup_session_files, endpoint_address, write_session_files,
    },
    verify_session_token, write_msg,
};
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};

pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub assets_dir: PathBuf,
    pub auto_spawn_ui: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonExit {
    Normal,
    RestartSelf,
}

enum IpcInbound {
    UiConnected {
        client_id: u64,
        page: Option<Page>,
        tx: mpsc::Sender<ServerMsg>,
    },
    UiDisconnected {
        client_id: u64,
    },
    Wake {
        page: Option<Page>,
    },
    Action {
        action: Box<Action>,
        ticket: Option<u64>,
    },
    ViewHint {
        page: Option<Page>,
    },
    WindowClosed,
    WindowVisible,
    QuitApp,
}

fn is_droppable_event(event: &Event) -> bool {
    matches!(
        event,
        Event::Speed(_)
            | Event::Summary(_)
            | Event::Connections(_)
            | Event::DnsActivity(_)
            | Event::Log(_)
    )
}

fn derive_tray_state(
    snapshot: &BootstrapSnapshot,
    core_pending: bool,
    switch_pending: bool,
) -> TrayState {
    let Some(status) = snapshot.status.as_ref() else {
        return TrayState {
            core_pending,
            switches_locked: core_pending || switch_pending,
            ..Default::default()
        };
    };
    let running = status.pid.is_some();
    let proxy = status.system_proxy;
    let tun = status.config.control["tun"]["enable"] == true;
    let mode = if running {
        status.config.control["mode"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    } else {
        String::new()
    };
    let tray_speed =
        !cfg!(target_os = "windows") && status.config.app["traySpeed"] == true && running;
    let speed_text = tray_speed.then(|| format_tray_speed(snapshot.speed.down, snapshot.speed.up));
    TrayState {
        running,
        proxy,
        tun,
        core_pending,
        switches_locked: core_pending || switch_pending,
        mode,
        speed_text,
    }
}

fn idle_policy_from_snapshot(snapshot: &BootstrapSnapshot) -> IdleExitPolicy {
    snapshot
        .status
        .as_ref()
        .map(|s| IdleExitPolicy::from_config(&s.config.app))
        .unwrap_or(IdleExitPolicy::Grace(crate::supervisor::DEFAULT_IDLE_EXIT))
}

fn spawn_client_connection(
    stream: IpcStream,
    client_id: u64,
    expected_token: Arc<String>,
    inbound_tx: mpsc::Sender<IpcInbound>,
) {
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let first = match tokio::time::timeout(
            Duration::from_secs(5),
            read_msg::<_, ClientMsg>(&mut reader),
        )
        .await
        {
            Ok(Ok(Some(msg))) => msg,
            _ => return,
        };

        match first {
            ClientMsg::Wake {
                protocol_version,
                token,
                page,
            } => {
                if protocol_version != PROTOCOL_VERSION
                    || !verify_session_token(&expected_token, &token)
                {
                    let _ = write_msg(
                        &mut writer,
                        &ServerMsg::Rejected {
                            reason: "IPC 认证失败或协议版本不匹配".into(),
                        },
                    )
                    .await;
                    return;
                }
                let _ = write_msg(&mut writer, &ServerMsg::WakeAck).await;
                let _ = inbound_tx.send(IpcInbound::Wake { page }).await;
            }
            ClientMsg::Hello {
                protocol_version,
                token,
                page,
                client_pid: _,
            } => {
                if protocol_version != PROTOCOL_VERSION
                    || !verify_session_token(&expected_token, &token)
                {
                    let _ = write_msg(
                        &mut writer,
                        &ServerMsg::Rejected {
                            reason: "IPC 认证失败或协议版本不匹配".into(),
                        },
                    )
                    .await;
                    return;
                }
                let (out_tx, mut out_rx) = mpsc::channel::<ServerMsg>(256);
                if inbound_tx
                    .send(IpcInbound::UiConnected {
                        client_id,
                        page,
                        tx: out_tx.clone(),
                    })
                    .await
                    .is_err()
                {
                    return;
                }

                let writer_task = tokio::spawn(async move {
                    while let Some(msg) = out_rx.recv().await {
                        let shutdown = matches!(msg, ServerMsg::ShutdownNow);
                        if write_msg(&mut writer, &msg).await.is_err() || shutdown {
                            break;
                        }
                    }
                });

                loop {
                    match read_msg::<_, ClientMsg>(&mut reader).await {
                        Ok(Some(ClientMsg::Action { action, ticket })) => {
                            if inbound_tx
                                .send(IpcInbound::Action { action, ticket })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Some(ClientMsg::ViewHint { page })) => {
                            if inbound_tx
                                .send(IpcInbound::ViewHint { page })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Some(ClientMsg::WindowClosed)) => {
                            if inbound_tx.send(IpcInbound::WindowClosed).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(ClientMsg::WindowVisible)) => {
                            if inbound_tx.send(IpcInbound::WindowVisible).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(ClientMsg::QuitApp)) => {
                            let _ = inbound_tx.send(IpcInbound::QuitApp).await;
                            break;
                        }
                        Ok(Some(ClientMsg::Ping { seq })) => {
                            let _ = out_tx.try_send(ServerMsg::Pong { seq });
                        }
                        Ok(Some(ClientMsg::Hello { .. } | ClientMsg::Wake { .. })) => {
                            // Ignore duplicate handshake frames.
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                writer_task.abort();
                let _ = inbound_tx
                    .send(IpcInbound::UiDisconnected { client_id })
                    .await;
            }
            _ => {
                let _ = write_msg(
                    &mut writer,
                    &ServerMsg::Rejected {
                        reason: "首帧必须为 Hello 或 Wake".into(),
                    },
                )
                .await;
            }
        }
    });
}

pub async fn run_daemon(
    config: DaemonConfig,
    tray: TrayHandle,
    mut tray_rx: mpsc::UnboundedReceiver<TrayCommand>,
    mut external_stop: watch::Receiver<bool>,
) -> Result<DaemonExit> {
    let endpoint = endpoint_address(&config.data_dir);
    let token = Arc::new(generate_session_token()?);
    let mut listener = IpcListener::bind(&endpoint)?;
    write_session_files(&config.data_dir, &endpoint, &token)?;

    let (service, mut events) = match Client::start(config.data_dir.clone(), config.assets_dir) {
        Ok(pair) => pair,
        Err(err) => {
            cleanup_session_files(&config.data_dir, &endpoint);
            return Err(err);
        }
    };

    let (inbound_tx, mut inbound_rx) = mpsc::channel::<IpcInbound>(128);
    let mut supervisor = UiSupervisor::new(config.auto_spawn_ui);
    let mut snapshot = BootstrapSnapshot::default();
    let mut last_tray = TrayState::default();
    let mut core_pending = false;
    let mut switch_pending = false;
    let mut next_client_id = 1u64;
    let mut exit_kind = DaemonExit::Normal;

    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let sync_tray = |snapshot: &BootstrapSnapshot,
                     core_pending: bool,
                     switch_pending: bool,
                     last: &mut TrayState,
                     tray: &TrayHandle| {
        let next = derive_tray_state(snapshot, core_pending, switch_pending);
        if next.menu_key() != last.menu_key() {
            tray.update_menu(&next);
        }
        if next.speed_text != last.speed_text {
            tray.update_speed(next.speed_text.as_deref());
        }
        *last = next;
    };

    loop {
        tokio::select! {
            biased;
            _ = async {
                let _ = external_stop.wait_for(|stopping| *stopping).await;
            } => {
                break;
            }
            accepted = listener.accept() => {
                if let Ok(stream) = accepted {
                    let id = next_client_id;
                    next_client_id = next_client_id.wrapping_add(1);
                    spawn_client_connection(
                        stream,
                        id,
                        Arc::clone(&token),
                        inbound_tx.clone(),
                    );
                }
            }
            maybe_event = events.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                snapshot.apply_event(&event);
                match &event {
                    Event::Busy(false) | Event::Ready(_) => {
                        core_pending = false;
                        switch_pending = false;
                        supervisor.on_policy_changed(idle_policy_from_snapshot(&snapshot));
                    }
                    Event::OpenWindow => {
                        let _ = supervisor.ensure_ui(None, &endpoint, &token).await;
                    }
                    Event::Approval(Some(_)) | Event::MeslChallenge(_) => {
                        let _ = supervisor.ensure_ui(None, &endpoint, &token).await;
                    }
                    Event::RestartApp => {
                        supervisor.send_msg(ServerMsg::Event(Box::new(event)), false).await;
                        exit_kind = if cfg!(target_os = "macos") {
                            DaemonExit::Normal
                        } else {
                            DaemonExit::RestartSelf
                        };
                        break;
                    }
                    Event::QuitForElevation => {
                        supervisor.send_msg(ServerMsg::Event(Box::new(event)), false).await;
                        exit_kind = DaemonExit::Normal;
                        break;
                    }
                    Event::Exited => {
                        break;
                    }
                    _ => {}
                }
                sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                let droppable = is_droppable_event(&event);
                supervisor
                    .send_msg(ServerMsg::Event(Box::new(event)), droppable)
                    .await;
            }
            maybe_ipc = inbound_rx.recv() => {
                let Some(msg) = maybe_ipc else { break };
                match msg {
                    IpcInbound::UiConnected { client_id, page, tx } => {
                        let pending_page = supervisor.on_connected(client_id, tx.clone());
                        let initial_page = pending_page.or(page);
                        let mut snap = snapshot.clone();
                        snap.initial_page = initial_page;
                        let welcome = ServerMsg::Welcome {
                            protocol_version: PROTOCOL_VERSION,
                            daemon_pid: std::process::id(),
                            snapshot: Box::new(snap),
                        };
                        if tx.send(welcome).await.is_err() {
                            supervisor.on_disconnected(client_id);
                        } else if initial_page.is_some() {
                            let _ = service.send(Action::View(initial_page));
                        }
                    }
                    IpcInbound::UiDisconnected { client_id } => {
                        if supervisor.on_disconnected(client_id) {
                            let _ = service.send(Action::View(None));
                        }
                    }
                    IpcInbound::Wake { page } => {
                        let _ = supervisor.ensure_ui(page, &endpoint, &token).await;
                    }
                    IpcInbound::Action { action, ticket } => {
                        match action.as_ref() {
                            Action::Start | Action::Stop | Action::Restart | Action::Reload => {
                                core_pending = true;
                                sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                            }
                            Action::SystemProxy(_) | Action::Tun(_) => {
                                switch_pending = true;
                                sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                            }
                            _ => {}
                        }
                        if let Err(err) = service.dispatch(*action, ticket) {
                            supervisor
                                .send_msg(
                                    ServerMsg::Event(Box::new(Event::Failure(format!("{err:#}")))),
                                    false,
                                )
                                .await;
                        }
                    }
                    IpcInbound::ViewHint { page } => {
                        let _ = service.send(Action::View(page));
                    }
                    IpcInbound::WindowClosed => {
                        let _ = service.send(Action::View(None));
                        supervisor.on_window_closed(idle_policy_from_snapshot(&snapshot));
                    }
                    IpcInbound::WindowVisible => {
                        supervisor.on_window_visible();
                    }
                    IpcInbound::QuitApp => {
                        break;
                    }
                }
            }
            maybe_tray = tray_rx.recv() => {
                let Some(cmd) = maybe_tray else { continue };
                match cmd {
                    TrayCommand::OpenWindow(page) => {
                        let _ = supervisor.ensure_ui(page, &endpoint, &token).await;
                    }
                    TrayCommand::ToggleCore => {
                        let running = snapshot.status.as_ref().is_some_and(|s| s.pid.is_some());
                        core_pending = true;
                        sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                        let _ = service.send(if running { Action::Stop } else { Action::Start });
                    }
                    TrayCommand::ToggleProxy => {
                        let proxy = snapshot.status.as_ref().is_some_and(|s| s.system_proxy);
                        switch_pending = true;
                        sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                        let _ = service.send(Action::SystemProxy(!proxy));
                    }
                    TrayCommand::ToggleTun => {
                        let tun = snapshot
                            .status
                            .as_ref()
                            .is_some_and(|s| s.config.control["tun"]["enable"] == true);
                        switch_pending = true;
                        sync_tray(&snapshot, core_pending, switch_pending, &mut last_tray, &tray);
                        let _ = supervisor.ensure_ui(None, &endpoint, &token).await;
                        let _ = service.send(Action::Tun(!tun));
                    }
                    TrayCommand::SetMode(mode) => {
                        let _ = service.send(Action::Change(Change::Set(json!({"mode": mode}))));
                    }
                    TrayCommand::Quit => {
                        break;
                    }
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    TrayCommand::SystemTerminate => {
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                supervisor.tick();
            }
        }
    }

    supervisor.shutdown().await;
    service.shutdown().await;
    cleanup_session_files(&config.data_dir, &endpoint);
    tray.stop();
    Ok(exit_kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use club_protocol::transport::{connect, read_session_files};

    #[tokio::test]
    async fn daemon_ipc_serves_welcome_wake_and_quit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let assets_dir = tmp.path().join("assets");
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&assets_dir)?;

        let (_tray_tx, tray_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);

        let daemon_handle = tokio::spawn(run_daemon(
            DaemonConfig {
                data_dir: data_dir.clone(),
                assets_dir,
                auto_spawn_ui: false,
            },
            TrayHandle::headless(),
            tray_rx,
            stop_rx,
        ));

        // Wait until session.key and socket are published.
        let mut session = None;
        for _ in 0..40 {
            if let Ok(pair) = read_session_files(&data_dir) {
                session = Some(pair);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (endpoint, token) = session.expect("daemon should publish session files");

        // 1. Wrong token is rejected.
        let mut bad = connect(&endpoint).await?;
        write_msg(
            &mut bad,
            &ClientMsg::Wake {
                protocol_version: PROTOCOL_VERSION,
                token: "wrong".into(),
                page: None,
            },
        )
        .await?;
        assert!(matches!(
            read_msg::<_, ServerMsg>(&mut bad).await?.unwrap(),
            ServerMsg::Rejected { .. }
        ));

        // 2. Valid Wake returns WakeAck.
        let mut wake = connect(&endpoint).await?;
        write_msg(
            &mut wake,
            &ClientMsg::Wake {
                protocol_version: PROTOCOL_VERSION,
                token: token.clone(),
                page: Some(Page::Proxies),
            },
        )
        .await?;
        assert!(matches!(
            read_msg::<_, ServerMsg>(&mut wake).await?.unwrap(),
            ServerMsg::WakeAck
        ));

        // 3. Valid Hello receives Welcome with daemon_pid and initial Ready status.
        let mut ui = connect(&endpoint).await?;
        write_msg(
            &mut ui,
            &ClientMsg::Hello {
                protocol_version: PROTOCOL_VERSION,
                token: token.clone(),
                page: Some(Page::Overview),
                client_pid: std::process::id(),
            },
        )
        .await?;
        let welcome = read_msg::<_, ServerMsg>(&mut ui).await?.unwrap();
        assert!(matches!(welcome, ServerMsg::Welcome { .. }));

        // Ping -> Pong round-trip.
        write_msg(&mut ui, &ClientMsg::Ping { seq: 42 }).await?;
        let mut saw_pong = false;
        for _ in 0..32 {
            match tokio::time::timeout(Duration::from_secs(2), read_msg::<_, ServerMsg>(&mut ui))
                .await??
            {
                Some(ServerMsg::Pong { seq: 42 }) => {
                    saw_pong = true;
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
        assert!(saw_pong, "expected Pong(42) from daemon");

        // 4. QuitApp cleanly stops the daemon and removes session files.
        write_msg(&mut ui, &ClientMsg::QuitApp).await?;
        let _ = stop_tx;
        let exit = tokio::time::timeout(Duration::from_secs(5), daemon_handle).await???;
        assert_eq!(exit, DaemonExit::Normal);
        assert!(read_session_files(&data_dir).is_err());
        Ok(())
    }
}
