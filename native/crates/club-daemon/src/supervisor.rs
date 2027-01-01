//! On-demand lifecycle manager for the ephemeral `clash-club-ui` child process.
use anyhow::{Context, Result};
use club_core::engine::events::Page;
use club_protocol::ServerMsg;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    sync::mpsc,
};

const SPAWN_DEBOUNCE: Duration = Duration::from_secs(10);
const REAP_KILL_GRACE: Duration = Duration::from_secs(3);
const SHUTDOWN_WAIT: Duration = Duration::from_millis(1500);
pub const DEFAULT_IDLE_EXIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleExitPolicy {
    Immediate,
    Grace(Duration),
    Never,
}

impl IdleExitPolicy {
    pub fn from_config(app: &serde_json::Value) -> Self {
        match app["uiIdleExit"].as_str() {
            Some("immediate") => Self::Immediate,
            Some("never") => Self::Never,
            _ => Self::Grace(DEFAULT_IDLE_EXIT),
        }
    }

    pub fn deadline(self, now: Instant) -> Option<Instant> {
        match self {
            Self::Immediate => Some(now),
            Self::Grace(d) => Some(now + d),
            Self::Never => None,
        }
    }
}

/// Resolves the `clash-club-ui` executable path relative to `clash-club`.
pub fn locate_ui_binary() -> Result<PathBuf> {
    if let Some(override_bin) = std::env::var_os("CLUB_UI_BIN") {
        let path = PathBuf::from(override_bin);
        if path.is_file() {
            return Ok(path);
        }
    }
    let exe = club_core::login::program_path().context("无法定位当前守护进程路径")?;
    locate_ui_binary_from(&exe).with_context(|| {
        format!(
            "找不到界面进程 clash-club-ui（参考路径：{}）",
            exe.display()
        )
    })
}

pub(crate) fn locate_ui_binary_from(daemon_exe: &Path) -> Option<PathBuf> {
    let dir = daemon_exe.parent()?;
    #[cfg(target_os = "macos")]
    {
        if let Some(contents) = dir.parent() {
            let helper = contents.join("Helpers/Clash Club UI.app/Contents/MacOS/clash-club-ui");
            if helper.is_file() {
                return Some(helper);
            }
        }
    }
    let sibling = dir.join(if cfg!(windows) {
        "clash-club-ui.exe"
    } else {
        "clash-club-ui"
    });
    sibling.is_file().then_some(sibling)
}

struct ConnectedUi {
    client_id: u64,
    tx: mpsc::Sender<ServerMsg>,
    window_open: bool,
    reap_at: Option<Instant>,
}

pub struct UiSupervisor {
    child: Option<Child>,
    spawning_since: Option<Instant>,
    pending_page: Option<Page>,
    connected: Option<ConnectedUi>,
    killing_deadline: Option<Instant>,
    auto_spawn: bool,
}

impl UiSupervisor {
    pub fn new(auto_spawn: bool) -> Self {
        Self {
            child: None,
            spawning_since: None,
            pending_page: None,
            connected: None,
            killing_deadline: None,
            auto_spawn,
        }
    }

    #[cfg(test)]
    pub fn is_connected(&self) -> bool {
        self.connected.is_some()
    }

    fn reap_exited_child(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Ok(Some(_status)) = child.try_wait()
        {
            self.child = None;
            self.spawning_since = None;
            self.killing_deadline = None;
        }
    }

    /// Ensures a UI process is running and focused on `page` (if given).
    pub async fn ensure_ui(
        &mut self,
        page: Option<Page>,
        endpoint: &str,
        token: &str,
    ) -> Result<()> {
        self.reap_exited_child();

        if let Some(conn) = self.connected.as_mut() {
            conn.window_open = true;
            conn.reap_at = None;
            self.killing_deadline = None;
            if conn.tx.try_send(ServerMsg::FocusWindow { page }).is_ok() {
                return Ok(());
            }
            // Channel closed — stale connection; drop and respawn below.
            self.connected = None;
        }

        if !self.auto_spawn {
            return Ok(());
        }

        if self.child.is_some()
            && self
                .spawning_since
                .is_some_and(|at| at.elapsed() < SPAWN_DEBOUNCE)
        {
            if page.is_some() {
                self.pending_page = page;
            }
            return Ok(());
        }

        // Previous child hung or failed to connect; clean up before spawning fresh.
        if let Some(mut stale) = self.child.take() {
            let _ = stale.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(300), stale.wait()).await;
        }

        let ui_bin = locate_ui_binary()?;
        let mut cmd = Command::new(&ui_bin);
        cmd.arg("--ipc")
            .arg(endpoint)
            .arg("--ipc-token-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("无法启动界面进程: {}", ui_bin.display()))?;
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{token}\n");
            let _ = stdin.write_all(line.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        self.child = Some(child);
        self.spawning_since = Some(Instant::now());
        self.pending_page = page;
        self.killing_deadline = None;
        Ok(())
    }

    /// Registers a newly authenticated UI IPC connection, returning any pending
    /// initial page requested before the UI connected.
    pub fn on_connected(&mut self, client_id: u64, tx: mpsc::Sender<ServerMsg>) -> Option<Page> {
        if let Some(old) = self.connected.take()
            && old.client_id != client_id
        {
            let _ = old.tx.try_send(ServerMsg::ShutdownNow);
        }
        self.connected = Some(ConnectedUi {
            client_id,
            tx,
            window_open: true,
            reap_at: None,
        });
        self.spawning_since = None;
        self.killing_deadline = None;
        self.pending_page.take()
    }

    pub fn on_disconnected(&mut self, client_id: u64) -> bool {
        if self
            .connected
            .as_ref()
            .is_some_and(|c| c.client_id == client_id)
        {
            self.connected = None;
            return true;
        }
        false
    }

    pub fn on_window_closed(&mut self, policy: IdleExitPolicy) {
        if let Some(conn) = self.connected.as_mut() {
            conn.window_open = false;
            conn.reap_at = policy.deadline(Instant::now());
        }
    }

    pub fn on_window_visible(&mut self) {
        if let Some(conn) = self.connected.as_mut() {
            conn.window_open = true;
            conn.reap_at = None;
        }
    }

    pub fn on_policy_changed(&mut self, policy: IdleExitPolicy) {
        if let Some(conn) = self.connected.as_mut()
            && !conn.window_open
        {
            conn.reap_at = policy.deadline(Instant::now());
        }
    }

    /// Sends a [`ServerMsg`] to the connected UI without letting a stalled UI
    /// block the daemon event loop.
    pub async fn send_msg(&mut self, msg: ServerMsg, droppable: bool) {
        let Some(conn) = self.connected.as_ref() else {
            return;
        };
        if droppable {
            match conn.tx.try_send(msg) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.connected = None;
                }
            }
            return;
        }
        match tokio::time::timeout(Duration::from_millis(500), conn.tx.send(msg)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => {
                // Disconnected or completely wedged; disconnect so next wake spawns fresh.
                self.connected = None;
            }
        }
    }

    /// Periodic maintenance: reap exited children and enforce the post-close
    /// idle grace period.
    pub fn tick(&mut self) {
        self.reap_exited_child();
        let now = Instant::now();

        if let Some(deadline) = self.killing_deadline
            && now >= deadline
        {
            if let Some(child) = self.child.as_mut() {
                let _ = child.start_kill();
            }
            self.killing_deadline = None;
        }

        let should_reap = self
            .connected
            .as_ref()
            .is_some_and(|c| !c.window_open && c.reap_at.is_some_and(|at| now >= at));
        if should_reap && let Some(conn) = self.connected.take() {
            let _ = conn.tx.try_send(ServerMsg::ShutdownNow);
            if self.child.is_some() {
                self.killing_deadline = Some(now + REAP_KILL_GRACE);
            }
        }
    }

    /// Gracefully terminates the UI process during daemon shutdown.
    pub async fn shutdown(&mut self) {
        if let Some(conn) = self.connected.take() {
            let _ = conn.tx.try_send(ServerMsg::ShutdownNow);
        }
        if let Some(mut child) = self.child.take()
            && tokio::time::timeout(SHUTDOWN_WAIT, child.wait())
                .await
                .is_err()
        {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
        self.spawning_since = None;
        self.killing_deadline = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn idle_exit_policy_parses_defaults_and_variants() {
        assert_eq!(
            IdleExitPolicy::from_config(&json!({})),
            IdleExitPolicy::Grace(DEFAULT_IDLE_EXIT)
        );
        assert_eq!(
            IdleExitPolicy::from_config(&json!({"uiIdleExit": "30s"})),
            IdleExitPolicy::Grace(DEFAULT_IDLE_EXIT)
        );
        assert_eq!(
            IdleExitPolicy::from_config(&json!({"uiIdleExit": "immediate"})),
            IdleExitPolicy::Immediate
        );
        assert_eq!(
            IdleExitPolicy::from_config(&json!({"uiIdleExit": "never"})),
            IdleExitPolicy::Never
        );
    }

    #[test]
    fn locate_ui_binary_finds_sibling_and_macos_helper() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let sibling_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&sibling_dir)?;
        let daemon = sibling_dir.join(if cfg!(windows) {
            "clash-club.exe"
        } else {
            "clash-club"
        });
        let ui = sibling_dir.join(if cfg!(windows) {
            "clash-club-ui.exe"
        } else {
            "clash-club-ui"
        });
        std::fs::write(&daemon, b"")?;
        std::fs::write(&ui, b"")?;
        assert_eq!(locate_ui_binary_from(&daemon), Some(ui));

        #[cfg(target_os = "macos")]
        {
            let contents = tmp.path().join("Clash Club.app/Contents");
            let mac_daemon = contents.join("MacOS/clash-club");
            let mac_ui = contents.join("Helpers/Clash Club UI.app/Contents/MacOS/clash-club-ui");
            std::fs::create_dir_all(mac_daemon.parent().unwrap())?;
            std::fs::create_dir_all(mac_ui.parent().unwrap())?;
            std::fs::write(&mac_daemon, b"")?;
            std::fs::write(&mac_ui, b"")?;
            assert_eq!(locate_ui_binary_from(&mac_daemon), Some(mac_ui));
        }
        Ok(())
    }

    #[tokio::test]
    async fn supervisor_reaps_closed_window_after_grace_and_cancels_on_reopen() {
        let mut sup = UiSupervisor::new(false);
        let (tx, mut rx) = mpsc::channel(8);
        sup.on_connected(1, tx);

        // Window closes with 40ms grace; reopening before expiry cancels reap.
        sup.on_window_closed(IdleExitPolicy::Grace(Duration::from_millis(40)));
        sup.on_window_visible();
        tokio::time::sleep(Duration::from_millis(60)).await;
        sup.tick();
        assert!(sup.is_connected());
        assert!(rx.try_recv().is_err());

        // Window closes with Immediate policy -> tick sends ShutdownNow.
        sup.on_window_closed(IdleExitPolicy::Immediate);
        sup.tick();
        assert!(!sup.is_connected());
        assert!(matches!(rx.try_recv(), Ok(ServerMsg::ShutdownNow)));
    }
}
