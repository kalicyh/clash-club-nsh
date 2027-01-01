//! Minimal OS-native system tray with zero GUI framework (`nsh-core` / GTK4)
//! linkage.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use club_core::engine::events::Page;
use tokio::sync::mpsc;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayState {
    pub running: bool,
    pub proxy: bool,
    pub tun: bool,
    pub core_pending: bool,
    pub switches_locked: bool,
    pub mode: String,
    pub speed_text: Option<String>,
}

impl TrayState {
    pub fn menu_key(&self) -> (bool, bool, bool, bool, bool, &str) {
        (
            self.running,
            self.proxy,
            self.tun,
            self.core_pending,
            self.switches_locked,
            self.mode.as_str(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    OpenWindow(Option<Page>),
    ToggleCore,
    ToggleProxy,
    ToggleTun,
    SetMode(String),
    Quit,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    SystemTerminate,
}

#[derive(Clone)]
pub struct TrayHandle {
    #[cfg(target_os = "macos")]
    inner: macos::MacTrayHandle,
    #[cfg(target_os = "windows")]
    inner: windows::WinTrayHandle,
    #[cfg(target_os = "linux")]
    inner: linux::LinuxTrayHandle,
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    _unsupported: (),
}

impl TrayHandle {
    pub fn headless() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                inner: macos::MacTrayHandle::headless(),
            }
        }
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: windows::WinTrayHandle::headless(),
            }
        }
        #[cfg(target_os = "linux")]
        {
            Self {
                inner: linux::LinuxTrayHandle::headless(),
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Self { _unsupported: () }
        }
    }

    pub fn update_menu(&self, state: &TrayState) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.inner.update_menu(state);
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        let _ = state;
    }

    pub fn update_speed(&self, speed_text: Option<&str>) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.inner.update_speed(speed_text);
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        let _ = speed_text;
    }

    pub fn stop(&self) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.inner.stop();
    }
}

/// Initializes the platform tray on the main thread and returns the handle plus
/// a runner closure that blocks the main thread until [`TrayHandle::stop`] is
/// called.
pub fn init(tx: mpsc::UnboundedSender<TrayCommand>) -> (TrayHandle, Box<dyn FnOnce()>) {
    #[cfg(target_os = "macos")]
    {
        let (inner, runner) = macos::init(tx);
        (TrayHandle { inner }, Box::new(runner))
    }
    #[cfg(target_os = "windows")]
    {
        let (inner, runner) = windows::init(tx);
        (TrayHandle { inner }, Box::new(runner))
    }
    #[cfg(target_os = "linux")]
    {
        let (inner, runner) = linux::init(tx);
        (TrayHandle { inner }, Box::new(runner))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = tx;
        (Self::headless(), Box::new(|| {}))
    }
}

/// Formats byte rates identically to `native/src/ui/style.rs::rate`.
pub fn format_rate(bytes_per_sec: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes_per_sec as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes_per_sec} B/s")
    } else {
        format!("{v:.1} {}/s", units[i])
    }
}

pub fn format_tray_speed(down: u64, up: u64) -> String {
    format!(" ↓ {}  ↑ {}", format_rate(down), format_rate(up))
}
