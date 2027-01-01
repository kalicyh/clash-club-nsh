use anyhow::{Context, Result, anyhow};
use std::{path::PathBuf, sync::OnceLock};

static PROGRAM_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Records the executable path at startup before any in-place self-update
/// replaces or moves the binary on disk.
pub fn remember_program() {
    let _ = PROGRAM_PATH.get_or_init(|| std::env::current_exe().unwrap_or_default());
}

pub fn program_path() -> Result<PathBuf> {
    if let Some(path) = PROGRAM_PATH.get()
        && !path.as_os_str().is_empty()
    {
        return Ok(path.clone());
    }
    let path = std::env::current_exe().context("找不到当前可执行文件路径")?;
    let _ = PROGRAM_PATH.set(path.clone());
    Ok(path)
}

pub struct Launch {
    pub show_window: bool,
    pub start_core: bool,
    pub system_proxy: bool,
    pub tun: Option<bool>,
}

impl Launch {
    pub fn plan(app: &serde_json::Value, login: bool) -> Self {
        Self::plan_for(app, login, !cfg!(target_os = "windows"))
    }

    pub fn plan_for(app: &serde_json::Value, login: bool, supports_login_tun: bool) -> Self {
        let system_proxy = if login {
            app["loginSystemProxy"] == true
        } else {
            app["sysProxy"]["enable"] == true
        };
        let tun = login.then_some(supports_login_tun && app["loginTun"] == true);
        Self {
            show_window: !login || app["silentStart"] != true,
            start_core: app["autoStartCore"] == true
                || (login && (system_proxy || tun == Some(true))),
            system_proxy,
            tun,
        }
    }
}

#[cfg(any(not(target_os = "macos"), test))]
const LOGIN_ARG: &str = "--launch-at-login";

#[cfg(any(target_os = "windows", test))]
const ELEVATE_TUN_ARG: &str = "--enable-tun";

/// Windows UAC elevation relaunches the app with `--enable-tun` while the old
/// non-elevated instance is still shutting down (and `--apply-uwp-loopback`
/// runs as a short-lived elevated helper). Exempt those handoffs from
/// `single_instance` so the elevated process never forwards to the running
/// instance and terminates early; `Workspace::open_with_retry` coordinates the
/// lock handoff for `--enable-tun`.
#[cfg(any(target_os = "windows", test))]
pub fn single_instance_for_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    !args.into_iter().any(|arg| {
        let arg = arg.as_ref();
        arg == std::ffi::OsStr::new(ELEVATE_TUN_ARG)
            || arg == std::ffi::OsStr::new(crate::engine::uwp::HELPER_ARG)
    })
}

#[cfg(not(target_os = "macos"))]
fn launched_at_login_sync() -> bool {
    std::env::args_os().skip(1).any(|arg| arg == LOGIN_ARG)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn ClubObserveLogin();
    fn ClubLoginLaunchState() -> i32;
    fn ClubLoginItemEnabled() -> bool;
    fn ClubSetLoginItem(enabled: bool, error_out: *mut *mut std::ffi::c_char) -> bool;
}

#[cfg(target_os = "macos")]
pub fn observe_login() {
    // SAFETY: registers an AppKit notification observer before NSApplication runs.
    unsafe { ClubObserveLogin() }
}

/// Fast synchronous check used before creating the initial window.
/// Manual launches return `false` immediately so the window opens with zero delay.
pub fn maybe_launched_at_login() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: reads a process-wide atomic integer.
        unsafe { ClubLoginLaunchState() != 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        launched_at_login_sync()
    }
}

/// Asynchronous login-launch detection. Never blocks a Tokio worker thread.
pub async fn launched_at_login() -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            // SAFETY: reads a process-wide atomic integer.
            match unsafe { ClubLoginLaunchState() } {
                2 => return true,
                1 => return false,
                _ if Instant::now() >= deadline => return false,
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        launched_at_login_sync()
    }
}

pub fn is_enabled_sync() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: reads SMAppService.mainAppService.status.
        unsafe { ClubLoginItemEnabled() }
    }
    #[cfg(target_os = "windows")]
    {
        let Ok(exe) = program_path() else {
            return false;
        };
        let Ok(key) =
            windows_registry::CURRENT_USER.open(r"Software\Microsoft\Windows\CurrentVersion\Run")
        else {
            return false;
        };
        let Ok(current) = key.get_string(crate::APP_ID) else {
            return false;
        };
        mark_windows_run_value(&current, &exe).is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        let Some(path) = linux_autostart_path() else {
            return false;
        };
        let Ok(entry) = crate::storage::read_text(&path) else {
            return false;
        };
        let Ok(exe) = program_path() else {
            return false;
        };
        let exe_str = exe.to_string_lossy();
        entry
            .lines()
            .any(|line| line.starts_with("Exec=") && line.contains(exe_str.as_ref()))
            && !entry.lines().any(|line| {
                line.trim() == "Hidden=true" || line.trim() == "X-GNOME-Autostart-enabled=false"
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

pub async fn is_enabled() -> bool {
    tokio::task::spawn_blocking(is_enabled_sync)
        .await
        .unwrap_or(false)
}

pub async fn set_enabled(enabled: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || set_enabled_sync(enabled))
        .await
        .map_err(|e| anyhow!("更新登录项任务异常：{e}"))?
}

fn set_enabled_sync(enabled: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut err_ptr: *mut std::ffi::c_char = std::ptr::null_mut();
        // SAFETY: calls SMAppService.mainAppService register/unregister.
        let ok = unsafe { ClubSetLoginItem(enabled, &mut err_ptr) };
        if ok {
            return Ok(());
        }
        let message = if !err_ptr.is_null() {
            // SAFETY: caller-owned strdup allocation from Registration.m.
            unsafe {
                let s = std::ffi::CStr::from_ptr(err_ptr)
                    .to_string_lossy()
                    .into_owned();
                libc::free(err_ptr.cast());
                s
            }
        } else {
            "无法更新 macOS 登录项".to_owned()
        };
        Err(anyhow!(message))
    }
    #[cfg(target_os = "windows")]
    {
        let key = windows_registry::CURRENT_USER
            .options()
            .read()
            .write()
            .create(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
        if enabled {
            let exe = program_path()?;
            let command = format!("\"{}\"", exe.display());
            let marked = mark_windows_run_value(&command, &exe)?;
            key.set_string(crate::APP_ID, marked)?;
        } else {
            let _ = key.remove_value(crate::APP_ID);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let path = linux_autostart_path().context("找不到 Linux 自启动目录")?;
        if enabled {
            let exe = program_path()?;
            let raw = format!(
                "[Desktop Entry]\nType=Application\nName={}\nExec=\"{}\"\nTryExec={}\nX-GNOME-Autostart-enabled=true\n",
                crate::APP_NAME,
                exe.display(),
                exe.display()
            );
            let marked = mark_desktop_entry(&raw)?;
            crate::storage::atomic_write(&path, marked.as_bytes())?;
        } else if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = enabled;
        Err(anyhow!("当前平台不支持开机自启"))
    }
}

#[cfg(target_os = "linux")]
fn linux_autostart_path() -> Option<PathBuf> {
    Some(dirs::config_dir()?.join(format!("autostart/{}.desktop", crate::APP_ID)))
}

#[cfg(any(target_os = "linux", test))]
fn mark_desktop_entry(entry: &str) -> Result<String> {
    let mut found = false;
    let mut out = String::with_capacity(entry.len() + LOGIN_ARG.len() + 1);
    for segment in entry.split_inclusive('\n') {
        let (line, ending) = match segment.strip_suffix("\r\n") {
            Some(line) => (line, "\r\n"),
            None => match segment.strip_suffix('\n') {
                Some(line) => (line, "\n"),
                None => (segment, ""),
            },
        };
        if !found && let Some(command) = line.strip_prefix("Exec=") {
            let trimmed = command.trim_end();
            anyhow::ensure!(!trimmed.is_empty(), "登录项启动命令为空");
            found = true;
            out.push_str("Exec=");
            out.push_str(trimmed);
            if !trimmed.ends_with(&format!(" {LOGIN_ARG}")) {
                out.push(' ');
                out.push_str(LOGIN_ARG);
            }
            out.push_str(ending);
        } else {
            out.push_str(segment);
        }
    }
    anyhow::ensure!(found, "登录项缺少启动命令");
    Ok(out)
}

#[cfg(any(target_os = "windows", test))]
fn mark_windows_run_value(current: &str, exe: &std::path::Path) -> Result<String> {
    let command = format!("\"{}\"", exe.display());
    let marked = format!("{command} {LOGIN_ARG}");
    anyhow::ensure!(current == command || current == marked, "登录项已改变");
    anyhow::ensure!(marked.encode_utf16().count() <= 260, "登录项路径过长");
    Ok(marked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn login_switches_are_independent_of_manual_start() {
        for proxy in [true, false] {
            for tun in [true, false] {
                let app = json!({
                    "autoStartCore":false, "silentStart":true,
                    "loginSystemProxy":proxy, "loginTun":tun,
                    "sysProxy":{"enable":!proxy}
                });
                let login = Launch::plan_for(&app, true, true);
                assert!(!login.show_window);
                assert_eq!(login.start_core, proxy || tun);
                assert_eq!(login.system_proxy, proxy);
                assert_eq!(login.tun, Some(tun));
                let manual = Launch::plan_for(&app, false, true);
                assert!(manual.show_window);
                assert!(!manual.start_core);
                assert_eq!(manual.system_proxy, !proxy);
                assert_eq!(manual.tun, None);
            }
        }
    }

    #[test]
    fn windows_login_never_requests_unprivileged_tun() {
        let app = json!({
            "autoStartCore": false,
            "silentStart": true,
            "loginSystemProxy": false,
            "loginTun": true,
        });
        let win_login = Launch::plan_for(&app, true, false);
        assert!(!win_login.start_core);
        assert_eq!(win_login.tun, Some(false));
    }

    #[test]
    fn login_defaults_show_the_window_without_network_takeover() {
        let launch = Launch::plan_for(
            &json!({"autoStartCore":true,"sysProxy":{"enable":true}}),
            true,
            true,
        );
        assert!(launch.show_window && launch.start_core);
        assert!(!launch.system_proxy);
        assert_eq!(launch.tun, Some(false));
    }

    #[test]
    fn windows_single_instance_exempts_elevation_handoff() {
        assert!(single_instance_for_args(["--launch-at-login"]));
        assert!(single_instance_for_args::<[&str; 0], &str>([]));
        assert!(!single_instance_for_args(["--enable-tun"]));
        assert!(!single_instance_for_args([
            "--apply-uwp-loopback",
            "in.txt"
        ]));
    }

    #[test]
    fn login_marker_handles_quoted_and_first_line_desktop_commands() -> Result<()> {
        let entry = "[Desktop Entry]\nExec=\"/opt/Clash Club/app\"\nTryExec=/opt/Clash Club/app\n";
        let marked = mark_desktop_entry(entry)?;
        assert_eq!(
            marked,
            "[Desktop Entry]\nExec=\"/opt/Clash Club/app\" --launch-at-login\nTryExec=/opt/Clash Club/app\n"
        );
        assert_eq!(mark_desktop_entry(&marked)?, marked);
        assert_eq!(
            mark_desktop_entry("Exec=/usr/bin/clash-club\n")?,
            "Exec=/usr/bin/clash-club --launch-at-login\n"
        );
        assert!(mark_desktop_entry("[Desktop Entry]\nTryExec=app").is_err());
        assert!(mark_desktop_entry("[Desktop Entry]\nExec=\n").is_err());
        Ok(())
    }

    #[test]
    fn windows_run_marker_is_idempotent_and_bounded() -> Result<()> {
        let exe = std::path::Path::new(r"C:\Users\demo\AppData\Local\Clash Club\clash-club.exe");
        let bare = format!("\"{}\"", exe.display());
        let marked = mark_windows_run_value(&bare, exe)?;
        assert_eq!(marked, format!("{bare} --launch-at-login"));
        assert_eq!(mark_windows_run_value(&marked, exe)?, marked);
        assert!(mark_windows_run_value("\"C:\\other.exe\"", exe).is_err());
        let long = std::path::PathBuf::from(format!("C:\\{}\\clash-club.exe", "a".repeat(250)));
        assert!(mark_windows_run_value(&format!("\"{}\"", long.display()), &long).is_err());
        Ok(())
    }
}
