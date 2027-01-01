//! On-demand privilege detection and elevation for Windows and Linux TUN mode.
#[cfg(target_os = "windows")]
use anyhow::Context;
use anyhow::{Result, bail, ensure};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(any(target_os = "linux", test))]
const REQUIRED_CAPS: [&str; 3] = ["cap_net_admin", "cap_net_bind_service", "cap_net_raw"];
#[cfg(target_os = "linux")]
const CAP_SPEC: &str = "cap_net_admin,cap_net_bind_service,cap_net_raw=+ep";

#[cfg(any(target_os = "linux", test))]
fn has_required_caps(output: &str) -> bool {
    let mut granted = std::collections::HashSet::new();
    for line in output.lines() {
        // getcap formats: `<path> <caps>` (modern) or `<path> = <caps>` (older).
        let Some(rest) = line.split_once(' ').map(|(_, r)| r.trim()) else {
            continue;
        };
        let rest = rest.strip_prefix('=').map(str::trim).unwrap_or(rest);
        for clause in rest.split_whitespace() {
            let lower = clause.to_ascii_lowercase();
            let Some((caps, flags)) = lower.split_once('=').or_else(|| lower.split_once('+'))
            else {
                continue;
            };
            if flags.contains('e') && flags.contains('p') {
                for cap in caps.split(',') {
                    granted.insert(cap.to_owned());
                }
            }
        }
    }
    REQUIRED_CAPS.iter().all(|cap| granted.contains(*cap))
}

#[cfg(target_os = "linux")]
fn find_tool(candidates: &[&str], fallback: &str) -> String {
    candidates
        .iter()
        .find(|p| Path::new(p).is_file())
        .copied()
        .unwrap_or(fallback)
        .to_owned()
}

#[cfg(target_os = "linux")]
pub(super) fn authorized(binary: &Path) -> bool {
    if cfg!(test) {
        return false;
    }
    // SAFETY: geteuid is always safe to call and has no preconditions.
    if unsafe { libc::geteuid() == 0 } {
        return true;
    }
    let getcap = find_tool(
        &["/usr/sbin/getcap", "/sbin/getcap", "/usr/bin/getcap"],
        "getcap",
    );
    std::process::Command::new(getcap)
        .arg(binary)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| has_required_caps(&String::from_utf8_lossy(&o.stdout)))
}

#[cfg(target_os = "linux")]
pub(super) async fn authorize(binary: PathBuf) -> Result<()> {
    ensure!(!cfg!(test), "测试环境不触发管理员授权");
    if authorized(&binary) {
        return Ok(());
    }
    let setcap = find_tool(
        &[
            "/usr/sbin/setcap",
            "/sbin/setcap",
            "/usr/bin/setcap",
            "/bin/setcap",
        ],
        "setcap",
    );
    let output = match tokio::process::Command::new("pkexec")
        .arg(&setcap)
        .arg(CAP_SPEC)
        .arg(&binary)
        .output()
        .await
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "未找到 pkexec，请在终端运行：sudo setcap {CAP_SPEC} {}",
                binary.display()
            )
        }
        Err(error) => return Err(error.into()),
    };
    if matches!(output.status.code(), Some(126 | 127)) {
        bail!("已取消管理员授权");
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.is_empty() {
            bail!("无法为内核授予网络权限");
        }
        bail!("无法为内核授予网络权限：{stderr}");
    }
    ensure!(
        authorized(&binary),
        "网络权限授权未生效，请确认内核所在文件系统支持 capabilities"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
pub(super) fn authorized(_binary: &Path) -> bool {
    if cfg!(test) {
        return false;
    }
    use std::mem::size_of;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; OpenProcessToken writes
    // a valid handle to `token` on success which we close before returning.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: `token` is a valid TOKEN_QUERY handle and `elevation` matches TokenElevation.
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    // SAFETY: `token` was opened by OpenProcessToken above.
    unsafe {
        CloseHandle(token);
    }
    info_ok != 0 && elevation.TokenIsElevated != 0
}

#[cfg(target_os = "windows")]
fn encode_wide_nul(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::{iter::once, os::windows::ffi::OsStrExt};
    s.encode_wide().chain(once(0)).collect()
}

/// Runs `f` inside a single-threaded COM apartment (STA), which Microsoft
/// requires for `ShellExecuteW` / `ShellExecuteExW` shell verb activation.
#[cfg(target_os = "windows")]
pub(crate) fn with_com_sta<T>(f: impl FnOnce() -> T) -> T {
    use windows_sys::Win32::{
        Foundation::{S_FALSE, S_OK},
        System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
        },
    };
    // SAFETY: Initializes STA COM on the current thread and pairs CoUninitialize
    // only when CoInitializeEx succeeded (S_OK or S_FALSE).
    let hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let result = f();
    if hr == S_OK || hr == S_FALSE {
        // SAFETY: Matched with the successful CoInitializeEx call above.
        unsafe {
            CoUninitialize();
        }
    }
    result
}

/// Invokes `ShellExecuteExW` synchronously inside a COM STA apartment so
/// DDE/AppX handlers finish activating before COM uninitializes.
#[cfg(target_os = "windows")]
pub(crate) fn shell_execute_sync(
    verb: &str,
    file: &std::ffi::OsStr,
    params: Option<&std::ffi::OsStr>,
    show: i32,
) -> std::result::Result<(), u32> {
    use std::{ffi::OsStr, mem::size_of};
    use windows_sys::Win32::{
        Foundation::GetLastError,
        UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW},
    };
    with_com_sta(|| {
        let verb_w = encode_wide_nul(OsStr::new(verb));
        let file_w = encode_wide_nul(file);
        let params_w = params.map(encode_wide_nul);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC,
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: params_w.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            nShow: show,
            ..Default::default()
        };
        // SAFETY: All UTF-16 buffers outlive the ShellExecuteExW call and cbSize matches.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: GetLastError is always safe to call after a failed Win32 API.
            Err(unsafe { GetLastError() })
        }
    })
}

/// Launches a process via `ShellExecuteExW` (e.g. `"runas"` helper) inside COM
/// STA, waits up to `timeout_ms`, and returns its exit code.
#[cfg(target_os = "windows")]
pub(crate) fn shell_execute_wait(
    verb: &str,
    file: &std::ffi::OsStr,
    params: Option<&std::ffi::OsStr>,
    show: i32,
    timeout_ms: u32,
) -> Result<u32> {
    use std::{ffi::OsStr, mem::size_of};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, GetLastError, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        },
        System::Threading::{GetExitCodeProcess, WaitForSingleObject},
        UI::Shell::{
            SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        },
    };
    with_com_sta(|| {
        let verb_w = encode_wide_nul(OsStr::new(verb));
        let file_w = encode_wide_nul(file);
        let params_w = params.map(encode_wide_nul);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: params_w.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            nShow: show,
            ..Default::default()
        };
        // SAFETY: All UTF-16 buffers outlive ShellExecuteExW and cbSize matches.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            // SAFETY: GetLastError reads this thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED || code == ERROR_ACCESS_DENIED {
                bail!("已取消管理员授权");
            }
            bail!("无法启动提权操作（错误码 {code}）");
        }
        if info.hProcess.is_null() {
            bail!("未能获取提权进程句柄");
        }
        // SAFETY: info.hProcess is a valid process handle owned by us and closed below.
        let wait = unsafe { WaitForSingleObject(info.hProcess, timeout_ms) };
        let mut exit_code = 1u32;
        let got_code = if wait == WAIT_OBJECT_0 {
            // SAFETY: info.hProcess is still open.
            unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) != 0 }
        } else {
            false
        };
        // SAFETY: Close the owned handle returned by SEE_MASK_NOCLOSEPROCESS.
        unsafe {
            CloseHandle(info.hProcess);
        }
        if wait == WAIT_TIMEOUT {
            bail!("等待管理员操作超时");
        }
        ensure!(wait == WAIT_OBJECT_0 && got_code, "无法获取管理员操作结果");
        Ok(exit_code)
    })
}

#[cfg(target_os = "windows")]
pub(super) async fn relaunch_elevated() -> Result<()> {
    ensure!(!cfg!(test), "测试环境不触发 UAC 提权");
    let exe = std::env::current_exe().context("无法获取当前程序路径")?;
    tokio::task::spawn_blocking(move || {
        use std::ffi::OsStr;
        use windows_sys::Win32::{
            Foundation::{ERROR_ACCESS_DENIED, ERROR_CANCELLED},
            UI::WindowsAndMessaging::SW_SHOWNORMAL,
        };
        match shell_execute_sync(
            "runas",
            exe.as_os_str(),
            Some(OsStr::new("--enable-tun")),
            SW_SHOWNORMAL,
        ) {
            Ok(()) => Ok(()),
            Err(code) if code == ERROR_CANCELLED || code == ERROR_ACCESS_DENIED => {
                bail!("已取消管理员授权")
            }
            Err(code) => bail!("无法以管理员身份重启应用（错误码 {code}）"),
        }
    })
    .await
    .context("管理员重启任务中断")?
}

#[cfg(test)]
mod tests {
    use super::has_required_caps;

    #[test]
    fn recognizes_linux_getcap_formats() {
        assert!(has_required_caps(
            "/opt/concord cap_net_bind_service,cap_net_admin,cap_net_raw=ep\n"
        ));
        assert!(has_required_caps(
            "/opt/concord = cap_net_admin,cap_net_bind_service,cap_net_raw+ep\n"
        ));
        assert!(has_required_caps(
            "/opt/concord cap_net_admin=ep cap_net_bind_service=ep cap_net_raw=ep\n"
        ));
        assert!(!has_required_caps(
            "/opt/concord cap_net_admin=i cap_net_bind_service,cap_net_raw=ep\n"
        ));
        assert!(!has_required_caps("/opt/concord cap_net_admin=ep\n"));
        assert!(!has_required_caps(""));
    }
}
