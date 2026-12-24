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
    let lower = output.to_ascii_lowercase();
    REQUIRED_CAPS.iter().all(|cap| lower.contains(cap))
        && (lower.contains("=ep") || lower.contains("+ep"))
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
pub(super) fn relaunch_elevated() -> Result<()> {
    ensure!(!cfg!(test), "测试环境不触发 UAC 提权");
    use std::{ffi::OsStr, iter::once, os::windows::ffi::OsStrExt};
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(once(0)).collect()
    }
    let exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new("--enable-tun"));
    // SAFETY: verb, file, and params are valid NUL-terminated UTF-16 buffers
    // that outlive the ShellExecuteW call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if result > 32 {
        return Ok(());
    }
    if result == 5 {
        bail!("已取消管理员授权");
    }
    bail!("无法以管理员身份重启应用（错误码 {result}）")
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
        assert!(!has_required_caps("/opt/concord cap_net_admin=ep\n"));
        assert!(!has_required_caps(""));
    }
}
