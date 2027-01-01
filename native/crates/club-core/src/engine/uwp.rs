//! Windows UWP / AppContainer loopback exemption manager.
//!
//! Windows isolates UWP / Microsoft Store apps inside AppContainers that block
//! connections to `127.0.0.1` / `localhost` by default, preventing them from
//! reaching a local system proxy. This module enumerates installed AppContainers
//! via Win32 `NetworkIsolationEnumAppContainers`, reads current loopback
//! exemptions (falling back to `CheckNetIsolation.exe LoopbackExempt -s` when
//! non-elevated), and applies updates via `NetworkIsolationSetAppContainerConfig`
//! (either directly when elevated or through a short-lived elevated self-helper
//! `--apply-uwp-loopback`).
use anyhow::{Result, ensure};
use std::collections::HashSet;

#[cfg(any(target_os = "windows", test))]
pub(crate) const HELPER_ARG: &str = "--apply-uwp-loopback";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UwpApp {
    pub sid: String,
    pub name: String,
    pub display_name: String,
    pub package_full_name: String,
    pub exempted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UwpSnapshot {
    pub apps: Vec<UwpApp>,
    pub unknown_exempt_sids: Vec<String>,
    pub elevated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UwpAction {
    Load,
    Apply {
        selected: Vec<String>,
        unknown: Vec<String>,
    },
    ExemptAll,
}

/// Validates a Windows AppContainer SID (`S-1-15-2-<sub-authorities>`).
pub fn is_valid_appcontainer_sid(sid: &str) -> bool {
    let Some(rest) = sid.trim().strip_prefix("S-1-15-2-") else {
        return false;
    };
    let mut count = 0usize;
    for part in rest.split('-') {
        if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u32>().is_err() {
            return false;
        }
        count += 1;
        if count > 15 {
            return false;
        }
    }
    count >= 1
}

/// Extracts all valid AppContainer SIDs from `CheckNetIsolation.exe LoopbackExempt -s`
/// output regardless of Windows UI language.
pub fn parse_check_net_isolation_sids(output: &str) -> Vec<String> {
    let mut sids = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines() {
        for raw_token in line.split(|c: char| {
            c.is_whitespace() || matches!(c, ':' | '：' | '[' | ']' | '(' | ')' | ',' | ';')
        }) {
            let token = raw_token.trim();
            if is_valid_appcontainer_sid(token) && seen.insert(token.to_owned()) {
                sids.push(token.to_owned());
            }
        }
    }
    sids
}

/// Resolves a clean human-readable display name from raw Win32 fields.
pub fn resolve_display_name(
    raw_display: &str,
    container_name: &str,
    package_full_name: &str,
) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_owned()
    };
    let display = clean(raw_display);
    if !display.is_empty()
        && !display.starts_with("@{")
        && !display.to_ascii_lowercase().starts_with("ms-resource:")
    {
        return display;
    }
    let container = clean(container_name);
    if !container.is_empty() {
        if let Some((prefix, suffix)) = container.rsplit_once('_')
            && !prefix.is_empty()
            && suffix.len() == 13
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return prefix.to_owned();
        }
        return container;
    }
    let full = clean(package_full_name);
    if let Some((prefix, _)) = full.split_once('_')
        && !prefix.is_empty()
    {
        return prefix.to_owned();
    }
    full
}

/// Validates and merges selected UWP SIDs with preserved non-enumerated SIDs.
pub fn merge_exempt_sids(selected: &[String], unknown: &[String]) -> Result<Vec<String>> {
    let mut merged = Vec::with_capacity(selected.len() + unknown.len());
    let mut seen = HashSet::new();
    for sid in selected.iter().chain(unknown.iter()) {
        let trimmed = sid.trim();
        ensure!(
            is_valid_appcontainer_sid(trimmed),
            "无效的 UWP 应用 SID：{trimmed}"
        );
        if seen.insert(trimmed.to_owned()) {
            merged.push(trimmed.to_owned());
        }
    }
    Ok(merged)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn format_sid_file(sids: &[String]) -> String {
    if sids.is_empty() {
        String::new()
    } else {
        let mut out = sids.join("\n");
        out.push('\n');
        out
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_sid_file(text: &str) -> Result<Vec<String>> {
    let mut sids = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        ensure!(
            is_valid_appcontainer_sid(trimmed),
            "UWP SID 清单包含无效项：{trimmed}"
        );
        if seen.insert(trimmed.to_owned()) {
            sids.push(trimmed.to_owned());
        }
    }
    Ok(sids)
}

#[cfg(any(target_os = "windows", test))]
fn quote_windows_arg(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in value.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(any(target_os = "windows", test))]
fn format_helper_args(in_path: &std::path::Path, err_path: &std::path::Path) -> String {
    format!(
        "{HELPER_ARG} {} {}",
        quote_windows_arg(&in_path.to_string_lossy()),
        quote_windows_arg(&err_path.to_string_lossy())
    )
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use anyhow::{Context, bail};
    use std::{
        ffi::{OsStr, OsString},
        io::Write,
        iter::once,
        os::windows::{ffi::OsStrExt, process::CommandExt},
        path::{Path, PathBuf},
        process::ExitCode,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, LocalFree, S_OK},
        NetworkManagement::WindowsFirewall::{
            INET_FIREWALL_APP_CONTAINER, NetworkIsolationEnumAppContainers,
            NetworkIsolationFreeAppContainers, NetworkIsolationGetAppContainerConfig,
            NetworkIsolationSetAppContainerConfig,
        },
        Security::{
            Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
            PSID, SID_AND_ATTRIBUTES,
        },
        System::Memory::{GetProcessHeap, HeapFree},
        UI::{Shell::SHLoadIndirectString, WindowsAndMessaging::SW_HIDE},
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const MAX_SID_FILE_BYTES: u64 = 4 * 1024 * 1024;

    fn wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(once(0)).collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 4096 {
            // SAFETY: caller guarantees `ptr` is a NUL-terminated UTF-16 string.
            if unsafe { *ptr.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: `ptr..ptr+len` is valid for reads.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    fn load_indirect_string(raw: &str) -> Option<String> {
        if !raw.starts_with("@{") {
            return None;
        }
        let input = wide_nul(raw);
        let mut buf = vec![0u16; 512];
        // SAFETY: `input` is NUL-terminated UTF-16 and `buf` has capacity `buf.len()`.
        let hr = unsafe {
            SHLoadIndirectString(
                input.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                std::ptr::null(),
            )
        };
        if hr != S_OK {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let resolved = String::from_utf16_lossy(&buf[..end]).trim().to_owned();
        (!resolved.is_empty()).then_some(resolved)
    }

    unsafe fn psid_to_string(psid: PSID) -> Option<String> {
        if psid.is_null() {
            return None;
        }
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: `psid` is a valid Windows SID pointer; `raw` is freed via LocalFree below.
        let ok = unsafe { ConvertSidToStringSidW(psid, &mut raw) };
        if ok == 0 || raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by ConvertSidToStringSidW.
        let text = unsafe { wide_ptr_to_string(raw) };
        // SAFETY: `raw` must be freed with LocalFree per MSDN.
        unsafe {
            LocalFree(raw.cast());
        }
        is_valid_appcontainer_sid(&text).then_some(text)
    }

    struct EnumGuard(*mut INET_FIREWALL_APP_CONTAINER);
    impl Drop for EnumGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by NetworkIsolationEnumAppContainers.
                unsafe {
                    NetworkIsolationFreeAppContainers(self.0);
                }
            }
        }
    }

    struct ConfigGuard {
        ptr: *mut SID_AND_ATTRIBUTES,
        count: u32,
    }
    impl Drop for ConfigGuard {
        fn drop(&mut self) {
            if self.ptr.is_null() {
                return;
            }
            // SAFETY: Microsoft Learn specifies freeing each entry's Sid and then the array
            // with HeapFree(GetProcessHeap(), 0, ...).
            unsafe {
                let heap = GetProcessHeap();
                let entries = std::slice::from_raw_parts(self.ptr, self.count as usize);
                for entry in entries {
                    if !entry.Sid.is_null() {
                        HeapFree(heap, 0, entry.Sid.cast());
                    }
                }
                HeapFree(heap, 0, self.ptr.cast());
            }
        }
    }

    struct OwnedSids(Vec<PSID>);
    impl Drop for OwnedSids {
        fn drop(&mut self) {
            for sid in &self.0 {
                if !sid.is_null() {
                    // SAFETY: each SID was allocated by ConvertStringSidToSidW and must be freed with LocalFree.
                    unsafe {
                        LocalFree((*sid).cast());
                    }
                }
            }
        }
    }

    fn enumerate_app_containers() -> Result<Vec<UwpApp>> {
        let mut count = 0u32;
        let mut ptr: *mut INET_FIREWALL_APP_CONTAINER = std::ptr::null_mut();
        // SAFETY: `count` and `ptr` are valid out pointers; `ptr` is freed by `EnumGuard`.
        let rc = unsafe { NetworkIsolationEnumAppContainers(0, &mut count, &mut ptr) };
        let _guard = EnumGuard(ptr);
        ensure!(
            rc == ERROR_SUCCESS,
            "无法枚举 Windows UWP 应用（错误码 {rc}）"
        );
        if count == 0 || ptr.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: `ptr` points to `count` initialized `INET_FIREWALL_APP_CONTAINER` entries.
        let containers = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
        let mut apps = Vec::with_capacity(containers.len());
        let mut seen = HashSet::new();
        for c in containers {
            // SAFETY: `appContainerSid` belongs to `containers`, valid for the slice lifetime.
            let Some(sid) = (unsafe { psid_to_string(c.appContainerSid.cast()) }) else {
                continue;
            };
            if !seen.insert(sid.clone()) {
                continue;
            }
            // SAFETY: string pointers are owned by `containers` and NUL-terminated when non-null.
            let name = unsafe { wide_ptr_to_string(c.appContainerName) };
            let raw_display = unsafe { wide_ptr_to_string(c.displayName) };
            let package_full_name = unsafe { wide_ptr_to_string(c.packageFullName) };
            let resolved = load_indirect_string(&raw_display).unwrap_or(raw_display);
            let display_name = resolve_display_name(&resolved, &name, &package_full_name);
            let fallback_name = if name.is_empty() {
                package_full_name.clone()
            } else {
                name
            };
            apps.push(UwpApp {
                sid,
                name: fallback_name,
                display_name,
                package_full_name,
                exempted: false,
            });
        }
        Ok(apps)
    }

    fn query_exempt_sids_via_cli() -> Result<Vec<String>> {
        let output = std::process::Command::new("CheckNetIsolation.exe")
            .args(["LoopbackExempt", "-s"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("无法调用 CheckNetIsolation.exe 读取 UWP 回环豁免状态")?;
        ensure!(
            output.status.success(),
            "读取 UWP 回环豁免状态失败（退出码 {:?}）",
            output.status.code()
        );
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_check_net_isolation_sids(&text))
    }

    fn query_exempt_sids() -> Result<Vec<String>> {
        let mut count = 0u32;
        let mut ptr: *mut SID_AND_ATTRIBUTES = std::ptr::null_mut();
        // SAFETY: `count` and `ptr` are valid out pointers; freed by `ConfigGuard`.
        let rc = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut ptr) };
        let _guard = ConfigGuard { ptr, count };
        if rc == ERROR_ACCESS_DENIED {
            return query_exempt_sids_via_cli();
        }
        ensure!(
            rc == ERROR_SUCCESS,
            "无法读取 UWP 回环豁免配置（错误码 {rc}）"
        );
        if count == 0 || ptr.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: `ptr` points to `count` valid `SID_AND_ATTRIBUTES` entries.
        let entries = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
        let mut sids = Vec::with_capacity(entries.len());
        let mut seen = HashSet::new();
        for entry in entries {
            // SAFETY: `entry.Sid` is valid for the lifetime of `_guard`.
            if let Some(sid) = unsafe { psid_to_string(entry.Sid) }
                && seen.insert(sid.clone())
            {
                sids.push(sid);
            }
        }
        Ok(sids)
    }

    fn apply_sids_direct(sids: &[String]) -> Result<()> {
        let mut owned = OwnedSids(Vec::with_capacity(sids.len()));
        for sid in sids {
            ensure!(is_valid_appcontainer_sid(sid), "无效的 UWP 应用 SID：{sid}");
            let wide = wide_nul(sid);
            let mut psid: PSID = std::ptr::null_mut();
            // SAFETY: `wide` is NUL-terminated UTF-16; allocated `psid` is owned by `OwnedSids`.
            let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) };
            ensure!(ok != 0 && !psid.is_null(), "无法解析 UWP 应用 SID：{sid}");
            owned.0.push(psid);
        }
        let entries: Vec<SID_AND_ATTRIBUTES> = owned
            .0
            .iter()
            .map(|&sid| SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0,
            })
            .collect();
        let ptr = if entries.is_empty() {
            std::ptr::null()
        } else {
            entries.as_ptr()
        };
        // SAFETY: `entries` and the underlying `owned` SIDs remain valid for the entire call.
        let rc = unsafe { NetworkIsolationSetAppContainerConfig(entries.len() as u32, ptr) };
        drop(entries);
        drop(owned);
        if rc == ERROR_ACCESS_DENIED {
            bail!("需要管理员权限才能保存 UWP 回环豁免设置");
        }
        ensure!(
            rc == ERROR_SUCCESS,
            "无法保存 UWP 回环豁免设置（错误码 {rc}）"
        );
        Ok(())
    }

    fn apply_sids_elevated(sids: &[String]) -> Result<()> {
        ensure!(!cfg!(test), "测试环境不触发 UAC 提权");
        let exe = std::env::current_exe().context("无法获取当前程序路径")?;
        let mut in_file = tempfile::Builder::new()
            .prefix("clash-club-uwp-in-")
            .suffix(".txt")
            .tempfile()
            .context("无法创建 UWP 豁免临时文件")?;
        in_file
            .write_all(format_sid_file(sids).as_bytes())
            .context("无法写入 UWP 豁免清单")?;
        in_file.flush()?;
        // Close our handle before spawning the elevated child so Windows sharing never blocks reads.
        let in_path = in_file.into_temp_path();
        let err_path = tempfile::Builder::new()
            .prefix("clash-club-uwp-err-")
            .suffix(".txt")
            .tempfile()
            .context("无法创建 UWP 状态临时文件")?
            .into_temp_path();
        let params = OsString::from(format_helper_args(&in_path, &err_path));
        let exit_code = crate::engine::privilege::shell_execute_wait(
            "runas",
            exe.as_os_str(),
            Some(params.as_os_str()),
            SW_HIDE,
            60_000,
        )?;
        if exit_code != 0 {
            let detail = std::fs::read_to_string(&err_path)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            if let Some(msg) = detail {
                bail!("{msg}");
            }
            bail!("保存 UWP 回环豁免失败（退出码 {exit_code}）");
        }
        Ok(())
    }

    pub(super) async fn load() -> Result<UwpSnapshot> {
        tokio::task::spawn_blocking(|| {
            let mut apps = enumerate_app_containers()?;
            let exempt_sids = query_exempt_sids()?;
            let exempt_set: HashSet<&str> = exempt_sids.iter().map(String::as_str).collect();
            let mut known_sids = HashSet::with_capacity(apps.len());
            for app in &mut apps {
                app.exempted = exempt_set.contains(app.sid.as_str());
                known_sids.insert(app.sid.as_str());
            }
            let unknown_exempt_sids: Vec<String> = exempt_sids
                .iter()
                .filter(|sid| !known_sids.contains(sid.as_str()))
                .cloned()
                .collect();
            apps.sort_by(|a, b| {
                b.exempted
                    .cmp(&a.exempted)
                    .then_with(|| {
                        a.display_name
                            .to_ascii_lowercase()
                            .cmp(&b.display_name.to_ascii_lowercase())
                    })
                    .then_with(|| {
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase())
                    })
            });
            let elevated = crate::engine::privilege::authorized(Path::new(""));
            Ok(UwpSnapshot {
                apps,
                unknown_exempt_sids,
                elevated,
            })
        })
        .await
        .context("读取 UWP 应用列表任务中断")?
    }

    pub(super) async fn apply(selected: Vec<String>, unknown: Vec<String>) -> Result<UwpSnapshot> {
        let merged = merge_exempt_sids(&selected, &unknown)?;
        tokio::task::spawn_blocking(move || {
            if crate::engine::privilege::authorized(Path::new("")) {
                apply_sids_direct(&merged)
            } else {
                apply_sids_elevated(&merged)
            }
        })
        .await
        .context("保存 UWP 回环豁免任务中断")??;
        load().await
    }

    /// Handles the short-lived elevated CLI invocation
    /// `clash-club.exe --apply-uwp-loopback <in_path> [err_path]` before GUI startup.
    pub fn maybe_run_helper() -> Option<ExitCode> {
        let mut args = std::env::args_os().skip(1);
        let first = args.next()?;
        if first != OsStr::new(HELPER_ARG) {
            return None;
        }
        let in_path = args.next().map(PathBuf::from);
        let err_path = args.next().map(PathBuf::from);
        let result = (|| -> Result<()> {
            let path = in_path.context("缺少 UWP 回环豁免清单路径")?;
            let bytes = crate::storage::read_limited(&path, MAX_SID_FILE_BYTES)?;
            let text = String::from_utf8(bytes).context("UWP 回环豁免清单编码无效")?;
            let sids = parse_sid_file(&text)?;
            apply_sids_direct(&sids)
        })();
        match result {
            Ok(()) => Some(ExitCode::SUCCESS),
            Err(err) => {
                if let Some(path) = err_path {
                    let _ = std::fs::write(path, format!("{err:#}"));
                }
                Some(ExitCode::from(1))
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use platform::maybe_run_helper;

pub async fn load() -> Result<UwpSnapshot> {
    #[cfg(target_os = "windows")]
    {
        platform::load().await
    }
    #[cfg(not(target_os = "windows"))]
    {
        anyhow::bail!("UWP 应用回环豁免仅支持 Windows")
    }
}

pub async fn apply(selected: Vec<String>, unknown: Vec<String>) -> Result<UwpSnapshot> {
    #[cfg(target_os = "windows")]
    {
        platform::apply(selected, unknown).await
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (selected, unknown);
        anyhow::bail!("UWP 应用回环豁免仅支持 Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn validates_windows_appcontainer_sids() {
        assert!(is_valid_appcontainer_sid(
            "S-1-15-2-3624051433-2125758914-1423191267-1740899205-1073925389-3782572162-737981194"
        ));
        assert!(is_valid_appcontainer_sid("S-1-15-2-1-2-3"));
        for bad in [
            "",
            "S-1-5-18",
            "S-1-15-2-",
            "S-1-15-2-abc",
            "S-1-15-2-1--2",
            "S-1-15-2-99999999999",
            "S-1-15-2-1; calc.exe",
            "s-1-15-2-1",
        ] {
            assert!(!is_valid_appcontainer_sid(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn parses_check_net_isolation_output_across_locales() {
        let english = "\
List of Loopback Exempt AppContainers

[1] -----------------------------------------------------------------
    Name: microsoft.windowsstore_8wekyb3d8bbwe
    SID:  S-1-15-2-1676535813-2279291401-2581294575-427181906-1431521807-1780282195-2188240560

[2] -----------------------------------------------------------------
    Name: microsoft.windowscommunicationsapps_8wekyb3d8bbwe
    SID:  S-1-15-2-1430448594-2639229838-973813799-439329657-1197984847-4069167804-1277922394
OK.
";
        let chinese = "\
免除环回的 AppContainer 列表

[1] -----------------------------------------------------------------
    名称：microsoft.windowsstore_8wekyb3d8bbwe
    SID：S-1-15-2-1676535813-2279291401-2581294575-427181906-1431521807-1780282195-2188240560
确定。
";
        let sids_en = parse_check_net_isolation_sids(english);
        assert_eq!(sids_en.len(), 2);
        assert_eq!(
            sids_en[0],
            "S-1-15-2-1676535813-2279291401-2581294575-427181906-1431521807-1780282195-2188240560"
        );
        let sids_zh = parse_check_net_isolation_sids(chinese);
        assert_eq!(sids_zh, vec![sids_en[0].clone()]);
    }

    #[test]
    fn resolves_indirect_and_fallback_display_names() {
        assert_eq!(
            resolve_display_name(
                "Microsoft Store",
                "microsoft.windowsstore_8wekyb3d8bbwe",
                "Microsoft.WindowsStore_22409.1401.0.0_x64__8wekyb3d8bbwe"
            ),
            "Microsoft Store"
        );
        assert_eq!(
            resolve_display_name(
                "@{Microsoft.WindowsStore_22409?ms-resource://AppName}",
                "microsoft.windowsstore_8wekyb3d8bbwe",
                "Microsoft.WindowsStore_22409.1401.0.0_x64__8wekyb3d8bbwe"
            ),
            "microsoft.windowsstore"
        );
        assert_eq!(
            resolve_display_name(
                "ms-resource:DisplayName",
                "",
                "Microsoft.Copilot_1.0.0.0_x64__8wekyb3d8bbwe"
            ),
            "Microsoft.Copilot"
        );
    }

    #[test]
    fn merges_and_roundtrips_sid_lists_safely() -> Result<()> {
        let s1 = "S-1-15-2-1-2-3-4-5-6-7".to_owned();
        let s2 = "S-1-15-2-9-8-7-6-5-4-3".to_owned();
        let merged = merge_exempt_sids(&[s1.clone(), s1.clone()], std::slice::from_ref(&s2))?;
        assert_eq!(merged, vec![s1.clone(), s2.clone()]);
        assert_eq!(parse_sid_file(&format_sid_file(&merged))?, merged);
        assert!(parse_sid_file("").unwrap().is_empty());
        assert!(parse_sid_file("S-1-5-18\n").is_err());
        assert!(merge_exempt_sids(&["invalid".into()], &[]).is_err());
        let args = format_helper_args(
            Path::new(r"C:\Users\demo user\Temp\in.txt"),
            Path::new(r"C:\Users\demo user\Temp\err.txt"),
        );
        assert_eq!(
            args,
            r#"--apply-uwp-loopback "C:\Users\demo user\Temp\in.txt" "C:\Users\demo user\Temp\err.txt""#
        );
        Ok(())
    }
}
