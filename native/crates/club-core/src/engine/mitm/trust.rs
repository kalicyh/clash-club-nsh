//! Local MITM CA inspection, OS trust-store verification / explicit installation,
//! and runtime `mitmTrustedCa` / `ca-fingerprint` gating for Concord.
use super::certificate::parse_public_cert_der;
use crate::{config, storage};
use anyhow::{Context, Result, bail, ensure};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaStatus {
    pub exists: bool,
    pub key_exists: bool,
    pub fingerprint: Option<String>,
    pub trusted: bool,
    pub problem: Option<String>,
}

impl CaStatus {
    pub fn short_fingerprint(&self) -> Option<String> {
        let fp = self.fingerprint.as_deref()?;
        if fp.len() > 26 {
            Some(format!("{}…{}", &fp[..11], &fp[fp.len() - 11..]))
        } else {
            Some(fp.to_owned())
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MitmRuntimeGate {
    pub trusted_ca: Option<String>,
    pub ca_status: CaStatus,
}

pub fn format_sha256_colon(der: &[u8]) -> String {
    digest(&SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn format_sha1_hex_upper(der: &[u8]) -> String {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

struct VerifiedPublicCa {
    pem: String,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    der: Vec<u8>,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    sha256_colon: String,
    #[cfg_attr(all(unix, not(target_os = "macos")), allow(dead_code))]
    sha1_hex_upper: String,
}

fn load_verified_public_ca(work_dir: &Path) -> Result<VerifiedPublicCa> {
    let cert_path = storage::child(work_dir, "mitm/ca.crt")?;
    let key_path = storage::child(work_dir, "mitm/ca.key")?;
    ensure!(
        cert_path.try_exists()? && key_path.try_exists()?,
        "当前内核工作目录尚未创建本机 CA，请先创建本机 CA"
    );
    ensure!(
        cert_path.is_file()
            && !cert_path.is_symlink()
            && key_path.is_file()
            && !key_path.is_symlink(),
        "本机 CA 文件类型异常（不支持符号链接）"
    );
    let bytes = storage::read_limited(&cert_path, 64 * 1024).context("无法读取本机 CA 文件")?;
    let pem = std::str::from_utf8(&bytes)
        .context("本机 CA 编码无效")?
        .trim()
        .to_owned();
    let der = parse_public_cert_der(&pem)?;
    let sha256_colon = format_sha256_colon(&der);
    let sha1_hex_upper = format_sha1_hex_upper(&der);
    Ok(VerifiedPublicCa {
        pem,
        der,
        sha256_colon,
        sha1_hex_upper,
    })
}

/// Writes the already-verified public CA PEM to an exclusive temporary `.crt`
/// file so OS tools receive an immutable, safe path with no TOCTOU risk.
fn stage_public_cert(ca: &VerifiedPublicCa) -> Result<tempfile::TempPath> {
    let mut temp = tempfile::Builder::new()
        .prefix("clash-club-ca-")
        .suffix(".crt")
        .tempfile()
        .context("无法准备临时证书文件")?;
    temp.write_all(ca.pem.as_bytes())?;
    temp.write_all(b"\n")?;
    temp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Public certificate only (never contains private keys); world-readable so
        // system trust tools running under root or another domain can read it.
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(temp.into_temp_path())
}

/// Installs and trusts the local MITM public CA certificate in the host OS
/// trust store using the platform's native authorization flow.
pub async fn install_ca_trust(work_dir: PathBuf) -> Result<CaStatus> {
    ensure!(!cfg!(test), "测试环境不修改系统证书信任");
    tokio::task::spawn_blocking(move || {
        let ca = load_verified_public_ca(&work_dir)?;
        let staged = stage_public_cert(&ca)?;
        install_os_trust(&staged, &ca)?;
        drop(staged);
        let status = inspect_ca_on_disk(&work_dir);
        ensure!(
            status.exists && status.trusted,
            "已完成安装命令，但系统尚未识别该 CA 为受信任状态，请检查系统证书管理器"
        );
        Ok(status)
    })
    .await
    .context("安装系统 CA 信任任务中断")?
}

/// Removes the local MITM public CA certificate and its trust settings from
/// the host OS trust store without touching files in the local work directory.
pub async fn uninstall_ca_trust(work_dir: PathBuf) -> Result<CaStatus> {
    ensure!(!cfg!(test), "测试环境不修改系统证书信任");
    tokio::task::spawn_blocking(move || {
        let ca = load_verified_public_ca(&work_dir)?;
        let staged = stage_public_cert(&ca)?;
        uninstall_os_trust(&staged, &ca)?;
        drop(staged);
        let status = inspect_ca_on_disk(&work_dir);
        ensure!(
            !status.trusted,
            "系统仍信任该 CA（可能存在于其他钥匙串或自定义证书束中），请手动在系统证书管理器中移除"
        );
        Ok(status)
    })
    .await
    .context("移除系统 CA 信任任务中断")?
}

/// Inspects `mitm/ca.crt` and `mitm/ca.key` under the core work directory and
/// checks (read-only) whether the host OS currently trusts that CA.
pub fn inspect_ca_on_disk(work_dir: &Path) -> CaStatus {
    let (Ok(cert_path), Ok(key_path)) = (
        storage::child(work_dir, "mitm/ca.crt"),
        storage::child(work_dir, "mitm/ca.key"),
    ) else {
        return CaStatus {
            problem: Some("无法访问内核工作目录".into()),
            ..Default::default()
        };
    };
    let cert_exists = cert_path.try_exists().unwrap_or(false);
    let key_exists = key_path.try_exists().unwrap_or(false);
    if !cert_exists && !key_exists {
        return CaStatus::default();
    }
    if !cert_exists || !key_exists {
        return CaStatus {
            exists: cert_exists,
            key_exists,
            problem: Some("本机 CA 文件不完整，请检查内核工作目录的 mitm/ 目录".into()),
            ..Default::default()
        };
    }
    if !cert_path.is_file()
        || cert_path.is_symlink()
        || !key_path.is_file()
        || key_path.is_symlink()
    {
        return CaStatus {
            exists: cert_exists,
            key_exists,
            problem: Some("本机 CA 文件类型异常（不支持符号链接）".into()),
            ..Default::default()
        };
    }
    let Ok(bytes) = storage::read_limited(&cert_path, 64 * 1024) else {
        return CaStatus {
            exists: true,
            key_exists: true,
            problem: Some("无法读取本机 CA 文件".into()),
            ..Default::default()
        };
    };
    let Ok(pem) = std::str::from_utf8(&bytes) else {
        return CaStatus {
            exists: true,
            key_exists: true,
            problem: Some("本机 CA 编码无效".into()),
            ..Default::default()
        };
    };
    let Ok(der) = parse_public_cert_der(pem) else {
        return CaStatus {
            exists: true,
            key_exists: true,
            problem: Some("本机 CA 证书内容无效".into()),
            ..Default::default()
        };
    };
    let fingerprint = format_sha256_colon(&der);
    let trusted = is_os_trusted(&cert_path, &der, &fingerprint);
    CaStatus {
        exists: true,
        key_exists: true,
        fingerprint: Some(fingerprint),
        trusted,
        problem: None,
    }
}

/// Applies the `decrypt-untrusted` trust gate to a compiled runtime config
/// before writing `work/config.yaml` and sending `config.apply` to Concord.
///
/// Concord's `options.mitmTrustedCa` contract:
/// - When `ca-fingerprint` is pinned (`Section::Pinned(fp)`), TLS is decrypted
///   only if `options.mitmTrustedCa` matches `fp`.
/// - When `ca-fingerprint` is empty (`Section::Open`), TLS is decrypted with
///   whatever CA is on disk regardless of `options.mitmTrustedCa`.
pub fn apply_runtime_gate(cfg: &mut Value, control: &Value, work_dir: &Path) -> MitmRuntimeGate {
    let ca_status = inspect_ca_on_disk(work_dir);
    if cfg["mitm"]["enable"] != true {
        return MitmRuntimeGate {
            trusted_ca: None,
            ca_status,
        };
    }
    let Some(mitm) = cfg.get_mut("mitm").and_then(Value::as_object_mut) else {
        return MitmRuntimeGate {
            trusted_ca: None,
            ca_status,
        };
    };
    let decrypt_tls = mitm
        .get("decrypt-tls")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !decrypt_tls {
        return MitmRuntimeGate {
            trusted_ca: Some(String::new()),
            ca_status,
        };
    }
    let decrypt_untrusted = config::mitm::decrypt_untrusted(control);
    let manual_fp = mitm
        .get("ca-fingerprint")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    let trusted_ca = if decrypt_untrusted {
        // Allow decryption even when the host OS does not trust the CA.
        // If the user explicitly pinned a `ca-fingerprint`, pass that same
        // fingerprint so any earlier empty host pin does not block it.
        // Otherwise `ca-fingerprint` stays empty (`Section::Open`), which
        // always decrypts regardless of `mitmTrustedCa`.
        if !manual_fp.is_empty() {
            Some(manual_fp)
        } else {
            Some(String::new())
        }
    } else {
        let pinned = if !manual_fp.is_empty() {
            Some(manual_fp)
        } else {
            ca_status.fingerprint.clone()
        };
        if let Some(pin) = pinned {
            mitm.insert("ca-fingerprint".into(), json!(pin));
            if ca_status.trusted
                && ca_status
                    .fingerprint
                    .as_deref()
                    .is_some_and(|fp| fp.eq_ignore_ascii_case(&pin))
            {
                Some(pin)
            } else {
                Some(String::new())
            }
        } else {
            // No CA on disk yet and untrusted decryption is disabled: keep TLS
            // decryption off so generating a CA later does not start decrypting
            // before trust is verified.
            mitm.insert("decrypt-tls".into(), json!(false));
            Some(String::new())
        }
    };
    MitmRuntimeGate {
        trusted_ca,
        ca_status,
    }
}

#[cfg(target_os = "macos")]
fn macos_user_keychain() -> Result<PathBuf> {
    let output = std::process::Command::new("/usr/bin/security")
        .args(["default-keychain", "-d", "user"])
        .stdin(std::process::Stdio::null())
        .output()
        .context("无法查询 macOS 登录钥匙串")?;
    ensure!(output.status.success(), "无法读取 macOS 默认登录钥匙串");
    let raw = String::from_utf8_lossy(&output.stdout);
    let path = raw.trim().trim_matches('"').trim();
    ensure!(!path.is_empty(), "未找到 macOS 默认登录钥匙串");
    Ok(PathBuf::from(path))
}

#[cfg(target_os = "macos")]
fn is_macos_user_canceled(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    stderr.contains("(-128)")
        || stderr.contains("-60006")
        || lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("errsecusercanceled")
        || stderr.contains("用户已取消")
}

#[cfg(target_os = "macos")]
fn check_macos_security_output(output: std::process::Output, action: &str) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if is_macos_user_canceled(&stderr) {
        bail!("已取消系统授权");
    }
    if stderr.is_empty() {
        bail!("{action}失败");
    }
    bail!("{action}失败：{stderr}");
}

#[cfg(target_os = "macos")]
fn install_os_trust(staged_cert: &Path, _ca: &VerifiedPublicCa) -> Result<()> {
    // Invoke `/usr/bin/security` directly inside the user's Aqua GUI session
    // (never via `osascript ... with administrator privileges`, which strips
    // GUI session access and makes `SecTrustSettingsSetTrustSettings` fail
    // with "no user interaction was possible" on modern macOS).
    let keychain = macos_user_keychain()?;
    let output = std::process::Command::new("/usr/bin/security")
        .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
        .arg(&keychain)
        .arg(staged_cert)
        .stdin(std::process::Stdio::null())
        .output()
        .context("无法调用 macOS security 命令")?;
    check_macos_security_output(output, "安装登录钥匙串 CA 信任")
}

#[cfg(target_os = "macos")]
fn uninstall_os_trust(staged_cert: &Path, ca: &VerifiedPublicCa) -> Result<()> {
    ensure!(
        ca.sha1_hex_upper.len() == 40 && ca.sha1_hex_upper.bytes().all(|b| b.is_ascii_hexdigit()),
        "证书 SHA-1 指纹无效"
    );
    let output = std::process::Command::new("/usr/bin/security")
        .arg("remove-trusted-cert")
        .arg(staged_cert)
        .stdin(std::process::Stdio::null())
        .output()
        .context("无法调用 macOS security 命令")?;
    // If the cert is no longer in user trust settings (e.g. only in System keychain),
    // still delete any copy in the login keychain and let the post-check report clearly.
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if is_macos_user_canceled(&stderr) {
            bail!("已取消系统授权");
        }
    }
    if let Ok(keychain) = macos_user_keychain() {
        let _ = std::process::Command::new("/usr/bin/security")
            .args(["delete-certificate", "-Z", &ca.sha1_hex_upper])
            .arg(&keychain)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_os_trusted(cert_path: &Path, _der: &[u8], _sha256_colon: &str) -> bool {
    std::process::Command::new("/usr/bin/security")
        .args(["verify-cert", "-c"])
        .arg(cert_path)
        .args(["-p", "basic", "-L", "-n"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "windows")]
fn install_os_trust(staged_cert: &Path, _ca: &VerifiedPublicCa) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("certutil")
        .args(["-user", "-addstore", "Root"])
        .arg(staged_cert)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .output()
        .context("无法调用 Windows certutil 安装证书")?;
    if output.status.success() {
        return Ok(());
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if combined.contains("0x800704c7")
        || combined.to_ascii_lowercase().contains("canceled")
        || combined.contains("已取消")
    {
        bail!("已取消安装证书");
    }
    bail!("安装用户根证书失败，请检查系统证书权限")
}

#[cfg(target_os = "windows")]
fn uninstall_os_trust(staged_cert: &Path, ca: &VerifiedPublicCa) -> Result<()> {
    use std::{ffi::OsStr, os::windows::process::CommandExt};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    ensure!(
        ca.sha1_hex_upper.len() == 40 && ca.sha1_hex_upper.bytes().all(|b| b.is_ascii_hexdigit()),
        "证书 SHA-1 指纹无效"
    );
    let _ = std::process::Command::new("certutil")
        .args(["-user", "-delstore", "Root", &ca.sha1_hex_upper])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if is_os_trusted(staged_cert, &ca.der, &ca.sha256_colon) {
        let params = format!("-delstore Root {}", ca.sha1_hex_upper);
        let code = crate::engine::privilege::shell_execute_wait(
            "runas",
            OsStr::new("certutil"),
            Some(OsStr::new(&params)),
            SW_HIDE,
            60_000,
        )?;
        ensure!(code == 0, "从本机根证书库移除证书失败");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn is_os_trusted(_cert_path: &Path, der: &[u8], _sha256_colon: &str) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let sha1 = format_sha1_hex_upper(der);
    for args in [
        &["-verifystore", "-user", "Root", sha1.as_str()][..],
        &["-verifystore", "Root", sha1.as_str()][..],
    ] {
        if std::process::Command::new("certutil")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return true;
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "macos")))]
struct LinuxTrustTarget {
    dest: &'static str,
    update_bin: &'static str,
    update_arg: Option<&'static str>,
}

#[cfg(all(unix, not(target_os = "macos")))]
fn detect_linux_trust_target() -> Result<LinuxTrustTarget> {
    let find =
        |candidates: &[&'static str]| candidates.iter().copied().find(|p| Path::new(p).is_file());
    if Path::new("/usr/local/share/ca-certificates").is_dir()
        && let Some(bin) = find(&[
            "/usr/sbin/update-ca-certificates",
            "/sbin/update-ca-certificates",
            "/usr/bin/update-ca-certificates",
        ])
    {
        return Ok(LinuxTrustTarget {
            dest: "/usr/local/share/ca-certificates/clash-club-mitm-ca.crt",
            update_bin: bin,
            update_arg: None,
        });
    }
    if Path::new("/etc/ca-certificates/trust-source/anchors").is_dir()
        && let Some(bin) = find(&["/usr/bin/update-ca-trust", "/usr/sbin/update-ca-trust"])
    {
        return Ok(LinuxTrustTarget {
            dest: "/etc/ca-certificates/trust-source/anchors/clash-club-mitm-ca.crt",
            update_bin: bin,
            update_arg: Some("extract"),
        });
    }
    if Path::new("/etc/pki/ca-trust/source/anchors").is_dir()
        && let Some(bin) = find(&["/usr/bin/update-ca-trust", "/usr/sbin/update-ca-trust"])
    {
        return Ok(LinuxTrustTarget {
            dest: "/etc/pki/ca-trust/source/anchors/clash-club-mitm-ca.crt",
            update_bin: bin,
            update_arg: Some("extract"),
        });
    }
    bail!(
        "未检测到支持的系统 CA 更新工具（update-ca-certificates / update-ca-trust），请导出公开 CA 后手动安装"
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_linux_pkexec(script: &str, args: &[&str], action: &str) -> Result<()> {
    let output = match std::process::Command::new("pkexec")
        .args(["/bin/sh", "-c", script, "clash-club-ca"])
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!("未找到 pkexec，请导出公开 CA 后使用 sudo 手动安装到系统证书存储")
        }
        Err(err) => return Err(err.into()),
    };
    if matches!(output.status.code(), Some(126 | 127)) {
        bail!("已取消管理员授权");
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.is_empty() {
            bail!("{action}失败");
        }
        bail!("{action}失败：{stderr}");
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn install_os_trust(staged_cert: &Path, _ca: &VerifiedPublicCa) -> Result<()> {
    let target = detect_linux_trust_target()?;
    let src = staged_cert.to_str().context("临时证书路径包含无效字符")?;
    if let Some(arg) = target.update_arg {
        run_linux_pkexec(
            r#"install -m 0644 "$1" "$2" && "$3" "$4""#,
            &[src, target.dest, target.update_bin, arg],
            "安装系统 CA 证书",
        )
    } else {
        run_linux_pkexec(
            r#"install -m 0644 "$1" "$2" && "$3""#,
            &[src, target.dest, target.update_bin],
            "安装系统 CA 证书",
        )
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn uninstall_os_trust(_staged_cert: &Path, _ca: &VerifiedPublicCa) -> Result<()> {
    let target = detect_linux_trust_target()?;
    if let Some(arg) = target.update_arg {
        run_linux_pkexec(
            r#"rm -f "$1" && "$2" "$3""#,
            &[target.dest, target.update_bin, arg],
            "移除系统 CA 证书",
        )
    } else {
        run_linux_pkexec(
            r#"rm -f "$1" && "$2""#,
            &[target.dest, target.update_bin],
            "移除系统 CA 证书",
        )
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_os_trusted(_cert_path: &Path, _der: &[u8], sha256_colon: &str) -> bool {
    let mut bundle_paths = vec![
        std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        std::path::PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt"),
        std::path::PathBuf::from("/etc/ssl/ca-bundle.pem"),
        std::path::PathBuf::from("/etc/ssl/cert.pem"),
        std::path::PathBuf::from("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
    ];
    if let Ok(env_file) = std::env::var("SSL_CERT_FILE")
        && !env_file.trim().is_empty()
    {
        bundle_paths.insert(0, std::path::PathBuf::from(env_file));
    }
    for path in bundle_paths {
        if pem_bundle_contains_fingerprint(&path, sha256_colon) {
            return true;
        }
    }
    let mut dirs = vec![std::path::PathBuf::from("/etc/ssl/certs")];
    if let Ok(env_dir) = std::env::var("SSL_CERT_DIR") {
        for part in env_dir.split(':').filter(|s| !s.trim().is_empty()) {
            dirs.insert(0, std::path::PathBuf::from(part));
        }
    }
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(1024) {
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| matches!(ext, "pem" | "crt"))
                && pem_bundle_contains_fingerprint(&path, sha256_colon)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "macos")))]
fn pem_bundle_contains_fingerprint(path: &Path, expected: &str) -> bool {
    let Ok(bytes) = storage::read_limited(path, 8 * 1024 * 1024) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start..];
        let Some(end_offset) = after_begin.find(END) else {
            break;
        };
        let block = &after_begin[..end_offset + END.len()];
        if let Ok(der) = parse_public_cert_der(block)
            && format_sha256_colon(&der).eq_ignore_ascii_case(expected)
        {
            return true;
        }
        rest = &after_begin[end_offset + END.len()..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_dummy_ca(dir: &Path) -> String {
        let mitm_dir = dir.join("mitm");
        std::fs::create_dir_all(&mitm_dir).unwrap();
        // Minimal DER-looking byte starting with SEQUENCE tag 0x30.
        let pem = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
        std::fs::write(mitm_dir.join("ca.crt"), pem).unwrap();
        std::fs::write(mitm_dir.join("ca.key"), "dummy-key").unwrap();
        format_sha256_colon(&[0x30, 0x00])
    }

    #[test]
    fn runtime_gate_pins_and_blocks_untrusted_ca_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let fp = write_dummy_ca(dir.path());
        let control = json!({"mitm": {"enable": true, "decrypt-untrusted": false}});
        let mut cfg = json!({"mitm": {"enable": true}});
        let gate = apply_runtime_gate(&mut cfg, &control, dir.path());
        assert!(gate.ca_status.exists && !gate.ca_status.trusted);
        assert_eq!(cfg["mitm"]["ca-fingerprint"], fp);
        assert_eq!(gate.trusted_ca.as_deref(), Some(""));
    }

    #[test]
    fn runtime_gate_allows_untrusted_ca_when_decrypt_untrusted_is_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let _fp = write_dummy_ca(dir.path());
        let control = json!({"mitm": {"enable": true, "decrypt-untrusted": true}});
        let mut cfg = json!({"mitm": {"enable": true}});
        let gate = apply_runtime_gate(&mut cfg, &control, dir.path());
        assert!(cfg["mitm"].get("ca-fingerprint").is_none());
        assert_eq!(gate.trusted_ca.as_deref(), Some(""));
        assert!(cfg["mitm"]["decrypt-tls"] != false);
    }

    #[test]
    fn runtime_gate_disables_tls_when_no_ca_exists_and_untrusted_off() {
        let dir = tempfile::tempdir().unwrap();
        let control = json!({"mitm": {"enable": true, "decrypt-untrusted": false}});
        let mut cfg = json!({"mitm": {"enable": true}});
        let gate = apply_runtime_gate(&mut cfg, &control, dir.path());
        assert!(!gate.ca_status.exists);
        assert_eq!(cfg["mitm"]["decrypt-tls"], false);
        assert_eq!(gate.trusted_ca.as_deref(), Some(""));
    }

    #[test]
    fn verified_public_ca_loader_rejects_missing_or_private_key_and_stages_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_verified_public_ca(dir.path()).is_err());

        let fp = write_dummy_ca(dir.path());
        let ca = load_verified_public_ca(dir.path()).unwrap();
        assert_eq!(ca.sha256_colon, fp);
        assert_eq!(ca.sha1_hex_upper.len(), 40);
        assert!(ca.sha1_hex_upper.bytes().all(|b| b.is_ascii_hexdigit()));

        let staged = stage_public_cert(&ca).unwrap();
        let staged_path = staged.to_path_buf();
        let staged_text = std::fs::read_to_string(&staged_path).unwrap();
        assert!(staged_text.contains("BEGIN CERTIFICATE"));
        assert!(!staged_text.contains("PRIVATE KEY"));
        drop(staged);
        assert!(!staged_path.exists());

        // Corrupt cert file with private key must be rejected.
        std::fs::write(
            dir.path().join("mitm/ca.crt"),
            "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(load_verified_public_ca(dir.path()).is_err());
    }

    #[tokio::test]
    async fn trust_mutation_is_blocked_in_test_builds() {
        let dir = tempfile::tempdir().unwrap();
        write_dummy_ca(dir.path());
        assert!(install_ca_trust(dir.path().to_path_buf()).await.is_err());
        assert!(uninstall_ca_trust(dir.path().to_path_buf()).await.is_err());
    }
}
