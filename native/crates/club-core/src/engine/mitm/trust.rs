//! Read-only local MITM CA inspection, OS trust-store verification, and
//! runtime `mitmTrustedCa` / `ca-fingerprint` gating for Concord.
use super::certificate::parse_public_cert_der;
use crate::{config, storage};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use std::path::Path;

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
fn is_os_trusted(_cert_path: &Path, der: &[u8], _sha256_colon: &str) -> bool {
    use ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let sha1: String = digest(&SHA1_FOR_LEGACY_USE_ONLY, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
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
}
