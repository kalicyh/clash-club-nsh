use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA256, digest};
use std::path::Path;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Certificate {
    Info,
    Create,
    Export(PathBuf),
    TestLocalhost,
}

// Do not forward the PEM returned over IPC to the UI. Accept exactly one
// public certificate and check it against both the IPC and on-disk identity.
pub(super) fn parse_public_cert_der(pem: &str) -> Result<Vec<u8>> {
    ensure!(pem.len() <= 64 * 1024, "证书过大");
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|p| p.strip_suffix("-----END CERTIFICATE-----"))
        .context("需要单张公开证书")?;
    let bytes = STANDARD
        .decode(body.split_ascii_whitespace().collect::<String>())
        .context("证书编码无效")?;
    ensure!(bytes.first() == Some(&0x30), "证书内容无效");
    Ok(bytes)
}

fn fingerprint(pem: &str) -> Result<String> {
    let bytes = parse_public_cert_der(pem)?;
    Ok(digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

struct Identity {
    pem: String,
    pin: String,
    valid: String,
}

fn verify(cert: &Value, file: &Path) -> Result<Identity> {
    ensure!(file.is_file() && !file.is_symlink(), "本机 CA 文件不可用");
    let pem = string(cert, "pem");
    let pin = fingerprint(pem)?;
    let disk = storage::read_limited(file, 64 * 1024)?;
    ensure!(
        pin == string(cert, "fingerprint")
            && fingerprint(std::str::from_utf8(&disk).context("证书编码错误")?)? == pin,
        "内核与本机 CA 指纹不一致，请检查文件并重启内核"
    );
    let date = |key| {
        chrono::DateTime::parse_from_rfc3339(string(cert, key))
            .map(|d| {
                d.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M %:z")
                    .to_string()
            })
            .context("证书日期错误")
    };
    let valid = format!("{} 至 {}", date("not-before")?, date("not-after")?);
    Ok(Identity {
        pem: pem.to_owned(),
        pin,
        valid,
    })
}

async fn current(rpc: &Rpc) -> Result<Value> {
    Ok(call(
        rpc,
        "mitm.certificate",
        json!({}),
        "读取本机 CA 失败，请检查内核工作目录",
    )
    .await?["certificate"]
        .take())
}

impl Certificate {
    pub(super) async fn run(self, session: &Session) -> Result<Event> {
        if let Self::Export(ref path) = self
            && session.running.is_none()
        {
            let cert = storage::child(&session.work_dir, "mitm/ca.crt")?;
            let key = storage::child(&session.work_dir, "mitm/ca.key")?;
            ensure!(
                cert.is_file() && !cert.is_symlink() && key.is_file() && !key.is_symlink(),
                "当前工作目录尚未创建本机 CA"
            );
            let disk = storage::read_limited(&cert, 64 * 1024)?;
            let pem = std::str::from_utf8(&disk).context("证书编码错误")?;
            let pin = fingerprint(pem)?;
            storage::export_new(path, pem.as_bytes())?;
            return Ok(Event::Detail(
                "已导出公开 CA".into(),
                format!("SHA-256\n{pin}\n\n仅导出公开证书，私钥留在内核工作目录，未更改系统信任。"),
            ));
        }
        let (api, files) = session.live()?;
        let rpc = api.ipc()?;
        let cert = storage::child(&files.dir, "mitm/ca.crt")?;
        let key = storage::child(&files.dir, "mitm/ca.key")?;
        let mut raw = current(rpc).await?;
        if matches!(self, Self::Create) {
            // Concord's generation method is a rotation, even if one half
            // of an old pair is missing. Never invoke it in either case.
            ensure!(
                raw.is_null() && !cert.try_exists()? && !key.try_exists()?,
                "已有 CA 或残留文件，不会覆盖"
            );
            let created = call(
                rpc,
                "mitm.generateCertificate",
                json!({}),
                "创建本机 CA 失败，请检查工作目录",
            )
            .await?;
            raw = current(rpc).await?;
            ensure!(
                raw.is_object() && created["certificate"]["fingerprint"] == raw["fingerprint"],
                "创建后未能确认 CA 指纹"
            );
        } else if raw.is_null() && matches!(self, Self::Info) {
            ensure!(
                !cert.try_exists()? && !key.try_exists()?,
                "内核没有载入现有 CA 文件，请核对工作目录"
            );
            return Ok(Event::Detail(
                "本机 CA".into(),
                "当前内核工作目录尚未创建 CA。".into(),
            ));
        }
        ensure!(
            !raw.is_null() && key.is_file() && !key.is_symlink(),
            "需要已加载的本机 CA"
        );
        let Identity { pem, pin, valid } = verify(&raw, &cert)?;
        let title = match self {
            Self::Info => "本机 CA",
            Self::Create => "已创建本机 CA",
            Self::Export(path) => {
                storage::export_new(&path, pem.as_bytes())?;
                "已导出公开 CA"
            }
            Self::TestLocalhost => {
                let leaf = call(
                    rpc,
                    "mitm.issueCertificate",
                    json!({"host":"localhost"}),
                    "本机签发自检失败",
                )
                .await?;
                let issued = fingerprint(string(&leaf, "pem"))?;
                ensure!(
                    issued != pin && current(rpc).await?["fingerprint"] == pin,
                    "签发期间 CA 已变化或返回内容异常"
                );
                return Ok(Event::Detail(
                    "本机签发自检".into(),
                    format!(
                        "已为 localhost 签发测试证书。\nSHA-256\n{issued}\n\n未检查或更改系统信任。"
                    ),
                ));
            }
        };
        let message = format!(
            "有效期（本地时间）\n{valid}\n\nSHA-256\n{pin}\n\n私钥留在内核工作目录，未更改系统信任。"
        );
        Ok(Event::Detail(title.into(), message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_nonpublic_or_multiple_pem_sections() {
        let pem = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----";
        assert!(fingerprint(&format!("{pem}\n{pem}")).is_err());
        assert!(fingerprint(&pem.replace("CERTIFICATE", "PRIVATE KEY")).is_err());
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_mitm_ca_never_rotates_or_exports_a_key() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (core, _) =
            crate::engine::loopback::start(temp.path(), json!({"rules":["MATCH,REJECT"]})).await?;
        let session = Session {
            running: Some((core.api.clone(), core.files.clone())),
            work_dir: core.files.dir.clone(),
            proxy_port: None,
            assets: storage::assets()?,
            current: String::new(),
            local_scripts: Value::Null,
        };
        let key = core.files.dir.join("mitm/ca.key");
        let dest = temp.path().join("public.crt");
        assert!(Certificate::TestLocalhost.run(&session).await.is_err());
        assert!(!key.exists());
        Certificate::Info.run(&session).await?;
        std::fs::create_dir_all(key.parent().unwrap())?;
        std::fs::write(&key, "orphan")?;
        assert!(Certificate::Create.run(&session).await.is_err());
        assert_eq!(std::fs::read_to_string(&key)?, "orphan");
        std::fs::remove_file(&key)?;
        let Event::Detail(_, message) = Certificate::Create.run(&session).await? else {
            panic!()
        };
        assert!(!message.contains("BEGIN"));
        assert!(Certificate::Create.run(&session).await.is_err());
        Certificate::TestLocalhost.run(&session).await?;
        Certificate::Export(dest.clone()).run(&session).await?;
        let exported = std::fs::read_to_string(&dest)?;
        assert!(message.contains(&fingerprint(&exported)?) && !exported.contains("KEY"));
        assert!(Certificate::Export(dest).run(&session).await.is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(key)?.permissions().mode() & 0o077, 0);
        }
        std::fs::write(core.files.dir.join("mitm/ca.crt"), "changed")?;
        assert!(Certificate::Info.run(&session).await.is_err());
        core.stop().await
    }
}
