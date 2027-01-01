//! Read metadata from GitHub and stream the exact release asset into a private file.
use crate::config::subscription::read_body;
use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use futures_util::StreamExt;
use reqwest::Client;
use ring::{digest, signature};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::File,
    io::{BufWriter, Seek, Write},
    time::Duration,
};

const RELEASE_SIGNING_PUBKEY: &str = include_str!("../../../../release-signing.pub");
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"CLASH-CLUB-RELEASE-V1\0";
const MANIFEST_NAME: &str = "release-manifest.json";
const MANIFEST_SIG_NAME: &str = "release-manifest.json.sig";

#[derive(Deserialize)]
struct ReleaseManifest {
    version: u32,
    tag: String,
    commit: String,
    assets: HashMap<String, ManifestAsset>,
}

#[derive(Deserialize)]
struct ManifestAsset {
    sha256: String,
    size: u64,
}

fn verify_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey_b64: &str,
    expected_tag: &str,
    expected_name: &str,
) -> Result<ManifestAsset> {
    let pubkey = base64::engine::general_purpose::STANDARD
        .decode(pubkey_b64.trim())
        .context("内置发布公钥无效")?;
    ensure!(pubkey.len() == 32, "内置发布公钥长度无效");
    let sig_text = std::str::from_utf8(sig_bytes)
        .context("发布签名编码无效")?
        .trim();
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_text)
        .context("发布签名解码失败")?;
    ensure!(sig.len() == 64, "发布签名长度无效");
    let mut message = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + manifest_bytes.len());
    message.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    message.extend_from_slice(manifest_bytes);
    signature::UnparsedPublicKey::new(&signature::ED25519, &pubkey)
        .verify(&message, &sig)
        .map_err(|_| anyhow::anyhow!("发布清单 Ed25519 签名验证失败"))?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(manifest_bytes).context("发布清单格式无效")?;
    ensure!(manifest.version == 1, "不支持的发布清单版本");
    ensure!(manifest.tag == expected_tag, "发布清单版本标签不匹配");
    ensure!(
        manifest.commit.len() == 40 && manifest.commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "发布清单提交哈希无效"
    );
    let asset = manifest
        .assets
        .into_iter()
        .find_map(|(name, asset)| (name == expected_name).then_some(asset))
        .context("发布清单未包含当前系统安装包")?;
    ensure!(
        (1..=128 * 1024 * 1024).contains(&asset.size),
        "发布清单记录的安装包大小异常"
    );
    ensure!(
        asset.sha256.len() == 64 && asset.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "发布清单记录的 SHA-256 无效"
    );
    Ok(asset)
}

#[derive(Deserialize)]
pub(super) struct Asset {
    pub name: String,
    pub digest: Option<String>,
    pub size: u64,
}

impl Asset {
    fn checksum(&self) -> Result<&str> {
        ensure!(
            (1..=128 * 1024 * 1024).contains(&self.size),
            "下载包大小异常"
        );
        self.digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .context("GitHub 未提供可用的 SHA-256")
    }

    fn from_checksum(name: String, size: u64, data: &[u8]) -> Result<Self> {
        let hash = std::str::from_utf8(data)?
            .trim_end_matches(['\r', '\n'])
            .strip_suffix(&format!("  {name}"))
            .context("校验文件与所选安装包不一致")?;
        let asset = Self {
            name,
            size,
            digest: Some(format!("sha256:{hash}")),
        };
        asset.checksum()?;
        Ok(asset)
    }
}

pub(super) fn client(proxy_port: Option<u16>) -> Result<Client> {
    let mut builder = Client::builder()
        .user_agent(concat!("Clash-Party-Native/", env!("CLASH_CLUB_VERSION")))
        .https_only(true)
        .no_gzip()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180));
    if let Some(port) = proxy_port {
        builder = builder
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?);
    }
    Ok(builder.build()?)
}

fn asset_url(repo: &str, tag: &str, name: &str) -> String {
    format!("https://github.com/{repo}/releases/download/{tag}/{name}")
}

pub(super) enum AssetLookup {
    Available(Asset),
    NotFound,
    Invalid(anyhow::Error),
}

/// The NSH release job publishes the exact output of sha256sum beside each
/// package along with an Ed25519-signed `release-manifest.json`.
pub(super) async fn published_asset(
    client: &Client,
    repo: &'static str,
    tag: &str,
    name: String,
) -> Result<AssetLookup> {
    let url = asset_url(repo, tag, &name);
    let manifest_url = asset_url(repo, tag, MANIFEST_NAME);
    let sig_url = asset_url(repo, tag, MANIFEST_SIG_NAME);
    let timeout = Duration::from_secs(30);
    let (head, checksum, manifest_resp, sig_resp) = tokio::try_join!(
        client.head(&url).timeout(timeout).send(),
        client.get(format!("{url}.sha256")).timeout(timeout).send(),
        client.get(&manifest_url).timeout(timeout).send(),
        client.get(&sig_url).timeout(timeout).send()
    )
    .map_err(|e| e.without_url())
    .context("无法读取发布文件，请检查网络")?;
    if head.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(AssetLookup::NotFound);
    }
    if !head.status().is_success() {
        return Ok(AssetLookup::Invalid(anyhow::anyhow!(
            "无法读取当前系统的安装包，HTTP {}",
            head.status()
        )));
    }
    let verify = async {
        let size = head
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .context("无法读取安装包大小")?;
        let data = read_body(checksum, 1024)
            .await
            .context("无法获取 SHA-256 校验文件")?;
        let manifest_bytes = read_body(manifest_resp, 64 * 1024)
            .await
            .context("无法获取发布签名清单")?;
        let sig_bytes = read_body(sig_resp, 512)
            .await
            .context("无法获取发布清单签名")?;
        let signed = verify_manifest(
            &manifest_bytes,
            &sig_bytes,
            RELEASE_SIGNING_PUBKEY,
            tag,
            &name,
        )?;
        let asset = Asset::from_checksum(name, size, &data)?;
        ensure!(
            signed.size == asset.size && signed.sha256.eq_ignore_ascii_case(asset.checksum()?),
            "安装包元信息与签名清单不一致"
        );
        Ok(asset)
    }
    .await;
    Ok(match verify {
        Ok(asset) => AssetLookup::Available(asset),
        Err(err) => AssetLookup::Invalid(err),
    })
}

// Callers match the exact release tag and filename. Never follow a download
// URL supplied in a subscription, the app settings or the release's notes.
pub(super) async fn download(
    client: &Client,
    repo: &'static str,
    tag: &str,
    asset: &Asset,
    file: &mut File,
    progress: impl FnMut(u8),
) -> Result<()> {
    let url = asset_url(repo, tag, &asset.name);
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url())
        .context("从 GitHub 下载失败，请检查网络")?;
    receive(response, asset, file, progress).await
}

async fn receive(
    response: reqwest::Response,
    asset: &Asset,
    file: &mut File,
    mut progress: impl FnMut(u8),
) -> Result<()> {
    let expected = asset.checksum()?;
    ensure!(
        response.status().is_success(),
        "下载失败，HTTP {}",
        response.status()
    );
    let mut stream = response.bytes_stream();
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut size = 0;
    let mut last = 0;
    {
        let mut out = BufWriter::with_capacity(128 * 1024, &mut *file);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.without_url())?;
            size += chunk.len() as u64;
            ensure!(size <= asset.size, "下载包超过公布的大小");
            let percent = (size * 100 / asset.size) as u8;
            if percent >= last + 2 || (percent == 100 && last < 100) {
                last = percent;
                progress(percent);
            }
            hash.update(&chunk);
            out.write_all(&chunk)?;
        }
        out.flush()?;
    }
    ensure!(size == asset.size, "下载不完整，请重试");
    let actual = hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    ensure!(
        actual.eq_ignore_ascii_case(expected),
        "下载包 SHA-256 不匹配，已取消安装"
    );
    file.rewind()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn require_the_published_checksum_to_name_this_package() -> Result<()> {
        let hash = "a".repeat(64);
        let parse =
            |text: &str, size| Asset::from_checksum("app.zip".into(), size, text.as_bytes());
        let line = format!("{hash}  app.zip\n");
        assert_eq!(parse(&line, 42)?.checksum()?, hash);
        assert!(parse(&line, 0).is_err());
        assert!(parse(&line, 128 * 1024 * 1024 + 1).is_err());
        for bad in [
            format!("{hash}  other.zip"),
            format!("{line}{line}"),
            "xyz  app.zip".into(),
        ] {
            assert!(parse(&bad, 42).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn check_length_and_digest_before_extraction() -> Result<()> {
        let request = |bytes: &'static str| reqwest::Response::from(hyper::Response::new(bytes));
        let mut archive = Asset {
            name: "test.zip".into(),
            size: 3,
            digest: Some(
                "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            ),
        };
        let mut verified = tempfile::tempfile()?;
        receive(request("abc"), &archive, &mut verified, |_| {}).await?;
        let mut data = String::new();
        verified.read_to_string(&mut data)?;
        assert_eq!(data, "abc");
        for invalid in ["ab", "abcd", "xyz"] {
            let mut file = tempfile::tempfile()?;
            assert!(
                receive(request(invalid), &archive, &mut file, |_| {})
                    .await
                    .is_err()
            );
        }
        archive.digest = None;
        let mut file = tempfile::tempfile()?;
        assert!(
            receive(request("abc"), &archive, &mut file, |_| {})
                .await
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn release_manifest_requires_valid_ed25519_signature_and_matching_tag() -> Result<()> {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let embedded =
            base64::engine::general_purpose::STANDARD.decode(RELEASE_SIGNING_PUBKEY.trim())?;
        assert_eq!(embedded.len(), 32);

        let seed = [7u8; 32];
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pair.public_key().as_ref());
        let sha = "a".repeat(64);
        let commit = "b".repeat(40);
        let manifest = serde_json::json!({
            "version": 1,
            "tag": "v4.1.0",
            "commit": commit,
            "assets": {
                "clash-club-4.1.0-windows-x86_64.zip": { "sha256": sha, "size": 4096 }
            }
        })
        .to_string();
        let mut msg = Vec::from(MANIFEST_DOMAIN_PREFIX);
        msg.extend_from_slice(manifest.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(pair.sign(&msg).as_ref());

        let asset = verify_manifest(
            manifest.as_bytes(),
            sig_b64.as_bytes(),
            &pub_b64,
            "v4.1.0",
            "clash-club-4.1.0-windows-x86_64.zip",
        )?;
        assert_eq!(asset.size, 4096);
        assert_eq!(asset.sha256, sha);

        // Reject wrong tag (downgrade/replay), tampered manifest, wrong asset, and wrong key.
        assert!(
            verify_manifest(
                manifest.as_bytes(),
                sig_b64.as_bytes(),
                &pub_b64,
                "v4.2.0",
                "clash-club-4.1.0-windows-x86_64.zip",
            )
            .is_err()
        );
        let tampered = manifest.replace("4096", "4097");
        assert!(
            verify_manifest(
                tampered.as_bytes(),
                sig_b64.as_bytes(),
                &pub_b64,
                "v4.1.0",
                "clash-club-4.1.0-windows-x86_64.zip",
            )
            .is_err()
        );
        assert!(
            verify_manifest(
                manifest.as_bytes(),
                sig_b64.as_bytes(),
                &pub_b64,
                "v4.1.0",
                "other.zip",
            )
            .is_err()
        );
        assert!(
            verify_manifest(
                manifest.as_bytes(),
                sig_b64.as_bytes(),
                RELEASE_SIGNING_PUBKEY,
                "v4.1.0",
                "clash-club-4.1.0-windows-x86_64.zip",
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn client_builds_with_local_proxy_or_system_proxy() -> Result<()> {
        let _local = client(Some(7890))?;
        let _system = client(None)?;
        Ok(())
    }
}
