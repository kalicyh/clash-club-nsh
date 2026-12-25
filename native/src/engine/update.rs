//! App releases use the same GitHub metadata and streaming verifier as the
//! optional cores. Each step after checking requires a local UI action.
mod package;

use super::{
    events::Event,
    github::{self, Asset},
};
use anyhow::{Context, Result, ensure};
use package::Ready;
use semver::Version;
use std::{
    env,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{sync::mpsc::Sender, task::JoinHandle};

const REPO: &str = "kalicyh/clash-club-nsh";
pub const VERSION: &str = env!("CLASH_CLUB_VERSION");

pub fn releases_url() -> String {
    format!("https://github.com/{REPO}/releases/latest")
}

pub fn release_tag_url(tag: &str) -> String {
    format!("https://github.com/{REPO}/releases/tag/{tag}")
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub enum State {
    #[default]
    Idle,
    Checking,
    Current,
    Available {
        tag: String,
        size: u64,
        notes: String,
    },
    Manual {
        tag: String,
        reason: String,
        notes: String,
    },
    Downloading(u8),
    Staging,
    Ready(String),
    Installing,
    Failed(String),
}

struct Offer {
    tag: String,
    asset: Asset,
    notes: String,
}

fn newer(url: &str, current: &str) -> Result<Option<Version>> {
    const INVALID: &str = "GitHub 发布版本无效，需要 vX.Y.Z 正式版";
    let prefix = format!("https://github.com/{REPO}/releases/tag/v");
    let version = Version::parse(url.strip_prefix(&prefix).context(INVALID)?).context(INVALID)?;
    ensure!(version.pre.is_empty() && version.build.is_empty(), INVALID);
    Ok((version > Version::parse(current)?).then_some(version))
}

fn archive(version: &Version, os: &str, arch: &str) -> String {
    let ext = match os {
        "macos" => "pkg",
        "linux" => "tar.gz",
        _ => "zip",
    };
    format!("clash-club-{version}-{os}-{arch}.{ext}")
}

enum Outcome {
    Current,
    Manual(String, String, String),
    Available(Offer),
    Ready(Ready),
}

async fn fetch_release_notes(client: &reqwest::Client, tag: &str) -> String {
    let url = format!("https://api.github.com/repos/{REPO}/releases/tags/{tag}");
    let Ok(resp) = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(10))
        .send()
        .await
    else {
        return String::new();
    };
    if !resp.status().is_success() {
        return String::new();
    }
    let Ok(bytes) = resp.bytes().await else {
        return String::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return String::new();
    };
    let body = val["body"].as_str().unwrap_or_default().trim();
    if body.is_empty() {
        return String::new();
    }
    body.chars().take(8192).collect()
}

async fn check(data: PathBuf) -> Result<Outcome> {
    let client = github::client()?;
    let release = client
        .head(releases_url())
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| e.without_url())
        .context("无法连接 GitHub，请检查网络")?;
    ensure!(
        release.status().is_success(),
        "无法读取 GitHub 发布页，HTTP {}",
        release.status()
    );
    let Some(version) = newer(release.url().as_str(), VERSION)? else {
        return Ok(Outcome::Current);
    };
    let tag = format!("v{version}");
    let notes = fetch_release_notes(&client, &tag).await;
    if let Err(e) = package::current(&data) {
        return Ok(Outcome::Manual(
            tag,
            format!("{e}。可查看更新说明或前往 GitHub 拉取源码自行编译。"),
            notes,
        ));
    }
    let name = archive(&version, env::consts::OS, env::consts::ARCH);
    Ok(
        match github::published_asset(&client, REPO, &tag, name).await {
            Ok(asset) => Outcome::Available(Offer { tag, asset, notes }),
            Err(_) => Outcome::Manual(
                tag,
                format!(
                    "当前平台（{}/{}）暂无预编译安装包，可查看更新说明或前往 GitHub 拉取源码自行编译。",
                    env::consts::OS,
                    env::consts::ARCH
                ),
                notes,
            ),
        },
    )
}

async fn download(offer: Offer, data: PathBuf, events: Sender<Event>) -> Result<Outcome> {
    #[cfg(target_os = "macos")]
    let (exe, _) = package::current(&data)?;
    #[cfg(not(target_os = "macos"))]
    let (exe, installation) = package::current(&data)?;
    #[cfg(not(target_os = "macos"))]
    let (file, path) = tempfile::NamedTempFile::new_in(&data)?.into_parts();
    #[cfg(target_os = "macos")]
    let (file, path) = tempfile::Builder::new()
        .prefix("Clash-Club-")
        .suffix(".pkg")
        .tempfile()?
        .into_parts();
    let file = github::download(
        &github::client()?,
        REPO,
        &offer.tag,
        &offer.asset,
        file,
        |percent| {
            let _ = events.try_send(Event::AppUpdate(State::Downloading(percent)));
        },
    )
    .await?;
    drop(file);
    let _ = events.send(Event::AppUpdate(State::Staging)).await;
    #[cfg(target_os = "macos")]
    let staged = tokio::task::spawn_blocking(move || package::Staged::prepare(path)).await??;
    #[cfg(not(target_os = "macos"))]
    let staged = tokio::task::spawn_blocking(move || installation.stage(&path))
        .await?
        .context("无法解压或验证更新包，请检查磁盘空间和安装权限")?;
    Ok(Outcome::Ready(Ready {
        tag: offer.tag,
        exe,
        staged,
    }))
}

#[derive(Default)]
pub(super) struct Updater {
    job: Option<JoinHandle<Result<Outcome>>>,
    offer: Option<Offer>,
    ready: Option<Ready>,
}

impl Updater {
    pub fn new(data: &Path) -> Self {
        #[cfg(windows)]
        package::cleanup(data);
        #[cfg(not(windows))]
        let _ = data;
        Self::default()
    }

    pub fn check(&mut self, data: &Path) -> Result<State> {
        ensure!(
            self.job.is_none() && self.ready.is_none(),
            "已有更新正在处理"
        );
        self.offer = None;
        self.job = Some(tokio::spawn(check(data.to_owned())));
        Ok(State::Checking)
    }

    pub fn download(&mut self, data: &Path, events: Sender<Event>) -> Result<State> {
        let offer = self.offer.take().context("请先检查更新")?;
        self.job = Some(tokio::spawn(download(offer, data.to_owned(), events)));
        Ok(State::Downloading(0))
    }

    pub fn cancel(&mut self) {
        if let Some(job) = self.job.take() {
            job.abort();
        }
        self.offer = None;
        self.ready = None;
    }

    pub async fn next(&mut self) -> State {
        let Some(job) = &mut self.job else {
            return std::future::pending().await;
        };
        let result = job.await.context("更新任务中断").and_then(|r| r);
        self.job = None;
        match result {
            Ok(Outcome::Current) => State::Current,
            Ok(Outcome::Manual(tag, reason, notes)) => State::Manual { tag, reason, notes },
            Ok(Outcome::Available(offer)) => {
                let state = State::Available {
                    tag: offer.tag.clone(),
                    size: offer.asset.size,
                    notes: offer.notes.clone(),
                };
                self.offer = Some(offer);
                state
            }
            Ok(Outcome::Ready(ready)) => {
                let state = State::Ready(ready.tag.clone());
                self.ready = Some(ready);
                state
            }
            Err(e) => State::Failed(format!("{e:#}")),
        }
    }

    pub fn validate(&self, tag: &str, data: &Path) -> Result<()> {
        let ready = self
            .ready
            .as_ref()
            .filter(|r| r.tag == tag)
            .context("请先下载并校验该版本")?;
        ready.validate(data)
    }

    pub fn install(&mut self, tag: &str, data: &Path) -> Result<()> {
        self.validate(tag, data)?;
        let ready = self.ready.take().unwrap();
        #[cfg(target_os = "macos")]
        ready.staged.open()?;
        #[cfg(not(target_os = "macos"))]
        {
            nsh_core::restart::remember_program();
            ready
                .staged
                .finish()
                .context("替换应用失败，请检查安装权限或从发布页手动更新")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_stable_tags_from_this_repository() -> Result<()> {
        let url = |tag: &str| format!("https://github.com/{REPO}/releases/tag/{tag}");
        let release = "https://github.com/kalicyh/clash-club-nsh/releases/tag/v3.5.0";
        assert_eq!(newer(release, "3.4.1")?, Some(Version::new(3, 5, 0)));
        assert_eq!(newer(release, "3.7.0")?, None);
        let current = "3.9.1";
        assert_eq!(
            newer(&url("v3.10.0"), current)?,
            Some(Version::new(3, 10, 0))
        );
        assert_eq!(newer(&url("v3.9.1"), current)?, None);
        assert_eq!(newer(&url("v2.99.9"), current)?, None);
        for bad in [
            "3.10.0",
            "nsh-v4.0.0",
            "v04.0.0",
            "v4.0.0-rc.1",
            "v4.0.0+1",
            "v4.0.0/../file",
        ] {
            assert!(newer(&url(bad), current).is_err());
        }
        assert!(newer(&url("v4.0.0").replace(REPO, "other/repo"), current).is_err());
        Ok(())
    }

    #[test]
    fn packages_match_the_release_workflow() {
        for (os, arch, suffix) in [
            ("windows", "x86_64", "windows-x86_64.zip"),
            ("linux", "x86_64", "linux-x86_64.tar.gz"),
            ("macos", "aarch64", "macos-aarch64.pkg"),
        ] {
            assert_eq!(
                archive(&Version::new(3, 1, 0), os, arch),
                format!("clash-club-3.1.0-{suffix}")
            );
        }
    }

    #[tokio::test]
    async fn cancel_invalidates_an_inflight_check_and_an_unconfirmed_offer() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut updater = Updater {
            job: Some(tokio::spawn(std::future::pending())),
            ..Default::default()
        };
        assert!(updater.check(tmp.path()).is_err());
        updater.cancel();
        assert!(updater.job.is_none());
        updater.job = Some(tokio::spawn(async {
            Ok(Outcome::Available(Offer {
                tag: "v3.1.0".into(),
                asset: Asset {
                    name: "fixture".into(),
                    digest: None,
                    size: 42,
                },
                notes: "fix: demo".into(),
            }))
        }));
        assert_eq!(
            updater.next().await,
            State::Available {
                tag: "v3.1.0".into(),
                size: 42,
                notes: "fix: demo".into(),
            }
        );
        assert!(updater.validate("v3.1.0", tmp.path()).is_err());
        updater.cancel();
        let (events, _) = tokio::sync::mpsc::channel(4);
        assert!(updater.download(tmp.path(), events).is_err());
        assert_eq!(std::fs::read_dir(tmp.path())?.count(), 0);
        Ok(())
    }
}
