//! Provider file writes go through Concord so its live view and cache agree.
//! Keep one private undo copy per profile and provider, including across a
//! cancelled IPC request whose disk write may already have completed.
use super::{api::Api, events::Event};
use crate::{
    config::string,
    storage::{self, child},
};
use anyhow::{Context, Result, ensure};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Health(String),
    Load {
        kind: String,
        name: String,
        source: Option<PathBuf>,
    },
    Clear,
}

fn scope(home: &Path, profile: &str, create: bool) -> Result<(i64, PathBuf)> {
    storage::checked_id(profile)?;
    // The API accepts only positive integers. Never infer ownership from the
    // integer alone, even for a profile whose name consists entirely of digits.
    let hash = digest(&SHA256, profile.as_bytes());
    let id = (i64::from_be_bytes(hash.as_ref()[..8].try_into().unwrap()) & i64::MAX) | (1 << 62);
    let folder = child(home, &format!("profiles/providers/{id}"))?;
    let owner = child(&folder, "owner")?;
    if create && !folder.try_exists()? {
        storage::private_dir(folder.parent().unwrap())?;
        fs::create_dir(&folder)?;
        storage::export_new(&owner, profile.as_bytes())?;
    }
    ensure!(folder.is_dir(), "当前订阅没有集合副本");
    ensure!(
        storage::read_limited(&owner, 144).ok().as_deref() == Some(profile.as_bytes()),
        "无法确认集合副本归属"
    );
    if !create {
        for entry in fs::read_dir(&folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("集合目录中有未知文件")?;
            let valid = name == "owner"
                || name.split_once('.').is_some_and(|(key, ext)| {
                    key.len() == 64
                        && key.bytes().all(|c| c.is_ascii_hexdigit())
                        && matches!(ext, "last" | "pending")
                });
            ensure!(
                valid && entry.file_type()?.is_file(),
                "集合目录中有其他文件，已取消清理"
            );
        }
    }
    Ok((id, folder))
}

struct Undo {
    last: PathBuf,
    pending: PathBuf,
    target: PathBuf,
}

fn target(home: &Path, info: &Value) -> Result<(PathBuf, String)> {
    ensure!(
        matches!(string(info, "vehicleType"), "File" | "HTTP")
            && !string(info, "format").eq_ignore_ascii_case("mrs"),
        "仅支持外部文本集合"
    );
    let path = Path::new(string(info, "path"));
    let rel = storage::strip_confined_prefix(path, home)
        .or_else(|| {
            home.canonicalize()
                .ok()
                .and_then(|root| storage::strip_confined_prefix(path, &root))
        })
        .context("集合路径不在内核工作目录内")?;
    let relative = rel.to_str().context("集合路径无效")?.replace('\\', "/");
    let lower = relative.to_ascii_lowercase();
    ensure!(
        !lower.starts_with("profiles/")
            && !lower.starts_with("mesh/")
            && !lower.starts_with("mitm/")
            && !lower.starts_with("etag-cache/")
            && !lower.starts_with('.')
            && !matches!(
                lower.as_str(),
                "config.yaml"
                    | "config.yml"
                    | "cache.db"
                    | "geosite.dat"
                    | "country.mmdb"
                    | "geoip.metadb"
                    | "asn.mmdb"
            )
            && (lower.starts_with("providers/")
                || lower.starts_with("proxies/")
                || lower.starts_with("rules/")
                || matches!(
                    lower.rsplit_once('.').map(|(_, ext)| ext),
                    Some("yaml" | "yml" | "txt" | "list" | "json")
                )),
        "此路径不允许载入集合"
    );
    let target = child(home, &relative)?;
    ensure!(target.is_file(), "需要已有的集合文件才能建立恢复副本");
    Ok((target, relative))
}

impl Undo {
    fn prepare(
        home: &Path,
        profile: &str,
        info: &Value,
        source: Option<PathBuf>,
    ) -> Result<(Self, String)> {
        let (target, relative) = target(home, info)?;
        let original = storage::read_text(&target)?;
        let (_, dir) = scope(home, profile, true)?;
        let key = digest(
            &SHA256,
            &serde_json::to_vec(&(string(info, "type"), string(info, "name"), relative))?,
        );
        let mut name = String::with_capacity(64);
        use std::fmt::Write;
        for b in key.as_ref() {
            write!(name, "{b:02x}")?;
        }
        let undo = Self {
            last: child(&dir, &format!("{name}.last"))?,
            pending: child(&dir, &format!("{name}.pending"))?,
            target,
        };
        undo.settle(&original)?;
        let path = source.as_deref().unwrap_or(&undo.last);
        ensure!(path.is_file(), "没有可恢复的集合副本");
        let data = storage::read_text(path)?;
        ensure!(
            !data.trim().is_empty() && data != original,
            "集合内容为空或与当前文件相同"
        );
        // The provider line reader accepts malformed YAML as an empty set.
        if source.is_some()
            && info["type"] == "rule"
            && (info["format"] == "yaml" || data.trim_start().starts_with("payload:"))
        {
            super::rules::check_yaml(&data)?;
        }
        storage::atomic_write(&undo.pending, original.as_bytes())?;
        Ok((undo, data))
    }

    fn settle(&self, current: &str) -> Result<()> {
        if self.pending.try_exists()? {
            let before = storage::read_text(&self.pending)?;
            if before != current {
                storage::atomic_write(&self.last, before.as_bytes())?;
            }
            fs::remove_file(&self.pending)?;
        }
        Ok(())
    }
}

impl Request {
    pub(super) async fn run(self, api: &Api, home: PathBuf, profile: String) -> Result<Event> {
        let rpc = api.ipc()?;
        let message = match self {
            Self::Health(name) => {
                ensure!(name != "default", "内置节点不属于外部集合");
                api.healthcheck_provider(&name)
                    .await
                    .map_err(|_| anyhow::anyhow!("集合健康检查失败，请检查测速地址和集合状态"))?;
                "已按集合配置执行健康检查"
            }
            Self::Clear => {
                let (id, folder) = scope(&home, &profile, false)?;
                if rpc.supports("profile.clearEffect") {
                    rpc.call("profile.clearEffect", json!({"profileId":id}))
                        .await?;
                } else {
                    let dir = folder.clone();
                    tokio::task::spawn_blocking(move || fs::remove_dir_all(&dir)).await??;
                }
                ensure!(!folder.try_exists()?, "内核未清理集合副本");
                "已清理当前订阅的集合副本"
            }
            Self::Load { kind, name, source } => {
                let info = rpc.call("provider.get", json!({"name":name})).await?;
                ensure!(
                    info["name"] == name
                        && matches!(
                            (kind.as_str(), string(&info, "type")),
                            ("proxies", "proxy") | ("rules", "rule")
                        ),
                    "存在同名集合，无法安全载入所选类型"
                );
                let restore = source.is_none();
                let (undo, data) = tokio::task::spawn_blocking(move || {
                    Undo::prepare(&home, &profile, &info, source)
                })
                .await??;
                let result = rpc
                    .call("provider.sideLoad", json!({"name":name,"data":data}))
                    .await;
                tokio::task::spawn_blocking(move || {
                    let current = storage::read_text(&undo.target)?;
                    undo.settle(&current)?;
                    result.map_err(|_| {
                        anyhow::anyhow!("内核未确认集合载入，请检查文件格式及更新状态")
                    })?;
                    ensure!(current == data, "磁盘内容与载入内容不符，请刷新集合");
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
                if restore {
                    "已恢复上一个集合版本"
                } else {
                    "已载入集合并保留上一个版本"
                }
            }
        };
        Ok(Event::Notice(message.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{loopback::start, process::Signal};

    #[test]
    fn scoped_undo_rejects_reserved_paths_and_unowned_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path();
        let (_, dir) = scope(home, "profile-a", true)?;
        assert_ne!(dir, scope(home, "profile-b", true)?.1);
        let owner = dir.join("owner");
        fs::write(&owner, "other")?;
        assert!(scope(home, "profile-a", false).is_err());
        fs::write(&owner, "profile-a")?;
        fs::write(dir.join("unrelated"), "keep")?;
        assert!(scope(home, "profile-a", false).is_err());
        fs::write(home.join("config.yaml"), "secret")?;
        fs::write(home.join("api-huacloud-profile.yaml"), "proxies: []")?;
        let info = |path: &str| json!({"vehicleType":"File","path":home.join(path)});
        assert_eq!(
            target(home, &info("api-huacloud-profile.yaml"))?.1,
            "api-huacloud-profile.yaml"
        );
        for path in [
            "config.yaml",
            "../config.yaml",
            "profiles/providers/in.yaml",
            "cache.db",
        ] {
            assert!(target(home, &info(path)).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(home.join("config.yaml"), home.join("unsafe.yaml"))?;
            assert!(target(home, &info("unsafe.yaml")).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_provider_load_keeps_undo_across_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("work");
        fs::create_dir(&home)?;
        let original = "payload: ['old.invalid']";
        let rules = home.join("rules.yaml");
        let nodes = home.join("nodes.yaml");
        fs::write(&rules, original)?;
        let proxy = "proxies: [{name: one, type: http, server: 127.0.0.1, port: 1}]";
        fs::write(&nodes, proxy)?;
        let (mut core,_) = start(dir.path(),json!({
            "proxy-providers":{"same":{"type":"file","path":"./nodes.yaml","health-check":{"enable":false,"url":"http://127.0.0.1:1"}}},
            "rule-providers":{"same":{"type":"file","behavior":"domain","path":"./rules.yaml"}},
            "proxy-groups":[{"name":"A","type":"select","use":["same"]}],
            "rules":["RULE-SET,same,DIRECT","MATCH,DIRECT"]
        })).await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut pending = std::collections::HashSet::from(["proxyProvider", "ruleProvider"]);
            while !pending.is_empty() {
                if let Signal::Events(changes) = core.next_signal().await {
                    for ((kind, _), failed) in changes.providers {
                        assert!(!failed);
                        pending.remove(kind.as_str());
                    }
                }
            }
        })
        .await?;
        let run = |request: Request| request.run(&core.api, home.clone(), "active".to_owned());
        let path = dir.path().join("selected.yaml");
        let load = |kind: &str, restore: bool| {
            run(Request::Load {
                kind: kind.to_owned(),
                name: "same".into(),
                source: (!restore).then(|| path.clone()),
            })
        };
        run(Request::Health("same".into())).await?;
        fs::write(&path, "payload: ['one.invalid','two.invalid']")?;
        assert!(load("proxies", false).await.is_err());
        assert_eq!(fs::read_to_string(&nodes)?, proxy);
        assert_eq!(fs::read_to_string(&rules)?, original);
        load("rules", false).await?;
        assert_eq!(
            core.api
                .ipc()?
                .call("provider.get", json!({"name":"same"}))
                .await?["count"],
            2
        );
        fs::write(&path, "payload: [")?;
        assert!(load("rules", false).await.is_err());
        load("rules", true).await?;
        assert_eq!(fs::read_to_string(&rules)?, original);
        let sibling = scope(&home, "sibling", true)?.1;
        run(Request::Clear).await?;
        assert!(sibling.join("owner").is_file());
        assert!(scope(&home, "active", false).is_err());
        assert_eq!(fs::read_to_string(&rules)?, original);
        core.stop().await
    }
}
