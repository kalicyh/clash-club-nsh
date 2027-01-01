//! Profile operations work both before startup and against the live private IPC.
//! Profile validation never starts listeners or applies the candidate.
use super::{CoreFiles, Process, concord::ConcordRpc, diagnostic::diagnostic, rpc::Rpc};
use crate::config::{array, string, yaml};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{io::Write, path::PathBuf, time::Duration};
use tempfile::TempPath;
use tokio::{process::Child, time::timeout};

pub(crate) struct Inspector {
    pub rpc: Rpc,
    pub dir: PathBuf,
    // The child's kill_on_drop also covers timeouts and cancelled requests.
    _owner: Option<(ConcordRpc, Child)>,
    _scratch: Option<tempfile::TempDir>,
}

impl CoreFiles {
    pub(crate) async fn inspector(&self, running: Option<&Process>) -> Result<Inspector> {
        let dir = self.dir.clone();
        if let Some(process) = running
            && process.files.dir == dir
            && process.rpc.supports("config.validate")
        {
            return Ok(Inspector {
                rpc: process.rpc.client.clone(),
                dir,
                _owner: None,
                _scratch: None,
            });
        }
        let (child, rpc) = ConcordRpc::spawn(&self.binary, &dir, false).await?;
        rpc.call("core.init", json!({"home":dunce::simplified(&dir)}))
            .await?;
        Ok(Inspector {
            rpc: rpc.client.clone(),
            dir,
            _owner: Some((rpc, child)),
            _scratch: None,
        })
    }

    pub(crate) async fn check_with(
        &self,
        config: &Value,
        running: Option<&Process>,
    ) -> Result<String> {
        let text = yaml(config)?;
        timeout(Duration::from_secs(30), async {
            self.inspector(running).await?.validate(&text).await
        })
        .await
        .context("内核检查超时，请确认规则文件与网络可用")??;
        Ok(text)
    }
}

fn issue_reason(issue: &Value) -> String {
    let reason = diagnostic(string(issue, "message")).unwrap_or_else(|| "格式或参数有误".into());
    match (issue["line"].as_u64(), issue["column"].as_u64()) {
        (Some(line), Some(col)) => format!("第 {line} 行第 {col} 列{reason}"),
        (Some(line), None) => format!("第 {line} 行{reason}"),
        _ => reason,
    }
}

fn summarize(mut items: Vec<String>) -> String {
    const LIMIT: usize = 8;
    if items.len() > LIMIT {
        let count = items.len();
        items.truncate(LIMIT);
        items.push(format!("共 {count} 项"));
    }
    items.join(" · ")
}

impl Inspector {
    /// Some operations write fixed paths under home even when only inspecting.
    /// Give them a separate process with no user configuration or listeners.
    pub(crate) async fn isolated(binary: PathBuf) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("concord-tool-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let scratch = builder.tempdir()?;
        let files = CoreFiles {
            binary,
            dir: scratch.path().to_owned(),
            selections: None,
            mitm_trusted_ca: None,
        };
        let mut inspector = files.inspector(None).await?;
        inspector._scratch = Some(scratch);
        Ok(inspector)
    }

    pub fn input(&self, bytes: &[u8]) -> Result<TempPath> {
        let mut pending = tempfile::Builder::new()
            .prefix("check-")
            .suffix(".yaml")
            .tempfile_in(&self.dir)?;
        pending.write_all(bytes)?;
        Ok(pending.into_temp_path())
    }

    pub async fn validate(&self, text: &str) -> Result<()> {
        let path = self.input(text.as_bytes())?;
        let result = self
            .rpc
            .call(
                "config.validate",
                json!({"profile":{"path":dunce::simplified(&path)}}),
            )
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "内核检查失败，{}",
                    diagnostic(&e.to_string()).unwrap_or_else(|| "请检查运行配置和内核版本".into())
                )
            })?;
        let issues = result["issues"].as_array().context("内核未返回检查结果")?;
        if !issues.is_empty() {
            bail!(
                "内核检查失败，{}",
                summarize(issues.iter().map(issue_reason).collect())
            );
        }
        Ok(())
    }

    // Invalid entries are advisory. Concord can quarantine individual proxies
    // and still serve the rest of a subscription.
    pub async fn preflight(&self, cfg: &Value) -> Result<String> {
        let mut findings = Vec::new();
        let mut proxies = Vec::new();
        for (index, proxy) in array(cfg, "proxies").iter().enumerate() {
            if proxy.is_object() {
                proxies.push((index, proxy));
            } else {
                findings.push(format!("第 {} 个节点格式有误", index + 1));
            }
        }
        let mut filters = Vec::new();
        for (label, entries) in [
            (
                "代理组",
                array(cfg, "proxy-groups").iter().collect::<Vec<_>>(),
            ),
            (
                "代理集合",
                cfg["proxy-providers"]
                    .as_object()
                    .into_iter()
                    .flat_map(|p| p.values())
                    .collect(),
            ),
        ] {
            for (i, entry) in entries.into_iter().enumerate() {
                for (key, kind) in [("filter", "包含"), ("exclude-filter", "排除")] {
                    if let Some(text) = entry[key].as_str().filter(|s| !s.is_empty()) {
                        filters.push((format!("第 {} 个{label}的{kind}正则", i + 1), text));
                    }
                }
            }
        }
        for batch in proxies.chunks(256) {
            let values: Vec<_> = batch.iter().map(|(_, p)| *p).collect();
            let issues = self
                .issues("validate.proxies", json!({"proxies":values}))
                .await?;
            for issue in issues {
                let (i, _) = batch.get(index(&issue)?).context("节点检查返回无效序号")?;
                let msg = string(&issue, "message").to_ascii_lowercase();
                let reason = if msg.contains("unsupported")
                    || msg.contains("unknown")
                    || msg.contains("not supported")
                {
                    "协议或选项不受支持"
                } else {
                    "参数有误"
                };
                findings.push(format!("第 {} 个节点{reason}", i + 1));
            }
        }
        for batch in filters.chunks(256) {
            let values: Vec<_> = batch.iter().map(|(_, v)| *v).collect();
            let issues = self
                .issues("validate.filters", json!({"filters":values}))
                .await?;
            for issue in issues {
                let (label, _) = batch.get(index(&issue)?).context("正则检查返回无效序号")?;
                findings.push(format!("{label}有误"));
            }
        }
        Ok(summarize(findings))
    }

    async fn issues(&self, method: &str, params: Value) -> Result<Vec<Value>> {
        ensure!(self.rpc.supports(method), "当前内核不支持分项检查");
        let mut result = self
            .rpc
            .call(method, params)
            .await
            .map_err(|_| anyhow::anyhow!("内核分项检查失败"))?;
        let Value::Array(issues) = result["issues"].take() else {
            bail!("内核未返回检查结果")
        };
        Ok(issues)
    }
}

fn index(issue: &Value) -> Result<usize> {
    Ok(issue["index"]
        .as_u64()
        .context("内核未返回条目序号")?
        .try_into()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_positions_and_categories_exclude_secrets() {
        let issue = json!({"line":12,"column":8,"path":"secret", "message":"yaml: private"});
        let report = summarize(vec![issue_reason(&issue); 12]);
        assert!(report.contains("第 12 行第 8 列") && report.contains("共 12 项"));
        assert!(!report.contains("private") && !report.contains("secret"));
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_capabilities_invalid_entries_and_warning_recovery() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cfg = json!({"proxies":[{"type":"http","name":"valid","server":"127.0.0.1","port":9},{"type":"private-unknown","name":"private-bad"}],"rules":["MATCH,DIRECT"]});
        let (mut process, _) = crate::engine::loopback::start(root.path(), cfg.clone()).await?;
        let files = process.files.clone();
        assert!(array(&process.capabilities, "proxyTypes").contains(&json!("ss")));
        assert!(process.warnings.contains("节点已隔离"));
        process.warnings.clear();
        process.refresh_warnings().await;
        assert!(process.warnings.contains("节点已隔离"));
        let mut broken = cfg.clone();
        broken["proxy-groups"] = json!([{"filter":"^[a-z]"},{"exclude-filter":"(private"}]);
        for live in [true, false] {
            let inspector = files.inspector(live.then_some(&process)).await?;
            assert_eq!(inspector._owner.is_none(), live);
            inspector.validate(&yaml(&cfg)?).await?;
            let report = inspector.preflight(&broken).await?;
            assert!(
                report.contains("第 2 个节点")
                    && report.contains("第 2 个代理组的排除正则")
                    && !report.contains("private"),
                "{report}"
            );
        }
        process.stop().await
    }
}
