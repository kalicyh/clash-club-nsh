//! Isolate rule-set files from the running cache. The controller is still
//! authoritative for indices and disabled flags, which rule.list omits.
use super::{api::Api, events::Event, tools::Session};
use crate::{config, storage};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    Compare,
    Inspect(PathBuf),
    Dump(PathBuf, PathBuf),
}

pub(super) fn check_yaml(data: &str) -> Result<()> {
    let cfg = config::parse(data)?;
    ensure!(
        cfg["payload"]
            .as_array()
            .is_some_and(|entries| entries.iter().all(Value::is_string)),
        "规则集需要 payload 字符串列表"
    );
    Ok(())
}

async fn compare(api: &Api) -> Result<Event> {
    let rpc = api.ipc()?;
    let (ipc, rows) = tokio::try_join!(rpc.call("rule.list", json!({})), api.rules())?;
    let main = ipc["rules"].as_array().context("内核未返回规则列表")?;
    let mut mismatches = Vec::new();
    for (i, (a, b)) in main.iter().zip(&rows).enumerate() {
        if a["type"] != b.kind || a["payload"] != b.payload || a["target"] != b.proxy {
            mismatches.push(i + 1);
        }
    }
    let count = mismatches.len() + main.len().abs_diff(rows.len());
    let disabled = rows.iter().filter(|r| r.is_disabled()).count();
    let summary = if count == 0 {
        "规则类型、内容、顺序和目标一致。".to_owned()
    } else {
        let first = mismatches
            .first()
            .copied()
            .unwrap_or(main.len().min(rows.len()) + 1);
        format!("有 {count} 项差异，首处在第 {first} 条。请刷新后重新核对。")
    };
    Ok(Event::Detail(
        "运行规则核对".into(),
        format!(
            "内核 {} 条，控制器 {} 条，已停用 {disabled} 条。\n{summary}",
            main.len(),
            rows.len()
        ),
    ))
}

fn stage(dir: PathBuf, source: PathBuf) -> Result<PathBuf> {
    ensure!(source.is_file(), "请选择规则集文件");
    let bytes = storage::read_limited(&source, storage::DOCUMENT_LIMIT)?;
    ensure!(!bytes.is_empty(), "规则集为空");
    if let Ok(data) = std::str::from_utf8(&bytes) {
        let first = data
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .find(|s| !s.is_empty() && !s.starts_with('#') && *s != "---")
            .unwrap_or("");
        ensure!(!first.is_empty(), "规则集缺少有效条目");
        if first.starts_with("payload:") || first.starts_with("{\"payload\"") {
            check_yaml(data)?;
        }
    }
    let input = dir.join("providers/rules/input");
    storage::atomic_write(&input, &bytes)?;
    Ok(input)
}

impl Request {
    pub(super) async fn run(self, session: &Session) -> Result<Event> {
        let (source, output) = match self {
            Self::Compare => return compare(&session.live()?.0).await,
            Self::Inspect(path) => (path, None),
            Self::Dump(path, out) => (path, Some(out)),
        };
        let inspector = session.isolated().await?;
        let dir = inspector.dir.clone();
        let input = tokio::task::spawn_blocking(move || stage(dir, source)).await??;
        let rpc = &inspector.rpc;
        let info = rpc
            .call("ruleSet.inspect", json!({"name":"input"}))
            .await
            .map_err(|_| anyhow::anyhow!("规则集检查失败，请核对格式与内容"))?;
        let kind = info["behavior"].as_str().context("缺少规则集类型")?;
        let format = info["format"].as_str().context("缺少规则集格式")?;
        let Some(out) = output else {
            return Ok(Event::Detail(
                "规则集检查".into(),
                format!(
                    "行为类型    {kind}\n文件格式    {format}\n\n仅检查所选文件，不修改运行配置。"
                ),
            ));
        };
        ensure!(format == "mrs", "导出文本需要选择 MRS 文件");
        let result = inspector.dir.join("output.txt");
        let reply=rpc.call("ruleSet.dump",json!({"profile":{"path":dunce::simplified(&input)},"output":{"file":dunce::simplified(&result)}})).await
            .map_err(|_|anyhow::anyhow!("MRS 导出失败"))?;
        ensure!(
            reply["size"].as_u64().is_some_and(|size| size > 0),
            "没有可导出的条目"
        );
        tokio::task::spawn_blocking(move || {
            let bytes = storage::read_limited(&result, storage::DOCUMENT_LIMIT)?;
            storage::export_new(&out, &bytes)
        })
        .await??;
        Ok(Event::Notice("已将 MRS 条目导出为文本".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_rules_inspect_and_compare_in_isolation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let session = Session {
            running: None,
            work_dir: root.to_path_buf(),
            proxy_port: None,
            assets: storage::assets()?,
            current: String::new(),
            local_scripts: Value::Null,
        };
        let path = root.join("input.yaml");
        let text = root.join("export.txt");
        let input = "payload: ['a.invalid', 'b.invalid']";
        std::fs::write(&path, input)?;
        let Event::Detail(_, info) = Request::Inspect(path.clone()).run(&session).await? else {
            panic!()
        };
        assert!(info.contains("domain") && info.contains("yaml"));
        assert!(
            Request::Dump(path.clone(), text.clone())
                .run(&session)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path)?, input);
        std::fs::write(&path, "payload: [")?;
        assert!(Request::Inspect(path.clone()).run(&session).await.is_err());
        let (core, _) = crate::engine::loopback::start(
            root,
            json!({"rules":["DOMAIN,x.invalid,REJECT","MATCH,DIRECT"]}),
        )
        .await?;
        core.api.toggle_rule(0, true).await?;
        let Event::Detail(_, result) = compare(&core.api).await? else {
            panic!()
        };
        assert!(
            result.contains("已停用 1 条") && result.contains("一致"),
            "{result}"
        );
        core.stop().await
    }
}
