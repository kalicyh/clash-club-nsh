//! Run just the reviewed task in a fresh home. The main engine may already
//! have a different version cached or an identically named module task.
use super::*;
use ring::digest::{SHA256, digest};
use std::time::Duration;

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Review {
    name: String,
    file: String,
    profile: String,
    source: String,
    definition: [u8; 32],
}
struct Task {
    review: Review,
    line: String,
    bytes: Vec<u8>,
}

fn local_file(path: &str) -> bool {
    path.len() <= 128
        && !path.starts_with('.')
        && path.ends_with(".js")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

async fn resolve(session: &Session, name: String) -> Result<Task> {
    ensure!(
        !name.trim().is_empty()
            && name.chars().count() <= 80
            && !name.chars().any(char::is_control),
        "请输入有效任务名称"
    );
    let (api, files) = session.live()?;
    let scripts = session
        .local_scripts
        .as_array()
        .context("请先在本机 mitm.script 中声明任务")?;
    ensure!(
        !scripts.is_empty() && scripts.len() <= 512,
        "请核对本机脚本数量"
    );
    let raw = call(
        api.ipc()?,
        "mitm.validate",
        json!({"config":{"script":scripts}}),
        "无法检查本机脚本声明",
    )
    .await?;
    let mut candidates = array(&raw["views"], "script").iter().filter(|entry| {
        let v = &entry["view"];
        string(v, "name") == name && matches!(string(v, "kind"), "generic" | "event" | "cron")
    });
    let view = candidates
        .next()
        .context("未找到可独立运行的本机任务，请先检查声明与文件")?;
    ensure!(candidates.next().is_none(), "本机有同名脚本任务，请先改名");
    let file = string(&view["view"], "path");
    ensure!(
        local_file(file),
        "只允许 mitm/resources 目录下独立的本机 .js 文件"
    );
    let line = view["index"]
        .as_u64()
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| scripts.get(i))
        .and_then(Value::as_str)
        .context("脚本声明位置无效")?;
    let path = storage::child(&files.dir, &format!("mitm/resources/{file}"))?;
    ensure!(path.is_file(), "请检查本机脚本文件");
    let bytes = storage::read_limited(&path, 1024 * 1024)?;
    ensure!(
        !bytes.is_empty() && std::str::from_utf8(&bytes).is_ok(),
        "请使用 UTF-8 脚本文本"
    );
    let review = Review {
        name,
        file: file.to_string(),
        profile: session.current.clone(),
        source: digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        definition: digest(&SHA256, line.as_bytes())
            .as_ref()
            .try_into()
            .unwrap(),
    };
    Ok(Task {
        review,
        line: line.into(),
        bytes,
    })
}

pub(super) async fn review(session: &Session, name: String) -> Result<Event> {
    Ok(Event::ReviewScript(resolve(session, name).await?.review))
}

impl Review {
    pub fn description(&self) -> String {
        format!(
            "仅在独立内核中执行你已审核的本机任务「{}」一次。出站规则为 REJECT，不启动监听器。只显示执行统计。\n{}\nSHA-256  {}",
            self.name, self.file, self.source
        )
    }
    pub(super) async fn execute(self, session: &Session) -> Result<Event> {
        let task = resolve(session, self.name.clone()).await?;
        ensure!(self == task.review, "任务、文件或订阅已变化，请重新核对");
        let isolated = session.isolated().await?;
        let file = storage::child(&isolated.dir, &format!("mitm/resources/{}", self.file))?;
        storage::atomic_write(&file, &task.bytes)?;
        let cfg = json!({
            "allow-lan":false,"dns":{"enable":false},"tun":{"enable":false},
            "log-level":"silent","rules":["MATCH,REJECT"],
            "mitm":{"enable":true,"decrypt-tls":false,"script":[task.line]}
        });
        storage::atomic_write(
            &isolated.dir.join("config.yaml"),
            &serde_json::to_vec(&cfg)?,
        )?;
        call(
            &isolated.rpc,
            "config.apply",
            isolated.apply_params(),
            "加载独立脚本失败",
        )
        .await?;
        // Never start listeners, cron or event scheduling.
        let run = call(
            &isolated.rpc,
            "mitm.runScript",
            json!({"name":self.name}),
            "本机脚本无法执行",
        );
        let raw = tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .context("脚本试运行超过 10 秒，已停止临时内核")??;
        let output = &raw["result"];
        ensure!(
            output.is_object() && string(output, "error").is_empty(),
            "脚本执行失败，错误内容已隐藏"
        );
        let logs = array(output, "logs").len();
        let len = string(output, "result").len();
        Ok(Event::Detail(
            "脚本试运行完成".into(),
            format!(
                "返回 {len} 字节，日志 {logs} 条。\n未显示或保存返回值与日志，临时工作目录已释放。"
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_and_external_scripts_are_not_local() {
        for file in [
            "managed/a.js",
            "../a.js",
            "https://host/x.js",
            "C:\\a.js",
            "foo.JS",
            ".js",
        ] {
            assert!(!local_file(file));
        }
        assert!(local_file("test-1.js"));
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_mitm_reviews_and_runs_only_the_selected_local_task() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (core, _) =
            crate::engine::loopback::start(temp.path(), json!({"rules":["MATCH,REJECT"]})).await?;
        let mut session = Session {
            running: Some((core.api.clone(), core.files.clone())),
            work_dir: core.files.dir.clone(),
            proxy_port: None,
            assets: storage::assets()?,
            current: "one".into(),
            local_scripts: json!(["Local = type=generic,script-path=test.js,argument=private"]),
        };
        let path = core.files.dir.join("mitm/resources/test.js");
        storage::atomic_write(&path, b"console.log('private');$done({title:'private'})")?;
        let check = || Request::ReviewScript("Local".into());
        let Event::ReviewScript(review) = check().run(&session).await? else {
            panic!()
        };
        assert!(!review.description().contains("private"));
        let Event::Detail(_, message) = Request::RunScript(review.clone()).run(&session).await?
        else {
            panic!()
        };
        assert!(message.contains("日志 1 条") && !message.contains("private"));
        session.current = "two".into();
        assert!(review.clone().execute(&session).await.is_err());
        session.current = "one".into();
        storage::atomic_write(&path, b"throw Error('private')")?;
        assert!(review.execute(&session).await.is_err());
        let Event::ReviewScript(other) = check().run(&session).await? else {
            panic!()
        };
        let err = other.execute(&session).await.err().unwrap().to_string();
        assert!(!err.contains("private"));
        session.local_scripts = json!([
            "Local = type=generic,script-path=test.js",
            "Local = type=generic,script-path=test.js"
        ]);
        assert!(check().run(&session).await.is_err());
        core.stop().await
    }
}
