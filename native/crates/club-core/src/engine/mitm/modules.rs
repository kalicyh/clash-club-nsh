use super::*;
use ring::digest::SHA256;
use std::collections::HashSet;

const FIELDS: &[&str] = &[
    "enable",
    "hostname",
    "hostname-disabled",
    "client-source-address",
    "auto-quic-block",
    "skip-server-cert-verify",
    "skip-server-cert-verify-hostname",
    "url-rewrite",
    "header-rewrite",
    "body-rewrite",
    "map-local",
    "request-body-mock",
    "script",
    "decrypt-tls",
    "ca-fingerprint",
    "h2",
    "limits",
    "modules",
    "module-policy",
    "module-language",
];

fn input(path: PathBuf, module: bool) -> Result<Value> {
    ensure!(path.is_file(), "请选择普通文件");
    let bytes = storage::read_limited(&path, 2 * 1024 * 1024)?;
    let text = std::str::from_utf8(&bytes)
        .context("请选择 UTF-8 文本")?
        .trim_start_matches('\u{feff}');
    ensure!(!text.trim().is_empty(), "所选文件为空");
    if module {
        // Accept a module itself, or one local module spec with literal arguments.
        let mut params = json!({"language":"zh-Hans"});
        if let Ok(spec) = config::parse(text)
            && spec["text"].is_string()
        {
            for field in ["text", "arguments", "attachments"] {
                if let Some(value) = spec.get(field) {
                    params[field] = value.clone();
                }
            }
        } else {
            params["text"] = json!(text);
        }
        ensure!(!string(&params, "text").trim().is_empty(), "模块缺少内容");
        Ok(params)
    } else {
        let mut document = config::parse(text)?;
        let section = if document.get("mitm").is_some() {
            document["mitm"].take()
        } else {
            document
        };
        ensure!(
            section
                .as_object()
                .is_some_and(|obj| obj.keys().any(|k| FIELDS.contains(&k.as_str()))),
            "找不到 mitm 配置段或支持的字段"
        );
        Ok(json!({"config":section}))
    }
}

fn summary(raw: &Value, module: bool) -> Result<String> {
    let issues = raw["issues"].as_object().context("内核未返回检查结果")?;
    let count = issues
        .values()
        .filter_map(Value::as_array)
        .map(Vec::len)
        .sum::<usize>();
    let views = raw["views"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(Value::as_array)
        .map(Vec::len)
        .sum::<usize>();
    let mut lines = if module {
        let format = match string(raw, "format") {
            "surge" => "Surge",
            "loon" => "Loon",
            "quantumult-x" => "Quantumult X",
            "stash" => "Stash",
            _ => "未知格式",
        };
        let consent = if raw["asksConsent"] == true {
            "需要授权"
        } else {
            "未要求额外授权"
        };
        vec![
            format!(
                "{format} · {consent} · 忽略 {} 项",
                array(raw, "ignored").len()
            ),
            format!(
                "参数 {} · 资源 {} · 脚本 {} · 规则 {} · 规则集 {}",
                array(raw, "arguments").len(),
                array(raw, "resources").len(),
                array(raw, "declaredScripts").len(),
                array(raw, "rules").len(),
                array(raw, "ruleSets").len()
            ),
        ]
    } else {
        vec!["仅检查 mitm 段的本地配置，模块请单独解析。".into()]
    };
    lines.push(format!("内核解析 {} 项，报告 {} 个问题。", views, count));
    for (field, item) in issues
        .iter()
        .flat_map(|(k, v)| {
            v.as_array()
                .into_iter()
                .flatten()
                .map(move |issue| (k.as_str(), issue))
        })
        .take(12)
    {
        let key = if FIELDS.contains(&field) {
            field
        } else {
            "其他字段"
        };
        let index = match item["index"].as_u64() {
            Some(n) if module => format!("第 {n} 行"),
            Some(n) => format!("第 {} 项", n.saturating_add(1)),
            None => String::new(),
        };
        let reason = match string(item, "kind") {
            "syntax" => "语法错误",
            "missing" => "缺少参数",
            "unknown" => "未知参数",
            "unsupported" => "不支持",
            "pattern" => "匹配表达式错误",
            "jq" => "jq 表达式错误",
            "resource" => "资源缺失或不可读",
            "script" => "脚本错误",
            _ => "参数无效",
        };
        lines.push(format!("{key} {index} · {reason}"));
    }
    if count > 12 {
        lines.push("仅显示前 12 个问题。".into());
    }
    lines.push("隔离检查，不下载资源、不执行脚本、不应用到运行内核。".into());
    Ok(lines.join("\n"))
}

pub(super) async fn inspect(session: &Session, path: PathBuf, module: bool) -> Result<Event> {
    let params = tokio::task::spawn_blocking(move || input(path, module)).await??;
    let inspector = session.isolated().await?;
    let raw = if module {
        call(
            &inspector.rpc,
            "mitm.readModule",
            params,
            "无法解析模块，请检查内容、参数和附件映射",
        )
        .await?
    } else {
        call(
            &inspector.rpc,
            "mitm.validate",
            params,
            "无法检查 mitm 配置，请核对字段类型",
        )
        .await?
    };
    let title = if module {
        "模块解析"
    } else {
        "HTTP 配置检查"
    };
    Ok(Event::Detail(title.into(), summary(&raw, module)?))
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target([u8; 32]);

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Module {
    pub label: String,
    pub summary: String,
    pub refresh: Option<Target>,
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Modules {
    pub requested: bool,
    pub rows: Vec<Module>,
}

fn target(m: &Value) -> Target {
    // Recheck the precise resource list when the user confirms. Never retain
    // the URLs or allow a blank name to trigger an all-module refresh.
    let mut h = ring::digest::Context::new(&SHA256);
    for s in std::iter::once(string(m, "name"))
        .chain(array(m, "resources").iter().map(|r| string(r, "url")))
    {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    Target(h.finish().as_ref().try_into().unwrap())
}

fn rows(raw: &Value) -> Result<Vec<Module>> {
    let items = raw["modules"].as_array().context("内核未返回模块状态")?;
    ensure!(items.len() <= 4096, "模块过多，请先精简本机配置");
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for m in items {
        let name = string(m, "name");
        if !seen.insert(name) {
            duplicates.insert(name);
        }
    }
    Ok(items
        .iter()
        .enumerate()
        .map(|(i, m)| row(i, m, &duplicates))
        .collect())
}

fn row(i: usize, m: &Value, duplicates: &HashSet<&str>) -> Module {
    let name = string(m, "name");
    let unique = !name.trim().is_empty() && !duplicates.contains(name);
    let label = if unique
        && name.chars().count() <= 80
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-".contains(c))
    {
        name.to_owned()
    } else {
        format!("本机模块 #{}", i + 1)
    };
    let enabled = m["enabled"] == true;
    let valid = unique && m["problem"].is_null();
    let state = if !valid {
        "无法读取或重名"
    } else if !enabled {
        "已停用"
    } else if m["inForce"] == true {
        "生效中"
    } else if !m["off"].is_null() {
        "条件不匹配"
    } else {
        "未生效"
    };
    let resources = array(m, "resources");
    let mut counts = [0usize; 4];
    for r in resources {
        counts[match string(r, "state") {
            "ok" => 0,
            "fetching" => 1,
            "failed" => 2,
            _ => 3,
        }] += 1;
    }
    let [ready, fetching, failed, missing] = counts;
    let refused = array(m, "refusedRules").len();
    let summary = format!(
        "{state} · 就绪 {ready} · 下载中 {fetching} · 失败 {failed} · 缺失 {missing} · 拒绝规则 {refused}"
    );
    Module {
        label,
        summary,
        refresh: (valid && enabled && fetching == 0).then(|| target(m)),
    }
}

async fn read(rpc: &Rpc) -> Result<Value> {
    call(rpc, "mitm.moduleStatus", json!({}), "无法读取模块状态").await
}

pub(super) async fn status(rpc: &Rpc, refresh: Option<Target>) -> Result<Event> {
    let mut raw = read(rpc).await?;
    if let Some(key) = &refresh {
        let i = rows(&raw)?
            .iter()
            .position(|row| row.refresh.as_ref() == Some(key))
            .context("模块已变化、停用或正在刷新，请重新查看状态")?;
        let name = string(&raw["modules"][i], "name");
        call(
            rpc,
            "mitm.fetchModule",
            json!({"name":name}),
            "提交模块刷新请求失败",
        )
        .await?;
        raw = read(rpc).await?;
    }
    Ok(Event::MitmModules(Arc::new(Modules {
        requested: refresh.is_some(),
        rows: rows(&raw)?,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_never_echo_details_and_distinguish_line_numbers_from_indices() -> Result<()> {
        let raw = json!({"issues":{"script":[{"index":3,"kind":"resource","message":"private"}],"private":[{"index":2,"message":"private"}]},"meta":{"name":"private"}});
        for (module, index) in [(true, "第 3 行"), (false, "第 4 项")] {
            let message = summary(&raw, module)?;
            assert!(
                message.contains(index)
                    && message.contains("资源缺失")
                    && !message.contains("private")
            );
        }
        let temp = tempfile::NamedTempFile::new()?;
        std::fs::write(temp.path(), "rules: []\n")?;
        assert!(input(temp.path().into(), false).is_err());
        std::fs::write(
            temp.path(),
            "text: '[MITM]'\narguments: {key: test}\nattachments: {local: resource}",
        )?;
        let args = input(temp.path().into(), true)?;
        assert_eq!(args["arguments"]["key"], "test");
        assert_eq!(args["attachments"]["local"], "resource");
        Ok(())
    }

    #[test]
    fn only_explicit_unique_enabled_modules_are_refreshed() -> Result<()> {
        let mut raw = json!({"modules":[{"name":"Local","enabled":true,"resources":[{"url":"https://private","state":"ok"}]},
            {"name":"D","enabled":true},{"name":"D","enabled":true},{"name":"Off","enabled":false},{"name":"","enabled":true},{"name":"https://private","problem":{"detail":"private"},"enabled":true},{"name":"Busy","enabled":true,"resources":[{"state":"fetching"}]}]});
        let results = rows(&raw)?;
        assert!(
            results[0].refresh.is_some() && results.iter().skip(1).all(|r| r.refresh.is_none())
        );
        assert!(
            results
                .iter()
                .all(|m| !m.label.contains("private") && !m.summary.contains("private"))
        );
        raw["modules"][0]["resources"][0]["url"] = json!("new");
        assert!(rows(&raw)?[0].refresh != results[0].refresh);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_mitm_modules_check_without_apply_then_refresh_one() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut session = Session {
            running: None,
            work_dir: temp.path().to_path_buf(),
            proxy_port: None,
            assets: storage::assets()?,
            current: String::new(),
            local_scripts: Value::Null,
        };
        let path = temp.path().join("module");
        for (request, input, expected) in [
            (
                Request::Validate(path.clone()),
                "mitm:\n  hostname: [localhost]\n  url-rewrite: [private]\n",
                "url-rewrite 第 1 项",
            ),
            (
                Request::ReadModule(path.clone()),
                "#!name=Private\n[MITM]\nhostname = localhost\n[URL Rewrite]\nprivate\n",
                "url-rewrite 第 5 行",
            ),
        ] {
            std::fs::write(&path, input)?;
            let Event::Detail(_, report) = request.run(&session).await? else {
                panic!()
            };
            assert!(
                report.contains(expected) && !report.contains("private"),
                "{report}"
            );
        }
        let cfg = json!({"mitm":{"enable":false,"modules":[{"name":"Local","text":"[MITM]\nhostname = localhost\n","enabled":true},{"name":"Off","text":"[MITM]\nhostname = localhost\n","enabled":false}]},"rules":["MATCH,REJECT"]});
        let (core, _) = crate::engine::loopback::start(temp.path(), cfg).await?;
        session.running = Some((core.api.clone(), core.files.clone()));
        let Event::MitmModules(list) = Request::Modules.run(&session).await? else {
            panic!()
        };
        assert_eq!(list.rows.len(), 2);
        assert!(list.rows[1].refresh.is_none());
        let Event::MitmModules(list) = Request::Fetch(list.rows[0].refresh.clone().unwrap())
            .run(&session)
            .await?
        else {
            panic!()
        };
        assert!(list.requested);
        assert!(Request::Fetch(Target([0; 32])).run(&session).await.is_err());
        core.stop().await
    }
}
