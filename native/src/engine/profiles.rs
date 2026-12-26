//! Explicit local previews and exports. Profile building is kept separate from
//! the runtime compiler, which also applies scripts, Smart policies and DNS guards.
use super::{events::Event, process::Inspector, service::Service};
use crate::{
    config::{self, Document, Kind, array, string, subscription, yaml},
    storage::{DOCUMENT_LIMIT, export_new},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Clone)]
pub enum Request {
    Preview {
        serial: u64,
        text: String,
        key: String,
    },
    Inspect(String),
    Export {
        id: String,
        path: PathBuf,
        links: bool,
    },
    Definition(String),
}

fn check_size(text: &str) -> Result<()> {
    ensure!(text.len() as u64 <= DOCUMENT_LIMIT, "订阅内容过大");
    Ok(())
}

#[derive(Default)]
struct Skipped {
    count: usize,
    first: Vec<usize>,
}

impl Skipped {
    fn push(&mut self, line: usize) {
        self.count += 1;
        if self.first.len() < 8 || line < self.first[7] {
            self.first.push(line);
            self.first.sort_unstable();
            self.first.truncate(8);
        }
    }
}

impl Inspector {
    async fn convert(&self, lines: &str) -> Result<(String, String)> {
        let mut source = String::new();
        let mut pending = Vec::new();
        let mut skipped = Skipped::default();
        let mut decoded = 0usize;
        for (n, line) in lines.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.contains("://") {
                skipped.push(n + 1);
                continue;
            }
            pending.push((n + 1, line));
            if pending.len() == 256 {
                decoded += self.decode(&pending, &mut source, &mut skipped).await?;
                pending.clear();
            }
        }
        if !pending.is_empty() {
            decoded += self.decode(&pending, &mut source, &mut skipped).await?;
        }
        ensure!(decoded > 0, "没有可导入的分享链接，已保留原配置");
        let file = self.input(source.as_bytes())?;
        // Unlike the per-line decoder this pass resolves duplicate display names
        // across the entire subscription.
        let mut converted = self
            .rpc
            .call(
                "convert.subscription",
                json!({"profile":{"path":dunce::simplified(&file)}}),
            )
            .await
            .map_err(|_| anyhow::anyhow!("分享链接转换失败"))?;
        let proxies = converted["proxies"].take();
        let nodes = proxies.as_array().context("内核未返回节点列表")?;
        ensure!(nodes.len() == decoded, "分享链接转换结果不一致");
        let names: Vec<_> = nodes.iter().map(|v| string(v, "name")).collect();
        ensure!(names.iter().all(|n| !n.is_empty()), "节点缺少名称");
        let mut group = "订阅节点".to_owned();
        while names.contains(&group.as_str()) {
            group.push('_');
        }
        let mut valid = 0;
        for batch in nodes.chunks(256) {
            let checked = self
                .rpc
                .call("validate.proxies", json!({"proxies":batch}))
                .await
                .map_err(|_| anyhow::anyhow!("无法检查转换后的节点"))?;
            let issues = checked["issues"].as_array().context("节点检查结果无效")?;
            valid += batch.len().saturating_sub(issues.len());
        }
        ensure!(valid > 0, "转换后的节点均不可用，已保留原配置");
        let text = yaml(&json!({
            "proxies":nodes,
            "proxy-groups":[{"name":group,"type":"select","proxies":names}],
            "rules":[format!("MATCH,{group}")]
        }))?;
        check_size(&text)?;
        let mut note = format!("已转换 {decoded} 个节点");
        if skipped.count > 0 {
            let list = skipped
                .first
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join("、");
            note.push_str(&format!(
                "，跳过 {} 行（第 {list} 行{}）",
                skipped.count,
                if skipped.count > 8 { "等" } else { "" }
            ));
        }
        Ok((text, note))
    }

    async fn decode(
        &self,
        pending: &[(usize, &str)],
        source: &mut String,
        skipped: &mut Skipped,
    ) -> Result<usize> {
        let lines: Vec<_> = pending.iter().map(|(_, line)| *line).collect();
        let decoded = self
            .rpc
            .call("convert.decodeLinks", json!({"lines":lines}))
            .await
            .map_err(|_| anyhow::anyhow!("逐行解析分享链接失败"))?;
        let results = array(&decoded, "results");
        ensure!(results.len() == lines.len(), "分享链接检查结果不完整");
        let mut count = 0;
        for ((n, line), result) in pending.iter().zip(results) {
            if let Some(nodes) = result.as_array().filter(|v| !v.is_empty()) {
                count += nodes.len();
                source.push_str(line);
                source.push('\n');
            } else {
                skipped.push(*n);
            }
        }
        Ok(count)
    }

    pub(super) async fn plain(&self, text: &str, item: &Value) -> Result<String> {
        check_size(text)?;
        let input = text.trim_start_matches('\u{feff}').trim_start();
        if !input.starts_with("-----BEGIN AGE ENCRYPTED FILE-----") {
            return Ok(text.to_owned());
        }
        let key = string(item, "ageSecretKey");
        // Concord 0.1 does not accept PQ identities. Keep the bounded local
        // reader for mixed keyrings and cores without the decryption method.
        if self.rpc.supports("config.decrypt") && !key.contains("AGE-SECRET-KEY-PQ-") {
            let key = key
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|k| k.starts_with("AGE-SECRET-KEY-1"))
                .take(16)
                .collect::<Vec<_>>()
                .join("\n");
            let path = self.input(input.as_bytes())?;
            let params = json!({
                "profile":{"path":dunce::simplified(&path)}, "key":key, "output":{"inline":true}
            });
            let mut result = self
                .rpc
                .call("config.decrypt", params)
                .await
                .map_err(|_| anyhow::anyhow!("age 解密失败，请核对私钥"))?;
            let Value::String(text) = result["text"].take() else {
                anyhow::bail!("内核未返回解密内容")
            };
            check_size(&text)?;
            return Ok(text);
        }
        yaml(&subscription::profile(text, item)?)
    }

    async fn preview_document(&self, text: &str) -> Result<(Value, String)> {
        let file = self.input(text.as_bytes())?;
        let mut preview = self
            .rpc
            .call(
                "profile.preview",
                json!({"compose":{"source":{"path":dunce::simplified(&file)}},"document":true}),
            )
            .await
            .map_err(|_| anyhow::anyhow!("内核无法读取订阅，请检查 YAML 格式和字段类型"))?;
        let Value::String(document) = preview["document"].take() else {
            anyhow::bail!("内核未返回订阅副本")
        };
        check_size(&document)?;
        Ok((preview, document))
    }

    async fn inspect(&self, text: &str) -> Result<String> {
        let cfg = config::parse(text)?;
        config::validate_profile(&cfg)?;
        let mut note = if self.rpc.supports("profile.preview") {
            let (summary, document) = self.preview_document(text).await?;
            let read = config::parse(&document)?;
            let mut note = format!(
                "节点 {} 个，代理组 {} 个，规则 {} 条，MATCH {} 条",
                array(&summary, "proxies").len(),
                array(&summary, "proxyGroups").len(),
                summary["rules"],
                array(&summary, "matchRules").len()
            );
            for (key, field, title) in [
                ("proxies", "proxies", "节点"),
                ("proxy-groups", "proxyGroups", "代理组"),
            ] {
                if array(&cfg, key)
                    .iter()
                    .map(|v| (string(v, "name"), string(v, "type")))
                    .ne(array(&summary, field)
                        .iter()
                        .map(|v| (string(v, "name"), string(v, "type"))))
                {
                    note.push_str(&format!("\n{title}名称或类型与内核解析结果不同"));
                }
            }
            let changed = cfg
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, v)| read[*k] != **v)
                .count();
            if changed != 0 {
                note.push_str(&format!(
                    "\n内核规范化后有 {changed} 个顶层字段与原文不同，原文保留"
                ));
            }
            note
        } else {
            self.validate(text).await?;
            let rules = array(&cfg, "rules");
            let matches = rules
                .iter()
                .filter(|r| {
                    r.as_str().is_some_and(|s| {
                        let s = s.trim_start();
                        s.starts_with("MATCH,") || s.eq_ignore_ascii_case("MATCH")
                    })
                })
                .count();
            format!(
                "节点 {} 个，代理组 {} 个，规则 {} 条，MATCH {} 条",
                array(&cfg, "proxies").len(),
                array(&cfg, "proxy-groups").len(),
                rules.len(),
                matches
            )
        };
        let issues = self.preflight(&cfg).await?;
        if !issues.is_empty() {
            note.push('\n');
            note.push_str(&issues);
        }
        Ok(note)
    }

    async fn export_profile(&self, text: &str, links: bool) -> Result<(String, String)> {
        if links {
            let cfg = config::parse(text)?;
            let nodes = array(&cfg, "proxies");
            let mut output = String::new();
            let mut count = 0;
            for batch in nodes.chunks(256) {
                let result = self
                    .rpc
                    .call("convert.encodeLinks", json!({"proxies":batch}))
                    .await
                    .map_err(|_| anyhow::anyhow!("节点导出失败，请核对协议参数"))?;
                for link in array(&result, "links")
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty() && !s.contains(['\r', '\n']))
                {
                    output.push_str(link);
                    output.push('\n');
                    count += 1;
                }
                check_size(&output)?;
            }
            ensure!(count > 0, "此订阅没有可导出的节点链接");
            return Ok((
                output,
                format!(
                    "已导出 {count} 个链接，跳过 {} 个节点",
                    nodes.len().saturating_sub(count)
                ),
            ));
        }
        let text = if self.rpc.supports("profile.preview") {
            let (_, text) = self.preview_document(text).await?;
            config::validate_profile(&config::parse(&text)?)?;
            text
        } else {
            let cfg = config::parse(text)?;
            config::validate_profile(&cfg)?;
            self.validate(text).await?;
            let out = yaml(&cfg)?;
            check_size(&out)?;
            out
        };
        Ok((text, "已导出展开后的订阅 YAML".into()))
    }
}

impl Service {
    pub(super) async fn convert_profile(&self, item: &mut Value, text: &mut String) -> Result<()> {
        check_size(text)?;
        if let Some(lines) = subscription::link_text(text) {
            let (yaml, note) = self.inspector().await?.convert(&lines).await?;
            *text = yaml;
            item["linkImport"] = json!(note);
        } else if let Some(fields) = item.as_object_mut() {
            fields.remove("linkImport");
        }
        Ok(())
    }

    pub(super) async fn profile_request(&self, request: Request) -> Result<()> {
        let event = match request {
            Request::Preview {
                serial,
                mut text,
                key,
            } => {
                check_size(&text)?;
                let inspector = self.inspector().await?;
                let note = if let Some(lines) = subscription::link_text(&text) {
                    let (yaml, note) = inspector.convert(&lines).await?;
                    text = yaml;
                    Some(note)
                } else {
                    None
                };
                let plain = inspector.plain(&text, &json!({"ageSecretKey":key})).await?;
                let mut report = inspector.inspect(&plain).await?;
                if let Some(note) = note {
                    report = format!("{note}\n{report}");
                }
                Event::ProfilePreview(serial, report)
            }
            Request::Inspect(ref id) | Request::Export { ref id, .. } => {
                let item = self.catalog.item(Kind::Profile, id)?;
                let text = self
                    .catalog
                    .read(&self.ws, &Document::Profile(id.clone()))?;
                let inspector = self.inspector().await?;
                let plain = inspector.plain(&text, item).await?;
                if let Request::Export { path, links, .. } = request {
                    let (body, notice) = inspector.export_profile(&plain, links).await?;
                    export_new(&path, body.as_bytes())?;
                    Event::Notice(notice)
                } else {
                    Event::Detail("订阅解析结果".into(), inspector.inspect(&plain).await?)
                }
            }
            Request::Definition(name) => {
                let rpc = self.api()?.rpc.as_ref().context("内核未连接")?;
                let result = rpc
                    .call("proxy.definition", json!({"name":name}))
                    .await
                    .map_err(|_| anyhow::anyhow!("未找到节点定义，请核对运行配置中的节点名称"))?;
                ensure!(result["proxy"].is_object(), "该节点没有可查看的定义");
                Event::Detail("节点定义 · 含敏感参数".into(), yaml(&result["proxy"])?)
            }
        };
        self.emit(event).await;
        Ok(())
    }
}
