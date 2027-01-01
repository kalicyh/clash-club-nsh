//! Explicit local previews and exports. Profile building is kept separate from
//! the runtime compiler, which also applies scripts, Smart policies and DNS guards.
use super::{events::Event, process::Inspector, service::Service};
use crate::{
    config::{
        self, Document, Kind, array, string,
        subscription::{self, Download},
        subscription_merge::{self, MergeSource},
        yaml,
    },
    storage::{DOCUMENT_LIMIT, export_new},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExportFormat {
    SubscriptionYaml,
    CompiledYaml,
    ShareLinks,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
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
        format: ExportFormat,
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

fn deduplicate_proxy_names(nodes: &mut [Value]) {
    let mut counts = std::collections::HashMap::<String, u32>::new();
    let mut used = std::collections::HashSet::<String>::new();
    for node in nodes {
        let Some(obj) = node.as_object_mut() else {
            continue;
        };
        let Some(raw) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let name = if used.insert(raw.clone()) {
            counts.entry(raw.clone()).or_insert(0);
            raw
        } else {
            let index = counts.entry(raw.clone()).or_insert(0);
            loop {
                *index += 1;
                let candidate = format!("{raw}-{:02}", *index);
                if used.insert(candidate.clone()) {
                    break candidate;
                }
            }
        };
        obj.insert("name".into(), Value::String(name));
    }
}

impl Inspector {
    pub(super) async fn decode_share_links(&self, lines: &str) -> Result<Vec<Value>> {
        self.decode_share_links_with_skipped(lines)
            .await
            .map(|(nodes, _)| nodes)
    }

    async fn decode_share_links_with_skipped(&self, lines: &str) -> Result<(Vec<Value>, Skipped)> {
        let mut nodes = Vec::new();
        let mut pending: Vec<(usize, String)> = Vec::new();
        let mut skipped = Skipped::default();
        for (n, line) in lines.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.contains("://") {
                skipped.push(n + 1);
                continue;
            }
            let normalized = subscription_merge::normalize_share_link_line(line).into_owned();
            pending.push((n + 1, normalized));
            if pending.len() == 256 {
                self.decode(&pending, &mut nodes, &mut skipped).await?;
                pending.clear();
            }
        }
        if !pending.is_empty() {
            self.decode(&pending, &mut nodes, &mut skipped).await?;
        }
        deduplicate_proxy_names(&mut nodes);
        Ok((nodes, skipped))
    }

    async fn convert(&self, lines: &str) -> Result<(String, String)> {
        let (nodes, skipped) = self.decode_share_links_with_skipped(lines).await?;
        let decoded = nodes.len();
        ensure!(decoded > 0, "没有可导入的分享链接，已保留原配置");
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
        pending: &[(usize, String)],
        out: &mut Vec<Value>,
        skipped: &mut Skipped,
    ) -> Result<()> {
        let lines: Vec<&str> = pending.iter().map(|(_, line)| line.as_str()).collect();
        let mut decoded = self
            .rpc
            .call("convert.decodeLinks", json!({"lines":lines}))
            .await
            .map_err(|_| anyhow::anyhow!("逐行解析分享链接失败"))?;
        let Some(Value::Array(results)) = decoded.as_object_mut().and_then(|m| m.remove("results"))
        else {
            anyhow::bail!("分享链接检查结果不完整")
        };
        ensure!(results.len() == lines.len(), "分享链接检查结果不完整");
        for ((n, _), result) in pending.iter().zip(results) {
            if let Value::Array(nodes) = result
                && !nodes.is_empty()
            {
                out.extend(nodes);
            } else {
                skipped.push(*n);
            }
        }
        Ok(())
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
        Ok((text, "已导出订阅 YAML".into()))
    }
}

impl Service {
    fn looks_like_html(text: &str) -> bool {
        let head = text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .get(..64)
            .unwrap_or_else(|| text.trim_start())
            .to_ascii_lowercase();
        head.starts_with("<!doctype") || head.starts_with("<html") || head.starts_with("<head")
    }

    fn server_error_json(text: &str) -> Option<String> {
        let trimmed = text.trim_start_matches('\u{feff}').trim();
        if !trimmed.starts_with('{') || trimmed.len() > 8192 {
            return None;
        }
        let val: Value = serde_json::from_str(trimmed).ok()?;
        let obj = val.as_object()?;
        if [
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "rules",
            "rule-providers",
            "listeners",
            "outbounds",
        ]
        .iter()
        .any(|k| obj.contains_key(*k))
        {
            return None;
        }
        let raw_msg = ["errmsg", "message", "error", "msg", "detail"]
            .iter()
            .find_map(|k| {
                obj.get(*k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })?;
        let msg = subscription::redact_sensitive_text(raw_msg);
        if msg.is_empty() {
            return None;
        }
        let code = ["errcode", "code", "status"]
            .iter()
            .find_map(|k| match obj.get(*k) {
                Some(Value::Number(n)) => Some(n.to_string()),
                Some(Value::String(s)) if !s.trim().is_empty() => {
                    Some(subscription::redact_sensitive_text(s))
                }
                _ => None,
            })
            .filter(|c| !c.is_empty());
        let detail = if let Some(code) = code {
            format!("{code}: {msg}")
        } else {
            msg
        };
        Some(format!(
            "服务器返回错误响应（{detail}），可能是订阅链接已失效或 User-Agent 被服务端拒绝"
        ))
    }

    async fn normalize_profile_value(
        &self,
        item: &Value,
        text: &str,
    ) -> Result<(Value, bool, Option<String>)> {
        check_size(text)?;
        if let Some(lines) = subscription::link_text(text) {
            let (converted, note) = self.inspector().await?.convert(&lines).await?;
            let value = config::parse(&converted)?;
            return Ok((value, false, Some(note)));
        }
        if let Some((value, note)) = subscription_merge::convert_singbox_json(text)? {
            let has_structure = !array(&value, "proxy-groups").is_empty();
            return Ok((value, has_structure, Some(note)));
        }
        if let Some((value, note)) = subscription_merge::bare_proxy_list_to_profile(text) {
            return Ok((value, false, Some(note)));
        }
        if Self::looks_like_html(text) {
            anyhow::bail!("服务器返回了网页内容而非 Clash 配置，请检查订阅链接或切换 User-Agent");
        }
        if let Some(err_msg) = Self::server_error_json(text) {
            anyhow::bail!("{err_msg}");
        }
        let value = subscription::profile(text, item)?;
        config::validate_profile(&value)?;
        let has_structure =
            !array(&value, "proxy-groups").is_empty() || !array(&value, "rules").is_empty();
        Ok((value, has_structure, None))
    }

    pub(super) async fn convert_profile(&self, item: &mut Value, text: &mut String) -> Result<()> {
        check_size(text)?;
        let is_age = text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with("-----BEGIN AGE ENCRYPTED FILE-----");

        let mut parsed_for_priority: Option<Value> = None;
        if let Some(lines) = subscription::link_text(text) {
            let (converted, note) = self.inspector().await?.convert(&lines).await?;
            *text = converted;
            item["linkImport"] = json!(note);
        } else if let Some((value, note)) = subscription_merge::convert_singbox_json(text)? {
            let out = yaml(&value)?;
            check_size(&out)?;
            *text = out;
            item["linkImport"] = json!(note);
            parsed_for_priority = Some(value);
        } else if let Some((value, note)) = subscription_merge::bare_proxy_list_to_profile(text) {
            let out = yaml(&value)?;
            check_size(&out)?;
            *text = out;
            item["linkImport"] = json!(note);
            parsed_for_priority = Some(value);
        } else {
            if Self::looks_like_html(text) {
                anyhow::bail!(
                    "服务器返回了网页内容而非 Clash 配置，请检查订阅链接或切换 User-Agent"
                );
            }
            if let Some(err_msg) = Self::server_error_json(text) {
                anyhow::bail!("{err_msg}");
            }
            if let Some(fields) = item.as_object_mut() {
                fields.remove("linkImport");
            }
        }

        let priority = subscription_merge::protocol_priority(item);
        if !priority.is_empty() && !is_age {
            let value = match parsed_for_priority {
                Some(v) => v,
                None => subscription::profile(text, item)?,
            };
            config::validate_profile(&value)?;
            let has_structure =
                !array(&value, "proxy-groups").is_empty() || !array(&value, "rules").is_empty();
            let outcome = subscription_merge::merge_profiles(
                vec![MergeSource {
                    label: "订阅".into(),
                    config: value,
                    has_structure,
                }],
                &priority,
                &[],
            )?;
            if outcome.deduplicated > 0 {
                let out = yaml(&outcome.config)?;
                check_size(&out)?;
                *text = out;
                item["mergeSummary"] = json!(outcome.summary);
            } else if let Some(fields) = item.as_object_mut() {
                fields.remove("mergeSummary");
            }
        } else if let Some(fields) = item.as_object_mut() {
            fields.remove("mergeSummary");
        }
        Ok(())
    }

    pub(super) async fn finalize_download(&self, download: &mut Download) -> Result<()> {
        if download.multi_responses.is_empty() {
            return self
                .convert_profile(&mut download.item, &mut download.text)
                .await;
        }
        let responses = std::mem::take(&mut download.multi_responses);
        let mut failed = std::mem::take(&mut download.failed_agents);
        let mut sources = Vec::with_capacity(responses.len());
        let mut first_err = None;
        for resp in responses {
            match self
                .normalize_profile_value(&download.item, &resp.text)
                .await
            {
                Ok((config, has_structure, _)) => {
                    sources.push(MergeSource {
                        label: resp.label,
                        config,
                        has_structure,
                    });
                }
                Err(err) => {
                    failed.push(resp.label);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if sources.is_empty() {
            return Err(first_err.unwrap_or_else(|| {
                anyhow::anyhow!("所有 User-Agent 均未返回可用的 Clash 订阅配置")
            }));
        }
        let priority = subscription_merge::protocol_priority(&download.item);
        let outcome = subscription_merge::merge_profiles(sources, &priority, &failed)?;
        let merged_yaml = yaml(&outcome.config)?;
        check_size(&merged_yaml)?;
        download.text = merged_yaml;
        if let Some(fields) = download.item.as_object_mut() {
            fields.remove("linkImport");
            if outcome.summary.is_empty() {
                fields.remove("mergeSummary");
            } else {
                fields.insert("mergeSummary".into(), json!(outcome.summary));
            }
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
                } else if let Some((value, note)) = subscription_merge::convert_singbox_json(&text)?
                {
                    text = yaml(&value)?;
                    Some(note)
                } else if let Some((value, note)) =
                    subscription_merge::bare_proxy_list_to_profile(&text)
                {
                    text = yaml(&value)?;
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
            Request::Inspect(ref id) => {
                let item = self.catalog.item(Kind::Profile, id)?;
                let text = self
                    .catalog
                    .read(&self.ws, &Document::Profile(id.clone()))?;
                let inspector = self.inspector().await?;
                let plain = inspector.plain(&text, item).await?;
                Event::Detail("订阅解析结果".into(), inspector.inspect(&plain).await?)
            }
            Request::Export { id, path, format } => match format {
                ExportFormat::CompiledYaml => {
                    let cfg = self.catalog.draft().compile_export_with_context(
                        &self.ws,
                        &id,
                        &self.compile_context(),
                    )?;
                    let body = yaml(&cfg)?;
                    check_size(&body)?;
                    export_new(&path, body.as_bytes())?;
                    Event::Notice("已导出编译后的订阅 YAML".into())
                }
                ExportFormat::SubscriptionYaml => {
                    let item = self.catalog.item(Kind::Profile, &id)?;
                    if config::aggregate::is_aggregate(item) {
                        let cfg = self.catalog.draft().profile(&self.ws, &id)?;
                        let body = yaml(&cfg)?;
                        check_size(&body)?;
                        export_new(&path, body.as_bytes())?;
                        Event::Notice("已导出订阅 YAML".into())
                    } else {
                        let text = self
                            .catalog
                            .read(&self.ws, &Document::Profile(id.clone()))?;
                        let inspector = self.inspector().await?;
                        let plain = inspector.plain(&text, item).await?;
                        let (body, notice) = inspector.export_profile(&plain, false).await?;
                        export_new(&path, body.as_bytes())?;
                        Event::Notice(notice)
                    }
                }
                ExportFormat::ShareLinks => {
                    let item = self.catalog.item(Kind::Profile, &id)?;
                    let text = self
                        .catalog
                        .read(&self.ws, &Document::Profile(id.clone()))?;
                    let inspector = self.inspector().await?;
                    let plain = inspector.plain(&text, item).await?;
                    let (body, notice) = inspector.export_profile(&plain, true).await?;
                    export_new(&path, body.as_bytes())?;
                    Event::Notice(notice)
                }
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_error_json_reports_decoy_and_api_errors_without_affecting_profiles() {
        let decoy = r#"{"errcode":40001,"errmsg":"invalid credential, access_token is invalid or not latest"}"#;
        let msg = Service::server_error_json(decoy).expect("error json detected");
        assert!(msg.contains("40001"));
        assert!(msg.contains("invalid credential"));

        let api_err = r#"{"code":403,"message":"subscription expired"}"#;
        let msg2 = Service::server_error_json(api_err).expect("api error detected");
        assert!(msg2.contains("403: subscription expired"));

        let secret_err =
            r#"{"code":400,"message":"invalid https://api.xmancdn.com/sub?token2=secret123"}"#;
        let msg3 = Service::server_error_json(secret_err).expect("secret error detected");
        assert!(msg3.contains("https://api.xmancdn.com/…"));
        assert!(!msg3.contains("secret123"));

        assert!(
            Service::server_error_json(r#"{"proxies":[],"rules":["MATCH,DIRECT"],"message":"ok"}"#)
                .is_none()
        );
        assert!(Service::server_error_json(r#"{"outbounds":[],"message":"ok"}"#).is_none());
    }

    #[test]
    fn deduplicate_proxy_names_suffixes_duplicates_and_avoids_collisions() {
        let mut nodes = vec![
            json!({"name": "HK", "type": "ss"}),
            json!({"name": "HK-01", "type": "ss"}),
            json!({"name": "HK", "type": "ss"}),
            json!({"name": "HK", "type": "ss"}),
            json!({"name": "JP", "type": "ss"}),
        ];
        deduplicate_proxy_names(&mut nodes);
        let names: Vec<_> = nodes.iter().map(|n| string(n, "name")).collect();
        assert_eq!(names, vec!["HK", "HK-01", "HK-02", "HK-03", "JP"]);
    }
}
