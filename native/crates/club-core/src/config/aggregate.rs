//! Aggregates are profiles with source references, not copies of node lists.
//! Materialize providers from the pending transaction before applying overrides.
use super::{Catalog, Document, Draft, Kind, array, now, string, subscription};
use crate::storage::{DOCUMENT_LIMIT, Workspace};
use anyhow::{Context, Result, ensure};
use fancy_regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const GROUP: &str = "节点选择";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Input {
    Profile { id: String },
    Http { url: String, minutes: u32 },
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub name: String,
    pub input: Input,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub exclude_filter: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub suffix: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub replacement: String,
}

pub fn is_aggregate(item: &Value) -> bool {
    item["type"] == "aggregate"
}

pub fn sources(item: &Value) -> Result<Vec<Source>> {
    ensure!(is_aggregate(item), "请选择聚合订阅");
    Vec::deserialize(&item["sources"]).map_err(|_| anyhow::anyhow!("聚合来源格式有误"))
}

pub(super) fn linked_ids(item: &Value) -> impl Iterator<Item = &str> {
    array(item, "sources").iter().filter_map(|source| {
        let input = &source["input"];
        if input["kind"] == "profile" {
            input["id"].as_str()
        } else {
            None
        }
    })
}

pub(super) fn validate(c: &Catalog, list: &[Source]) -> Result<()> {
    ensure!(!list.is_empty(), "请至少添加一个来源");
    let mut names = HashSet::new();
    let mut profiles = HashSet::new();
    let mut urls = HashSet::new();
    for source in list {
        let name = source.name.as_str();
        ensure!(
            !name.trim().is_empty()
                && name.trim() == name
                && name.chars().count() <= 160
                && !name.chars().any(char::is_control)
                && !matches!(name, GROUP | "default" | "GLOBAL" | "DIRECT" | "REJECT"),
            "请输入有效的来源名称，避免使用内置名称"
        );
        ensure!(names.insert(name), "来源名称「{name}」重复");
        match &source.input {
            Input::Profile { id } => {
                let item = c
                    .item(Kind::Profile, id)
                    .with_context(|| format!("来源「{name}」关联的订阅不存在"))?;
                ensure!(
                    id != "default" && !is_aggregate(item) && !item["pluginId"].is_string(),
                    "来源「{name}」只能关联普通订阅"
                );
                ensure!(profiles.insert(id), "请勿重复添加同一订阅");
            }
            Input::Http { url, minutes } => {
                let mut url = subscription::parse_url(url)
                    .with_context(|| format!("来源「{name}」的订阅地址无效"))?;
                url.set_fragment(None);
                ensure!(urls.insert(url), "请勿重复添加同一订阅地址");
                ensure!(
                    (1..=35791).contains(minutes),
                    "来源「{name}」更新间隔应为 1 至 35791 分钟"
                );
            }
        }
    }
    Ok(())
}

// The core also supports multiple filter expressions separated by a backtick.
// Only preflight the expressions here. The core owns the actual transformations.
fn expression(pattern: &str, label: &str) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .backtrack_limit(50_000)
        .delegate_size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|_| anyhow::anyhow!("{label}正则表达式无效或过于复杂"))
}

pub(crate) fn filters(text: &str, label: &str) -> Result<Vec<Regex>> {
    if text.is_empty() {
        return Ok(vec![]);
    }
    text.split('`').map(|s| expression(s, label)).collect()
}

pub(crate) fn matches_any(patterns: &[Regex], value: &str) -> Result<bool> {
    for re in patterns {
        if re
            .is_match(value)
            .map_err(|_| anyhow::anyhow!("筛选表达式过于复杂"))?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Source {
    pub fn default_prefix(name: &str) -> String {
        format!("[{}] ", name.trim())
    }

    pub fn new(name: String, input: Input) -> Self {
        Self {
            prefix: Self::default_prefix(&name),
            name,
            input,
            filter: String::new(),
            exclude_filter: String::new(),
            pattern: String::new(),
            replacement: String::new(),
            suffix: String::new(),
        }
    }

    fn provider(&self, draft: &Draft, ws: &Workspace, remaining: &mut u64) -> Result<Value> {
        let include = filters(&self.filter, "保留")?;
        let exclude = filters(&self.exclude_filter, "排除")?;
        let mut extra = json!({});
        if !self.prefix.is_empty() {
            extra["additional-prefix"] = json!(self.prefix);
        }
        if !self.suffix.is_empty() {
            extra["additional-suffix"] = json!(self.suffix);
        }
        if !self.pattern.is_empty() {
            expression(&self.pattern, "改名")?;
            extra["proxy-name"] = json!([{"pattern":self.pattern, "target":self.replacement}]);
        } else {
            ensure!(
                self.replacement.is_empty(),
                "填写替换内容时请同时填写改名表达式"
            );
        }

        let mut provider = match &self.input {
            Input::Http { url, minutes } => {
                // Omitting path lets the core key its cache by URL, independently
                // of the user-visible name or the position in the list.
                json!({"type":"http","url":url.trim(),"interval":minutes * 60,"size-limit":DOCUMENT_LIMIT})
            }
            Input::Profile { id } => {
                let item = draft.catalog.item(Kind::Profile, id)?;
                let path = draft.catalog.path(&Document::Profile(id.clone()))?;
                let raw = draft.file(ws, &path)?.context("找不到来源订阅文件")?;
                *remaining = remaining
                    .checked_sub(raw.len() as u64)
                    .context("聚合来源内容合计超过 32 MiB")?;
                let mut profile = subscription::profile(&raw, item)?;
                let nodes = profile
                    .get_mut("proxies")
                    .and_then(Value::as_array_mut)
                    .filter(|nodes| !nodes.is_empty())
                    .context("没有可聚合的 proxies 节点，请选择含节点的订阅或直接添加集合地址")?;
                let mut any = false;
                for node in nodes.iter() {
                    let name = string(node, "name");
                    ensure!(
                        !name.trim().is_empty() && !string(node, "type").is_empty(),
                        "节点缺少名称或类型"
                    );
                    if !any
                        && (include.is_empty() || matches_any(&include, name)?)
                        && !matches_any(&exclude, name)?
                    {
                        any = true;
                    }
                }
                ensure!(any, "筛选后没有节点，请调整保留或排除条件");
                let mut result = json!({"type":"inline"});
                result["payload"] = Value::Array(std::mem::take(nodes));
                result
            }
        };
        if !self.filter.is_empty() {
            provider["filter"] = json!(self.filter);
        }
        if !self.exclude_filter.is_empty() {
            provider["exclude-filter"] = json!(self.exclude_filter);
        }
        if extra.as_object().is_some_and(|obj| !obj.is_empty()) {
            provider["override"] = extra;
        }
        Ok(provider)
    }
}

impl Draft {
    pub(super) fn materialize(&self, ws: &Workspace, list: &[Source]) -> Result<Value> {
        validate(&self.catalog, list)?;
        let mut providers = serde_json::Map::new();
        let mut names = Vec::with_capacity(list.len());
        let mut remaining = DOCUMENT_LIMIT;
        for source in list {
            let provider = source
                .provider(self, ws, &mut remaining)
                .with_context(|| format!("来源「{}」", source.name))?;
            names.push(&source.name);
            providers.insert(source.name.clone(), provider);
        }
        let mut config = json!({
            "proxy-groups":[{"name":GROUP, "type":"select", "use":names}],
            "rules":[format!("MATCH,{GROUP}")],
        });
        config["proxy-providers"] = Value::Object(providers);
        Ok(config)
    }

    pub fn save_aggregate(
        &mut self,
        ws: &Workspace,
        id: Option<&str>,
        name: &str,
        list: &[Source],
    ) -> Result<String> {
        let name = super::valid_name(name)?;
        self.materialize(ws, list)?;
        let id = match id {
            Some(id) => {
                ensure!(
                    is_aggregate(self.catalog.item(Kind::Profile, id)?),
                    "只能修改聚合订阅"
                );
                id.to_owned()
            }
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                self.catalog
                    .items_mut(Kind::Profile)
                    .push(json!({"id":id, "type":"aggregate"}));
                if matches!(self.catalog.current(), "" | "default") {
                    self.catalog.profiles["current"] = json!(id);
                }
                id
            }
        };
        let item = self.catalog.item_mut(Kind::Profile, &id)?;
        item["name"] = json!(name);
        item["sources"] = serde_json::to_value(list)?;
        item["updated"] = json!(now());
        Ok(id)
    }

    // Covers edits, scheduled downloads and MCP writes through the same transaction.
    pub(crate) fn active_source_changed(&self) -> bool {
        self.catalog
            .item(Kind::Profile, self.catalog.current())
            .is_ok_and(|item| {
                is_aggregate(item)
                    && linked_ids(item)
                        .any(|id| self.changes.contains_key(&format!("profiles/{id}.yaml")))
            })
    }
}
