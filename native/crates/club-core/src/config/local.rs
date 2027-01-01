//! Structured edits for local profiles. The UI holds only the open section.
//! Every write checks the original bytes and shares reference handling with MCP.
use super::{Catalog, Document, Draft, Kind, array, parse, string, validate_profile, yaml};
use crate::storage::Workspace;
use anyhow::{Context, Result, ensure};
use ring::digest::{Digest, SHA256, digest};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const BUILTIN_OUTBOUNDS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "TAILSCALE",
];

pub(crate) fn outbounds(cfg: &Value) -> Vec<String> {
    BUILTIN_OUTBOUNDS
        .iter()
        .copied()
        .chain(
            ["proxies", "proxy-groups"]
                .into_iter()
                .flat_map(|key| array(cfg, key))
                .filter_map(|p| p["name"].as_str()),
        )
        .map(str::to_owned)
        .collect()
}

fn rewrite_rule(rule: &mut Value, before: &str, after: &str) -> bool {
    let Some(raw) = rule.as_str() else {
        return false;
    };
    if raw.starts_with("SUB-RULE,") {
        return false;
    }
    let mut parts = raw.split(',').collect::<Vec<_>>();
    if let Some(target) = parts.iter_mut().rev().find(|p| {
        !matches!(
            p.trim(),
            "no-resolve" | "src" | "prefer-ipv6" | "force-remote-dns"
        )
    }) && target.trim() == before
    {
        *target = after;
        *rule = json!(parts.join(","));
        return true;
    }
    false
}

pub(crate) fn rename(root: &mut Value, before: &str, after: &str) -> bool {
    let mut found = false;
    match root {
        Value::Array(list) => {
            for v in list {
                found |= rename(v, before, after)
            }
        }
        Value::Object(fields) => {
            for (key, v) in fields {
                match key.as_str() {
                    "proxy" | "dialer-proxy" | "default-selected" if v == before => {
                        *v = json!(after);
                        found = true
                    }
                    "proxies" => {
                        if let Some(list) = v.as_array_mut() {
                            for entry in list {
                                if entry == before {
                                    *entry = json!(after);
                                    found = true
                                } else {
                                    found |= rename(entry, before, after)
                                }
                            }
                        }
                    }
                    "rules" => {
                        if let Some(rules) = v.as_array_mut() {
                            for rule in rules {
                                found |= rewrite_rule(rule, before, after)
                            }
                        }
                    }
                    "sub-rules" => {
                        if let Some(groups) = v.as_object_mut() {
                            for rules in groups.values_mut().filter_map(Value::as_array_mut) {
                                for rule in rules {
                                    found |= rewrite_rule(rule, before, after)
                                }
                            }
                        }
                    }
                    _ => found |= rename(v, before, after),
                }
            }
        }
        _ => {}
    }
    found
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Section {
    Nodes,
    Groups,
    Rules,
}
impl Section {
    fn key(self) -> &'static str {
        match self {
            Self::Nodes => "proxies",
            Self::Groups => "proxy-groups",
            Self::Rules => "rules",
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Target {
    pub id: String,
    pub section: Section,
    original: [u8; 32],
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct List {
    pub target: Target,
    pub title: String,
    pub entries: Vec<Value>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Operation {
    Save(Option<usize>, Box<Form>),
    Move(usize, isize),
    Remove(usize),
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Form {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: String,
    pub members: String,
    pub extra: String,
    pub pattern: String,
    pub target: String,
    pub flags: String,
}

impl Form {
    pub fn parse_rule(raw: &str) -> Result<Self> {
        let mut form = Self::default();
        let (ty, mut rest) = raw.split_once(',').context("请在 YAML 中编辑这条规则")?;
        form.kind = ty.trim().to_owned();
        let mut options = vec![];
        while let Some((prefix, opt)) = rest.rsplit_once(',') {
            if !matches!(
                opt.trim(),
                "no-resolve" | "src" | "prefer-ipv6" | "force-remote-dns"
            ) {
                break;
            }
            options.push(opt.trim());
            rest = prefix;
        }
        options.reverse();
        form.flags = options.join(",");
        if let Some((pattern, target)) = rest.rsplit_once(',') {
            form.pattern = pattern.trim().to_owned();
            form.target = target.trim().to_owned();
        } else {
            form.target = rest.trim().to_owned();
        }
        Ok(form)
    }

    pub fn rule(&self) -> Result<String> {
        let ty = self.kind.trim();
        let target = self.target.trim();
        let pattern = self.pattern.trim();
        ensure!(
            !target.is_empty() && !target.contains(',') && !target.chars().any(char::is_control),
            "请填写有效目标"
        );
        ensure!(
            !pattern.contains(['\n', '\r']) && (ty == "MATCH") == pattern.is_empty(),
            "MATCH 无需匹配内容，其他规则请填写匹配内容"
        );
        let mut parts = vec![ty];
        if !pattern.is_empty() {
            parts.push(pattern)
        }
        parts.push(target);
        for option in self
            .flags
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ensure!(
                matches!(option, "src" | "no-resolve"),
                "选项仅支持 src 和 no-resolve"
            );
            parts.push(option);
        }
        Ok(parts.join(","))
    }

    pub fn open(section: Section, row: Option<&Value>) -> Result<Self> {
        let mut form = Self::default();
        let Some(row) = row else {
            match section {
                Section::Nodes => {}
                Section::Groups => form.kind = "select".into(),
                Section::Rules => form.kind = "DOMAIN-SUFFIX".into(),
            }
            return Ok(form);
        };
        if section == Section::Rules {
            let raw = row.as_str().context("请在 YAML 中编辑非文本规则")?;
            return Self::parse_rule(raw);
        }
        let mut extra = row.clone();
        let map = extra.as_object_mut().context("请在 YAML 中编辑该条目")?;
        form.name = string(row, "name").to_owned();
        form.kind = string(row, "type").to_owned();
        map.shift_remove("name");
        map.shift_remove("type");
        if section == Section::Nodes {
            if let Some(host) = row["server"].as_str() {
                form.server = host.to_owned();
                map.shift_remove("server");
            }
            if let Some(port) = row["port"].as_u64() {
                form.port = port.to_string();
                map.shift_remove("port");
            }
        } else if let Some(members) = row["proxies"].as_array() {
            let names = members
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()
                .context("请在 YAML 中编辑这些成员")?;
            ensure!(
                !names.iter().any(|v| v.contains(['\r', '\n'])),
                "请在 YAML 中编辑含换行符的名称"
            );
            form.members = names.join("\n");
            map.shift_remove("proxies");
        }
        if !map.is_empty() {
            form.extra = yaml(&extra)?
        }
        Ok(form)
    }

    fn build(&self, section: Section, cfg: &Value, old: Option<&Value>) -> Result<Value> {
        let ty = self.kind.trim();
        let previous = old.and_then(|v| v["name"].as_str());
        let single =
            |s: &str| !s.is_empty() && !s.contains(',') && !s.chars().any(char::is_control);
        ensure!(single(ty), "请填写有效类型");
        let known = outbounds(cfg);
        if section == Section::Rules {
            let target = self.target.trim();

            ensure!(
                if ty == "SUB-RULE" {
                    cfg["sub-rules"].get(target).is_some()
                } else {
                    known.iter().any(|v| v == target)
                },
                "目标不存在，请检查节点、代理组或子规则名称"
            );
            return Ok(json!(self.rule()?));
        }
        let name = self.name.trim();
        ensure!(single(name), "请输入不含逗号或换行符的名称");
        ensure!(
            previous == Some(name) || !known.iter().any(|v| v == name),
            "名称与已有节点、代理组或内置策略重复"
        );
        let mut value = if self.extra.trim().is_empty() {
            json!({})
        } else {
            parse(&self.extra)?
        };
        ensure!(
            value.get("name").is_none() && value.get("type").is_none(),
            "请在上方填写名称和类型"
        );
        value["name"] = json!(name);
        value["type"] = json!(ty);
        if section == Section::Groups {
            let mut used = HashSet::new();
            let members: Vec<_> = self
                .members
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let choices: HashSet<_> = known.iter().map(String::as_str).collect();
            for &v in &members {
                ensure!(v != name && Some(v) != previous, "代理组不能包含自身");
                ensure!(used.insert(v), "代理组成员重复");
                ensure!(
                    choices.contains(v),
                    "成员不存在，请每行填写一个节点或代理组"
                );
            }
            ensure!(
                value.get("proxies").is_none() || members.is_empty(),
                "请在成员列表中填写 proxies"
            );
            if !members.is_empty() || old.is_some_and(|v| v["proxies"].is_array()) {
                value["proxies"] = json!(members)
            }
            ensure!(
                !array(&value, "proxies").is_empty()
                    || !array(&value, "use").is_empty()
                    || [
                        "include-all",
                        "include-all-proxies",
                        "include-all-providers"
                    ]
                    .iter()
                    .any(|k| value[*k] == true),
                "请添加成员或设置代理提供者"
            );
        } else {
            let server = self.server.trim();
            if !server.is_empty() {
                ensure!(value.get("server").is_none(), "服务器已在其他参数中填写");
                value["server"] = json!(server)
            }
            if !self.port.trim().is_empty() {
                ensure!(value.get("port").is_none(), "端口已在其他参数中填写");
                let port = self
                    .port
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|v| *v != 0)
                    .context("端口范围为 1 至 65535")?;
                value["port"] = json!(port)
            }
            if matches!(
                ty,
                "http" | "socks5" | "ss" | "ssr" | "trojan" | "vmess" | "vless"
            ) {
                ensure!(
                    !string(&value, "server").is_empty() && value.get("port").is_some(),
                    "请填写服务器和端口"
                );
            }
        }
        Ok(value)
    }
}

fn source(c: &Catalog, ws: &Workspace, id: &str) -> Result<(String, Value, Digest)> {
    let item = c.item(Kind::Profile, id)?;
    ensure!(
        item["type"] == "local" && !item["pluginId"].is_string(),
        "请使用本地订阅"
    );
    let text = c.read(ws, &Document::Profile(id.to_owned()))?;
    let cfg = parse(&text)?;
    validate_profile(&cfg)?;
    Ok((
        string(item, "name").to_owned(),
        cfg,
        digest(&SHA256, text.as_bytes()),
    ))
}

impl List {
    pub fn read(c: &Catalog, ws: &Workspace, id: String, section: Section) -> Result<Self> {
        let (title, mut cfg, original) = source(c, ws, &id)?;
        let entries = cfg
            .get_mut(section.key())
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        Ok(Self {
            title,
            target: Target {
                id,
                section,
                original: original
                    .as_ref()
                    .try_into()
                    .expect("SHA-256 digest is 32 bytes"),
            },
            entries,
        })
    }
}

impl Target {
    pub fn apply(&self, draft: &mut Draft, ws: &Workspace, op: &Operation) -> Result<()> {
        let (_, mut cfg, version) = source(&draft.catalog, ws, &self.id)?;
        ensure!(
            version.as_ref() == self.original.as_ref(),
            "订阅文件已修改，请重新打开"
        );
        let section = self.section;
        let key = section.key();
        if cfg[key].is_null() {
            cfg[key] = json!([])
        }
        let entries = array(&cfg, key);
        let at = |i| entries.get(i).context("条目不存在");
        match op {
            Operation::Save(index, form) => {
                let old = index.map(at).transpose()?;
                let before = old.and_then(|v| v["name"].as_str()).map(str::to_owned);
                let value = form.build(section, &cfg, old)?;
                let records = cfg[key].as_array_mut().context("需要列表")?;
                if let Some(i) = index {
                    records[*i] = value;
                } else {
                    // A rule appended after MATCH would never be reached.
                    let i = if section == Section::Rules && form.kind.trim() != "MATCH" {
                        records
                            .iter()
                            .position(|r| r.as_str().is_some_and(|v| v.starts_with("MATCH,")))
                    } else {
                        None
                    };
                    records.insert(i.unwrap_or(records.len()), value)
                }
                if let Some(before) = before
                    && before != form.name.trim()
                {
                    rename(&mut cfg, &before, form.name.trim());
                }
            }
            Operation::Move(i, delta) => {
                at(*i)?;
                let dest = i.saturating_add_signed(*delta).min(entries.len() - 1);
                cfg[key].as_array_mut().unwrap().swap(*i, dest)
            }
            Operation::Remove(i) => {
                at(*i)?;
                let removed = cfg[key].as_array_mut().unwrap().remove(*i);
                if let Some(name) = removed["name"].as_str() {
                    ensure!(
                        !rename(&mut cfg, name, name),
                        "该条目仍被引用，请先修改相关代理组、节点或规则"
                    );
                }
            }
        }
        draft.edit(&Document::Profile(self.id.clone()), yaml(&cfg)?)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_edits_preserve_unrelated_values_and_reject_stale_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let c = Catalog::load(&ws)?;
        let mut draft = c.draft();
        let raw = r#"
proxies:
  - {name: Local, type: socks5, server: offline.invalid, port: 1080, udp: true}
proxy-groups:
  - {name: Group, type: select, proxies: [Local]}
rules: ['DOMAIN,Local,Local','MATCH,Group']
unrelated: {retained: true}
"#;
        let id = draft.add(Kind::Profile, json!({"name":"fixture"}), raw.to_owned())?;
        draft.save_indices(&c)?;
        ws.stage(&draft.changes)?.commit()?;
        let c = draft.catalog;
        let list = List::read(&c, &ws, id.clone(), Section::Nodes)?;
        let t = list.target;
        let mut form = Form::open(Section::Nodes, list.entries.first())?;
        let mut d = c.draft();
        assert!(t.apply(&mut d, &ws, &Operation::Remove(0)).is_err());
        assert!(d.changes.is_empty());
        form.name = "Group".into();
        assert!(
            t.apply(
                &mut d,
                &ws,
                &Operation::Save(Some(0), Box::new(form.clone()))
            )
            .is_err()
        );
        form.name = "Renamed".into();
        t.apply(&mut d, &ws, &Operation::Save(Some(0), Box::new(form)))?;
        let cfg = d.compile(&ws)?;
        assert_eq!(cfg["proxies"][0]["udp"], true);
        assert_eq!(cfg["unrelated"]["retained"], true);
        assert_eq!(cfg["proxy-groups"][0]["proxies"][0], "Renamed");
        assert_eq!(cfg["rules"][0], "DOMAIN,Local,Renamed");
        ws.stage(&d.changes)?.commit()?;
        assert!(
            t.apply(&mut c.draft(), &ws, &Operation::Move(0, 1))
                .is_err()
        );
        let mut remote = c.clone();
        remote.item_mut(Kind::Profile, &id)?["type"] = json!("remote");
        assert!(List::read(&remote, &ws, id, Section::Nodes).is_err());
        Ok(())
    }

    #[test]
    fn rule_forms_preserve_nested_conditions_and_flags() -> Result<()> {
        let cfg = json!({"sub-rules":{"nested":["MATCH,DIRECT"]}});
        for text in [
            "MATCH,DIRECT",
            "IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
            "AND,((NETWORK,TCP),(DST-PORT,443)),DIRECT",
            "SUB-RULE,(NETWORK,TCP),nested",
        ] {
            let raw = json!(text);
            let form = Form::open(Section::Rules, Some(&raw))?;
            assert_eq!(form.build(Section::Rules, &cfg, Some(&raw))?, raw);
        }
        Ok(())
    }
}
