//! Rule overrides are deltas. Keep source rows out of both editable documents.
use super::{Catalog, Document, Draft, Kind, array, compile, local, parse, string, yaml};
use crate::storage::Workspace;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc};

// The dot can't occur in a profile ID. "default" is the legacy no-profile scope.
pub(super) const GLOBAL_PATH: &str = "rules/global.rules.yaml";
pub(crate) const OVERRIDE_KEY: &str = "rule-overrides";
pub const NEW_OVERRIDE: &str = "@new";
const EMPTY: &str = "prepend: []\nappend: []\ndelete: []\n";

pub fn binding(c: &Catalog, profile: &str) -> String {
    c.item(Kind::Profile, profile)
        .map(|item| string(item, "ruleOverride").to_owned())
        .unwrap_or_default()
}

pub fn bindable(item: &Value) -> bool {
    item["type"] == "local" && item["ext"] != "js"
}

fn override_source(d: &Draft, ws: &Workspace, id: &str) -> Result<Value> {
    let item = d.catalog.item(Kind::Override, id)?;
    ensure!(bindable(item), "请选择本地 YAML 覆写");
    let path = d.catalog.path(&Document::Override(id.into()))?;
    parse(&d.file(ws, &path)?.context("覆写文件不存在")?)
}

fn embedded(source: &Value) -> Result<Value> {
    let rules = source
        .get(OVERRIDE_KEY)
        .cloned()
        .unwrap_or_else(|| json!({}));
    ensure!(rules.is_object(), "rule-overrides 应为映射");
    compile::validate_rules(&rules)?;
    Ok(rules)
}

pub fn empty_edits(edits: &Value) -> bool {
    edits.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| {
            matches!(key.as_str(), "prepend" | "append" | "delete")
                && value.as_array().is_some_and(Vec::is_empty)
        })
    })
}

impl Draft {
    pub(super) fn subscription_rule_source(
        &self,
        ws: &Workspace,
        profile: &str,
    ) -> Result<Option<String>> {
        let bound = binding(&self.catalog, profile);
        if bound.is_empty() {
            let path = self.catalog.path(&Document::Rules(profile.into()))?;
            return self.file(ws, &path);
        }
        yaml(&embedded(&override_source(self, ws, &bound)?)?).map(Some)
    }

    pub(super) fn subscription_rule_text(&self, ws: &Workspace, profile: &str) -> Result<String> {
        Ok(self
            .subscription_rule_source(ws, profile)?
            .unwrap_or_else(|| EMPTY.into()))
    }

    pub(crate) fn migrate_subscription_rules(&mut self, ws: &Workspace) -> Result<()> {
        // Previously a rule binding applied independently of the file's scope.
        // Migrate those bindings once to the ordinary subscription application list.
        if self.catalog.profiles["unifiedOverrideScope"] != true {
            let bindings: Vec<_> = self
                .catalog
                .items(Kind::Profile)
                .iter()
                .filter_map(|p| {
                    p["ruleOverride"]
                        .as_str()
                        .map(|id| (string(p, "id").to_owned(), id.to_owned()))
                })
                .collect();
            for (profile, id) in bindings {
                self.attach(&id, &profile, true)?;
            }
            self.catalog.profiles["unifiedOverrideScope"] = json!(true);
        }
        let profiles: Vec<_> = self
            .catalog
            .items(Kind::Profile)
            .iter()
            .filter(|item| string(item, "ruleOverride").is_empty())
            .map(|item| string(item, "id").to_owned())
            .collect();
        for profile in profiles {
            if let Some(text) = self.subscription_rule_source(ws, &profile)?
                && !empty_edits(&document(&text)?)
            {
                self.save_subscription_rules(ws, &profile, Some(text), None)?;
            }
        }
        Ok(())
    }

    pub(crate) fn save_full_subscription_override(
        &mut self,
        profile: &str,
        destination: Option<String>,
        text: String,
    ) -> Result<()> {
        let source = parse(&text)?;
        embedded(&source)?;
        let previous = binding(&self.catalog, profile);
        let target = destination.as_deref().unwrap_or(&previous);
        let id = if target.is_empty() || target == NEW_OVERRIDE {
            let name = format!(
                "{} 规则",
                string(self.catalog.item(Kind::Profile, profile)?, "name")
            );
            let name: String = name.chars().take(160).collect();
            self.add(
                Kind::Override,
                json!({"name":name,"type":"local","ext":"yaml"}),
                text,
            )?
        } else {
            ensure!(
                bindable(self.catalog.item(Kind::Override, target)?),
                "请选择本地 YAML 覆写"
            );
            self.edit(&Document::Override(target.into()), text)?;
            target.to_owned()
        };
        if previous != id {
            if !previous.is_empty() {
                self.attach(&previous, profile, false)?;
            }
            self.attach(&id, profile, true)?;
        }
        self.catalog.item_mut(Kind::Profile, profile)?["ruleOverride"] = json!(id);
        self.edit(&Document::Rules(profile.into()), EMPTY.into())?;
        Ok(())
    }

    pub(crate) fn save_subscription_rules(
        &mut self,
        ws: &Workspace,
        profile: &str,
        text: Option<String>,
        destination: Option<String>,
    ) -> Result<()> {
        let previous = binding(&self.catalog, profile);
        let target = destination.as_deref().unwrap_or(&previous);
        let target = if profile != "default" && target.is_empty() {
            NEW_OVERRIDE
        } else {
            target
        };
        let text = match text {
            Some(text) => text,
            None => self.subscription_rule_text(ws, profile)?,
        };
        let edits = document(&text)?;
        if target.is_empty() {
            self.edit(&Document::Rules(profile.into()), text)?;
            return Ok(());
        }

        let id = if target == NEW_OVERRIDE {
            let name = format!(
                "{} 规则",
                string(self.catalog.item(Kind::Profile, profile)?, "name")
            );
            let name: String = name.chars().take(160).collect();
            self.add(
                Kind::Override,
                json!({"name":name,"type":"local","ext":"yaml"}),
                yaml(&json!({(OVERRIDE_KEY): edits}))?,
            )?
        } else {
            let mut source = override_source(self, ws, target)?;
            let existing = embedded(&source)?;
            let edits = if target != previous && !empty_edits(&existing) {
                ensure!(
                    empty_edits(&edits) || edits == existing,
                    "目标覆写已有规则，请先清空订阅规则或选择其他覆写"
                );
                existing
            } else {
                edits
            };
            source[OVERRIDE_KEY] = edits;
            self.edit(&Document::Override(target.into()), yaml(&source)?)?;
            target.to_owned()
        };
        if previous != id {
            if !previous.is_empty() {
                self.attach(&previous, profile, false)?;
            }
            self.attach(&id, profile, true)?;
        }
        self.catalog.item_mut(Kind::Profile, profile)?["ruleOverride"] = json!(id);
        // The bound file is the single source for this subscription's rule edits.
        self.edit(&Document::Rules(profile.into()), EMPTY.into())?;
        Ok(())
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Book {
    pub profile: String,
    pub name: String,
    pub revision: u64,
    pub global: String,
    pub local: String,
    pub binding: String,
    pub override_sources: std::collections::HashMap<String, String>,
    pub nodes: Vec<String>,
    pub groups: Vec<String>,
    pub sub_rules: Vec<String>,
    pub base: Vec<Arc<str>>,
    pub other_overrides: Vec<Value>,
    pub preview_error: Option<String>,
}

impl Book {
    pub fn read(c: &Catalog, ws: &Workspace, mut profile: String, revision: u64) -> Result<Self> {
        if profile.is_empty() {
            profile = "default".into();
        }
        let name = if profile == "default" {
            "未选订阅".into()
        } else {
            string(c.item(Kind::Profile, &profile)?, "name").to_owned()
        };
        let global = c.read(ws, &Document::GlobalRules)?;
        let binding = binding(c, &profile);
        let draft_for_local = c.draft();
        let local = if binding.is_empty()
            || draft_for_local
                .active_overrides(&profile)
                .is_ok_and(|active| active.contains(&binding.as_str()))
        {
            draft_for_local.subscription_rule_text(ws, &profile)?
        } else {
            String::new()
        };
        let override_sources = c
            .items(Kind::Override)
            .iter()
            .filter(|item| bindable(item))
            .filter_map(|item| {
                let id = string(item, "id").to_owned();
                c.read(ws, &Document::Override(id.clone()))
                    .ok()
                    .map(|text| (id, text))
            })
            .collect();
        let mut book = Self {
            profile,
            name,
            revision,
            global,
            local,
            binding,
            override_sources,
            nodes: vec![],
            groups: vec![],
            sub_rules: vec![],
            base: vec![],
            other_overrides: vec![],
            preview_error: None,
        };
        // A broken subscription or file override should not lock users out of YAML.
        match (|| -> Result<_> {
            let draft = c.draft();
            let result = draft.before_rules(ws, &book.profile)?;
            book.other_overrides = draft.other_override_rules(ws, &book.profile)?;
            Ok(result)
        })() {
            Ok((cfg, _)) => {
                if let Some(rules) = cfg["sub-rules"].as_object() {
                    book.sub_rules.extend(rules.keys().cloned());
                }
                let mut seen: HashSet<_> = local::BUILTIN_OUTBOUNDS.iter().copied().collect();
                for (key, targets) in [
                    ("proxies", &mut book.nodes),
                    ("proxy-groups", &mut book.groups),
                ] {
                    targets.extend(
                        array(&cfg, key)
                            .iter()
                            .filter_map(|p| p["name"].as_str())
                            .filter(|name| seen.insert(name))
                            .map(str::to_owned),
                    );
                }
                for raw in array(&cfg, "rules") {
                    let Some(raw) = raw.as_str() else {
                        book.preview_error = Some("订阅含非文本规则，请使用 YAML 编辑".into());
                        break;
                    };
                    book.base.push(Arc::from(raw));
                }
            }
            Err(e) => book.preview_error = Some(format!("无法预览规则：{e}")),
        }
        Ok(book)
    }

    pub fn preview(&self, global: &str, local: Option<&str>) -> Result<Sheet> {
        if let Some(error) = &self.preview_error {
            anyhow::bail!("{error}");
        }
        let mut rows = self
            .base
            .iter()
            .map(|raw| Row {
                raw: raw.clone(),
                origin: Origin::Base,
                deleted: false,
            })
            .collect::<Vec<_>>();
        let mut edits = document(global).map_err(|e| anyhow::anyhow!("全局规则：{e}"))?;
        if let Some(text) = local {
            compile::insert_rules(&mut rows, &edits, |raw, _| Row {
                raw: raw.into(),
                origin: Origin::Global,
                deleted: false,
            });
            let deleted = deletions(&edits);
            rows.retain(|r| !deleted.contains(&*r.raw));
            for edit in &self.other_overrides {
                compile::insert_rules(&mut rows, edit, |raw, _| Row {
                    raw: raw.into(),
                    origin: Origin::Base,
                    deleted: false,
                });
                let deleted = deletions(edit);
                rows.retain(|r| !deleted.contains(&*r.raw));
            }
            edits = document(text).map_err(|e| anyhow::anyhow!("订阅规则：{e}"))?;
        }
        compile::insert_rules(&mut rows, &edits, |raw, append| Row {
            raw: raw.into(),
            origin: if append { Origin::Post } else { Origin::Pre },
            deleted: false,
        });
        let mut missing = deletions(&edits);
        if !missing.is_empty() {
            for row in &mut rows {
                row.deleted = missing.contains(&*row.raw);
            }
            for row in rows.iter().filter(|r| r.deleted) {
                missing.remove(&*row.raw);
            }
        }
        for raw in array(&edits, "delete").iter().filter_map(Value::as_str) {
            if missing.remove(raw) {
                rows.push(Row {
                    raw: raw.into(),
                    origin: Origin::Missing,
                    deleted: true,
                });
            }
        }
        Ok(Sheet { rows, edits })
    }
}

pub fn full_document(source: Option<&str>, rules: &str) -> Result<String> {
    let mut source = source.map(parse).transpose()?.unwrap_or_else(|| json!({}));
    source[OVERRIDE_KEY] = document(rules)?;
    yaml(&source)
}

pub fn rules_from_full(text: &str) -> Result<String> {
    yaml(&embedded(&parse(text)?)?)
}

pub fn document(text: &str) -> Result<Value> {
    let edits = parse(text)?;
    compile::validate_rules(&edits)?;
    Ok(edits)
}

pub(super) fn deletions(edits: &Value) -> HashSet<&str> {
    array(edits, "delete")
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Origin {
    Base,
    Global,
    Pre,
    Post,
    Missing,
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Row {
    pub raw: Arc<str>,
    pub origin: Origin,
    pub deleted: bool,
}

#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Sheet {
    pub rows: Vec<Row>,
    edits: Value,
}

fn list<'a>(edits: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    if edits.get(key).is_none() {
        edits[key] = json!([]);
    }
    edits[key].as_array_mut().expect("validated rules")
}

impl Sheet {
    pub fn add(&self, raw: &str, append: bool) -> Result<String> {
        ensure!(
            !deletions(&self.edits).contains(raw),
            "此规则已标记删除，请先撤销删除"
        );
        let mut edits = self.edits.clone();
        if append {
            list(&mut edits, "append").push(json!(raw));
        } else {
            list(&mut edits, "prepend").insert(0, json!(raw));
        }
        yaml(&edits)
    }

    pub fn remove_or_restore(&self, i: usize) -> Result<String> {
        let row = self.rows.get(i).context("规则不存在")?;
        let mut edits = self.edits.clone();
        if row.deleted {
            list(&mut edits, "delete").retain(|v| v != &*row.raw);
        } else {
            match row.origin {
                Origin::Pre | Origin::Post => {
                    let mut rows = self.positioned();
                    rows.remove(i);
                    return self.encode(&rows);
                }
                _ => list(&mut edits, "delete").push(json!(&*row.raw)),
            }
        }
        yaml(&edits)
    }

    pub fn can_move(&self, i: usize, step: isize) -> bool {
        let Some(j) = i.checked_add_signed(step) else {
            return false;
        };
        let (Some(a), Some(b)) = (self.rows.get(i), self.rows.get(j)) else {
            return false;
        };
        let added = |r: &Row| matches!(r.origin, Origin::Pre | Origin::Post);
        !a.deleted && b.origin != Origin::Missing && (added(a) || added(b))
    }

    pub fn move_row(&self, i: usize, step: isize) -> Result<String> {
        ensure!(self.can_move(i, step), "只能调整覆写规则的位置");
        let mut rows = self.positioned();
        rows.swap(i, i.checked_add_signed(step).unwrap());
        self.encode(&rows)
    }

    fn positioned(&self) -> Vec<&Row> {
        self.rows
            .iter()
            .filter(|r| r.origin != Origin::Missing)
            .collect()
    }

    fn encode(&self, rows: &[&Row]) -> Result<String> {
        let mut edits = self.edits.clone();
        // Replay the two insertion passes. Plain head/tail entries are applied
        // after positioned entries in each pass. Deletions always happen last.
        let mut pre = vec![];
        let mut offset = 0;
        for row in rows {
            match row.origin {
                Origin::Post => continue,
                Origin::Pre if offset == 0 => {
                    pre.push(json!(&*row.raw));
                    continue;
                }
                Origin::Pre => pre.push(json!(format!("{offset},{}", row.raw))),
                _ => {}
            }
            offset += 1;
        }
        // A positioned append may split two plain prepends.
        let mut post = vec![];
        let mut tail = vec![];
        let mut offset = 0;
        for row in rows.iter().rev() {
            if matches!(row.origin, Origin::Post) {
                if offset == 0 {
                    tail.push(json!(&*row.raw));
                    continue;
                }
                post.push(json!(format!("{offset},{}", row.raw)));
            }
            offset += 1;
        }
        post.extend(tail.into_iter().rev());
        edits["prepend"] = Value::Array(pre);
        edits["append"] = Value::Array(post);
        yaml(&edits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{backup, local::Form};

    #[test]
    fn full_override_and_rule_edits_share_one_file_and_scope() -> Result<()> {
        use crate::config::OverrideScope;
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let old = Catalog::load(&ws)?;
        let mut d = old.draft();
        let a = d.add(
            Kind::Profile,
            json!({"name":"A"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        let b = d.add(
            Kind::Profile,
            json!({"name":"B"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        d.catalog.control["mesh"]["tailscale"]["enable"] = json!(true);
        let text = "rule-overrides:\n  prepend: ['DOMAIN,local,TAILSCALE']\ntun:\n  route-exclude-address: [192.168.9.0/24]\n";
        d.save_full_subscription_override(&a, None, text.into())?;
        let id = binding(&d.catalog, &a);
        let item = d.catalog.item(Kind::Override, &id)?;
        assert_eq!(item["hasRules"], true);
        assert_eq!(item["ruleOnly"], false);
        assert_eq!(d.compile(&ws)?["rules"][0], "DOMAIN,local,TAILSCALE");
        d.override_scope(&id, &a, OverrideScope::None)?;
        assert_eq!(d.compile(&ws)?["rules"][0], "MATCH,DIRECT");
        assert_ne!(
            d.before_rules(&ws, &a)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        d.override_scope(&id, &a, OverrideScope::Subscription)?;
        assert_eq!(d.compile(&ws)?["rules"][0], "DOMAIN,local,TAILSCALE");
        assert_eq!(
            d.before_rules(&ws, &a)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        assert_ne!(
            d.before_rules(&ws, &b)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        d.override_scope(&id, &b, OverrideScope::Global)?;
        d.catalog.profiles["current"] = json!(b);
        assert_eq!(d.compile(&ws)?["rules"][0], "DOMAIN,local,TAILSCALE");
        assert_eq!(
            d.before_rules(&ws, &b)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        d.override_scope(&id, &b, OverrideScope::None)?;
        assert_eq!(d.compile(&ws)?["rules"][0], "MATCH,DIRECT");
        d.catalog.profiles["current"] = json!(a);
        assert_eq!(
            d.before_rules(&ws, &a)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        assert_ne!(
            d.before_rules(&ws, &b)?.0["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        d.save_subscription_rules(
            &ws,
            &a,
            Some("prepend: ['DOMAIN,changed,DIRECT']".into()),
            None,
        )?;
        let source = override_source(&d, &ws, &id)?;
        assert_eq!(
            source["tun"]["route-exclude-address"],
            json!(["192.168.9.0/24"])
        );
        assert_eq!(source[OVERRIDE_KEY]["prepend"][0], "DOMAIN,changed,DIRECT");
        d.save_indices(&old)?;
        ws.stage(&d.changes)?.commit()?;
        let c = Catalog::load_for_service(&ws)?;
        let book = Book::read(&c, &ws, a, 1)?;
        assert_eq!(parse(&book.override_sources[&id])?, source);
        Ok(())
    }

    #[test]
    fn subscription_rules_migrate_on_startup_and_create_on_first_save() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let old = Catalog::load(&ws)?;
        let mut d = old.draft();
        let a = d.add(
            Kind::Profile,
            json!({"name":"Legacy"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        let b = d.add(
            Kind::Profile,
            json!({"name":"New"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        d.catalog.control["mesh"]["tailscale"]["enable"] = json!(true);
        let rules = "prepend: ['DOMAIN,local,TAILSCALE']";
        d.edit(&Document::Rules(a.clone()), rules.into())?;
        let expected = d.compile(&ws)?["rules"].clone();
        d.save_indices(&old)?;
        ws.stage(&d.changes)?.commit()?;
        let migrated = Catalog::load_for_service(&ws)?;
        let id = binding(&migrated, &a);
        assert!(!id.is_empty());
        assert!(binding(&migrated, &b).is_empty());
        assert_eq!(migrated.draft().compile(&ws)?["rules"], expected);
        assert_eq!(
            document(&migrated.read(&ws, &Document::Rules(a.clone()))?)?,
            document(rules)?
        );
        assert_eq!(binding(&Catalog::load_for_service(&ws)?, &a), id);
        assert_eq!(
            Catalog::load_for_service(&ws)?.items(Kind::Override).len(),
            1
        );

        let mut d = migrated.draft();
        d.override_scope(&id, &a, crate::config::OverrideScope::None)?;
        d.save_indices(&migrated)?;
        ws.stage(&d.changes)?.commit()?;
        let disabled = Catalog::load_for_service(&ws)?;
        assert_eq!(binding(&disabled, &a), id);
        assert_eq!(
            disabled.draft().compile(&ws)?["rules"],
            json!(["MATCH,DIRECT"])
        );
        let mut d = disabled.draft();
        d.save_subscription_rules(&ws, &b, Some(rules.into()), None)?;
        let new = binding(&d.catalog, &b);
        assert!(!new.is_empty());
        assert_ne!(id, new);
        assert_eq!(
            embedded(&override_source(&d, &ws, &new)?)?,
            document(rules)?
        );
        Ok(())
    }

    #[test]
    fn subscription_rules_bind_share_and_rebind_without_changing_rule_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut old = Catalog::load(&ws)?;
        old.control["mesh"]["tailscale"]["enable"] = json!(true);
        let mut d = old.draft();
        let a = d.add(
            Kind::Profile,
            json!({"name":"A"}),
            "rules: ['DOMAIN,base,DIRECT', 'MATCH,DIRECT']".into(),
        )?;
        let b = d.add(
            Kind::Profile,
            json!({"name":"B"}),
            "rules: ['DOMAIN,base,DIRECT', 'MATCH,DIRECT']".into(),
        )?;
        let ov = d.add(
            Kind::Override,
            json!({"name":"shared","global":true,"ext":"yaml"}),
            "+rules: ['DOMAIN,source,DIRECT']".into(),
        )?;
        d.edit(
            &Document::GlobalRules,
            "prepend: ['DOMAIN,global,DIRECT']".into(),
        )?;
        let delta = "prepend: ['1,DOMAIN,local,TAILSCALE']\ndelete: ['DOMAIN,base,DIRECT']\nappend: ['DOMAIN,tail,REJECT']";
        d.edit(&Document::Rules(a.clone()), delta.into())?;
        let expected = d.compile(&ws)?["rules"].clone();
        d.save_subscription_rules(&ws, &a, None, Some(ov.clone()))?;
        let cfg = d.compile(&ws)?;
        assert_eq!(cfg["rules"], expected);
        assert!(cfg.get(OVERRIDE_KEY).is_none());
        let file = override_source(&d, &ws, &ov)?;
        assert_eq!(file[OVERRIDE_KEY], document(delta)?);
        assert_eq!(file["+rules"], json!(["DOMAIN,source,DIRECT"]));
        assert_eq!(binding(&d.catalog, &a), ov);

        d.catalog.profiles["current"] = json!(b);
        assert_eq!(d.compile(&ws)?["rules"], expected);
        d.save_subscription_rules(&ws, &b, None, Some(ov.clone()))?;
        assert_eq!(d.compile(&ws)?["rules"], expected);
        // New edits on either subscription are visible on the other bound subscription.
        let updated = "prepend: ['DOMAIN,shared,TAILSCALE']";
        d.save_subscription_rules(&ws, &b, Some(updated.into()), None)?;
        assert_eq!(
            document(&d.subscription_rule_text(&ws, &a)?)?,
            document(updated)?
        );
        assert_eq!(
            embedded(&override_source(&d, &ws, &ov)?)?,
            document(updated)?
        );
        d.save_subscription_rules(&ws, &b, None, Some(NEW_OVERRIDE.into()))?;
        let new = binding(&d.catalog, &b);
        assert_ne!(new, ov);
        assert_eq!(
            embedded(&override_source(&d, &ws, &new)?)?,
            document(updated)?
        );
        d.save_indices(&old)?;
        ws.stage(&d.changes)?.commit()?;
        let book = Book::read(&d.catalog, &ws, b.clone(), 1)?;
        assert_eq!(book.binding, new);
        let restored = backup::import_zip(&backup::export(&ws, &d.catalog)?, &old)?;
        assert_eq!(restored.compile(&ws)?["rules"], d.compile(&ws)?["rules"]);
        assert_eq!(binding(&restored.catalog, &b), new);
        Ok(())
    }

    #[test]
    fn rule_edits_compose_after_files_and_survive_backup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let old = Catalog::load(&ws)?;
        let mut d = old.draft();
        let a = d.add(
            Kind::Profile,
            json!({"name":"A"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        let b = d.add(
            Kind::Profile,
            json!({"name":"B"}),
            "rules: ['MATCH,REJECT']".into(),
        )?;
        let ov = d.add(Kind::Override, json!({"name":"test","ext":"yaml"}),
            "+rules: ['DOMAIN,source,DIRECT']\nproxy-groups: [{name: Video, type: select, proxies: [DIRECT]}]".into())?;
        d.attach(&ov, &b, true)?;
        d.edit(
            &Document::Rules("default".into()),
            "prepend: ['MATCH,PASS']".into(),
        )?;
        d.edit(
            &Document::GlobalRules,
            "prepend: ['DOMAIN,global,DIRECT']".into(),
        )?;
        d.edit(
            &Document::Rules(b.clone()),
            "prepend: ['DOMAIN,local,Video']\ndelete: ['DOMAIN,global,DIRECT']".into(),
        )?;
        d.save_indices(&old)?;
        ws.stage(&d.changes)?.commit()?;
        let book = Book::read(&d.catalog, &ws, b.clone(), 9)?;
        assert_eq!(book.groups, ["Video"]);
        assert_eq!(d.catalog.current(), a);
        assert_eq!(
            d.compile(&ws)?["rules"],
            json!(["DOMAIN,global,DIRECT", "MATCH,DIRECT"])
        );
        let preview = book.preview(&book.global, Some(&book.local))?;
        let actual: Vec<_> = preview
            .rows
            .iter()
            .filter(|r| !r.deleted)
            .map(|r| &*r.raw)
            .collect();
        assert_eq!(
            actual,
            ["DOMAIN,local,Video", "DOMAIN,source,DIRECT", "MATCH,REJECT"]
        );
        assert!(preview.rows[1].deleted && preview.rows[1].origin == Origin::Global);
        let data = backup::export(&ws, &d.catalog)?;
        let mut restored = backup::import_zip(&data, &old)?;
        assert_eq!(
            restored.changes[GLOBAL_PATH].as_deref(),
            Some(book.global.as_str())
        );
        restored.catalog.profiles["current"] = json!(b);
        assert_eq!(restored.compile(&ws)?["rules"], json!(actual));
        restored.catalog.profiles["current"] = json!("default");
        assert_eq!(
            restored.compile(&ws)?["rules"],
            json!(["MATCH,PASS", "DOMAIN,global,DIRECT"])
        );
        Ok(())
    }

    #[test]
    fn rule_edits_roundtrip_offsets_duplicates_missing_and_nested_rules() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut book = Book::read(&Catalog::load(&ws)?, &ws, String::new(), 1)?;
        book.base = vec![
            "DOMAIN,one,DIRECT".into(),
            "DOMAIN,one,DIRECT".into(),
            "MATCH,DIRECT".into(),
        ];
        let text = "prepend: ['DOMAIN,first,DIRECT','1,DOMAIN,x,DIRECT']\nappend: ['DOMAIN,last,DIRECT','2,DOMAIN,y,DIRECT']\ndelete: ['MATCH,REJECT']\ncustom: 3";
        let preview = |text: &str| book.preview(text, None);
        let sheet = preview(text)?;
        let raw = |s: &Sheet| s.rows.iter().map(|r| r.raw.clone()).collect::<Vec<_>>();
        for i in 0..sheet.rows.len() {
            for step in [-1, 1] {
                if sheet.can_move(i, step) {
                    let mut expected = raw(&sheet);
                    expected.swap(i, i.checked_add_signed(step).unwrap());
                    let moved = preview(&sheet.move_row(i, step)?)?;
                    assert_eq!(raw(&moved), expected);
                    assert_eq!(moved.edits["custom"], 3);
                }
            }
        }
        let removed = preview(&sheet.remove_or_restore(1)?)?;
        assert_eq!(removed.rows.iter().filter(|r| r.deleted).count(), 3);
        assert!(removed.rows.last().unwrap().origin == Origin::Missing);
        assert!(removed.add("DOMAIN,one,DIRECT", false).is_err());
        let undone = preview(&removed.remove_or_restore(1)?)?;
        assert!(undone == sheet);
        let restored = preview(&sheet.remove_or_restore(sheet.rows.len() - 1)?)?;
        assert_eq!(restored.edits["delete"], json!([]));
        let nested = "AND,((DOMAIN,a),(NETWORK,TCP)),DIRECT,no-resolve";
        let f = Form::parse_rule(nested)?;
        assert_eq!(f.rule()?, nested);
        let added = preview(&restored.add(nested, false)?)?;
        assert_eq!(&*added.rows[0].raw, nested);
        assert_eq!(raw(&preview(&added.remove_or_restore(0)?)?), raw(&restored));
        let positioned = preview("prepend: ['1,DOMAIN,a,DIRECT','2,DOMAIN,b,DIRECT']")?;
        let removed = preview(&positioned.remove_or_restore(1)?)?;
        assert_eq!(&*removed.rows[1].raw, "DOMAIN,b,DIRECT");
        assert!(preview("append: [").is_err());
        assert!(preview("prepend: [2]").is_err());
        Ok(())
    }

    #[test]
    fn rule_edits_keep_selected_targets_under_smart_fallback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ws = Workspace::open(dir.path().into())?;
        let mut d = Catalog::load(&ws)?.draft();
        d.catalog.app["enableSmartOverride"] = json!(true);
        let id = d.add(
            Kind::Profile,
            json!({"name":"A"}),
            "proxies: [{name: hop, type: http}]\nrules: ['MATCH,hop']".into(),
        )?;
        d.edit(
            &Document::GlobalRules,
            "prepend: ['DOMAIN,global,hop']".into(),
        )?;
        d.edit(&Document::Rules(id), "prepend: ['DOMAIN,local,hop']".into())?;
        assert_eq!(
            d.compile(&ws)?["rules"],
            json!(["DOMAIN,local,hop", "DOMAIN,global,hop", "MATCH,Smart Group"])
        );
        Ok(())
    }
}
