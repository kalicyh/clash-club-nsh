//! Only copy indexed configuration documents. Never extract
//! arbitrary directories, caches, executables or the Electron credential vault.
use super::{
    CONTROL_FILE, Catalog, Document, Draft, Kind, LEGACY_CONTROL_FILE, string,
    subscription::{parse_url, read_body},
    yaml,
};
use crate::storage::{
    ARCHIVE_LIMIT, Changes, DOCUMENT_LIMIT, Workspace, checked_id, child, read_text,
};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde_json::json;
use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
    path::Path,
    time::Duration,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

const INDICES: [&str; 4] = ["config.yaml", CONTROL_FILE, "profile.yaml", "override.yaml"];

fn documents(c: &Catalog) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in c.items(Kind::Profile) {
        let id = string(item, "id");
        if id != "default" {
            if !super::aggregate::is_aggregate(item) {
                out.push(c.path(&Document::Profile(id.into()))?);
            }
            out.push(c.path(&Document::Rules(id.into()))?);
        }
    }
    for item in c.items(Kind::Override) {
        out.push(c.path(&Document::Override(string(item, "id").into()))?);
    }
    out.push("rules/default.yaml".into());
    out.push(super::rule_edits::GLOBAL_PATH.into());
    Ok(out)
}

fn allowed(path: &str) -> bool {
    if INDICES.contains(&path)
        || path == LEGACY_CONTROL_FILE
        || path == super::rule_edits::GLOBAL_PATH
    {
        return true;
    }
    let Some((folder, file)) = path.split_once('/') else {
        return false;
    };
    let Some((name, ext)) = file.rsplit_once('.') else {
        return false;
    };
    checked_id(name).is_ok()
        && matches!(
            (folder, ext),
            ("profiles" | "rules", "yaml") | ("override", "yaml" | "js")
        )
}

pub fn export(ws: &Workspace, c: &Catalog) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut total = 0;
    let mut add = |name: &str, text: String| -> Result<()> {
        total += text.len() as u64;
        ensure!(total <= ARCHIVE_LIMIT, "备份内容超过 128 MiB");
        zip.start_file(
            name,
            SimpleFileOptions::default()
                .unix_permissions(0o600)
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        zip.write_all(text.as_bytes())?;
        Ok(())
    };
    let mut app = c.app.clone();
    for key in [
        "webdavPassword",
        "mcpToken",
        "gistToken",
        "gistAgeSecretKey",
    ] {
        app.as_object_mut().unwrap().shift_remove(key);
    }
    let mut control = c.control.clone();
    for key in super::DEVICE_SECTIONS {
        control.as_object_mut().unwrap().shift_remove(key);
    }
    for (path, v) in INDICES
        .into_iter()
        .zip([&app, &control, &c.profiles, &c.overrides])
    {
        add(path, yaml(v)?)?;
    }
    let mut seen = HashSet::new();
    for path in documents(c)? {
        if seen.insert(path.clone())
            && let Some(text) = ws.read(&path)?
        {
            add(&path, text)?;
        }
    }
    Ok(zip.finish()?.into_inner())
}

pub fn import_dir(dir: &Path, old: &Catalog) -> Result<Draft> {
    let mut changes = Changes::new();
    let mut total = 0;
    let mut read = |changes: &mut Changes, name: &str| -> Result<()> {
        let path = child(dir, name)?;
        if path.try_exists()? && !changes.contains_key(name) {
            let text = read_text(&path)?;
            total += text.len() as u64;
            ensure!(total <= ARCHIVE_LIMIT, "配置文件总大小超过 128 MiB");
            changes.insert(name.into(), Some(text));
        }
        Ok(())
    };
    for name in INDICES {
        read(&mut changes, name)?;
    }
    if !changes.contains_key(CONTROL_FILE) {
        read(&mut changes, LEGACY_CONTROL_FILE)?;
    }
    let c = read_catalog(&changes)?;
    for name in documents(&c)? {
        read(&mut changes, &name)?;
    }
    restore(old, c, changes)
}

pub fn import_zip(data: &[u8], old: &Catalog) -> Result<Draft> {
    ensure!(data.len() as u64 <= ARCHIVE_LIMIT, "备份超过 128 MiB");
    let mut zip = ZipArchive::new(Cursor::new(data))
        .context("请使用 Clash Club 或旧版 Clash Party 的 ZIP 备份")?;
    ensure!(zip.len() <= 4096, "备份文件过多");
    let mut changes = Changes::new();
    let mut remaining = ARCHIVE_LIMIT;
    let mut names = HashSet::new();
    for i in 0..zip.len() {
        let f = zip.by_index(i)?;
        let name = f.name()?;
        if !f.is_file() || !allowed(&name) {
            continue;
        }
        let name = name.into_owned();
        ensure!(names.insert(name.to_ascii_lowercase()), "备份包含重名文件");
        ensure!(
            f.enclosed_name().is_some() && !f.is_symlink(),
            "不支持的备份条目"
        );
        let limit = remaining.min(DOCUMENT_LIMIT);
        let mut text = String::new();
        f.take(limit + 1).read_to_string(&mut text)?;
        ensure!(text.len() as u64 <= limit, "备份解压大小超限");
        remaining -= text.len() as u64;
        changes.insert(name, Some(text));
    }
    restore(old, read_catalog(&changes)?, changes)
}

fn read_catalog(changes: &Changes) -> Result<Catalog> {
    ensure!(
        changes.contains_key("profile.yaml"),
        "未找到 profile.yaml，请选择旧版数据目录或完整备份"
    );
    let dir = tempfile::tempdir()?;
    let ws = Workspace::open(dir.path().to_owned())?;
    let indices = changes
        .iter()
        .filter(|(p, _)| INDICES.contains(&p.as_str()) || p.as_str() == LEGACY_CONTROL_FILE)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    ws.stage(&indices)?.commit()?;
    Catalog::load(&ws)
}

fn restore(old: &Catalog, mut c: Catalog, mut changes: Changes) -> Result<Draft> {
    let names: HashSet<_> = documents(&c)?.into_iter().collect();
    for name in &names {
        if !name.starts_with("rules/") {
            ensure!(changes.contains_key(name), "备份缺少文件 {name}");
        }
    }
    changes.retain(|path, _| names.contains(path));
    for name in documents(old)? {
        changes.entry(name).or_insert(None);
    }
    // Restore data, never the previous app's authority to modify the host.
    for key in super::DEVICE_SECTIONS {
        c.control.as_object_mut().unwrap().shift_remove(key);
        if let Some(local) = old.control.get(key) {
            c.control[key] = local.clone();
        }
    }
    c.control["tun"]["enable"] = json!(false);
    c.control["allow-lan"] = json!(false);
    c.app["sysProxy"]["enable"] = json!(false);
    for key in [
        "mcpEnabled",
        "mcpAllowWrites",
        "mcpAutoApprove",
        "autoLaunch",
        "silentStart",
    ] {
        c.app[key] = json!(false)
    }
    for key in [
        "autoStartCore",
        "autoCheckUpdate",
        "mcpToken",
        "webdavUrl",
        "webdavDir",
        "webdavUsername",
        "webdavPassword",
        "gistToken",
        "gistAgeSecretKey",
    ] {
        if let Some(value) = old.app.get(key) {
            c.app[key] = value.clone()
        } else {
            c.app.as_object_mut().unwrap().shift_remove(key);
        }
    }
    let mut d = Draft {
        catalog: c,
        changes,
    };
    d.save_indices(old)?;
    Ok(d)
}

fn webdav(c: &Catalog) -> Result<(Client, url::Url)> {
    let mut url = parse_url(string(&c.app, "webdavUrl"))?;
    ensure!(
        url.scheme() == "https"
            || matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "WebDAV 请使用 HTTPS"
    );
    let dir = string(&c.app, "webdavDir");
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("WebDAV 地址无效"))?
        .pop_if_empty()
        .extend(
            if dir.is_empty() { "clash-party" } else { dir }
                .split('/')
                .filter(|s| !s.is_empty()),
        )
        .push("");
    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok((client, url))
}

pub async fn upload(c: &Catalog, data: Vec<u8>) -> Result<()> {
    let (client, url) = webdav(c)?;
    let auth = |req: reqwest::RequestBuilder| {
        req.basic_auth(
            string(&c.app, "webdavUsername"),
            Some(string(&c.app, "webdavPassword")),
        )
    };
    let mkdir = auth(client.request(reqwest::Method::from_bytes(b"MKCOL")?, url.clone()))
        .send()
        .await
        .map_err(|e| e.without_url())?;
    ensure!(
        mkdir.status().is_success() || mkdir.status().as_u16() == 405,
        "WebDAV 目录不可用"
    );
    let response = auth(client.put(url.join("native.zip")?).body(data))
        .send()
        .await
        .map_err(|e| e.without_url())?;
    ensure!(
        response.status().is_success(),
        "WebDAV 上传失败，HTTP {}",
        response.status()
    );
    Ok(())
}

pub async fn download(c: &Catalog) -> Result<Vec<u8>> {
    let (client, url) = webdav(c)?;
    let response = client
        .get(url.join("native.zip")?)
        .basic_auth(
            string(&c.app, "webdavUsername"),
            Some(string(&c.app, "webdavPassword")),
        )
        .send()
        .await
        .map_err(|e| e.without_url())?;
    read_body(response, ARCHIVE_LIMIT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_control_migrates_without_changing_import_sources() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let old = Catalog::load(&ws)?;
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, text) in [
            ("profile.yaml", "items: []"),
            (
                LEGACY_CONTROL_FILE,
                "mixed-port: 8089\ntun: {device: Mihomo}",
            ),
        ] {
            std::fs::write(tmp.path().join(name), text)?;
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(text.as_bytes())?;
        }
        for draft in [
            import_zip(&zip.finish()?.into_inner(), &old)?,
            import_dir(tmp.path(), &old)?,
        ] {
            assert_eq!(draft.catalog.control["mixed-port"], 8089);
            assert_eq!(
                draft.catalog.control["tun"]["device"],
                super::super::TUN_DEVICE
            );
            assert!(draft.changes.contains_key(CONTROL_FILE));
        }
        assert!(ws.read(CONTROL_FILE)?.is_none());
        std::fs::write(
            tmp.path().join(LEGACY_CONTROL_FILE),
            "tun: {device: utun42}",
        )?;
        Catalog::load_for_service(&ws)?;
        std::fs::write(tmp.path().join(LEGACY_CONTROL_FILE), "invalid")?;
        assert_eq!(Catalog::load(&ws)?.control["tun"]["device"], "utun42");
        Ok(())
    }

    #[test]
    fn roundtrip_preserves_documents_without_enabling_privileged_settings() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().into())?;
        let old = Catalog::load(&ws)?;
        let mut d = old.draft();
        let id = d.add(
            Kind::Profile,
            json!({"name":"demo","custom":true}),
            "rules:\n  - MATCH,DIRECT\n".into(),
        )?;
        d.catalog.control["tun"]["enable"] = json!(true);
        d.catalog.control["mesh"] = json!({"tailscale":{"enable":true,"auth-key":"never-upload"}});
        d.catalog.control["mitm"] = json!({"enable":true,"scripts":["never-upload"]});
        d.catalog.app["autoStartCore"] = json!(false);
        d.catalog.app["autoCheckUpdate"] = json!(false);
        d.catalog.app["mcpEnabled"] = json!(true);
        d.catalog.app["mcpToken"] = json!("omitted");
        d.save_indices(&old)?;
        ws.stage(&d.changes)?.commit()?;
        let data = export(&ws, &d.catalog)?;
        let mut zip = ZipArchive::new(Cursor::new(&data))?;
        let mut text = String::new();
        zip.by_name(CONTROL_FILE)?.read_to_string(&mut text)?;
        assert!(!text.contains("never-upload"));
        let restored = import_zip(&data, &old)?;
        assert!(restored.catalog.control.get("mesh").is_none());
        assert!(restored.catalog.control.get("mitm").is_none());
        let local = import_zip(&data, &d.catalog)?;
        for key in super::super::DEVICE_SECTIONS {
            assert_eq!(local.catalog.control[key], d.catalog.control[key]);
        }
        let mut target = old.clone();
        target.control["mesh"] = json!({"tailscale":{"enable":false}});
        let restored_dir = import_dir(tmp.path(), &target)?;
        assert_eq!(restored_dir.catalog.control["mesh"], target.control["mesh"]);
        assert!(restored_dir.catalog.control.get("mitm").is_none());
        assert_eq!(restored.catalog.current(), id);
        assert_eq!(restored.catalog.item(Kind::Profile, &id)?["custom"], true);
        assert_eq!(restored.catalog.app["autoStartCore"], true);
        let mut manual = old.clone();
        manual.app["autoStartCore"] = json!(false);
        assert_eq!(
            import_zip(&data, &manual)?.catalog.app["autoStartCore"],
            false
        );
        assert_eq!(restored.catalog.app["mcpEnabled"], false);
        assert_eq!(restored.catalog.app["autoCheckUpdate"], true);
        assert!(restored.catalog.app["mcpToken"].is_null());
        assert_eq!(restored.catalog.control["tun"]["enable"], false);
        assert_eq!(restored.compile(&ws)?["rules"][0], "MATCH,DIRECT");
        assert!(import_zip(&data[..12], &old).is_err());
        assert!(!allowed("profiles/../../work/config.yaml"));
        Ok(())
    }
}
