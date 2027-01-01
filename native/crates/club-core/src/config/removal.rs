use super::{Catalog, Changes, Draft, Value, Workspace};
use crate::storage::child;
use anyhow::{Context, Result, ensure};
use std::io::{BufReader, BufWriter, Seek, Write};

/// The most recent deletion, owned by the single writer until the next
/// revision. Keep potentially large documents off the UI thread and out
/// of backups. The unnamed temporary file disappears when its handle closes.
pub(crate) struct Removal(std::fs::File);

impl Removal {
    pub fn capture(ws: &Workspace, before: &Catalog, after: &Draft) -> Result<Self> {
        let mut files = Changes::new();
        for path in after.changes.keys() {
            files.insert(path.clone(), ws.read(path)?);
        }
        let mut file = tempfile::tempfile_in(&ws.root).context("无法准备撤销，未删除配置")?;
        let mut writer = BufWriter::new(&mut file);
        serde_json::to_writer(&mut writer, &(&before.profiles, &before.overrides, files))?;
        writer.flush()?;
        drop(writer);
        Ok(Self(file))
    }

    pub fn restore(&mut self, ws: &Workspace, current: &Catalog) -> Result<Draft> {
        self.0.rewind()?;
        let (profiles, overrides, changes): (Value, Value, Changes) =
            serde_json::from_reader(BufReader::new(&self.0))?;
        for name in changes.keys() {
            ensure!(
                !child(&ws.root, name)?.try_exists()?,
                "原路径已有文件，无法恢复。请移走同名文件后重试。"
            );
        }
        let mut draft = current.draft();
        draft.catalog.profiles = profiles;
        draft.catalog.overrides = overrides;
        draft.changes = changes;
        Ok(draft)
    }
}
