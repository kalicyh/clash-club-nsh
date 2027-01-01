//! App-private files. Never open the Electron data directory for writing.
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
use tempfile::NamedTempFile;

pub const DOCUMENT_LIMIT: u64 = 32 * 1024 * 1024;
pub const ARCHIVE_LIMIT: u64 = 128 * 1024 * 1024;

fn path_override(name: &str) -> Result<Option<PathBuf>> {
    let Some(path) = env::var_os(name) else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    ensure!(path.is_absolute(), "{name} 需要绝对路径");
    Ok(Some(path))
}

pub fn data_dir() -> Result<PathBuf> {
    if let Some(path) = path_override("CLASH_CLUB_HOME")? {
        return Ok(path);
    }
    let exe = env::current_exe()?;
    if let Some(dir) = exe.parent().filter(|dir| dir.join("PORTABLE").is_file()) {
        return Ok(dir.join("data-native"));
    }
    Ok(dirs::config_dir()
        .context("找不到应用数据目录")?
        .join("clash-club"))
}

pub fn legacy_dir() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("找不到旧版目录")?
        .join("mihomo-party"))
}

pub fn assets() -> Result<PathBuf> {
    if let Some(path) = path_override("CLASH_CLUB_RESOURCES")? {
        return Ok(path);
    }
    let exe = env::current_exe()?;
    let bin = exe.parent().context("找不到可执行文件目录")?;
    #[cfg(target_os = "macos")]
    if bin.ends_with("Contents/MacOS") {
        let res = bin.with_file_name("Resources");
        if res.join("sidecar").is_dir() {
            return Ok(res);
        }
        // When launched from Contents/Helpers/Clash Club UI.app/Contents/MacOS,
        // locate the enclosing outer bundle's Resources directory.
        if let Some(outer_res) = bin
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|contents| contents.join("Resources"))
            .filter(|p| p.join("sidecar").is_dir())
        {
            return Ok(outer_res);
        }
        return Ok(res);
    }
    if bin.join("resources/sidecar").is_dir() {
        return Ok(bin.join("resources"));
    }
    Ok(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../extra"))
}

pub fn checked_id(id: &str) -> Result<&str> {
    ensure!(
        !id.is_empty()
            && id.len() <= 144
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
        "无效的配置标识"
    );
    Ok(id)
}

/// Returns a user- and shell-friendly path without Windows verbatim `\\?\`
/// prefixes whenever safe to simplify.
pub fn display_path(path: &Path) -> PathBuf {
    dunce::simplified(path).to_path_buf()
}

pub(crate) fn normalize_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => {
                if part == "." || part == ".." {
                    return None;
                }
                #[cfg(windows)]
                if part.to_str().is_some_and(|s| s.contains(['/', '\\'])) {
                    return None;
                }
                out.push(part);
                depth += 1;
            }
            Component::ParentDir => {
                depth = depth.checked_sub(1)?;
                out.pop();
            }
        }
    }
    Some(out)
}

#[cfg(windows)]
fn windows_normal_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if a == b {
        return true;
    }
    match (a.to_str(), b.to_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase(),
        _ => false,
    }
}

#[cfg(windows)]
fn windows_prefix_eq(a: std::path::Prefix<'_>, b: std::path::Prefix<'_>) -> bool {
    use std::path::Prefix;
    match (a, b) {
        (
            Prefix::Disk(da) | Prefix::VerbatimDisk(da),
            Prefix::Disk(db) | Prefix::VerbatimDisk(db),
        ) => da.eq_ignore_ascii_case(&db),
        (
            Prefix::UNC(sa, sha) | Prefix::VerbatimUNC(sa, sha),
            Prefix::UNC(sb, shb) | Prefix::VerbatimUNC(sb, shb),
        ) => windows_normal_eq(sa, sb) && windows_normal_eq(sha, shb),
        (Prefix::Verbatim(va), Prefix::Verbatim(vb)) => windows_normal_eq(va, vb),
        (Prefix::DeviceNS(da), Prefix::DeviceNS(db)) => windows_normal_eq(da, db),
        _ => false,
    }
}

/// Strips `root` from absolute `candidate` after lexical normalization.
/// On Windows, treats `\\?\` / `\\?\UNC\` verbatim prefixes as equivalent to
/// standard disk/UNC prefixes and compares drive letters and segments
/// case-insensitively.
pub(crate) fn strip_confined_prefix(candidate: &Path, root: &Path) -> Option<PathBuf> {
    let norm_candidate = normalize_absolute(candidate)?;
    let norm_root = normalize_absolute(root)?;
    #[cfg(windows)]
    {
        let mut cand_it = norm_candidate.components();
        for root_comp in norm_root.components() {
            let cand_comp = cand_it.next()?;
            let matched = match (cand_comp, root_comp) {
                (Component::Prefix(a), Component::Prefix(b)) => {
                    windows_prefix_eq(a.kind(), b.kind())
                }
                (Component::RootDir, Component::RootDir) => true,
                (Component::Normal(a), Component::Normal(b)) => windows_normal_eq(a, b),
                _ => false,
            };
            if !matched {
                return None;
            }
        }
        let mut rel = PathBuf::new();
        for comp in cand_it {
            match comp {
                Component::Normal(part) => rel.push(part),
                Component::CurDir => {}
                _ => return None,
            }
        }
        Some(rel)
    }
    #[cfg(not(windows))]
    {
        norm_candidate
            .strip_prefix(&norm_root)
            .ok()
            .map(Path::to_path_buf)
    }
}

pub fn child(root: &Path, relative: &str) -> Result<PathBuf> {
    ensure!(
        !relative.is_empty() && !relative.contains(['\\', ':', '\0']) && !relative.starts_with('/'),
        "无效的相对路径"
    );
    let mut path = root.to_path_buf();
    for part in Path::new(relative).components() {
        let Component::Normal(part) = part else {
            bail!("无效的相对路径")
        };
        path.push(part);
        ensure!(!path.is_symlink(), "配置目录包含符号链接");
    }
    Ok(path)
}

pub fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path).context("无法打开文件")?;
    ensure!(file.metadata()?.is_file(), "只支持普通文件");
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    ensure!((data.len() as u64) <= max, "文件过大");
    Ok(data)
}

pub fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read_limited(path, DOCUMENT_LIMIT)?).context("文件不是 UTF-8 文本")
}

/// Explicit exports can contain credentials. Create a private file and never
/// follow a pre-existing destination or replace an application document.
pub fn export_new(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("缺少导出目录")?;
    let mut temp = NamedTempFile::new_in(parent).context("无法创建导出文件")?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)
        .map_err(|_| anyhow::anyhow!("导出失败，请选择未使用的文件名"))?;
    sync_dir(parent)
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("缺少父目录")?;
    private_dir(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(path).context("无法保存文件")?;
    sync_dir(parent)
}

fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[derive(Debug)]
pub struct WorkspaceLocked;

impl std::fmt::Display for WorkspaceLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("此数据目录已由另一个 Clash Club 实例打开")
    }
}

impl std::error::Error for WorkspaceLocked {}

pub struct Workspace {
    pub root: PathBuf,
    _lock: File,
}

impl Workspace {
    pub fn open(root: PathBuf) -> Result<Self> {
        private_dir(&root)?;
        let root = root.canonicalize()?;
        if let Ok(legacy) = legacy_dir().and_then(|p| Ok(p.canonicalize()?)) {
            ensure!(legacy != root, "请使用独立目录，旧版配置可在订阅页导入");
        }
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(child(&root, ".lock")?)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(WorkspaceLocked.into()),
            Err(std::fs::TryLockError::Error(err)) => {
                return Err(err).context("无法锁定数据目录");
            }
        }
        let ws = Self { root, _lock: lock };
        ws.recover()?;
        ws.sweep_orphans();
        Ok(ws)
    }

    pub fn open_with_retry(
        root: PathBuf,
        attempts: usize,
        delay: std::time::Duration,
    ) -> Result<Self> {
        let mut last = None;
        for attempt in 0..=attempts {
            match Self::open(root.clone()) {
                Ok(ws) => return Ok(ws),
                Err(err) if err.is::<WorkspaceLocked>() => {
                    last = Some(err);
                    if attempt < attempts {
                        std::thread::sleep(delay);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(last.unwrap_or_else(|| WorkspaceLocked.into()))
    }

    fn sweep_orphans(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if (name.starts_with(".stage-") || name.starts_with(".done-"))
                && entry.file_type().is_ok_and(|t| t.is_dir())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    pub fn read(&self, name: &str) -> Result<Option<String>> {
        read_in(&self.root, name)
    }

    /// A journal is published before the first replacement. Keeping it until
    /// runtime activation succeeds also makes interrupted multi-file edits reversible.
    pub fn stage(&self, changes: &Changes) -> Result<Transaction<'_>> {
        for text in changes.values().flatten() {
            ensure!(text.len() as u64 <= DOCUMENT_LIMIT, "配置文件过大");
        }
        if self.journal().exists() {
            self.recover().context("上次配置更新尚未回滚")?;
        }
        let staging = tempfile::Builder::new()
            .prefix(".stage-")
            .tempdir_in(&self.root)?;
        let mut index = Vec::new();
        for (i, name) in changes.keys().enumerate() {
            let path = child(&self.root, name)?;
            let exists = path.try_exists()?;
            if exists {
                let backup = staging.path().join(i.to_string());
                let mut src = File::open(&path)?;
                let mut dst = File::create(&backup)?;
                std::io::copy(&mut src, &mut dst)?;
                dst.sync_all()?;
            }
            index.push((name, exists));
        }
        atomic_write(&staging.path().join("index"), &serde_json::to_vec(&index)?)?;
        fs::rename(staging.path(), self.journal())?;
        let tx = Transaction {
            workspace: self,
            done: false,
        };
        sync_dir(&self.root)?;
        for (name, text) in changes {
            let file = child(&self.root, name)?;
            if let Some(text) = text {
                atomic_write(&file, text.as_bytes())?;
            } else if file.try_exists()? {
                fs::remove_file(&file)?;
                sync_dir(file.parent().unwrap())?;
            }
        }
        Ok(tx)
    }

    fn journal(&self) -> PathBuf {
        self.root.join(".pending")
    }

    fn recover(&self) -> Result<()> {
        let journal = child(&self.root, ".pending")?;
        if !journal.try_exists()? {
            return Ok(());
        }
        let index: Vec<(String, bool)> =
            serde_json::from_slice(&read_limited(&child(&journal, "index")?, DOCUMENT_LIMIT)?)?;
        for (i, (name, existed)) in index.iter().enumerate() {
            let path = child(&self.root, name)?;
            if *existed {
                atomic_write(
                    &path,
                    &read_limited(&child(&journal, &i.to_string())?, DOCUMENT_LIMIT)?,
                )?;
            } else if path.try_exists()? {
                fs::remove_file(&path)?;
                if let Some(parent) = path.parent() {
                    sync_dir(parent)?;
                }
            }
        }
        self.finish()
    }

    fn finish(&self) -> Result<()> {
        let done = tempfile::Builder::new()
            .prefix(".done-")
            .tempdir_in(&self.root)?;
        fs::rename(self.journal(), done.path().join("old"))?;
        sync_dir(&self.root)
    }
}

pub fn read_in(root: &Path, name: &str) -> Result<Option<String>> {
    let path = child(root, name)?;
    if path.try_exists()? {
        Ok(Some(read_text(&path)?))
    } else {
        Ok(None)
    }
}

pub type Changes = std::collections::BTreeMap<String, Option<String>>;

pub struct Transaction<'a> {
    workspace: &'a Workspace,
    done: bool,
}

impl Transaction<'_> {
    pub fn commit(mut self) -> Result<()> {
        self.workspace.finish()?;
        self.done = true;
        Ok(())
    }

    pub fn rollback(mut self) -> Result<()> {
        self.workspace.recover()?;
        self.done = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.workspace.recover();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_on_drop_crash_and_locking() -> Result<()> {
        let root = tempfile::tempdir()?;
        let ws = Workspace::open(root.path().into())?;
        assert!(Workspace::open(root.path().into()).is_err());
        let initial = Changes::from([("a".into(), Some("original".into()))]);
        ws.stage(&initial)?.commit()?;
        let edit = Changes::from([("a".into(), None), ("b/c".into(), Some("added".into()))]);
        drop(ws.stage(&edit)?);
        assert_eq!(ws.read("a")?.as_deref(), Some("original"));
        std::mem::forget(ws.stage(&edit)?);
        drop(ws);
        let ws = Workspace::open(root.path().into())?;
        assert!(ws.read("b/c")?.is_none());
        assert_eq!(ws.read("a")?.as_deref(), Some("original"));
        ws.stage(&edit)?.commit()?;
        assert_eq!(ws.read("b/c")?.as_deref(), Some("added"));
        assert!(ws.read("a")?.is_none());
        Ok(())
    }

    #[test]
    fn open_with_retry_waits_for_lock_release() -> Result<()> {
        let root = tempfile::tempdir()?;
        let ws = Workspace::open(root.path().into())?;
        let locked =
            Workspace::open_with_retry(root.path().into(), 2, std::time::Duration::from_millis(10));
        assert!(locked.is_err_and(|err| err.is::<WorkspaceLocked>()));

        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(ws);
        });
        let reopened = Workspace::open_with_retry(
            root.path().into(),
            20,
            std::time::Duration::from_millis(15),
        )?;
        release.join().expect("lock release thread");
        drop(reopened);
        Ok(())
    }

    #[test]
    fn rejects_paths_outside_workspace() -> Result<()> {
        let root = tempfile::tempdir()?;
        for unsafe_path in ["../a", "/tmp/a", "profiles/../../b", "C:\\a"] {
            assert!(child(root.path(), unsafe_path).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.path(), root.path().join("link"))?;
            assert!(child(root.path(), "link/file").is_err());
        }
        Ok(())
    }

    #[test]
    fn strip_confined_prefix_normalizes_and_rejects_sibling_or_escape() -> Result<()> {
        let root = tempfile::tempdir()?;
        let work = root.path().join("work");
        assert_eq!(
            strip_confined_prefix(&work.join("providers/../nodes.yaml"), &work),
            Some(PathBuf::from("nodes.yaml"))
        );
        assert_eq!(
            strip_confined_prefix(&work.join("providers/sub.yaml"), &work),
            Some(PathBuf::from("providers/sub.yaml"))
        );
        assert!(strip_confined_prefix(&root.path().join("work_other/nodes.yaml"), &work).is_none());
        assert!(strip_confined_prefix(&work.join("../outside.yaml"), &work).is_none());
        assert!(strip_confined_prefix(Path::new("relative.yaml"), &work).is_none());

        #[cfg(windows)]
        {
            let verbatim_home = Path::new(r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work");
            assert_eq!(
                strip_confined_prefix(
                    Path::new(
                        r"C:\Users\Alice\AppData\Roaming\clash-club\work\api-huacloud-profile.yaml"
                    ),
                    verbatim_home,
                ),
                Some(PathBuf::from("api-huacloud-profile.yaml"))
            );
            assert_eq!(
                strip_confined_prefix(
                    Path::new(
                        "c:/users/alice/appdata/roaming/clash-club/work/providers/tmp-local.yaml"
                    ),
                    verbatim_home,
                ),
                Some(PathBuf::from(r"providers\tmp-local.yaml"))
            );
            assert!(
                strip_confined_prefix(
                    Path::new(r"C:\Users\Alice\AppData\Roaming\clash-club\work_other\a.yaml"),
                    verbatim_home,
                )
                .is_none()
            );
            assert!(
                strip_confined_prefix(
                    Path::new(r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work\..\escape.yaml"),
                    verbatim_home,
                )
                .is_none()
            );
            assert!(
                strip_confined_prefix(
                    Path::new(r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work\a/b.yaml"),
                    verbatim_home,
                )
                .is_none()
            );
        }
        Ok(())
    }
}
