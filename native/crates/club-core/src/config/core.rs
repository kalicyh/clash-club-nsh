//! Only the bundled executable is trusted, regardless of imported settings.
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub const ID: &str = "concord";
pub const LABEL: &str = "Concord";
pub const BINARY: &str = if cfg!(windows) { "concord.exe" } else { ID };

pub fn binary(assets: &Path) -> Result<PathBuf> {
    let path = assets.join("sidecar").join(BINARY);
    if !executable(&path) {
        bail!("未找到可执行的内置 Concord，请先准备内核资源或重新安装应用");
    }
    Ok(path)
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file() && meta.len() != 0
}
