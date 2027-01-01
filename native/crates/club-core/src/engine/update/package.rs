//! scripts/native.mjs ships a standalone directory, not an NSH CLI bundle.
//! Only replace a known application tree. On macOS the system installer owns
//! the bundle and its privileged core. Only other platforms swap directories.
use anyhow::{Context, Result, ensure};
use nsh_updater::install::Installation;
#[cfg(not(target_os = "macos"))]
use nsh_updater::install::Staged;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const MANUAL: &str = "安装目录中有额外文件，请从发布页手动更新";
const EXE: &str = if cfg!(windows) {
    "clash-club.exe"
} else {
    "clash-club"
};
const UI_EXE: &str = if cfg!(windows) {
    "clash-club-ui.exe"
} else {
    "clash-club-ui"
};
use crate::config::core::BINARY;

// Legacy Go tsnet shared library, allowed so older installations can auto-update cleanly.
const TSNET: &str = if cfg!(windows) {
    "concord_tsnet.dll"
} else if cfg!(target_os = "macos") {
    "libconcord_tsnet.dylib"
} else {
    "libconcord_tsnet.so"
};

fn entries(dir: &Path, files: &[&str], dirs: &[&str]) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry.file_name();
        let name = name.to_str().context(MANUAL)?;
        // A running Windows .exe can be renamed but cannot be deleted until exit.
        let previous = cfg!(windows)
            && files.contains(&EXE)
            && name
                .strip_prefix(".nsh-updater-old-")
                .and_then(|n| n.split_once('-'))
                .is_some_and(|(pid, _)| pid.parse::<u32>().is_ok());
        // Preserve Inno Setup uninstaller artifacts alongside the Windows app directory.
        let uninstaller = cfg!(windows)
            && files.contains(&EXE)
            && matches!(name, "unins000.exe" | "unins000.dat" | "unins000.msg");
        ensure!(
            (kind.is_file()
                && (files.contains(&name)
                    || previous
                    || uninstaller
                    || (cfg!(target_os = "macos") && name == ".DS_Store")))
                || (kind.is_dir() && (dirs.contains(&name) || previous)),
            MANUAL
        );
    }
    Ok(())
}

fn installation(exe: &Path, data: &Path) -> Result<Installation> {
    const LAYOUT: &str = "仅支持在原版安装目录内更新，请从发布页手动下载";
    let mac = cfg!(target_os = "macos");
    let suffix = if mac { "Clash Club.app" } else { "Clash Club" };
    let root = exe
        .ancestors()
        .nth(if mac { 3 } else { 1 })
        .context(LAYOUT)?;
    let bin = if mac {
        root.join("Contents/MacOS")
    } else {
        root.to_owned()
    };
    let known_layout =
        root.ends_with(suffix) || (cfg!(windows) && root.ends_with("Clash Club/app"));
    ensure!(
        known_layout && bin.join(EXE) == exe && exe.is_file(),
        LAYOUT
    );
    ensure!(
        !data.starts_with(root)
            && !bin.join("PORTABLE").exists()
            && !bin.join("data-native").exists(),
        "便携版或数据目录位于安装包内，请保留数据并手动更新"
    );
    let resources = if mac {
        entries(root, &[], &["Contents"])?;
        let contents = root.join("Contents");
        entries(
            &contents,
            &["Info.plist"],
            &["MacOS", "Resources", "_CodeSignature", "Library", "Helpers"],
        )?;
        entries(&bin, &[EXE, UI_EXE, "club-network"], &[])?;
        let helpers = contents.join("Helpers");
        if helpers.is_dir() {
            entries(&helpers, &[], &["Clash Club UI.app"])?;
            let ui_app = helpers.join("Clash Club UI.app");
            if ui_app.is_dir() {
                entries(&ui_app, &[], &["Contents"])?;
                let ui_contents = ui_app.join("Contents");
                entries(
                    &ui_contents,
                    &["Info.plist"],
                    &["MacOS", "Resources", "_CodeSignature"],
                )?;
                entries(&ui_contents.join("MacOS"), &[UI_EXE], &[])?;
                let ui_resources = ui_contents.join("Resources");
                if ui_resources.is_dir() {
                    entries(&ui_resources, &["AppIcon.icns"], &[])?;
                }
                let ui_sig = ui_contents.join("_CodeSignature");
                if ui_sig.is_dir() {
                    entries(&ui_sig, &["CodeResources"], &[])?;
                }
            }
        }
        let library = contents.join("Library");
        if library.is_dir() {
            entries(&library, &[], &["LaunchDaemons"])?;
            entries(
                &library.join("LaunchDaemons"),
                &["org.clash.club.network.plist"],
                &[],
            )?;
        }
        entries(&contents.join("_CodeSignature"), &["CodeResources"], &[])?;
        contents.join("Resources")
    } else {
        entries(
            root,
            if cfg!(windows) {
                &[EXE, UI_EXE, "icon.ico"]
            } else {
                &[EXE, UI_EXE, "icon-linux.png", "icon.png"]
            },
            &["resources"],
        )?;
        root.join("resources")
    };
    entries(
        &resources,
        &["LICENSE", "AppIcon.icns", "service-icons-LICENSE.md"],
        &["files", "sidecar"],
    )?;
    entries(
        &resources.join("sidecar"),
        &[BINARY, TSNET, "LICENSE", "THIRD_PARTY_NOTICES.md"],
        &[],
    )?;
    // Older installations may still contain Model.bin and geoip.dat.
    entries(
        &resources.join("files"),
        &[
            "country.mmdb",
            "geoip.metadb",
            "geosite.dat",
            "geoip.dat",
            "ASN.mmdb",
            "Model.bin",
        ],
        &[],
    )?;
    ensure!(resources.join("sidecar").join(BINARY).is_file(), LAYOUT);
    Installation::directory(root, exe).context(LAYOUT)
}

pub(super) fn current(data: &Path) -> Result<(PathBuf, Installation)> {
    let exe = env::current_exe()?.canonicalize()?;
    let package = installation(&exe, data)?;
    #[cfg(target_os = "macos")]
    ensure!(
        exe == Path::new("/Applications/Clash Club.app/Contents/MacOS/clash-club"),
        "请通过 PKG 将应用安装到「应用程序」后再更新"
    );
    #[cfg(not(target_os = "macos"))]
    ensure!(package.can_install(), "安装目录不可写，请从发布页手动更新");
    Ok((exe, package))
}

#[cfg(windows)]
pub(super) fn cleanup(data: &Path) {
    if let Ok(exe) = env::current_exe().and_then(|path| path.canonicalize())
        && let Some(root) = exe.parent()
        && (root.ends_with("Clash Club") || root.ends_with("Clash Club/app"))
        && !data.starts_with(root)
        && let Some(package) = Installation::directory(root, &exe)
    {
        package.remove_leftovers();
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug, PartialEq, Eq)]
struct BundleSignature {
    identifier: Option<String>,
    team_id: Option<String>,
    is_developer_id: bool,
}

#[cfg(target_os = "macos")]
fn parse_bundle_signature(stderr: &str) -> BundleSignature {
    let mut identifier = None;
    let mut team_id = None;
    let mut is_developer_id = false;
    for line in stderr.lines() {
        if let Some(id) = line.strip_prefix("Identifier=") {
            let id = id.trim();
            if !id.is_empty() {
                identifier = Some(id.to_owned());
            }
        } else if let Some(team) = line.strip_prefix("TeamIdentifier=") {
            let team = team.trim();
            if !team.is_empty() && team != "not set" {
                team_id = Some(team.to_owned());
            }
        } else if let Some(auth) = line.strip_prefix("Authority=")
            && auth.trim().starts_with("Developer ID Application:")
        {
            is_developer_id = true;
        }
    }
    BundleSignature {
        identifier,
        team_id,
        is_developer_id,
    }
}

#[cfg(target_os = "macos")]
fn bundle_signature(bundle: &Path) -> Option<BundleSignature> {
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["-dvv"])
        .arg(bundle)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(parse_bundle_signature(&String::from_utf8_lossy(
        &output.stderr,
    )))
}

#[cfg(target_os = "macos")]
fn current_bundle_signature() -> Option<BundleSignature> {
    let exe = env::current_exe().ok()?.canonicalize().ok()?;
    let bundle = exe.ancestors().nth(3)?;
    bundle_signature(bundle)
}

#[cfg(target_os = "macos")]
fn verify_expanded_pkg(path: &Path, expected_team: Option<&str>) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let expanded = tmp.path().join("expanded");
    let status = std::process::Command::new("/usr/sbin/pkgutil")
        .arg("--expand-full")
        .arg(path)
        .arg(&expanded)
        .status()?;
    ensure!(status.success(), "macOS 安装包解包校验失败");
    let component = expanded.join("ClashClub.pkg");
    let app = component.join("Payload/Clash Club.app");
    ensure!(
        app.symlink_metadata().is_ok_and(|m| m.is_dir()),
        "macOS 安装包缺少 Clash Club.app"
    );
    let verify_app = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app)
        .status()?;
    ensure!(
        verify_app.success(),
        "macOS 安装包内应用代码签名校验失败，请从发布页手动核对"
    );
    let sig = bundle_signature(&app).context("无法读取安装包内应用签名信息")?;
    ensure!(
        sig.identifier.as_deref() == Some("org.clash.club"),
        "安装包内应用标识不匹配，请从发布页手动核对"
    );
    if let Some(team) = expected_team {
        ensure!(
            sig.team_id.as_deref() == Some(team),
            "安装包内应用签名团队与当前应用不一致，请从发布页手动核对"
        );
    }
    let scripts = component.join("Scripts");
    for script in ["preinstall", "postinstall"] {
        let file = scripts.join(script);
        if file.symlink_metadata().is_ok() {
            ensure!(
                file.symlink_metadata().is_ok_and(|m| m.is_file()),
                "macOS 安装包脚本格式异常"
            );
        }
    }
    let daemon = scripts.join("org.clash.club.network");
    if daemon.symlink_metadata().is_ok() {
        ensure!(
            daemon.symlink_metadata().is_ok_and(|m| m.is_file()),
            "macOS 安装包内网络服务格式异常"
        );
        let verify_daemon = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&daemon)
            .status()?;
        ensure!(verify_daemon.success(), "安装包内网络服务签名校验失败");
        let daemon_sig = bundle_signature(&daemon).context("无法读取安装包内网络服务签名")?;
        ensure!(
            daemon_sig.identifier.as_deref() == Some("org.clash.club.network"),
            "安装包内网络服务标识不匹配"
        );
        if let Some(team) = expected_team {
            ensure!(
                daemon_sig.team_id.as_deref() == Some(team),
                "安装包内网络服务签名团队与当前应用不一致"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) struct Staged {
    path: tempfile::TempPath,
    metadata: fs::Metadata,
}

#[cfg(target_os = "macos")]
impl Staged {
    pub(super) fn prepare(path: tempfile::TempPath) -> Result<Self> {
        let metadata = path.symlink_metadata()?;
        ensure!(metadata.is_file(), "下载的安装包无效");
        let current = current_bundle_signature();
        let team = current.as_ref().and_then(|s| s.team_id.as_deref());
        let spctl_ok = std::process::Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "install"])
            .arg(&path)
            .status()?
            .success();
        if spctl_ok {
            if let Some(team) = team {
                let output = std::process::Command::new("/usr/sbin/pkgutil")
                    .arg("--check-signature")
                    .arg(&path)
                    .output()?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                ensure!(
                    output.status.success() && stdout.contains(&format!("({team})")),
                    "安装包签名发布者与当前应用不一致，请从发布页手动核对"
                );
            }
            return Ok(Self { path, metadata });
        }
        ensure!(
            !current.as_ref().is_some_and(|s| s.is_developer_id),
            "macOS 未通过安装包安全检查，请从发布页核对来源和签名"
        );
        verify_expanded_pkg(&path, team)?;
        Ok(Self { path, metadata })
    }

    fn validate(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let now = self.path.symlink_metadata()?;
        ensure!(
            now.is_file()
                && now.dev() == self.metadata.dev()
                && now.ino() == self.metadata.ino()
                && now.len() == self.metadata.len()
                && now.modified()? == self.metadata.modified()?,
            "安装包已更改，请重新下载"
        );
        Ok(())
    }

    pub(super) fn open(self) -> Result<()> {
        ensure!(
            std::process::Command::new("/usr/bin/open")
                .args(["-a", "/System/Library/CoreServices/Installer.app"])
                .arg(&self.path)
                .status()?
                .success(),
            "无法打开 macOS 安装器"
        );
        // Installer reads the file after this process exits. Leave it in the OS temp directory.
        self.path.keep()?;
        Ok(())
    }
}

pub(super) struct Ready {
    pub tag: String,
    pub exe: PathBuf,
    pub staged: Staged,
}

impl Ready {
    pub fn validate(&self, data: &Path) -> Result<()> {
        ensure!(
            current(data)?.0 == self.exe,
            "安装位置已改变，请重新检查更新"
        );
        #[cfg(target_os = "macos")]
        self.staged.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(dir: &Path) -> Result<PathBuf> {
        let (bin, resources) = if cfg!(target_os = "macos") {
            let contents = dir.join("Clash Club.app/Contents");
            fs::create_dir_all(contents.join("_CodeSignature"))?;
            (contents.join("MacOS"), contents.join("Resources"))
        } else {
            let root = dir.join(if cfg!(windows) {
                "Clash Club/app"
            } else {
                "Clash Club"
            });
            (root.clone(), root.join("resources"))
        };
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(resources.join("sidecar"))?;
        fs::create_dir_all(resources.join("files"))?;
        fs::write(resources.join("sidecar").join(BINARY), b"core")?;
        fs::write(resources.join("service-icons-LICENSE.md"), b"license")?;
        let exe = bin.join(EXE);
        fs::write(&exe, b"original")?;
        Ok(exe)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reject_changed_installer_before_stopping_the_core() -> Result<()> {
        let path = tempfile::Builder::new()
            .suffix(".pkg")
            .tempfile()?
            .into_temp_path();
        let staged = Staged {
            metadata: path.symlink_metadata()?,
            path,
        };
        staged.validate()?;
        fs::write(&staged.path, b"changed")?;
        assert!(staged.validate().is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn parse_bundle_signature_distinguishes_developer_id_personal_and_adhoc() {
        let dev_id = parse_bundle_signature(
            "Identifier=org.clash.club\n\
             Authority=Developer ID Application: Example Corp (ABCDE12345)\n\
             TeamIdentifier=ABCDE12345\n",
        );
        assert_eq!(
            dev_id,
            BundleSignature {
                identifier: Some("org.clash.club".into()),
                team_id: Some("ABCDE12345".into()),
                is_developer_id: true,
            }
        );

        let personal = parse_bundle_signature(
            "Identifier=org.clash.club\n\
             Authority=Apple Development: dev@example.com (12345ABCDE)\n\
             TeamIdentifier=XYY33Y8L79\n",
        );
        assert_eq!(
            personal,
            BundleSignature {
                identifier: Some("org.clash.club".into()),
                team_id: Some("XYY33Y8L79".into()),
                is_developer_id: false,
            }
        );

        let adhoc = parse_bundle_signature(
            "Identifier=org.clash.club\n\
             Signature=adhoc\n\
             TeamIdentifier=not set\n",
        );
        assert_eq!(
            adhoc,
            BundleSignature {
                identifier: Some("org.clash.club".into()),
                team_id: None,
                is_developer_id: false,
            }
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verify_expanded_pkg_rejects_invalid_archive() -> Result<()> {
        let path = tempfile::Builder::new()
            .suffix(".pkg")
            .tempfile()?
            .into_temp_path();
        fs::write(&path, b"not-a-pkg")?;
        assert!(verify_expanded_pkg(&path, Some("XYY33Y8L79")).is_err());
        Ok(())
    }

    #[test]
    fn accept_bundled_components_but_reject_extra_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let exe = fixture(tmp.path())?;
        let data = tmp.path().join("data");
        let bin = exe.parent().unwrap();
        let sidecar = if cfg!(target_os = "macos") {
            let contents = bin.parent().unwrap();
            let daemons = contents.join("Library/LaunchDaemons");
            fs::create_dir_all(&daemons)?;
            fs::write(daemons.join("org.clash.club.network.plist"), b"plist")?;
            let ui_app = contents.join("Helpers/Clash Club UI.app/Contents");
            fs::create_dir_all(ui_app.join("MacOS"))?;
            fs::create_dir_all(ui_app.join("Resources"))?;
            fs::write(ui_app.join("Info.plist"), b"plist")?;
            fs::write(ui_app.join("MacOS").join(UI_EXE), b"ui")?;
            fs::write(ui_app.join("Resources/AppIcon.icns"), b"icns")?;
            fs::write(bin.join("club-network"), b"helper")?;
            contents.join("Resources/sidecar")
        } else {
            fs::write(bin.join(UI_EXE), b"ui")?;
            fs::write(
                bin.join(if cfg!(windows) {
                    "icon.ico"
                } else {
                    "icon-linux.png"
                }),
                b"icon",
            )?;
            bin.join("resources/sidecar")
        };
        for name in [TSNET, "LICENSE", "THIRD_PARTY_NOTICES.md"] {
            fs::write(sidecar.join(name), b"fixture")?;
        }
        installation(&exe, &data)?;
        fs::write(sidecar.join("notes.txt"), b"keep")?;
        assert!(installation(&exe, &data).is_err());
        Ok(())
    }

    #[test]
    fn reject_portable_data_and_unmanaged_files_before_replacement() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let exe = fixture(tmp.path())?;
        let data = tmp.path().join("data");
        let bin = exe.parent().unwrap();
        let app = installation(&exe, &data)?;
        assert!(app.can_install());
        assert!(installation(&exe, &bin.join("custom-data")).is_err());
        assert!(installation(&tmp.path().join(EXE), &data).is_err());
        for name in ["PORTABLE", "data-native", "notes.txt"] {
            let other = bin.join(name);
            fs::write(&other, b"keep")?;
            assert!(installation(&exe, &data).is_err());
            assert_eq!(fs::read(&other)?, b"keep");
            fs::remove_file(other)?;
        }
        let invalid = tmp.path().join("bad.zip");
        fs::write(&invalid, b"invalid archive")?;
        assert!(app.stage(&invalid).is_err());
        assert_eq!(fs::read(exe)?, b"original");
        Ok(())
    }
}
