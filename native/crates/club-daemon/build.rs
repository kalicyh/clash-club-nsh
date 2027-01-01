#[path = "../../version.rs"]
mod version;

fn main() {
    version::generate();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    #[cfg(target_os = "macos")]
    if target_os == "macos" {
        build_macos_tray();
    }
    #[cfg(windows)]
    if target_os == "windows" {
        println!("cargo:rerun-if-changed=../../app.rc");
        println!("cargo:rerun-if-changed=../../../resources/icon.ico");
        embed_resource::compile_for("../../app.rc", ["clash-club"], embed_resource::NONE)
            .manifest_required()
            .expect("failed to embed the Windows application icon");
    }
    let _ = target_os;
}

#[cfg(target_os = "macos")]
fn build_macos_tray() {
    use std::{env, path::PathBuf, process::Command};
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let src = "../../macos/tray/Tray.m";
    println!("cargo:rerun-if-changed={src}");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("unsupported macOS target"),
    };
    let obj = out.join("Tray.m.o");
    let status = Command::new("clang")
        .args([
            "-arch",
            arch,
            "-mmacosx-version-min=12.0",
            "-fobjc-arc",
            "-fblocks",
            "-Os",
            "-Wall",
            "-Wextra",
            "-c",
            src,
            "-o",
        ])
        .arg(&obj)
        .status()
        .expect("clang");
    assert!(status.success(), "failed to compile Tray.m");
    let archive = out.join("libclubtray.a");
    let ar_status = Command::new("ar")
        .arg("crs")
        .arg(&archive)
        .arg(&obj)
        .status()
        .expect("ar");
    assert!(ar_status.success(), "failed to archive libclubtray.a");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=clubtray");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=CoreGraphics");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=objc");
}
