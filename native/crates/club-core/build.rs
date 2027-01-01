#[path = "../../version.rs"]
mod version;

fn main() {
    version::generate();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    #[cfg(target_os = "macos")]
    if target_os == "macos" {
        build_network_client();
    }
    let _ = target_os;
}

#[cfg(target_os = "macos")]
fn build_network_client() {
    use std::{env, path::PathBuf, process::Command};
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let dir = "../../macos/network";
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("unsupported macOS target"),
    };
    let mut archive = Command::new("ar");
    archive.arg("crs").arg(out.join("libclubnetwork.a"));
    for name in [
        "Network.h",
        "Proxy.h",
        "Client.m",
        "Registration.m",
        "Current.m",
    ] {
        println!("cargo:rerun-if-changed={dir}/{name}");
        if name.ends_with(".m") {
            let object = out.join(format!("{name}.o"));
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
                ])
                .arg(format!("{dir}/{name}"))
                .arg("-o")
                .arg(&object)
                .status()
                .expect("clang");
            assert!(status.success(), "failed to compile {name}");
            archive.arg(object);
        }
    }
    assert!(archive.status().expect("ar").success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=clubnetwork");
    let runtime = Command::new("clang")
        .arg("-print-file-name=libclang_rt.osx.a")
        .output()
        .expect("locate clang runtime");
    let runtime = PathBuf::from(String::from_utf8(runtime.stdout).unwrap().trim());
    assert!(runtime.is_file(), "missing macOS clang runtime");
    println!(
        "cargo:rustc-link-search=native={}",
        runtime.parent().unwrap().display()
    );
    println!("cargo:rustc-link-lib=static=clang_rt.osx");
    for framework in [
        "AppKit",
        "Foundation",
        "IOKit",
        "Network",
        "Security",
        "SystemConfiguration",
        "ServiceManagement",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    println!("cargo:rustc-link-lib=objc");
}
