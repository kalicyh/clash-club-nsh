mod version;

fn main() {
    version::generate();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    #[cfg(windows)]
    if target_os == "windows" {
        println!("cargo:rerun-if-changed=app.rc");
        println!("cargo:rerun-if-changed=../resources/icon.ico");
        embed_resource::compile_for("app.rc", ["clash-club-ui"], embed_resource::NONE)
            .manifest_required()
            .expect("failed to embed the Windows application icon");
    }
    let _ = target_os;
}
