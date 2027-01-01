#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

fn main() -> impl std::process::Termination {
    #[cfg(target_os = "windows")]
    if let Some(code) = clash_club_native::maybe_run_windows_helper() {
        return code;
    }
    let remote = clash_club_native::ipc::init_from_args();
    #[cfg(target_os = "macos")]
    if !remote {
        clash_club_native::observe_login();
    }
    let meta: serde_json::Value =
        serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/nsh.json")))
            .expect("invalid embedded manifest");
    let app_id = if remote {
        "org.clash.club.ui"
    } else {
        meta["id"].as_str().unwrap()
    };
    let root = platform::Root::of::<clash_club_native::App>()
        .app_id(app_id)
        .capabilities_json(&meta["capabilities"].to_string())
        .application_json(&meta["application"].to_string());
    platform::run_app(
        platform::AppSource::Rust(root),
        platform::AppOptions {
            title: meta["name"].as_str().unwrap().into(),
            #[cfg(target_os = "macos")]
            activation_policy: if remote {
                platform::ActivationPolicy::Accessory
            } else {
                platform::ActivationPolicy::Regular
            },
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            app_id: app_id.into(),
            #[cfg(target_os = "windows")]
            icon: std::env::current_exe()
                .ok()
                .map(|p| p.with_file_name("icon.ico"))
                .filter(|p| p.is_file()),
            size: (1120, 740),
            login_item: !remote,
            #[cfg(target_os = "linux")]
            single_instance: !remote,
            #[cfg(target_os = "windows")]
            single_instance: !remote
                && clash_club_native::single_instance_for_args(std::env::args_os().skip(1)),
            ..Default::default()
        },
    )
}
