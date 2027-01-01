#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod daemon;
mod supervisor;
mod tray;

use anyhow::Result;
use club_protocol::{
    ClientMsg, PROTOCOL_VERSION, ServerMsg, read_msg,
    transport::{connect, read_session_files},
    write_msg,
};
use daemon::{DaemonConfig, DaemonExit, run_daemon};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{path::Path, process::ExitCode, time::Duration};
use tokio::sync::{mpsc, watch};

#[cfg(unix)]
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    // SAFETY: signal handler only performs a single lock-free atomic store.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as usize,
        );
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as usize,
        );
    }
}

/// Checks whether a live `club-daemon` is already managing `data_dir`. If so,
/// asks it to wake/focus the UI window and returns `true`.
fn try_wake_existing_daemon(data_dir: &Path) -> bool {
    let Ok((endpoint, token)) = read_session_files(data_dir) else {
        return false;
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    rt.block_on(async move {
        let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_millis(500), connect(&endpoint)).await
        else {
            return false;
        };
        let wake = ClientMsg::Wake {
            protocol_version: PROTOCOL_VERSION,
            token,
            page: None,
        };
        if tokio::time::timeout(Duration::from_millis(500), write_msg(&mut stream, &wake))
            .await
            .is_err()
        {
            return false;
        }
        matches!(
            tokio::time::timeout(
                Duration::from_millis(1000),
                read_msg::<_, ServerMsg>(&mut stream),
            )
            .await,
            Ok(Ok(Some(ServerMsg::WakeAck)))
        )
    })
}

fn should_probe_single_instance(args: &[String]) -> bool {
    #[cfg(target_os = "windows")]
    {
        club_core::login::single_instance_for_args(args)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = args;
        true
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "windows")]
    if let Some(code) = club_core::engine::uwp::maybe_run_helper() {
        return code;
    }

    club_core::login::remember_program();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let headless = args.iter().any(|a| a == "--headless");
    let no_auto_ui = headless
        || args.iter().any(|a| a == "--no-auto-ui")
        || std::env::var_os("CLUB_NO_AUTO_UI").is_some();

    let data_dir = match club_core::storage::data_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("clash-club: 无法确定数据目录: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    let assets_dir = match club_core::storage::assets() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("clash-club: 无法定位资源目录: {err:#}");
            return ExitCode::FAILURE;
        }
    };

    if should_probe_single_instance(&args) && try_wake_existing_daemon(&data_dir) {
        return ExitCode::SUCCESS;
    }

    #[cfg(unix)]
    install_signal_handlers();

    #[cfg(target_os = "macos")]
    if !headless {
        club_core::login::observe_login();
    }

    let (tray_tx, tray_rx) = mpsc::unbounded_channel();
    let (tray_handle, tray_runner) = if headless {
        (tray::TrayHandle::headless(), None)
    } else {
        let (handle, runner) = tray::init(tray_tx);
        (handle, Some(runner))
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let daemon_tray = tray_handle.clone();
    let daemon_thread = std::thread::Builder::new()
        .name("club-daemon".into())
        .spawn(move || -> Result<DaemonExit> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                #[cfg(unix)]
                let signal_stop = stop_tx.clone();
                #[cfg(unix)]
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_millis(150));
                    loop {
                        interval.tick().await;
                        if SIGNAL_STOP.load(Ordering::SeqCst) {
                            signal_stop.send_replace(true);
                            break;
                        }
                    }
                });
                let _ = &stop_tx;
                run_daemon(
                    DaemonConfig {
                        data_dir,
                        assets_dir,
                        auto_spawn_ui: !no_auto_ui,
                    },
                    daemon_tray,
                    tray_rx,
                    stop_rx,
                )
                .await
            })
        })
        .expect("spawn club-daemon thread");

    if let Some(run_tray) = tray_runner {
        run_tray();
    }

    let outcome = match daemon_thread.join() {
        Ok(Ok(exit)) => exit,
        Ok(Err(err)) => {
            eprintln!("clash-club: 守护进程异常退出: {err:#}");
            return ExitCode::FAILURE;
        }
        Err(_) => {
            eprintln!("clash-club: 守护进程线程崩溃");
            return ExitCode::FAILURE;
        }
    };

    if outcome == DaemonExit::RestartSelf
        && let Ok(exe) = club_core::login::program_path()
    {
        let _ = std::process::Command::new(exe).spawn();
    }
    ExitCode::SUCCESS
}
