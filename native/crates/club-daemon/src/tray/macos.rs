use super::{TrayCommand, TrayState};
use club_core::engine::events::Page;
use std::{
    ffi::{CStr, CString, c_char},
    sync::OnceLock,
};
use tokio::sync::mpsc;

const CLUB_TRAY_OPEN: i32 = 1;
const CLUB_TRAY_OPEN_PROXIES: i32 = 2;
const CLUB_TRAY_TOGGLE_CORE: i32 = 3;
const CLUB_TRAY_TOGGLE_PROXY: i32 = 4;
const CLUB_TRAY_TOGGLE_TUN: i32 = 5;
const CLUB_TRAY_SET_MODE: i32 = 6;
const CLUB_TRAY_QUIT: i32 = 7;
const CLUB_TRAY_SYSTEM_TERMINATE: i32 = 8;

type ClubTrayCallback = extern "C" fn(event_kind: i32, arg_utf8: *const c_char);

unsafe extern "C" {
    fn ClubTrayInit(cb: ClubTrayCallback);
    fn ClubTrayRun();
    fn ClubTrayUpdateMenu(
        running: bool,
        proxy: bool,
        tun: bool,
        core_pending: bool,
        switches_locked: bool,
        mode_utf8: *const c_char,
    );
    fn ClubTraySetSpeed(speed_utf8: *const c_char);
    fn ClubTrayStop();
}

static TRAY_TX: OnceLock<mpsc::UnboundedSender<TrayCommand>> = OnceLock::new();

extern "C" fn tray_callback(event_kind: i32, arg_utf8: *const c_char) {
    let Some(tx) = TRAY_TX.get() else {
        return;
    };
    let cmd = match event_kind {
        CLUB_TRAY_OPEN => TrayCommand::OpenWindow(None),
        CLUB_TRAY_OPEN_PROXIES => TrayCommand::OpenWindow(Some(Page::Proxies)),
        CLUB_TRAY_TOGGLE_CORE => TrayCommand::ToggleCore,
        CLUB_TRAY_TOGGLE_PROXY => TrayCommand::ToggleProxy,
        CLUB_TRAY_TOGGLE_TUN => TrayCommand::ToggleTun,
        CLUB_TRAY_SET_MODE => {
            let mode = if arg_utf8.is_null() {
                String::new()
            } else {
                // SAFETY: Tray.m passes static NUL-terminated ASCII literals.
                unsafe { CStr::from_ptr(arg_utf8) }
                    .to_string_lossy()
                    .into_owned()
            };
            TrayCommand::SetMode(mode)
        }
        CLUB_TRAY_QUIT => TrayCommand::Quit,
        CLUB_TRAY_SYSTEM_TERMINATE => TrayCommand::SystemTerminate,
        _ => return,
    };
    let _ = tx.send(cmd);
}

#[derive(Clone)]
pub struct MacTrayHandle {
    active: bool,
}

impl MacTrayHandle {
    pub fn headless() -> Self {
        Self { active: false }
    }

    pub fn update_menu(&self, state: &TrayState) {
        if !self.active {
            return;
        }
        let mode = CString::new(state.mode.as_str()).unwrap_or_default();
        // SAFETY: ClubTrayUpdateMenu copies strings before dispatching to main queue.
        unsafe {
            ClubTrayUpdateMenu(
                state.running,
                state.proxy,
                state.tun,
                state.core_pending,
                state.switches_locked,
                mode.as_ptr(),
            );
        }
    }

    pub fn update_speed(&self, speed_text: Option<&str>) {
        if !self.active {
            return;
        }
        let c = CString::new(speed_text.unwrap_or("")).unwrap_or_default();
        // SAFETY: ClubTraySetSpeed copies string before dispatching to main queue.
        unsafe {
            ClubTraySetSpeed(c.as_ptr());
        }
    }

    pub fn stop(&self) {
        if !self.active {
            return;
        }
        // SAFETY: ClubTrayStop dispatches stop/terminate to the AppKit main queue.
        unsafe {
            ClubTrayStop();
        }
    }
}

pub fn init(tx: mpsc::UnboundedSender<TrayCommand>) -> (MacTrayHandle, impl FnOnce()) {
    let _ = TRAY_TX.set(tx);
    // SAFETY: must be called on the macOS main thread prior to ClubTrayRun().
    unsafe {
        ClubTrayInit(tray_callback);
    }
    (MacTrayHandle { active: true }, || {
        // SAFETY: runs the NSApplication event loop on the main thread.
        unsafe {
            ClubTrayRun();
        }
    })
}
