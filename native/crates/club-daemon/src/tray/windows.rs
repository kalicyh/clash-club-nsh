//! Minimal Win32 system tray (`Shell_NotifyIconW`) with zero GUI framework.
use super::{TrayCommand, TrayState};
use club_core::engine::events::Page;
use std::{
    ffi::OsStr,
    os::windows::ffi::OsStrExt,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::mpsc;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Shell::{
            NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
            DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON,
            IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE, LoadIconW, LoadImageW, MF_CHECKED,
            MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, PostMessageW,
            PostQuitMessage, RegisterClassW, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
            TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_COMMAND, WM_DESTROY,
            WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_QUERYENDSESSION, WM_RBUTTONUP,
            WNDCLASSW,
        },
    },
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const WM_TRAY_STOP: u32 = WM_APP + 2;

const CMD_OPEN: usize = 1001;
const CMD_CORE: usize = 1002;
const CMD_PROXY: usize = 1003;
const CMD_TUN: usize = 1004;
const CMD_PROXIES: usize = 1005;
const CMD_QUIT: usize = 1006;
const CMD_MODE_RULE: usize = 1010;
const CMD_MODE_GLOBAL: usize = 1011;
const CMD_MODE_DIRECT: usize = 1012;

struct Shared {
    tx: mpsc::UnboundedSender<TrayCommand>,
    state: Mutex<TrayState>,
    hwnd: Mutex<isize>,
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn load_tray_icon(hinstance: windows_sys::Win32::Foundation::HMODULE) -> HICON {
    // Prefer icon.ico alongside clash-club.exe, else embedded app resource #1.
    if let Ok(exe) = std::env::current_exe() {
        let icon_path = exe.with_file_name("icon.ico");
        if icon_path.is_file() {
            let w: Vec<u16> = icon_path.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: Win32 LoadImageW with valid NUL-terminated path.
            let h = unsafe {
                LoadImageW(
                    std::ptr::null_mut(),
                    w.as_ptr(),
                    IMAGE_ICON,
                    0,
                    0,
                    LR_LOADFROMFILE | LR_DEFAULTSIZE,
                )
            };
            if !h.is_null() {
                return h;
            }
        }
    }
    // SAFETY: embedded IDI_ICON = 1 from app.rc (MAKEINTRESOURCEW(1)).
    unsafe { LoadIconW(hinstance, std::ptr::without_provenance::<u16>(1)) }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Some(shared) = SHARED.get() else {
        return;
    };
    let state = shared.state.lock().unwrap().clone();
    // SAFETY: Win32 popup menu construction and display on the message-loop thread.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let add = |m, flags, id, label: &str| {
            let w = wide(label);
            AppendMenuW(m, flags, id, w.as_ptr());
        };
        add(menu, MF_STRING, CMD_OPEN, "打开 Clash Club");
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        add(
            menu,
            MF_STRING | if state.core_pending { MF_GRAYED } else { 0 },
            CMD_CORE,
            if state.running {
                "停止内核"
            } else {
                "启动内核"
            },
        );
        add(
            menu,
            MF_STRING
                | if state.proxy {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                }
                | if state.switches_locked { MF_GRAYED } else { 0 },
            CMD_PROXY,
            "系统代理",
        );
        add(
            menu,
            MF_STRING
                | if state.tun { MF_CHECKED } else { MF_UNCHECKED }
                | if state.switches_locked { MF_GRAYED } else { 0 },
            CMD_TUN,
            "虚拟网卡",
        );
        if state.running {
            let sub = CreatePopupMenu();
            if !sub.is_null() {
                for (id, key, label) in [
                    (CMD_MODE_RULE, "rule", "规则"),
                    (CMD_MODE_GLOBAL, "global", "全局"),
                    (CMD_MODE_DIRECT, "direct", "直连"),
                ] {
                    add(
                        sub,
                        MF_STRING
                            | if state.mode == key {
                                MF_CHECKED
                            } else {
                                MF_UNCHECKED
                            },
                        id,
                        label,
                    );
                }
                let w = wide("代理模式");
                AppendMenuW(menu, MF_POPUP, sub as usize, w.as_ptr());
            }
            add(menu, MF_STRING, CMD_PROXIES, "切换节点…");
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        add(menu, MF_STRING, CMD_QUIT, "退出 Clash Club");

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let event = (lparam as u32) & 0xffff;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                if let Some(shared) = SHARED.get() {
                    let _ = shared.tx.send(TrayCommand::OpenWindow(None));
                }
            } else if event == WM_RBUTTONUP {
                // SAFETY: called on the window's UI thread.
                unsafe { show_context_menu(hwnd) };
            }
            0
        }
        WM_COMMAND => {
            if let Some(shared) = SHARED.get() {
                let id = wparam & 0xffff;
                let cmd = match id {
                    CMD_OPEN => Some(TrayCommand::OpenWindow(None)),
                    CMD_PROXIES => Some(TrayCommand::OpenWindow(Some(Page::Proxies))),
                    CMD_CORE => Some(TrayCommand::ToggleCore),
                    CMD_PROXY => Some(TrayCommand::ToggleProxy),
                    CMD_TUN => Some(TrayCommand::ToggleTun),
                    CMD_MODE_RULE => Some(TrayCommand::SetMode("rule".into())),
                    CMD_MODE_GLOBAL => Some(TrayCommand::SetMode("global".into())),
                    CMD_MODE_DIRECT => Some(TrayCommand::SetMode("direct".into())),
                    CMD_QUIT => Some(TrayCommand::Quit),
                    _ => None,
                };
                if let Some(cmd) = cmd {
                    let _ = shared.tx.send(cmd);
                }
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0
                && let Some(shared) = SHARED.get()
            {
                let _ = shared.tx.send(TrayCommand::SystemTerminate);
            }
            0
        }
        WM_TRAY_STOP => {
            // SAFETY: destroys window and exits GetMessageW loop.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: posts WM_QUIT to exit message loop.
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[derive(Clone)]
pub struct WinTrayHandle {
    active: bool,
}

impl WinTrayHandle {
    pub fn headless() -> Self {
        Self { active: false }
    }

    pub fn update_menu(&self, state: &TrayState) {
        if !self.active {
            return;
        }
        if let Some(shared) = SHARED.get() {
            *shared.state.lock().unwrap() = state.clone();
        }
    }

    pub fn update_speed(&self, _speed_text: Option<&str>) {
        // Windows system tray does not display inline title text.
    }

    pub fn stop(&self) {
        if !self.active {
            return;
        }
        if let Some(shared) = SHARED.get() {
            let hwnd = *shared.hwnd.lock().unwrap();
            if hwnd != 0 {
                // SAFETY: hwnd is owned by this process's message loop thread.
                unsafe {
                    PostMessageW(hwnd as HWND, WM_TRAY_STOP, 0, 0);
                }
            }
        }
    }
}

pub fn init(tx: mpsc::UnboundedSender<TrayCommand>) -> (WinTrayHandle, impl FnOnce()) {
    let shared = Arc::new(Shared {
        tx,
        state: Mutex::new(TrayState::default()),
        hwnd: Mutex::new(0),
    });
    let _ = SHARED.set(Arc::clone(&shared));
    let runner = move || {
        // SAFETY: standard Win32 message-only window + Shell_NotifyIconW lifecycle.
        unsafe {
            let hinstance = GetModuleHandleW(std::ptr::null());
            let class_name = wide("ClashClubDaemonTrayClass");
            let title = wide("Clash Club");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinstance,
                lpszClassName: class_name.as_ptr(),
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            *shared.hwnd.lock().unwrap() = hwnd as isize;
            let icon = load_tray_icon(hinstance);
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: WM_TRAY_ICON,
                hIcon: icon,
                ..Default::default()
            };
            for (dst, src) in nid.szTip.iter_mut().zip(title) {
                *dst = src;
            }
            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Shell_NotifyIconW(NIM_DELETE, &nid);
            if !icon.is_null() {
                DestroyIcon(icon);
            }
            *shared.hwnd.lock().unwrap() = 0;
        }
    };
    (WinTrayHandle { active: true }, runner)
}
