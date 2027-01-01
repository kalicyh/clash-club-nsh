#[cfg(target_os = "windows")]
pub use club_core::engine::uwp::maybe_run_helper as maybe_run_windows_helper;
#[cfg(target_os = "macos")]
pub use club_core::login::observe_login;
#[cfg(target_os = "windows")]
pub use club_core::login::single_instance_for_args;
pub use club_core::{config, engine, login, storage, themes};
pub mod ipc;
mod theme_nsh;
mod ui;

const APP_NAME: &str = env!("CLASH_CLUB_APP_NAME");

const DISPLAY_VERSION: &str = concat!(
    env!("CLASH_CLUB_VERSION"),
    " Build ",
    env!("CLASH_CLUB_BUILD")
);

use nsh_core::desktop::{TitleBarOptions, TitleBarStyle, WindowAttributes, WindowKind};
use nsh_core::element::desktop::{
    current_window, on_app_quit, on_quit_request, on_reopen, window as app_window,
};
use nsh_core::prelude::*;

#[native_module("clash-party/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

#[component]
pub fn App() -> impl IntoElement {
    let state = ui::State::new();
    let cancel_events = state.connect_service();
    cleanup(move || {
        if let Some(cancel) = cancel_events {
            cancel();
        }
    });
    on_app_quit(move || {
        let link = state.service_link();
        async move {
            if let Some(link) = link {
                link.detach_or_shutdown().await;
            }
        }
    });
    on_quit_request(move || {
        #[cfg(target_os = "macos")]
        if state.is_remote() {
            state.detach_ui();
            return;
        }
        state.quit();
    });
    // In standalone/in-process mode, keep OS shutdown/logoff pending until the
    // service restores networking. In split-process mode, `club-daemon` owns
    // system shutdown handling.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    if !state.is_remote() {
        nsh_core::element::desktop::set_quit_request_options(
            nsh_core::desktop::QuitRequestOptions::default().system(true),
        );
    }
    on_reopen(move || state.show());
    if !state.is_remote() {
        ui::tray(state);
    }
    bind_view(state);
    window(state)
}

fn bind_view(state: ui::State) {
    let was_open = stored(true);
    effect(move || {
        let open = state.open.get();
        let prev = was_open.with(|v| {
            let old = *v;
            *v = open;
            old
        });
        if open != prev
            && let Some(link) = state.service_link()
        {
            if open {
                link.notify_window_visible();
            } else {
                link.notify_window_closed();
            }
        }
    });
    effect(move || {
        let visible = state.visible();
        if !visible {
            let closed_or_minimized = !state.open.get_untracked() || state.hidden.get_untracked();
            // A frozen table is a user snapshot we cannot fetch again. Avoid
            // discarding page data during transient macOS occlusion so Cmd-Tab
            // restores cleanly without flicker.
            if closed_or_minimized && (!state.open.get_untracked() || !state.paused.get_untracked())
            {
                state.discard_page_data();
            }
            if closed_or_minimized {
                let trim =
                    nsh_core::element::set_timeout(std::time::Duration::from_secs(1), || {
                        nsh_core::image::budget().clear();
                    });
                cleanup(move || trim.cancel());
            }
        }
        let page = visible.then(|| state.page.get());
        if state.has_service() {
            state.send(state.view_subscription(page))
        }
    });
}

fn window(state: ui::State) -> impl IntoElement {
    let mut attrs = WindowAttributes::default();
    attrs.min_size = Some(Some(size(px(892.), px(600.))));
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        let mut bar = TitleBarOptions::default();
        bar.style = TitleBarStyle::Hidden;
        bar.height = Some(px(ui::TITLE_BAR_HEIGHT));
        attrs.title_bar = Some(bar);
    }
    app_window()
        .id("main")
        .kind(WindowKind::Normal)
        .title(APP_NAME)
        .default_size(size(px(1120.), px(740.)))
        .restore_bounds(true)
        .attributes(move || {
            use nsh_core::desktop::WindowLevel;
            let mut active = attrs.clone();
            active.level = Some(if state.pinned.get() {
                WindowLevel::Floating
            } else {
                WindowLevel::Normal
            });
            if let Some(backdrop) = state.window_backdrop() {
                active.backdrop = Some(backdrop);
                active.transparent = Some(true);
            } else {
                active.backdrop = Some(nsh_core::desktop::Backdrop::None);
                active.transparent = Some(false);
            }
            active
        })
        .open(move || state.open.get())
        .on_open_change(move |e| state.open.set(e.open))
        .content(move || {
            let handle = current_window();
            let observed = handle.clone();
            effect(move || {
                // Losing focus or being covered does not hide the window.
                state
                    .hidden
                    .set(observed.state().is_some_and(|s| s.minimized || !s.visible))
            });
            effect(move || {
                if state.focus.get() {
                    handle.focus();
                    state.focus.set(false)
                }
            });
            ui::occlusion::bind(ui::shell(state), state)
        })
}
