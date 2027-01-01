//! Observes macOS window occlusion (`NSWindowDidChangeOcclusionStateNotification`)
//! so a fully covered background window pauses 1s speed/UI updates and avoids
//! churning NSH's layout and text caches.
use super::*;

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use block2::RcBlock;
    use nsh_core::NodeId;
    use nsh_platform_macos::{
        native_view,
        objc2_app_kit::{NSWindowDidChangeOcclusionStateNotification, NSWindowOcclusionState},
        objc2_foundation::{NSNotification, NSNotificationCenter, NSObjectProtocol},
    };
    use objc2::{
        MainThreadMarker,
        rc::Retained,
        runtime::{AnyObject, ProtocolObject},
    };
    use std::{cell::RefCell, collections::BTreeMap, ptr::NonNull};
    use tokio::sync::watch;

    thread_local! {
        static OBSERVERS: RefCell<BTreeMap<NodeId, Retained<ProtocolObject<dyn NSObjectProtocol>>>> =
            const { RefCell::new(BTreeMap::new()) };
    }

    fn remove(node: NodeId) {
        if let Some(token) = OBSERVERS.with_borrow_mut(|map| map.remove(&node)) {
            let center = NSNotificationCenter::defaultCenter();
            // SAFETY: token is an Objective-C object returned by
            // addObserverForName_object_queue_usingBlock and removed once.
            unsafe {
                let observer = &*(Retained::as_ptr(&token).cast::<AnyObject>());
                center.removeObserver(observer);
            }
        }
    }

    fn install(node: NodeId, tx: watch::Sender<bool>) {
        let Some(view) = MainThreadMarker::new().and_then(|mtm| native_view(mtm, node)) else {
            return;
        };
        let Some(window) = view.window() else {
            return;
        };
        let initially_occluded = !window
            .occlusionState()
            .contains(NSWindowOcclusionState::Visible);
        tx.send_replace(initially_occluded);

        let window_ref = window.clone();
        let block = RcBlock::new(move |_note: NonNull<NSNotification>| {
            let occluded = !window_ref
                .occlusionState()
                .contains(NSWindowOcclusionState::Visible);
            tx.send_replace(occluded);
        });
        let center = NSNotificationCenter::defaultCenter();
        // SAFETY: window is a valid NSWindow and the observer token is removed
        // before cleanup drops the notification closure.
        let token = unsafe {
            center.addObserverForName_object_queue_usingBlock(
                Some(NSWindowDidChangeOcclusionStateNotification),
                Some(&window),
                None,
                &block,
            )
        };
        remove(node);
        OBSERVERS.with_borrow_mut(|map| {
            map.insert(node, token);
        });
    }

    pub(super) fn bind(area: View, s: State) -> View {
        let target = element_ref();
        let mounted = signal(None);
        effect(move || {
            let Some(node) = mounted.get().filter(|_| s.open.get()) else {
                s.occluded.set(false);
                return;
            };
            let (tx, mut rx) = watch::channel(false);
            drop(run_on_main_thread(move || install(node, tx)));
            let handle = spawn(async move {
                while rx.changed().await.is_ok() {
                    let occluded = *rx.borrow_and_update();
                    s.occluded.set(occluded);
                }
            });
            cleanup(move || {
                handle.cancel();
                drop(run_on_main_thread(move || remove(node)));
                s.occluded.set(false);
            });
        });
        area.element_ref(&target)
            .on_layout(move |_: &Bounds<Points>| mounted.set(target.node()))
    }
}

pub(crate) fn bind(area: View, s: State) -> View {
    #[cfg(target_os = "macos")]
    {
        macos::bind(area, s)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = s;
        area
    }
}
