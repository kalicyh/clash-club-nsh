//! Pure D-Bus Linux StatusNotifierItem + D-Bus Menu tray powered by `zbus`,
//! with zero GTK4 / AppIndicator / GLib dependencies.
use super::{TrayCommand, TrayState};
use club_core::engine::events::Page;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::sync::{mpsc, watch};
use zbus::{
    Connection, interface,
    object_server::SignalEmitter,
    zvariant::{OwnedValue, Value},
};

const ID_ROOT: i32 = 0;
const ID_OPEN: i32 = 1;
const ID_SEP_1: i32 = 2;
const ID_CORE: i32 = 3;
const ID_PROXY: i32 = 4;
const ID_TUN: i32 = 5;
const ID_MODE_SUB: i32 = 6;
const ID_MODE_RULE: i32 = 10;
const ID_MODE_GLOBAL: i32 = 11;
const ID_MODE_DIRECT: i32 = 12;
const ID_PROXIES: i32 = 7;
const ID_SEP_2: i32 = 8;
const ID_QUIT: i32 = 9;

struct SharedState {
    tx: mpsc::UnboundedSender<TrayCommand>,
    state: Mutex<TrayState>,
    revision: AtomicU32,
}

#[derive(Clone)]
enum TrayUpdate {
    Menu,
    Speed,
}

struct StatusNotifierItem {
    shared: Arc<SharedState>,
    icon_pixmap: Vec<(i32, i32, Vec<u8>)>,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl StatusNotifierItem {
    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        "org.clash.club"
    }

    #[zbus(property)]
    fn title(&self) -> String {
        let state = self.shared.state.lock().unwrap();
        match &state.speed_text {
            Some(text) if !text.is_empty() => format!("Clash Club{text}"),
            _ => "Clash Club".into(),
        }
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        ""
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        self.icon_pixmap.clone()
    }

    #[zbus(property)]
    fn menu(&self) -> zbus::zvariant::ObjectPath<'_> {
        zbus::zvariant::ObjectPath::from_static_str_unchecked("/MenuBar")
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.shared.tx.send(TrayCommand::OpenWindow(None));
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        let _ = self.shared.tx.send(TrayCommand::OpenWindow(None));
    }

    #[zbus(signal)]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

type MenuItemTuple = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

fn prop_str(v: &str) -> OwnedValue {
    Value::from(v).try_to_owned().unwrap()
}

fn prop_bool(v: bool) -> OwnedValue {
    Value::from(v).try_to_owned().unwrap()
}

fn prop_i32(v: i32) -> OwnedValue {
    Value::from(v).try_to_owned().unwrap()
}

fn make_item(
    id: i32,
    label: &str,
    enabled: bool,
    checked: Option<bool>,
    children: Vec<MenuItemTuple>,
) -> MenuItemTuple {
    let mut props = HashMap::new();
    props.insert("label".into(), prop_str(label));
    props.insert("enabled".into(), prop_bool(enabled));
    props.insert("visible".into(), prop_bool(true));
    if let Some(state) = checked {
        props.insert("toggle-type".into(), prop_str("checkmark"));
        props.insert("toggle-state".into(), prop_i32(i32::from(state)));
    }
    if !children.is_empty() {
        props.insert("children-display".into(), prop_str("submenu"));
    }
    let children_vals = children
        .into_iter()
        .map(|c| Value::from(c).try_to_owned().unwrap())
        .collect();
    (id, props, children_vals)
}

fn make_separator(id: i32) -> MenuItemTuple {
    let mut props = HashMap::new();
    props.insert("type".into(), prop_str("separator"));
    props.insert("visible".into(), prop_bool(true));
    (id, props, Vec::new())
}

struct DbusMenu {
    shared: Arc<SharedState>,
}

impl DbusMenu {
    fn build_root(&self) -> MenuItemTuple {
        let state = self.shared.state.lock().unwrap().clone();
        let mut items = vec![
            make_item(ID_OPEN, "打开 Clash Club", true, None, vec![]),
            make_separator(ID_SEP_1),
            make_item(
                ID_CORE,
                if state.running {
                    "停止内核"
                } else {
                    "启动内核"
                },
                !state.core_pending,
                None,
                vec![],
            ),
            make_item(
                ID_PROXY,
                "系统代理",
                !state.switches_locked,
                Some(state.proxy),
                vec![],
            ),
            make_item(
                ID_TUN,
                "虚拟网卡",
                !state.switches_locked,
                Some(state.tun),
                vec![],
            ),
        ];
        if state.running {
            let mode_children = vec![
                make_item(
                    ID_MODE_RULE,
                    "规则",
                    true,
                    Some(state.mode == "rule"),
                    vec![],
                ),
                make_item(
                    ID_MODE_GLOBAL,
                    "全局",
                    true,
                    Some(state.mode == "global"),
                    vec![],
                ),
                make_item(
                    ID_MODE_DIRECT,
                    "直连",
                    true,
                    Some(state.mode == "direct"),
                    vec![],
                ),
            ];
            items.push(make_item(
                ID_MODE_SUB,
                "代理模式",
                true,
                None,
                mode_children,
            ));
            items.push(make_item(ID_PROXIES, "切换节点…", true, None, vec![]));
        }
        items.push(make_separator(ID_SEP_2));
        items.push(make_item(ID_QUIT, "退出 Clash Club", true, None, vec![]));

        let mut root_props = HashMap::new();
        root_props.insert("children-display".into(), prop_str("submenu"));
        let children = items
            .into_iter()
            .map(|c| Value::from(c).try_to_owned().unwrap())
            .collect();
        (ID_ROOT, root_props, children)
    }
}

#[interface(name = "com.canonical.dbusmenu")]
impl DbusMenu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    fn get_layout(
        &self,
        parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, MenuItemTuple) {
        let rev = self.shared.revision.load(Ordering::Relaxed);
        let root = self.build_root();
        if parent_id == ID_ROOT {
            return (rev, root);
        }
        (rev, root)
    }

    fn event(&self, id: i32, event_id: &str, _data: Value<'_>, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        let cmd = match id {
            ID_OPEN => Some(TrayCommand::OpenWindow(None)),
            ID_PROXIES => Some(TrayCommand::OpenWindow(Some(Page::Proxies))),
            ID_CORE => Some(TrayCommand::ToggleCore),
            ID_PROXY => Some(TrayCommand::ToggleProxy),
            ID_TUN => Some(TrayCommand::ToggleTun),
            ID_MODE_RULE => Some(TrayCommand::SetMode("rule".into())),
            ID_MODE_GLOBAL => Some(TrayCommand::SetMode("global".into())),
            ID_MODE_DIRECT => Some(TrayCommand::SetMode("direct".into())),
            ID_QUIT => Some(TrayCommand::Quit),
            _ => None,
        };
        if let Some(cmd) = cmd {
            let _ = self.shared.tx.send(cmd);
        }
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

/// Pure-Rust 32×32 ARGB32 (network byte order, white silhouette) rasterizer
/// for `native/assets/tray.svg` so Linux SNI panels get a crisp icon with zero
/// GTK4 / resvg / image crate dependencies.
fn rasterize_tray_argb32() -> Vec<(i32, i32, Vec<u8>)> {
    const SIZE: usize = 32;
    type Edge = ((f32, f32), (f32, f32));

    fn add_cubic(
        edges: &mut Vec<Edge>,
        p0: (f32, f32),
        p1: (f32, f32),
        p2: (f32, f32),
        p3: (f32, f32),
    ) {
        let mut prev = p0;
        for step in 1..=16 {
            let t = step as f32 / 16.0;
            let mt = 1.0 - t;
            let x = mt * mt * mt * p0.0
                + 3.0 * mt * mt * t * p1.0
                + 3.0 * mt * t * t * p2.0
                + t * t * t * p3.0;
            let y = mt * mt * mt * p0.1
                + 3.0 * mt * mt * t * p1.1
                + 3.0 * mt * t * t * p2.1
                + t * t * t * p3.1;
            edges.push((prev, (x, y)));
            prev = (x, y);
        }
    }

    fn add_quad(edges: &mut Vec<Edge>, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32)) {
        let mut prev = p0;
        for step in 1..=12 {
            let t = step as f32 / 12.0;
            let mt = 1.0 - t;
            let x = mt * mt * p0.0 + 2.0 * mt * t * p1.0 + t * t * p2.0;
            let y = mt * mt * p0.1 + 2.0 * mt * t * p1.1 + t * t * p2.1;
            edges.push((prev, (x, y)));
            prev = (x, y);
        }
    }

    let mut edges: Vec<Edge> = Vec::new();

    // Subpath 1
    add_cubic(
        &mut edges,
        (4.0, 28.0),
        (2.0, 20.0),
        (2.0, 11.0),
        (7.0, 9.0),
    );
    add_cubic(
        &mut edges,
        (7.0, 9.0),
        (11.0, 7.0),
        (17.0, 11.0),
        (21.0, 14.0),
    );
    add_quad(&mut edges, (21.0, 14.0), (27.0, 12.0), (34.0, 12.0));
    add_cubic(
        &mut edges,
        (34.0, 12.0),
        (38.0, 6.0),
        (43.0, 2.0),
        (46.0, 2.0),
    );
    add_cubic(
        &mut edges,
        (46.0, 2.0),
        (51.0, 2.0),
        (53.0, 12.0),
        (53.0, 19.0),
    );
    add_cubic(
        &mut edges,
        (53.0, 19.0),
        (64.0, 29.0),
        (64.0, 43.0),
        (52.0, 52.0),
    );
    add_quad(&mut edges, (52.0, 52.0), (54.0, 57.0), (53.0, 61.0));
    edges.push(((53.0, 61.0), (32.0, 61.0)));
    add_cubic(
        &mut edges,
        (32.0, 61.0),
        (28.0, 51.0),
        (22.0, 47.0),
        (13.0, 44.0),
    );
    add_cubic(
        &mut edges,
        (13.0, 44.0),
        (5.0, 41.0),
        (1.0, 37.0),
        (2.0, 32.0),
    );
    edges.push(((2.0, 32.0), (4.0, 28.0)));
    // Eye 1
    add_cubic(
        &mut edges,
        (30.0, 23.0),
        (34.0, 21.0),
        (38.0, 29.0),
        (34.0, 31.0),
    );
    add_cubic(
        &mut edges,
        (34.0, 31.0),
        (29.0, 33.0),
        (26.0, 25.0),
        (30.0, 23.0),
    );
    // Eye 2
    add_cubic(
        &mut edges,
        (44.0, 20.0),
        (48.0, 18.0),
        (52.0, 26.0),
        (48.0, 28.0),
    );
    add_cubic(
        &mut edges,
        (48.0, 28.0),
        (44.0, 30.0),
        (40.0, 22.0),
        (44.0, 20.0),
    );

    let inside = |px: f32, py: f32| -> bool {
        let mut odd = false;
        for &((x1, y1), (x2, y2)) in &edges {
            if (y1 > py) != (y2 > py) {
                let x = x1 + (py - y1) * (x2 - x1) / (y2 - y1);
                if px < x {
                    odd = !odd;
                }
            }
        }
        odd
    };

    let mut argb = vec![0u8; SIZE * SIZE * 4];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let gx = ((x as f32) + (sx as f32 + 0.5) * 0.25) * (64.0 / SIZE as f32);
                    let gy = ((y as f32) + (sy as f32 + 0.5) * 0.25) * (64.0 / SIZE as f32);
                    if inside(gx, gy) {
                        hits += 1;
                    }
                }
            }
            let alpha = ((hits * 255 + 8) / 16).min(255) as u8;
            let idx = (y * SIZE + x) * 4;
            argb[idx] = alpha;
            argb[idx + 1] = alpha;
            argb[idx + 2] = alpha;
            argb[idx + 3] = alpha;
        }
    }
    vec![(SIZE as i32, SIZE as i32, argb)]
}

#[derive(Clone)]
pub struct LinuxTrayHandle {
    shared: Option<Arc<SharedState>>,
    updates: Option<mpsc::UnboundedSender<TrayUpdate>>,
    stop: Option<watch::Sender<bool>>,
}

impl LinuxTrayHandle {
    pub fn headless() -> Self {
        Self {
            shared: None,
            updates: None,
            stop: None,
        }
    }

    pub fn update_menu(&self, state: &TrayState) {
        if let Some(shared) = &self.shared {
            *shared.state.lock().unwrap() = state.clone();
            shared.revision.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(tx) = &self.updates {
            let _ = tx.send(TrayUpdate::Menu);
        }
    }

    pub fn update_speed(&self, speed_text: Option<&str>) {
        if let Some(shared) = &self.shared {
            shared.state.lock().unwrap().speed_text = speed_text.map(str::to_owned);
        }
        if let Some(tx) = &self.updates {
            let _ = tx.send(TrayUpdate::Speed);
        }
    }

    pub fn stop(&self) {
        if let Some(stop) = &self.stop {
            stop.send_replace(true);
        }
    }
}

pub fn init(tx: mpsc::UnboundedSender<TrayCommand>) -> (LinuxTrayHandle, impl FnOnce()) {
    let shared = Arc::new(SharedState {
        tx,
        state: Mutex::new(TrayState::default()),
        revision: AtomicU32::new(1),
    });
    let (update_tx, mut update_rx) = mpsc::unbounded_channel();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let handle = LinuxTrayHandle {
        shared: Some(Arc::clone(&shared)),
        updates: Some(update_tx),
        stop: Some(stop_tx),
    };
    let runner = move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            let conn = match Connection::session().await {
                Ok(c) => c,
                Err(_) => {
                    let _ = stop_rx.wait_for(|done| *done).await;
                    return;
                }
            };
            let sni = StatusNotifierItem {
                shared: Arc::clone(&shared),
                icon_pixmap: rasterize_tray_argb32(),
            };
            let menu = DbusMenu {
                shared: Arc::clone(&shared),
            };
            let _ = conn.object_server().at("/StatusNotifierItem", sni).await;
            let _ = conn.object_server().at("/MenuBar", menu).await;
            let service_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
            let _ = conn.request_name(service_name.as_str()).await;
            let _ = conn
                .call_method(
                    Some("org.kde.StatusNotifierWatcher"),
                    "/StatusNotifierWatcher",
                    Some("org.kde.StatusNotifierWatcher"),
                    "RegisterStatusNotifierItem",
                    &(service_name.as_str(),),
                )
                .await;

            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.wait_for(|done| *done) => break,
                    update = update_rx.recv() => {
                        let Some(update) = update else { break };
                        match update {
                            TrayUpdate::Menu => {
                                let rev = shared.revision.load(Ordering::Relaxed);
                                if let Ok(iface) = conn.object_server().interface::<_, DbusMenu>("/MenuBar").await {
                                    let _ = DbusMenu::layout_updated(iface.signal_emitter(), rev, ID_ROOT).await;
                                }
                            }
                            TrayUpdate::Speed => {
                                if let Ok(iface) = conn.object_server().interface::<_, StatusNotifierItem>("/StatusNotifierItem").await {
                                    let _ = StatusNotifierItem::new_title(iface.signal_emitter()).await;
                                }
                            }
                        }
                    }
                }
            }
        });
    };
    (handle, runner)
}
