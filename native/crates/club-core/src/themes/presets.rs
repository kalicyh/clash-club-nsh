use super::{Plot, Plugin};
use serde_json::json;
use std::sync::LazyLock;

// background, card, text, primary, navigation, download and upload
fn colors([background, card, ink, primary, rail, down, up]: [&str; 7]) -> serde_json::Value {
    json!({
        "background": background, "card": card, "foreground": ink,
        "primary": primary, "sidebar": rail, "chart-1": down, "chart-2": up
    })
}

pub static BUILTINS: LazyLock<Vec<Plugin>> = LazyLock::new(|| {
    use Plot::*;
    let preset = |key: &str, name: &str, chart, radius: u8, light, dark| Plugin {
        id: format!("builtin:{key}"),
        name: name.to_owned(),
        author: "Clash Club".into(),
        api_version: 1,
        version: "1.0.0".into(),
        cover: None,
        css_vars: json!({
            "theme": { "radius": format!("{radius}px") },
            "light": colors(light), "dark": colors(dark)
        }),
        chart,
        layouts: None,
        full_bleed: false,
        dashboard_scroll: None,
        system_accent: false,
        window_backdrop: None,
        shell: None,
        nodes: None,
        pages: Default::default(),
        settings_page: None,
        settings: Default::default(),
    };
    vec![
        preset(
            "classic",
            "经典橙",
            Lines,
            12,
            [
                "#f7f6f4", "#ffffff", "#261f2a", "#b6480c", "#282332", "#006a5a", "#9f3d0a",
            ],
            [
                "#19171f", "#24212b", "#f7f3f7", "#ffad71", "#15131a", "#6bd9bc", "#ffbc86",
            ],
        ),
        preset(
            "obsidian",
            "黑曜脉冲",
            Pulse,
            8,
            [
                "#f5f3f0", "#ffffff", "#151412", "#c44a00", "#161514", "#c44a00", "#654c77",
            ],
            [
                "#09090a", "#141415", "#fffaf3", "#ff811b", "#0c0b0b", "#ff8d25", "#ffd6a7",
            ],
        ),
        preset(
            "international",
            "钴蓝瑞士",
            Bars,
            3,
            [
                "#ffffff", "#f9faff", "#0b0c12", "#173bff", "#f0f2fa", "#173bff", "#151b3d",
            ],
            [
                "#0b1020", "#141b30", "#f8faff", "#769fff", "#0d142c", "#709bff", "#e7efff",
            ],
        ),
        preset(
            "glacier",
            "冰川折光",
            Wave,
            18,
            [
                "#e8f3ff", "#f8fbff", "#0f2344", "#006be7", "#dceeff", "#0062ce", "#6754c9",
            ],
            [
                "#0b1930", "#142944", "#e6f5ff", "#6acbff", "#10223e", "#6ee1fa", "#c2afff",
            ],
        ),
        preset(
            "sunset",
            "晚霞剪影",
            Sunset,
            16,
            [
                "#fff4e4", "#fffcf5", "#3d1b21", "#c0471d", "#4e1d38", "#cb4719", "#793455",
            ],
            [
                "#271523", "#3b202e", "#ffece0", "#ffa475", "#24101f", "#ffa063", "#ffa4bf",
            ],
        ),
        preset(
            "phosphor",
            "磷光矩阵",
            Matrix,
            4,
            [
                "#f4f8ed", "#ffffff", "#172010", "#3b6700", "#10150d", "#426d00", "#005d59",
            ],
            [
                "#080b08", "#10160e", "#f4fbe8", "#bafa18", "#090e09", "#bdff19", "#74e5bb",
            ],
        ),
        preset(
            "ceramic",
            "白瓷仪表",
            Scope,
            14,
            [
                "#eae6df", "#fffdf8", "#2d2722", "#b84507", "#f4f1eb", "#b84507", "#645c53",
            ],
            [
                "#1b1917", "#292622", "#fff9ef", "#ff9852", "#211f1c", "#ffa638", "#efe1cd",
            ],
        ),
        preset(
            "orbital",
            "深海航线",
            Orbit,
            12,
            [
                "#edf7fc", "#fcffff", "#082344", "#007393", "#041a31", "#006984", "#2c53b1",
            ],
            [
                "#031222", "#071d35", "#e9f9ff", "#34e1fa", "#031120", "#27e6ff", "#75a5ff",
            ],
        ),
        preset(
            "chromatic",
            "液态铬粉",
            Ribbon,
            21,
            [
                "#ffe5f1", "#fff6fa", "#320524", "#9e1664", "#3c0634", "#9e1664", "#6338ac",
            ],
            [
                "#1c071b", "#360e30", "#fff3fc", "#ff89ce", "#190618", "#ff99d7", "#ccadff",
            ],
        ),
        preset(
            "mist",
            "青岚水墨",
            Mist,
            10,
            [
                "#f4faf8", "#ffffff", "#132d28", "#146a51", "#e5f2ed", "#146b51", "#49628b",
            ],
            [
                "#0c1c1a", "#162c29", "#e5faf3", "#72d9af", "#102522", "#74dfba", "#9fbcf7",
            ],
        ),
    ]
});
