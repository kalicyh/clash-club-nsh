use super::*;
use crate::{config::core, engine::events::Status};

fn entry(s: State, state: &Status) -> View {
    let name = core::LABEL;
    let present = state.core_installed;
    let detail = if present {
        "随应用内置"
    } else {
        "未安装"
    };
    let mut line = row()
        .min_h(px(36.))
        .flex_wrap()
        .child(label(name).w(px(80.)).font_weight(FontWeight::MEDIUM))
        .child(secondary(detail))
        .child(spacer());
    if present {
        line = line.child(secondary("当前").text_color(good()));
        let (granted, pending) = if cfg!(target_os = "macos") {
            ("网络服务已授权", "开启系统代理或虚拟网卡时授权后台服务")
        } else if cfg!(target_os = "windows") {
            ("管理员已授权", "开启虚拟网卡时请求管理员权限")
        } else {
            ("网络权限已授权", "开启虚拟网卡时请求网络权限")
        };
        if state.core_authorized {
            line = line.child(secondary(granted).text_color(good()));
        } else {
            line = line.child(secondary(pending));
        }
        if state.pid.is_some() {
            if state.standby && state.config.control["tun"]["enable"] == true {
                line = line.child(
                    button("取消自动开启 TUN", move || s.send(Action::Tun(false)))
                        .disabled(move || s.busy.get() || s.feedback.core_pending()),
                );
            }
            return line
                .child(
                    button("重启内核", move || s.send(Action::Restart))
                        .disabled(move || s.busy.get()),
                )
                .child(
                    button("停止 Concord", move || s.send(Action::Stop))
                        .disabled(move || s.busy.get()),
                );
        }
        if state.config.control["tun"]["enable"] == true {
            return line.child(
                button("取消自动开启 TUN", move || s.send(Action::Tun(false)))
                    .disabled(move || s.busy.get() || s.feedback.core_pending()),
            );
        }
    }
    line
}

pub(super) fn status(s: State) -> impl IntoElement {
    dynamic(move || {
        let Some(state) = s.status.get() else {
            return view();
        };
        view().gap_2().child(entry(s, &state))
    })
}
