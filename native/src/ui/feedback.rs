//! Only small labels/IDs live here. Drafts and the last committed status
//! stay separate from optimistic state, including during a failed reload.
use super::*;
use crate::engine::events::{
    CoreProgress, CustomServiceAction, FilterGroupAction, LOG_HISTORY, Log,
};
use std::collections::VecDeque;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Intent {
    Theme,
    Mode(String),
    Profile(String),
    Proxy(String, String),
    Rule(usize, bool),
    Save(String),
    Download,
    QuickDownload,
    Geo,
    Tool,
    Update(Kind, String),
    Remove(String),
    Restore,
    Core(Page, &'static str, &'static str, Option<bool>),
    Check,
    Load(Page),
    Test,
}

impl Intent {
    pub(super) fn from_action(s: State, action: &Action) -> Option<Self> {
        use Action as A;
        Some(match action {
            A::ExportThemeExample(..)
            | A::ExportThemeSkill(_)
            | A::InspectTheme(_)
            | A::ReloadTheme
            | A::SaveThemes(_) => Self::Theme,
            A::Change(Change::Set(p)) if p["mode"].is_string() => {
                Self::Mode(string(p, "mode").into())
            }
            A::Change(Change::SelectProfile(id)) => Self::Profile(id.clone()),
            A::Change(Change::Remove(kind, id)) => Self::Remove(
                s.config()?
                    .item(*kind, id)
                    .map(|v| string(v, "name").to_string())
                    .unwrap_or_default(),
            ),
            A::Change(Change::Add(kind, ..)) => Self::Save(
                match kind {
                    Kind::Profile => "已添加订阅",
                    Kind::Override => "已添加覆写",
                }
                .into(),
            ),
            A::Change(Change::Write(editor)) => Self::Save(
                match (&editor.document, s.running()) {
                    (Document::App, _) => "已保存应用配置",
                    (Document::Control, true) => "已保存内核配置并重载",
                    (Document::Control, false) => "已保存内核配置",
                    (Document::Profile(_), true) => "已保存订阅配置",
                    (Document::Profile(_), false) => "已保存订阅配置",
                    (Document::Override(_), _) => "已保存覆写配置",
                    (Document::Rules(_) | Document::GlobalRules, _) => "已保存规则覆写",
                    (Document::Runtime, _) => "已保存配置",
                }
                .into(),
            ),
            A::Change(Change::RuleOverrides { .. }) => Self::Save("已保存规则覆写".into()),
            A::Change(Change::Tailscale(..)) => Self::Save("已保存 Tailscale 设置".into()),
            A::Change(Change::MitmField(..)) => Self::Save("已保存 MITM 设置".into()),
            A::Change(Change::MitmModule { index, .. }) => Self::Save(
                if index.is_some() {
                    "已保存 MITM 模块"
                } else {
                    "已添加 MITM 模块"
                }
                .into(),
            ),
            A::Change(Change::MitmToggleModule { enabled, .. }) => Self::Save(
                if *enabled {
                    "已启用 MITM 模块"
                } else {
                    "已停用 MITM 模块"
                }
                .into(),
            ),
            A::Change(Change::MitmRemoveModule { .. }) => Self::Save("已移除 MITM 模块".into()),
            A::Change(Change::MitmImportModule(_)) => Self::Save("已导入本地 MITM 模块".into()),
            A::Change(Change::Rename(_, _, name)) => {
                let trimmed = name.trim();
                Self::Save(if trimmed.is_empty() {
                    "已重命名".into()
                } else {
                    format!("已重命名为「{trimmed}」")
                })
            }
            A::Change(Change::Source(kind, ..)) => Self::Save(
                match kind {
                    Kind::Profile => "已保存订阅设置，下次更新时生效",
                    Kind::Override => "已保存覆写设置，下次更新时生效",
                }
                .into(),
            ),
            A::Change(Change::Aggregate { original, .. }) => Self::Save(
                if original.is_some() {
                    "已保存订阅聚合"
                } else {
                    "已创建订阅聚合"
                }
                .into(),
            ),
            A::Change(Change::UserAgentPreset { id, .. }) => Self::Save(
                if id.is_some() {
                    "已保存 User-Agent"
                } else {
                    "已添加 User-Agent"
                }
                .into(),
            ),
            A::Change(Change::WireGuard { .. }) => Self::Save("已导入 WireGuard 覆写".into()),
            A::CustomService(action) if matches!(action.as_ref(), CustomServiceAction::Save(_)) => {
                Self::Save("已保存自定义服务".into())
            }
            A::FilterGroup(action) if matches!(action.as_ref(), FilterGroupAction::Save(_)) => {
                Self::Save("已保存定时筛选组".into())
            }
            A::FilterGroup(action)
                if matches!(action.as_ref(), FilterGroupAction::SaveAndRun(_)) =>
            {
                Self::Save("已保存筛选组并开始筛选".into())
            }
            A::Change(Change::Settings(p)) if p.get("webdavUrl").is_some() => {
                Self::Save("已保存 WebDAV 设置".into())
            }
            A::Change(Change::Settings(p))
                if p.get("mcpPort").is_some()
                    && matches!(s.panel.get_untracked(), Some(Panel::McpConnection)) =>
            {
                Self::Save("已保存 MCP 连接设置".into())
            }
            A::Fetch(Kind::Profile, _) if s.panel.with_untracked(Option::is_none) => {
                Self::QuickDownload
            }
            A::Fetch(..) => Self::Download,
            A::UpdateGeo => Self::Geo,
            A::Tool(_) => Self::Tool,
            A::RefreshItem(kind, id) => Self::Update(*kind, id.clone()),
            A::SelectProxy(group, node) => Self::Proxy(group.clone(), node.clone()),
            A::ToggleRule(id, disabled) => Self::Rule(*id, *disabled),
            A::UndoRemoval(_) => Self::Restore,
            A::Start => Self::Core(Page::Core, "启动内核", "正在启动内核…", None),
            A::SystemProxy(true) => {
                Self::Core(Page::Proxy, "开启代理", "正在开启系统代理…", Some(true))
            }
            A::SystemProxy(false) => {
                Self::Core(Page::Proxy, "关闭代理", "正在关闭系统代理…", Some(false))
            }
            A::Tun(true) => Self::Core(Page::Tun, "开启网卡", "正在开启虚拟网卡…", Some(true)),
            A::Tun(false) => Self::Core(Page::Tun, "关闭网卡", "正在关闭虚拟网卡…", Some(false)),
            A::Restart => Self::Core(Page::Core, "重启内核", "正在重启内核…", None),
            A::Stop => Self::Core(Page::Core, "停止内核", "正在停止内核…", None),
            A::Reload => Self::Core(Page::Core, "重载配置", "正在重载配置…", None),
            A::Check => Self::Check,
            A::View(Some(
                page @ (Page::Proxies | Page::Providers | Page::Rules | Page::Traffic),
            )) => Self::Load(*page),
            A::Usage(..) => Self::Load(Page::Traffic),
            A::ViewRoutes => Self::Load(Page::Overview),
            A::Refresh => Self::Load(s.page.get_untracked()),
            A::Delay { .. } => Self::Test,
            _ => return None,
        })
    }

    fn message(&self) -> &'static str {
        match self {
            Self::Theme => "正在处理主题…",
            Self::Mode(_) => "正在切换模式…",
            Self::Profile(_) => "正在切换订阅…",
            Self::Proxy(..) => "正在切换节点…",
            Self::Rule(..) => "正在更新规则…",
            Self::Save(_) => "正在保存…",
            Self::Download | Self::QuickDownload => "正在下载配置…",
            Self::Geo => "正在更新地理数据…",
            Self::Tool => "正在等待内核工具结果…",
            Self::Update(..) => "正在更新配置…",
            Self::Remove(_) => "正在删除…",
            Self::Restore => "正在恢复…",
            Self::Core(_, _, message, _) => message,
            Self::Check => "正在检查配置…",
            Self::Load(_) => "正在加载…",
            Self::Test => "正在测速…",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Feedback {
    serial: Stored<u64>,
    pending: Signal<Vec<(u64, Intent)>>,
    queued_switches: Signal<VecDeque<(Page, bool)>>,
    phase: Signal<Option<(u64, CoreProgress)>>,
    pub submitting: Signal<Option<u64>>,
    pub form_notice: Signal<Option<(bool, String)>>,
    pub removal: Signal<Option<(u64, String)>>,
    pub cleared: Stored<VecDeque<Log>>,
    pub can_restore_logs: Signal<bool>,
    pub load_error: Signal<Option<(Page, String)>>,
}

impl Feedback {
    pub fn new() -> Self {
        Self {
            serial: stored(0),
            pending: signal(Vec::new()),
            queued_switches: signal(VecDeque::new()),
            phase: signal(None),
            submitting: signal(None),
            form_notice: signal(None),
            removal: signal(None),
            cleared: stored(VecDeque::new()),
            can_restore_logs: signal(false),
            load_error: signal(None),
        }
    }

    pub fn next(self) -> u64 {
        self.serial.with(|v| {
            *v += 1;
            *v
        })
    }

    pub fn reset(self) {
        self.pending.set(Vec::new());
        self.queued_switches.set(VecDeque::new());
        self.phase.set(None);
        self.submitting.set(None);
        self.form_notice.set(None);
        self.removal.set(None);
        self.cleared.replace(VecDeque::new());
        self.can_restore_logs.set(false);
    }

    pub fn duplicate(self, next: &Intent) -> bool {
        use Intent::*;
        self.pending.with_untracked(|v| {
            v.iter().any(|(_, current)| match (current, next) {
                (Load(_), Load(_)) => false, // changing views must still reach the backend
                (Proxy(group, _), Proxy(g, _)) => group == g,
                (Rule(i, _), Rule(j, _)) => i == j,
                (Core(..), Core(..)) => true,
                (Profile(_), Profile(_))
                | (Mode(_), Mode(_))
                | (Remove(_), Remove(_))
                | (Save(_), Save(_)) => true,
                (Download | QuickDownload, Download | QuickDownload) => true,
                (Test, Test) => false, // a new test cancels and replaces the previous batch
                _ => current == next,
            })
        })
    }

    pub fn start(self, id: u64, intent: Intent) {
        if matches!(intent, Intent::Save(_) | Intent::Download) {
            self.form_notice.set(None);
            self.submitting.set(Some(id));
        }
        if matches!(intent, Intent::Load(_)) {
            self.load_error.set(None);
        }
        self.pending.update(|v| v.push((id, intent)));
    }

    pub fn find<T>(self, mut select: impl FnMut(&Intent) -> Option<T>) -> Option<T> {
        self.pending
            .with(|list| list.iter().rev().find_map(|(_, i)| select(i)))
    }

    pub fn has(self, predicate: impl Fn(&Intent) -> bool) -> bool {
        self.find(|i| predicate(i).then_some(())).is_some()
    }

    pub fn failed(self, page: Page) -> bool {
        self.load_error
            .with(|error| error.as_ref().is_some_and(|(p, _)| *p == page))
    }

    pub fn switches_locked(self) -> bool {
        self.has(|i| matches!(i, Intent::Core(Page::Core, ..)))
    }

    fn active_switch(self, page: Page) -> Option<bool> {
        self.find(|i| match i {
            Intent::Core(p, _, _, target) if *p == page => *target,
            _ => None,
        })
    }

    fn queued_switch(self, page: Page) -> Option<bool> {
        self.queued_switches
            .with(|q| q.iter().find(|(p, _)| *p == page).map(|(_, on)| *on))
    }

    pub fn switch_progress(self, page: Page) -> &'static str {
        if self.queued_switch(page).is_some() {
            return "排队中";
        }
        match self.active_switch(page) {
            Some(true) => "开启中",
            Some(false) => "关闭中",
            None => "",
        }
    }

    // Network changes run in dispatch order. A queued switch must not
    // replace the progress of the operation still owning the core.
    fn current_core(self) -> Option<(u64, &'static str, &'static str)> {
        self.pending.with(|v| {
            v.iter().find_map(|(id, intent)| match intent {
                Intent::Core(_, title, message, _) => Some((*id, *title, *message)),
                _ => None,
            })
        })
    }

    pub fn core_pending(self) -> bool {
        self.current_core().is_some()
    }

    pub fn core_message(self) -> Option<&'static str> {
        self.current_core().map(|(_, _, message)| message)
    }

    pub fn update_phase(self, id: u64, phase: CoreProgress) {
        if self.current_core().is_some_and(|(key, ..)| key == id) {
            self.phase.set(Some((id, phase)));
        }
    }

    fn phase_title(self) -> Option<&'static str> {
        Some(match self.phase.get()?.1 {
            CoreProgress::Activating => "启用端口",
            CoreProgress::ApplyingProxy => "设置代理",
        })
    }

    pub fn core_title(self) -> Option<&'static str> {
        self.phase_title()
            .or_else(|| self.current_core().map(|(_, title, _)| title))
    }

    pub fn progress(self) -> Option<&'static str> {
        self.find(|i| Some(i.message()))
    }

    pub fn status_progress(self) -> Option<String> {
        if let Some(title) = self.phase_title() {
            return Some(format!("正在{title}…"));
        }
        self.core_message()
            .or_else(|| self.progress())
            .map(str::to_owned)
    }

    pub fn updating(self, kind: Kind, id: &str) -> bool {
        self.has(|i| matches!(i,Intent::Update(k,key) if *k==kind && key==id))
    }
}

impl State {
    fn confirmed_switch(self, page: Page) -> bool {
        match page {
            Page::Proxy => self.system_proxy(),
            Page::Tun => self.tun(),
            _ => false,
        }
    }

    pub fn switch_on(self, page: Page) -> bool {
        self.feedback
            .queued_switch(page)
            .or_else(|| self.feedback.active_switch(page))
            .unwrap_or_else(|| self.confirmed_switch(page))
    }

    pub fn toggle_switch(self, page: Page) {
        self.request_switch(page, !self.switch_on(page));
    }

    fn request_switch(self, page: Page, on: bool) {
        let f = self.feedback;
        if f.switches_locked() || self.quitting.get_untracked() {
            return;
        }
        if on && !self.has_profile() {
            self.goto(Page::Profiles);
            self.show();
            return;
        }
        if on && page == Page::Proxy && self.mixed_port().is_none() {
            self.goto(Page::Proxy);
            self.show();
            return;
        }
        #[cfg(target_os = "windows")]
        if on && page == Page::Tun && !self.core_authorized() {
            self.confirm_action(
                "需要管理员权限",
                "开启虚拟网卡需要管理员权限。确认后将请求 UAC 授权并以管理员身份重启应用，重启后自动开启虚拟网卡。",
                "以管理员身份重启",
                Action::Tun(true),
            );
            return;
        }
        #[cfg(target_os = "linux")]
        if on && page == Page::Tun && !self.core_authorized() {
            self.confirm_action(
                "需要网络权限",
                "开启虚拟网卡需要为内核授予网络能力（cap_net_admin）。确认后将弹出系统认证窗口，授权后无需重复输入密码。",
                "授予权限并开启",
                Action::Tun(true),
            );
            return;
        }
        if f.core_pending() {
            // Leave the in-flight transaction alone. Keep at most one change
            // per switch, in click order, until the engine confirms its state.
            let base = f
                .active_switch(page)
                .unwrap_or_else(|| self.confirmed_switch(page));
            f.queued_switches.update(|q| {
                q.retain(|(p, _)| *p != page);
                if on != base {
                    q.push_back((page, on));
                }
            });
            return;
        }
        self.send(match page {
            Page::Proxy => Action::SystemProxy(on),
            Page::Tun => Action::Tun(on),
            _ => return,
        });
    }

    fn advance_switches(self) {
        let f = self.feedback;
        while !f.core_pending()
            && let Some((page, on)) = f.queued_switches.with_untracked(|q| q.front().copied())
        {
            f.queued_switches.update(|q| {
                q.pop_front();
            });
            if self.confirmed_switch(page) != on {
                self.request_switch(page, on);
            }
        }
    }

    pub(super) fn completed(self, id: u64, result: Result<(), String>) {
        let f = self.feedback;
        let mut done = None;
        f.pending.update(|v| {
            if let Some(i) = v.iter().position(|(key, _)| *key == id) {
                done = Some(v.remove(i).1);
            }
        });
        let Some(intent) = done else { return };
        if f.phase.get_untracked().is_some_and(|(key, _)| key == id) {
            f.phase.set(None);
        }
        if matches!(intent, Intent::Core(_, _, _, Some(_))) {
            self.advance_switches();
        }
        let from_form = f.submitting.get_untracked() == Some(id);
        if from_form {
            f.submitting.set(None)
        }
        if let Intent::Load(page) = intent {
            if self.page.get_untracked() != page
                || f.has(|i| matches!(i,Intent::Load(p) if *p==page))
            {
                return;
            }
            f.load_error
                .set(result.err().map(|message| (page, message)));
            return;
        }
        if let Err(error) = result {
            if matches!(intent, Intent::Test) {
                self.end_test()
            }
            let message = match intent {
                Intent::Proxy(group, node) => format!("无法切换到「{group} / {node}」。{error}"),
                Intent::Mode(_) => format!("无法切换代理模式。{error}"),
                Intent::Profile(_) => format!("无法切换订阅。{error}"),
                Intent::Download | Intent::QuickDownload | Intent::Update(..) => {
                    format!("下载配置失败。{error}")
                }
                _ => error,
            };
            let target = if from_form {
                f.form_notice
            } else {
                self.notice
            };
            target.set(Some((true, message)));
            return;
        }
        match intent {
            Intent::QuickDownload => {
                self.notice.set(Some((false, "已下载并保存配置".into())));
            }
            Intent::Save(done_msg) => {
                let returned_to_services = from_form
                    && matches!(
                        self.panel.get_untracked(),
                        Some(Panel::CustomServiceEditor(_) | Panel::Services)
                    );
                if returned_to_services {
                    self.custom_service_test.set(None);
                    self.feedback.submitting.set(None);
                    self.feedback.form_notice.set(None);
                    self.services_tab.set(2);
                    self.panel.set(Some(Panel::Services));
                } else if from_form {
                    self.close()
                }
                if returned_to_services {
                    self.feedback.form_notice.set(Some((false, done_msg)));
                } else {
                    self.notice.set(Some((false, done_msg)));
                }
            }
            Intent::Download => {
                if from_form {
                    self.close()
                }
                self.notice.set(Some((false, "已下载并保存配置".into())));
            }
            Intent::Update(..) => self.notice.set(Some((false, "已更新配置".into()))),
            Intent::Profile(id) => {
                let name = self.config().and_then(|c| {
                    c.item(Kind::Profile, &id)
                        .ok()
                        .map(|item| string(item, "name").to_owned())
                });
                self.notice.set(Some((
                    false,
                    name.map_or_else(|| "已切换订阅".into(), |name| format!("已切换至「{name}」")),
                )));
            }
            Intent::Remove(name) => {
                let revision = self
                    .status
                    .with_untracked(|st| st.as_ref().map(|s| s.revision));
                f.removal.set(revision.map(|rev| (rev, name)));
                self.notice.set(None);
            }
            Intent::Restore => self
                .notice
                .set(Some((false, "已恢复配置和关联关系".into()))),
            _ => {}
        }
    }

    pub fn saving(self) -> bool {
        self.feedback.submitting.get().is_some()
    }

    pub fn mode_is(self, key: &str) -> bool {
        self.feedback
            .find(|intent| match intent {
                Intent::Mode(mode) => Some(mode == key),
                _ => None,
            })
            .unwrap_or_else(|| self.config().is_some_and(|c| c.control["mode"] == key))
    }

    pub fn clear_logs(self) {
        self.logs.update(|lines| {
            if !lines.is_empty() {
                self.feedback.cleared.replace(std::mem::take(lines));
                self.feedback.can_restore_logs.set(true);
            }
        })
    }

    pub fn can_undo(self) -> bool {
        self.feedback.can_restore_logs.get() || self.feedback.removal.with(Option::is_some)
    }

    pub fn undo(self) {
        let f = self.feedback;
        if f.can_restore_logs.get_untracked() {
            let mut previous = f.cleared.replace(VecDeque::new());
            self.logs.update(|logs| {
                logs.append(&mut previous);
                logs.truncate(LOG_HISTORY);
            });
            f.can_restore_logs.set(false);
        } else if let Some((revision, _)) = f.removal.get_untracked() {
            self.send(Action::UndoRemoval(revision));
        }
    }

    pub fn forget(self) {
        let f = self.feedback;
        if f.can_restore_logs.get_untracked() {
            f.cleared.replace(VecDeque::new());
            f.can_restore_logs.set(false);
        } else if let Some((revision, _)) = f.removal.get_untracked() {
            f.removal.set(None);
            self.send(Action::ForgetRemoval(revision));
        }
    }
}
