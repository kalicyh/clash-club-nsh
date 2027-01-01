pub use super::diagnostics::DnsIndex;
use super::{
    api::{Connections, Proxies, Rule, Speed},
    usage::{Dimension, Range, Report},
};
use crate::config::{Catalog, Document, Kind, local, wireguard::Fields};
use serde_json::Value;
use std::{collections::VecDeque, path::PathBuf, sync::Arc};

#[derive(
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum Page {
    #[default]
    Overview,
    Profiles,
    Proxies,
    Connections,
    Traffic,
    Portrait,
    Rules,
    Providers,
    Logs,
    Overrides,
    Core,
    Proxy,
    Tun,
    Dns,
    Sniffer,
    Mitm,
    Tailscale,
    #[serde(skip)]
    TailscaleStatus,
    Plugins,
    Themes,
    Settings,
    #[serde(skip)]
    ThemeSettings,
    // Only the active theme can resolve a page index. Saved layouts use stable IDs.
    #[serde(skip)]
    Custom(u8),
}

#[derive(Clone)]
pub struct Status {
    pub config: Arc<Catalog>,
    pub smart_groups: Arc<[Value]>,
    pub mesh_dialer_missing: bool,
    pub rule_preview: Arc<[Rule]>,
    pub core_installed: bool,
    pub capabilities: Arc<Value>,
    pub version: Option<String>,
    pub pid: Option<u32>,
    pub system_proxy: bool,
    pub standby: bool,
    pub mixed_ready: bool,
    pub core_authorized: bool,
    pub dns_guarded: bool,
    pub root: PathBuf,
    pub revision: u64,
}

#[derive(Clone)]
pub struct Editor {
    pub document: Document,
    pub text: String,
    pub revision: u64,
}

#[derive(Clone)]
pub enum Change {
    Set(Value),
    Tailscale(u64, crate::config::mesh::Field, String),
    MitmField(u64, crate::config::mitm::Field, String),
    MitmModule {
        revision: u64,
        index: Option<usize>,
        draft: crate::config::mitm::ModuleDraft,
    },
    MitmToggleModule {
        revision: u64,
        index: usize,
        enabled: bool,
    },
    MitmRemoveModule {
        revision: u64,
        index: usize,
    },
    MitmImportModule(PathBuf),
    Settings(Value),
    UserAgentPreset {
        id: Option<String>,
        name: String,
        value: String,
    },
    SelectProfile(String),
    Add(Kind, Value, String),
    Aggregate {
        original: Option<Value>,
        name: String,
        sources: Vec<crate::config::aggregate::Source>,
    },
    Rename(Kind, String, String),
    Source(Kind, String, u64, Value),
    Remove(Kind, String),
    Move(Kind, String, isize),
    OverrideScope {
        id: String,
        profile: String,
        scope: crate::config::OverrideScope,
    },
    Write(Editor),
    RuleOverrides {
        revision: u64,
        profile: String,
        global: Option<String>,
        local: Option<String>,
        binding: Option<String>,
        override_text: Option<String>,
    },
    WireGuard {
        fields: Fields,
        name: String,
        global: bool,
        profile: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub enum CustomServiceAction {
    Save(super::probe::CustomServiceSpec),
    Remove(String),
    Toggle(String, bool),
    Test {
        ticket: u64,
        spec: super::probe::CustomServiceSpec,
        proxy: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub enum FilterGroupAction {
    Save(super::filter::FilterGroupRule),
    SaveAndRun(super::filter::FilterGroupRule),
    Remove(String),
    Toggle(String, bool),
    ToggleGlobal(bool),
    Run(String),
    RunAll,
    Cancel(Option<String>),
}

#[derive(Clone)]
pub enum Action {
    ExportThemeExample(crate::themes::Example, PathBuf),
    ExportThemeSkill(PathBuf),
    InspectTheme(PathBuf),
    ReloadTheme,
    SaveThemes(Arc<crate::themes::Store>),
    McpDecision(u64, bool),
    Start,
    Stop,
    Restart,
    Reload,
    Check,
    Profile(super::profiles::Request),
    CheckAppUpdate,
    DownloadAppUpdate,
    CancelAppUpdate,
    InstallAppUpdate(String),
    SystemProxy(bool),
    Tun(bool),
    Change(Change),
    UndoRemoval(u64),
    ForgetRemoval(u64),
    View(Option<Page>),
    ViewRoutes,
    ProxyStates(Vec<String>),
    Arrival(u32, String),
    Probe(super::probe::ServiceRequest),
    Refresh,
    Read(Document),
    ExportOverride(String, PathBuf),
    RuleOverrides { profile: String, global: bool },
    ConnectionRules { profile: String, connection: String },
    MeshTargets,
    BrowseLocal(String, local::Section),
    EditLocal(local::Target, local::Operation),
    Fetch(Kind, Value),
    RefreshItem(Kind, String),
    SelectProxy(String, String),
    Unfix(String),
    ProfileNodes(u64, String, Vec<String>),
    Delay(u64, Vec<String>),
    Purity { names: Vec<String>, force: bool },
    CancelPurity,
    ClearPurityCache,
    Close(Option<String>),
    ToggleRule(usize, bool),
    UpdateProvider(String, String),
    UpdateGeo,
    Usage(Range, Dimension),
    DecodeQr(Vec<u8>),
    Import(PathBuf),
    Backup(PathBuf),
    Upload,
    Restore,
    DnsQuery(String, String),
    Maintain(super::maintenance::Maintenance),
    Tool(super::tools::Tool),
    Plugin(super::plugins::PluginAction),
    CustomService(Box<CustomServiceAction>),
    FilterGroup(Box<FilterGroupAction>),
    Uwp(super::uwp::UwpAction),
    RefreshMitmCa,
    LocalHttp(super::mitm::capture::Command),
}

impl Action {
    pub fn custom_service(action: CustomServiceAction) -> Self {
        Self::CustomService(Box::new(action))
    }

    pub fn filter_group(action: FilterGroupAction) -> Self {
        Self::FilterGroup(Box::new(action))
    }

    pub fn quiet(&self) -> bool {
        match self {
            Self::View(_)
            | Self::ViewRoutes
            | Self::ProxyStates(_)
            | Self::Purity { .. }
            | Self::CancelPurity
            | Self::ClearPurityCache
            | Self::Arrival(..)
            | Self::Probe(_)
            | Self::Usage(_, _)
            | Self::Read(_)
            | Self::RuleOverrides { .. }
            | Self::ConnectionRules { .. }
            | Self::ForgetRemoval(_) => true,
            Self::CustomService(action) => {
                matches!(action.as_ref(), CustomServiceAction::Test { .. })
            }
            Self::FilterGroup(action) => matches!(
                action.as_ref(),
                FilterGroupAction::Run(_)
                    | FilterGroupAction::RunAll
                    | FilterGroupAction::Cancel(_)
            ),
            _ => false,
        }
    }
}

#[derive(Default, Clone)]
pub struct Provider {
    pub name: String,
    pub kind: String,
    pub driver: String,
    pub format: String,
    pub count: usize,
    pub updated: String,
}

pub(crate) const LOG_HISTORY: usize = 600;

#[derive(Default, Clone)]
pub struct Log {
    pub time: String,
    pub level: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreProgress {
    Activating,
    ApplyingProxy,
}

pub enum Event {
    OpenWindow,
    Themes(Arc<crate::themes::Store>),
    ThemePreview(Arc<crate::themes::Plugin>),
    Plugins(Arc<super::plugins::PluginSnapshot>),
    ProfileIcons(std::collections::HashMap<String, PathBuf>),
    NodePluginResult(Arc<super::plugins::NodePluginResult>),
    MeslChallenge(super::plugins::mesl::MeslChallenge),
    MeslDone(String),
    AppUpdate(super::update::State),
    UwpLoopback(Arc<super::uwp::UwpSnapshot>),
    RestartApp,
    QuitForElevation,
    Approval(Option<(u64, String)>),
    Ready(Status),
    Editor(Editor),
    RuleOverrides(Arc<crate::config::rule_edits::Book>, bool),
    ConnectionRules(Arc<crate::config::rule_edits::Book>, String),
    Local(Arc<local::List>),
    Proxies(Arc<Proxies>),
    // Automatic groups can switch even without a visible selector.
    Routes(Option<super::api::RouteGroup>, u64),
    InvalidateProbes,
    Probe(u64, super::probe::ServiceId, super::probe::Report),
    CustomServices(Arc<Vec<super::probe::CustomServiceSpec>>),
    CustomServiceTestResult(u64, Result<super::probe::Report, String>),
    FilterGroups(Arc<super::filter::FilterGroupsSnapshot>),
    Rules(Arc<Vec<Rule>>),
    Providers(Arc<Vec<Provider>>),
    Summary(super::api::Summary),
    Diagnostics(Vec<String>),
    Preflight(String),
    ProfilePreview(u64, String),
    Detail(String, String),
    Mesh(super::mesh::Status),
    MeshLogin {
        url: String,
        copy: bool,
    },
    MeshTargets(u64, Arc<[crate::config::mesh::Target]>),
    MitmCa(super::mitm::CaStatus),
    MitmModules(Arc<super::mitm::Modules>),
    ReviewScript(super::mitm::Review),
    LocalHttp(Option<Arc<super::mitm::capture::Report>>),
    DnsActivity(super::diagnostics::DnsBatch),
    Connections(Arc<Connections>),
    Speed(Speed),
    Log(Log),
    LogHistory(VecDeque<Log>),
    ProfileNodes(u64, Vec<ProfileNode>, bool),
    ProfileDelay(u64, String, u32),
    ProfileDone(u64, Option<String>),
    Delay(u64, String, u32),
    Purity(super::probe::purity::Update),
    DelayBatch(std::collections::HashMap<String, u32>),
    DelaysDone(u64),
    Usage(Arc<Report>),
    Insights(Option<Arc<super::usage::insights::Insights>>),
    Portrait(Arc<super::portrait::Portrait>),
    Qr(String),
    DnsResult(String),
    Notice(String),
    Failure(String),
    CoreProgress(u64, CoreProgress),
    /// Correlate UI previews and form submissions with their own result.
    Completed(u64, Result<(), String>),
    /// The mutation was accepted, but a stale list must no longer be shown.
    RefreshFailed(Page, String),
    Fetched(Kind),
    Saved,
    Busy(bool),
    Exited,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProfileNode {
    pub name: String,
    pub kind: String,
    pub udp: bool,
}
