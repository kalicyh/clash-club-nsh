//! Owned core process, private IPC and runtime configuration checks.
pub mod concord;
mod diagnostic;
mod inspect;
pub(crate) use inspect::Inspector;
mod monitor;
pub(crate) use monitor::Signal;
pub mod rpc;
use super::api::Api;
#[cfg(target_os = "macos")]
use super::logs::CoreOutput;
use crate::{
    config::{Catalog, core},
    storage::{Workspace, atomic_write, child, private_dir},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    process::Child,
    time::{Instant, sleep, timeout},
};

#[derive(Clone)]
pub struct CoreFiles {
    pub binary: PathBuf,
    pub dir: PathBuf,
    selections: Option<PathBuf>,
    pub(crate) mitm_trusted_ca: Option<String>,
}

// A rollback only has the old listener settings in memory. Its groups must
// come from the restored file, never the candidate that just failed.
#[derive(Clone, Copy)]
pub(super) enum RuntimeConfig<'a> {
    Compiled(&'a Value),
    Restored(&'a Value),
}

impl RuntimeConfig<'_> {
    fn settings(&self) -> &Value {
        match self {
            Self::Compiled(cfg) | Self::Restored(cfg) => cfg,
        }
    }
}

fn whole_params(dir: &Path) -> Value {
    json!({"source":{"whole":{"path":dunce::simplified(&dir.join("config.yaml"))}}})
}

impl Inspector {
    pub(crate) fn apply_params(&self) -> Value {
        whole_params(&self.dir)
    }
}

impl CoreFiles {
    pub(crate) fn work_dir(ws: &Workspace, c: &Catalog, id: &str) -> Result<PathBuf> {
        if c.app["diffWorkDir"] == true && !id.is_empty() && id != "default" {
            child(
                &ws.root,
                &format!("work/{}", crate::storage::checked_id(id)?),
            )
        } else {
            child(&ws.root, "work")
        }
    }

    pub fn locate(ws: &Workspace, assets: &Path, c: &Catalog) -> Result<Self> {
        let binary = core::binary(assets)?;
        let dir = Self::work_dir(ws, c, c.current())?;
        private_dir(&dir)?;
        for filename in ["country.mmdb", "geoip.metadb", "geosite.dat", "ASN.mmdb"] {
            let target = child(&dir, filename)?;
            let path = assets.join("files").join(filename);
            if !target.try_exists()? && path.is_file() {
                let temp = tempfile::NamedTempFile::new_in(&dir)?;
                fs::copy(path, temp.path())?;
                temp.persist_noclobber(target)?;
            }
        }
        Ok(Self {
            binary,
            dir,
            selections: if !c.current().is_empty()
                && c.control["profile"]["store-selected"] != false
            {
                Some(child(
                    &ws.root,
                    &format!(
                        "selections/{}.json",
                        crate::storage::checked_id(c.current())?
                    ),
                )?)
            } else {
                None
            },
            mitm_trusted_ca: None,
        })
    }

    pub fn config(&self) -> PathBuf {
        self.dir.join("config.yaml")
    }

    pub async fn check(&self, config: &Value) -> Result<String> {
        self.check_with(config, None).await
    }

    fn apply_params(&self, source: Option<RuntimeConfig<'_>>) -> Result<Value> {
        let mut params = whole_params(&self.dir);
        let whole = &mut params["source"]["whole"];
        whole["selection"] = json!({});
        // Only local control may grant access to loopback. Never infer it from a file on disk.
        if let Some(runtime) = source {
            let ts = &runtime.settings()["mesh"]["tailscale"];
            if ts["enable"] == true && !ts["inbound"].is_null() {
                whole["tailscaleInbound"] = ts["inbound"].clone();
            }
        }
        if let Some(trusted_ca) = &self.mitm_trusted_ca {
            whole["options"]["mitmTrustedCa"] = json!(trusted_ca);
        }
        let Some(path) = &self.selections else {
            return Ok(params);
        };
        if !path.try_exists()? {
            return Ok(params);
        }
        let disk;
        let cfg = if let Some(RuntimeConfig::Compiled(cfg)) = source {
            cfg
        } else {
            let text = fs::read_to_string(self.config()).context("无法读取运行配置")?;
            disk = crate::config::parse(&text)?;
            &disk
        };
        if cfg["profile"]["store-selected"] != false {
            let mut saved: std::collections::BTreeMap<String, String> = fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
            saved.retain(|name, node| {
                !super::probe::is_internal_probe_group(name)
                    && (name == "GLOBAL"
                        || crate::config::array(cfg, "proxy-groups").iter().any(|g| {
                            g["name"] == *name
                                && (g["include-all"] == true
                                    || g["include-all-proxies"] == true
                                    || g["include-all-providers"] == true
                                    || !crate::config::array(g, "use").is_empty()
                                    || crate::config::array(g, "proxies")
                                        .iter()
                                        .any(|p| p == node.as_str()))
                        }))
            });
            whole["selection"] = Value::Object(
                saved
                    .into_iter()
                    .map(|(k, v)| (k, Value::String(v)))
                    .collect(),
            );
        }
        Ok(params)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn check_authorization(&self, cfg: &Value) -> Result<()> {
        ensure!(
            cfg["tun"]["enable"] != true || super::network::authorized(),
            "请先在系统设置 → 通用 → 登录项与扩展中允许 Clash Club 在后台运行"
        );
        Ok(())
    }

    pub fn write_config(&self, text: &str) -> Result<()> {
        atomic_write(&self.config(), text.as_bytes())
    }
}

pub struct Process {
    child: Child,
    monitor: monitor::Monitor,
    pub(super) selection_seq: u64,
    pub(super) pages: super::api::PageCache,
    rpc: concord::ConcordRpc,
    #[cfg(target_os = "macos")]
    output: Option<CoreOutput>,
    pub api: Api,
    pub files: CoreFiles,
    pub version: String,
    pub(super) standby: bool,
    pub(super) mixed_ready: bool,
    pub(super) faults: Vec<Value>,
    pub(super) warnings: String,
    pub(crate) capabilities: std::sync::Arc<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MixedPort {
    Optional,
    Required,
    /// Only an explicit request to enable the system proxy retries a failed bind.
    RetryOnce,
}

impl Process {
    pub(super) fn patch_for(&self, next: &Value) -> Option<Value> {
        let rpc = &self.rpc;
        if !rpc.supports("config.patch") {
            return None;
        }
        let previous = crate::config::parse(&fs::read_to_string(self.files.config()).ok()?).ok()?;
        let patch = general_patch(previous, next)?;
        if let Some(enable) = patch["tun"]["enable"].as_bool()
            && !rpc.supports(if enable { "tun.start" } else { "tun.stop" })
        {
            return None;
        }
        Some(patch)
    }

    pub(super) async fn patch_verified(
        &mut self,
        patch: Value,
        cfg: &Value,
        mixed: MixedPort,
    ) -> Result<()> {
        let previous = self.faults.clone();
        if let Some(enable) = patch["tun"]["enable"].as_bool() {
            switch_tun(&self.rpc, enable, &cfg["tun"]["device"]).await?;
        } else {
            self.api.patch(patch.clone()).await?;
        }
        self.verify_runtime(cfg, mixed, Some(&patch)).await?;
        if patch.get("allowLan").is_some() || patch.get("bindAddress").is_some() {
            ensure!(
                self.faults.iter().all(|fault| previous.contains(fault)),
                "局域网设置导致监听失败"
            );
        }
        Ok(())
    }

    pub(super) async fn save_selections(&mut self) -> Result<()> {
        if let Some(path) = &self.files.selections {
            let general = self.rpc.call("config.general", json!({})).await?;
            let mut selected = general["selections"].clone();
            let map = selected.as_object_mut().context("无法读取内核选点")?;
            map.retain(|k, _| !super::probe::is_internal_probe_group(k));
            let data = serde_json::to_vec(&selected)?;
            if fs::read(path).ok().as_ref() != Some(&data) {
                atomic_write(path, &data)?;
            }
        }
        Ok(())
    }

    pub async fn reload(&mut self) -> Result<()> {
        self.save_selections().await?;
        self.apply_files(None).await
    }

    async fn apply_files(&mut self, source: Option<RuntimeConfig<'_>>) -> Result<()> {
        self.monitor.listen(&self.rpc).await?;
        let result = self
            .rpc
            .call("config.apply", self.files.apply_params(source)?)
            .await?;
        self.warnings = super::diagnostics::warnings(&result);
        Ok(())
    }

    pub(super) async fn reload_verified(
        &mut self,
        source: RuntimeConfig<'_>,
        mixed: MixedPort,
    ) -> Result<()> {
        let cfg = source.settings();
        self.apply_files(Some(source)).await?;
        self.verify(cfg, mixed).await
    }

    pub(super) async fn refresh_warnings(&mut self) {
        if self.rpc.supports("core.lastWarnings")
            && let Ok(result) = self.rpc.call("core.lastWarnings", json!({})).await
            && result["warnings"].is_array()
        {
            self.warnings = super::diagnostics::warnings(&result);
        }
    }

    pub(super) fn faulty(&self, service: &str) -> bool {
        self.faults.iter().any(|f| f["service"] == service)
    }

    async fn refresh_faults(&mut self) -> Result<()> {
        if self.rpc.supports("engine.state") {
            let mut feed = self.rpc.subscribe("engine.state", json!({})).await?;
            let state = feed.snapshot.take();
            self.monitor.state = Some(feed);
            ensure!(state["state"] == "running", "内核尚未运行");
            let faults = crate::config::array(&state, "faults");
            #[cfg(target_os = "macos")]
            if let Some(log) = &self.output {
                for fault in faults.iter().filter(|f| !self.faults.contains(f)) {
                    log.write(
                        "listener",
                        &format!(
                            "{} {}",
                            crate::config::string(fault, "service"),
                            crate::config::string(fault, "reason")
                        ),
                    )
                    .await;
                }
            }
            self.faults = faults.to_vec();
        }
        Ok(())
    }

    pub(super) async fn verify(&mut self, cfg: &Value, mixed: MixedPort) -> Result<()> {
        self.verify_runtime(cfg, mixed, None).await
    }

    async fn verify_runtime(
        &mut self,
        cfg: &Value,
        mixed: MixedPort,
        patch: Option<&Value>,
    ) -> Result<()> {
        self.mixed_ready = false;
        let port = u16::try_from(cfg["mixed-port"].as_u64().unwrap_or(0))?;
        self.refresh_faults().await?;
        if mixed == MixedPort::RetryOnce
            && port != 0
            && self.faulty("mixed")
            && self.rpc.supports("config.patch")
        {
            self.rpc
                .call("config.patch", json!({"mixedPort":port}))
                .await?;
            self.refresh_faults().await?;
        }
        let current = self.rpc.call("config.general", json!({})).await?;
        self.selection_seq = current["seq"].as_u64().unwrap_or_default();
        if let Some(fields) = patch.and_then(Value::as_object) {
            for (key, value) in fields {
                let matches = if let Some(links) = value
                    .as_object()
                    .filter(|_| matches!(key.as_str(), "geoxUrl" | "tun"))
                {
                    links.iter().all(|(kind, url)| current[key][kind] == *url)
                } else {
                    current[key] == *value
                };
                ensure!(matches, "内核未应用 {key}");
            }
        }
        if cfg["tun"]["enable"] == true && (self.faulty("tun") || current["tun"]["enable"] != true)
        {
            #[cfg(target_os = "macos")]
            bail!("虚拟网卡未启用，请检查网络服务授权、设备名及其他 VPN 的路由冲突");
            #[cfg(not(target_os = "macos"))]
            anyhow::bail!("虚拟网卡未启用，请检查系统权限");
        }
        // A TCP connection alone could reach another client. Verify ownership through
        // Concord before probing the loopback listener.
        let bound = port != 0 && !self.faulty("mixed") && current["mixedPort"] == port;
        let loopback = !current["allowLan"]
            .as_bool()
            .unwrap_or(cfg["allow-lan"] == true)
            || matches!(
                current["bindAddress"]
                    .as_str()
                    .or_else(|| cfg["bind-address"].as_str()),
                None | Some("*" | "127.0.0.1" | "0.0.0.0")
            );
        if mixed != MixedPort::Optional {
            ensure!(
                bound,
                "内核未能监听混合端口 {port}。请释放该端口后重试，或在「内核设置」中更换端口。"
            );
            ensure!(
                loopback,
                "混合端口 {port} 未绑定到本机回环地址，请检查绑定地址或关闭「允许局域网连接」。"
            );
            timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .with_context(|| format!("连接本机混合端口 {port} 超时"))?
            .with_context(|| format!("本机混合端口 {port} 不可用"))?;
        }
        self.mixed_ready = bound && loopback;
        Ok(())
    }

    pub(super) async fn start_verified(
        files: CoreFiles,
        source: RuntimeConfig<'_>,
        standby: bool,
        mixed: MixedPort,
        #[cfg(target_os = "macos")] output: CoreOutput,
    ) -> Result<Self> {
        let cfg = source.settings();
        let mut process = Self::spawn(
            files,
            Some(source),
            #[cfg(target_os = "macos")]
            Some(output),
        )
        .await?;
        process.standby = standby;
        if let Err(error) = process.verify(cfg, mixed).await {
            // Wait for the failed candidate to release its ports and routes
            // before starting the previous core.
            process.stop().await?;
            return Err(error);
        }
        Ok(process)
    }

    pub async fn start(files: CoreFiles) -> Result<Self> {
        let mut core = Self::spawn(
            files,
            None,
            #[cfg(target_os = "macos")]
            None,
        )
        .await?;
        core.refresh_faults().await?;
        Ok(core)
    }

    async fn spawn(
        files: CoreFiles,
        source: Option<RuntimeConfig<'_>>,
        #[cfg(target_os = "macos")] output: Option<CoreOutput>,
    ) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let capture_output = output.is_some();
        #[cfg(not(target_os = "macos"))]
        let capture_output = false;

        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let (mut child, rpc) =
            concord::ConcordRpc::spawn(&files.binary, &files.dir, capture_output).await?;
        #[cfg(target_os = "macos")]
        if let Some(log) = &output {
            log.capture(child.stdout.take().unwrap(), "stdout");
            log.capture(child.stderr.take().unwrap(), "stderr");
        }
        rpc.call(
            "core.init",
            json!({ "home": dunce::simplified(&files.dir) }),
        )
        .await?;
        let capabilities = if rpc.supports("core.capabilities") {
            rpc.call("core.capabilities", json!({}))
                .await
                .unwrap_or_default()
        } else {
            Value::Null
        };
        // File providers may finish before config.apply replies.
        let mut monitor = monitor::Monitor::default();
        monitor.listen(&rpc).await?;
        let mut params = files.apply_params(source)?;
        let (api, host) = controller(&rpc.client)?;
        params["source"]["whole"]["host"] = host;
        let warnings = super::diagnostics::warnings(&rpc.call("config.apply", params).await?);
        rpc.call("engine.start", json!({})).await?;
        Self {
            child,
            monitor,
            selection_seq: 0,
            pages: Default::default(),
            rpc,
            #[cfg(target_os = "macos")]
            output,
            api,
            files,
            version: String::new(),
            standby: false,
            mixed_ready: false,
            faults: Vec::new(),
            warnings,
            capabilities: capabilities.into(),
        }
        .wait_for_controller()
        .await
    }

    async fn wait_for_controller(mut self) -> Result<Self> {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(20);
        let mut retry = self.rpc.supports("config.patch");
        let mut wait = Duration::from_millis(30);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                #[cfg(target_os = "macos")]
                if let Some(log) = &self.output {
                    log.exit(status).await;
                }
                bail!("内核启动时退出 ({status})，请检查配置和内核日志")
            }
            if let Ok(Ok(version)) = timeout(Duration::from_secs(1), self.api.version()).await {
                self.version = version;
                return Ok(self);
            }
            // Concord only retries a failed controller bind when host settings
            // change. Rotate both values over private IPC once, keeping the core.
            if retry && started.elapsed() >= Duration::from_secs(1) {
                retry = false;
                let (api, host) = controller(&self.rpc.client)?;
                match tokio::time::timeout_at(deadline, self.rpc.call("config.patch", host)).await {
                    Ok(Ok(_)) => {
                        self.api = api;
                        wait = Duration::from_millis(30);
                    }
                    Ok(Err(_)) => (),
                    Err(_) => break,
                }
            }
            sleep(wait).await;
            wait = (wait * 2).min(Duration::from_millis(400));
        }
        self.stop().await?;
        bail!("内核启动超时，未能连接本地控制接口")
    }

    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    pub async fn stop(mut self) -> Result<()> {
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        // Stop listeners first so routes can drain, then close the private IPC
        // session to end the process even when an older core ignores the stop.
        if self.rpc.supports("engine.stop") {
            let _ = timeout(
                Duration::from_secs(2),
                self.rpc.call("engine.stop", json!({})),
            )
            .await;
        }
        drop(self.rpc);
        if timeout(Duration::from_secs(3), self.child.wait())
            .await
            .is_ok()
        {
            return Ok(());
        }
        #[cfg(unix)]
        if let Some(id) = self.child.id() {
            // Let Concord tear down its TUN routes and flush its cache first.
            // SAFETY: child has not been reaped, so its PID cannot be reused.
            unsafe {
                libc::kill(id as libc::pid_t, libc::SIGTERM);
            }
            if timeout(Duration::from_secs(3), self.child.wait())
                .await
                .is_ok()
            {
                return Ok(());
            }
        }
        self.child.kill().await?;
        Ok(())
    }
}

// Choose the port immediately before apply/patch, after startup and subscriptions.
fn controller(rpc: &rpc::Rpc) -> Result<(Api, Value)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let host = json!({"externalController":addr.to_string(),"secret":secret});
    let mut api = Api::tcp(addr, secret);
    api.rpc = Some(rpc.clone());
    Ok((api, host))
}

async fn switch_tun(rpc: &rpc::Rpc, enable: bool, device: &Value) -> Result<()> {
    if enable {
        rpc.call(
            "tun.start",
            json!({"source":{"kind":"device","name":device}}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("未能启用虚拟网卡，请检查权限和设备占用"))?;
    } else {
        rpc.call("tun.stop", json!({}))
            .await
            .map_err(|_| anyhow::anyhow!("未能停用虚拟网卡，请检查内核状态"))?;
    }
    Ok(())
}

fn general_patch(mut previous: Value, next: &Value) -> Option<Value> {
    // Only a pure switch may reuse the configured device. Smart mode may
    // also change exclusions, which must go through full validation and apply.
    if previous["tun"]["enable"] != next["tun"]["enable"] {
        let enable = next["tun"]["enable"].as_bool()?;
        previous["tun"]
            .as_object_mut()?
            .insert("enable".into(), json!(enable));
        return (previous == *next).then(|| json!({"tun":{"enable":enable}}));
    }
    let mut patch = json!({});
    for (key, field) in [
        ("mode", "mode"),
        ("log-level", "logLevel"),
        ("ipv6", "ipv6"),
        ("tcp-concurrent", "tcpConcurrent"),
        ("unified-delay", "unifiedDelay"),
        ("find-process-mode", "findProcessMode"),
        ("allow-lan", "allowLan"),
        ("bind-address", "bindAddress"),
        ("lan-allowed-ips", "lanAllowedIps"),
        ("lan-disallowed-ips", "lanDisallowedIps"),
        ("geo-auto-update", "geoAutoUpdate"),
        ("geo-update-interval", "geoUpdateInterval"),
    ] {
        if previous[key] != next[key] && !next[key].is_null() {
            patch[field] = next[key].clone();
            previous[key] = next[key].clone();
        }
    }
    // URL patches merge into the active set. A removed key requires applying
    // the full configuration to recover the corresponding built-in default.
    if previous["geox-url"] != next["geox-url"] {
        let links = next["geox-url"].as_object()?;
        if links.is_empty()
            || links.iter().any(|(key, url)| {
                !matches!(key.as_str(), "mmdb" | "asn" | "geosite") || !url.is_string()
            })
            || previous["geox-url"]
                .as_object()
                .is_some_and(|old| old.keys().any(|key| !links.contains_key(key)))
        {
            return None;
        }
        patch["geoxUrl"] = next["geox-url"].clone();
        previous["geox-url"] = next["geox-url"].clone();
    }
    (previous == *next && patch != json!({})).then_some(patch)
}

#[cfg(test)]
mod patch_tests {
    use super::*;

    #[test]
    fn inbound_uses_only_local_settings_even_without_saved_selections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let files = CoreFiles {
            binary: PathBuf::new(),
            dir: dir.path().into(),
            selections: None,
            mitm_trusted_ca: None,
        };
        files.write_config("mesh: {tailscale: {enable: true, inbound: {tcp: [8080]}}}\n")?;
        let mut cfg =
            json!({"mesh":{"tailscale":{"enable":true,"inbound":{"tcp":[443],"udp":[53]}}}});
        for source in [RuntimeConfig::Compiled(&cfg), RuntimeConfig::Restored(&cfg)] {
            let params = files.apply_params(Some(source))?;
            assert_eq!(
                params["source"]["whole"]["tailscaleInbound"],
                json!({"tcp":[443],"udp":[53]})
            );
        }
        cfg["mesh"]["tailscale"]["enable"] = json!(false);
        for source in [None, Some(RuntimeConfig::Compiled(&cfg))] {
            assert!(
                files.apply_params(source)?["source"]["whole"]
                    .get("tailscaleInbound")
                    .is_none()
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_host_inbound_ports_are_checked_before_start() -> Result<()> {
        let isolated = Inspector::isolated(core::binary(&crate::storage::assets()?)?).await?;
        atomic_write(
            &isolated.dir.join("config.yaml"),
            b"rules: [\"MATCH,REJECT\"]\n",
        )?;
        let mut params = isolated.apply_params();
        params["source"]["whole"]["tailscaleInbound"] = json!({"tcp":[443],"udp":[53]});
        isolated.rpc.call("config.apply", params.clone()).await?;
        params["source"]["whole"]["tailscaleInbound"] = json!({"tcp":[1]});
        let err = isolated.rpc.call("config.apply", params).await.unwrap_err();
        assert!(err.to_string().contains("PeerAPI"), "{err:#}");
        Ok(())
    }

    #[test]
    fn selection_uses_compiled_groups_and_restored_file_on_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let saved = dir.path().join("selection.json");
        fs::write(
            &saved,
            r#"{"GLOBAL":"g","g":"node","old":"stale","provider":"remote"}"#,
        )?;
        let files = CoreFiles {
            binary: PathBuf::new(),
            dir: dir.path().into(),
            selections: Some(saved),
            mitm_trusted_ca: None,
        };
        let mut cfg = json!({"proxy-groups":[
            {"name":"g","proxies":["node"]},
            {"name":"provider","use":["remote-source"]}
        ]});
        // No file exists yet. A successful selection must use the supplied data.
        assert_eq!(
            files.apply_params(Some(RuntimeConfig::Compiled(&cfg)))?["source"]["whole"]["selection"],
            json!({"GLOBAL":"g","g":"node","provider":"remote"})
        );
        cfg["profile"]["store-selected"] = json!(false);
        assert_eq!(
            files.apply_params(Some(RuntimeConfig::Compiled(&cfg)))?["source"]["whole"]["selection"],
            json!({})
        );
        files.write_config("proxy-groups:\n  - name: old\n    proxies: [stale]\n")?;
        assert_eq!(
            files.apply_params(Some(RuntimeConfig::Restored(&cfg)))?["source"]["whole"]["selection"],
            json!({"GLOBAL":"g","old":"stale"})
        );
        Ok(())
    }

    #[tokio::test]
    async fn tun_switch_sends_only_the_named_device_and_hides_driver_errors() -> Result<()> {
        let (io, mut peer) = tokio::io::duplex(4096);
        let (rpc, task) = rpc::Rpc::connect(io);
        let host = async {
            for success in [true, false] {
                for on in [true, false] {
                    let result = switch_tun(&rpc, on, &json!("fixture-tun")).await;
                    if success {
                        result?;
                    } else {
                        let message = result.unwrap_err().to_string();
                        assert!(message.contains("虚拟网卡") && !message.contains("private"));
                    }
                }
            }
            anyhow::Ok(())
        };
        let driver = async move {
            for success in [true, false] {
                for (method, params) in [
                    (
                        "tun.start",
                        json!({"source":{"kind":"device","name":"fixture-tun"}}),
                    ),
                    ("tun.stop", json!({})),
                ] {
                    let req: Value =
                        serde_json::from_slice(&concord::read_frame(&mut peer).await?)?;
                    assert_eq!(req["method"], method);
                    assert_eq!(req["params"], params);
                    let mut reply = json!({"id":req["id"],"result":{}});
                    if !success {
                        reply = json!({"id":req["id"],"error":{"code":-1,"message":"private driver info"}});
                    }
                    concord::write_frame(&mut peer, &serde_json::to_vec(&reply)?).await?;
                }
            }
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(host, driver)
        })
        .await??;
        timeout(Duration::from_secs(2), task).await??;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_managed_dns_budget_leaves_fake_ip_pool_unchanged() -> Result<()> {
        let isolated = Inspector::isolated(core::binary(&crate::storage::assets()?)?).await?;
        let ws = Workspace::open(isolated.dir.clone())?;
        let mut draft = Catalog::load(&ws)?.draft();
        draft.catalog.app["controlDns"] = json!(true);
        for key in [
            "nameserver",
            "default-nameserver",
            "proxy-server-nameserver",
        ] {
            draft.catalog.control["dns"][key] = json!(["127.0.0.1:1"]);
        }
        let mut pool = None;
        for expected in [2048, 256] {
            if pool.is_some() {
                draft.catalog.control["dns"]["cache-max-size"] = json!(expected);
            }
            atomic_write(
                &isolated.dir.join("config.yaml"),
                &serde_json::to_vec(&draft.compile(&ws)?)?,
            )?;
            isolated
                .rpc
                .call("config.apply", isolated.apply_params())
                .await?;
            let stats = isolated
                .rpc
                .call("core.stats", json!({"view":"detail"}))
                .await?;
            let dns = &stats["dns"];
            assert_eq!(dns["mainCache"]["limit"], expected);
            let capacity = dns["fakeIpV4"]["limit"]
                .as_u64()
                .context("missing Fake-IP pool")?;
            assert!(capacity > 0);
            assert_eq!(capacity, *pool.get_or_insert(capacity));
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_tun_intent_round_trips_before_listeners_start() -> Result<()> {
        // A configured, never-started engine accepts TUN changes without opening a device.
        let isolated = Inspector::isolated(core::binary(&crate::storage::assets()?)?).await?;
        let config = json!({
            "mixed-port":0, "allow-lan":false, "dns":{"enable":false},
            "tun":{"enable":false,"auto-route":false,"auto-redirect":false},
            "find-process-mode":"off", "rules":["MATCH,REJECT"]
        });
        atomic_write(
            &isolated.dir.join("config.yaml"),
            &serde_json::to_vec(&config)?,
        )?;
        let rpc = &isolated.rpc;
        rpc.call("config.apply", isolated.apply_params()).await?;
        let device = json!("club-test0");
        let mut seq = None;
        for enable in [false, true, false] {
            if seq.is_some() {
                switch_tun(rpc, enable, &device).await?;
            }
            let state = rpc.subscribe("engine.state", json!({})).await?;
            assert_eq!(state.snapshot["state"], "configured");
            let general = rpc.call("config.general", json!({})).await?;
            assert_eq!(general["tun"]["enable"], enable);
            assert_eq!(general["tun"]["autoRoute"], false);
            let current = general["seq"].as_u64().context("missing change sequence")?;
            if let Some(previous) = seq {
                assert!(current > previous);
                assert_eq!(general["tun"]["device"], device);
            }
            seq = Some(current);
        }
        Ok(())
    }

    #[test]
    fn tun_fast_path_requires_the_same_device_and_routes() {
        let old = json!({"tun":{"enable":false,"device":"utun","route-exclude-address":[]}});
        let mut next = old.clone();
        next["tun"]["enable"] = json!(true);
        assert_eq!(
            general_patch(old.clone(), &next),
            Some(json!({"tun":{"enable":true}}))
        );
        assert_eq!(
            general_patch(next.clone(), &old),
            Some(json!({"tun":{"enable":false}}))
        );
        next["tun"]["route-exclude-address"] = json!(["192.0.2.1/32"]);
        assert!(general_patch(old.clone(), &next).is_none());
        next["tun"]["route-exclude-address"] = json!([]);
        next["tun"]["device"] = json!("other");
        assert!(general_patch(old, &next).is_none());
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_occupied_controller_rotates_via_private_ipc() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let tmp = tempfile::tempdir()?;
        let (mut core, port) =
            crate::engine::loopback::start(tmp.path(), json!({"rules":["MATCH,REJECT"]})).await?;
        let pid = core.id();
        let version = core.version.clone();
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = occupied.local_addr()?;
        let host = json!({"externalController":addr.to_string(),"secret":"fixture-only"});
        core.rpc.call("config.patch", host).await?;
        core.api = Api::tcp(addr, "fixture-only");
        core.api.rpc = Some(core.rpc.client.clone());

        // Another local service answers /version but is not the controller.
        let unrelated = async {
            let (stream, _) = occupied.accept().await?;
            let mut stream = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                ensure!(stream.read_line(&mut headers).await? > 0);
            }
            assert!(!headers.to_ascii_lowercase().contains("authorization:"));
            let body = r#"{"version":"unrelated"}"#;
            stream
                .get_mut()
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            Ok::<_, anyhow::Error>(())
        };
        let (core, ()) = timeout(Duration::from_secs(6), async {
            tokio::try_join!(core.wait_for_controller(), unrelated)
        })
        .await??;
        let mut core = core;
        assert_eq!(core.id(), pid);
        assert_eq!(core.version, version);
        core.reload().await?;
        assert_eq!(core.api.version().await?, version);
        assert_eq!(core.api.get::<Value>("/configs").await?["mixed-port"], port);
        core.api.ipc()?.call("config.general", json!({})).await?;
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_stop_disabled_tun_then_stop_and_restart_listeners() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (mut process, port) =
            crate::engine::loopback::start(tmp.path(), json!({"rules":["MATCH,DIRECT"]})).await?;
        let cfg = crate::config::parse(&fs::read_to_string(process.files.config())?)?;
        process
            .patch_verified(json!({"tun":{"enable":false}}), &cfg, MixedPort::Required)
            .await?;
        process.rpc.call("engine.stop", json!({})).await?;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
        );
        process.rpc.call("engine.start", json!({})).await?;
        process.verify(&cfg, MixedPort::Required).await?;
        process.stop().await
    }

    #[test]
    fn patch_resets_and_unknown_settings_fall_back_to_apply() {
        let old = json!({"geox-url":{"mmdb":"a","geosite":"b"},"allow-lan":false});
        for next in [
            json!({"geox-url":{"mmdb":"a"},"allow-lan":false}),
            json!({"geox-url":{"mmdb":"a","geosite":"b","geoip":"c"},"allow-lan":false}),
            json!({"geox-url":{"mmdb":"a","geosite":"b"},"allow-lan":null}),
        ] {
            assert!(general_patch(old.clone(), &next).is_none());
        }
        for key in [
            "secret",
            "authentication",
            "mixed-port",
            "external-controller",
            "rules",
        ] {
            let mut next = old.clone();
            next[key] = json!("changed");
            assert!(general_patch(old.clone(), &next).is_none());
        }
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_patch_verifies_process_lookup_lan_and_partial_geo_urls() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (mut process, _) =
            crate::engine::loopback::start(tmp.path(), json!({"rules":["MATCH,DIRECT"]})).await?;
        let mut cfg = crate::config::parse(&fs::read_to_string(process.files.config())?)?;
        cfg["find-process-mode"] = json!("always");
        cfg["bind-address"] = json!("127.0.0.1");
        cfg["lan-allowed-ips"] = json!(["127.0.0.1/32"]);
        cfg["lan-disallowed-ips"] = json!(["192.0.2.0/24"]);
        cfg["geo-auto-update"] = json!(false);
        cfg["geo-update-interval"] = json!(48);
        cfg["geox-url"] = json!({"geosite":"http://127.0.0.1:1/site"});
        let patch = process.patch_for(&cfg).unwrap();
        assert_eq!(patch.as_object().unwrap().len(), 7);
        process
            .patch_verified(patch, &cfg, MixedPort::Required)
            .await?;
        assert!(process.mixed_ready);
        process.stop().await
    }

    #[test]
    fn patch_requires_only_general_changes() {
        let old = json!({"mode":"rule","rules":["MATCH,A"]});
        let mut next = old.clone();
        assert!(general_patch(old.clone(), &next).is_none());
        next["mode"] = json!("global");
        next["tcp-concurrent"] = json!(true);
        assert_eq!(
            general_patch(old.clone(), &next),
            Some(json!({"mode":"global","tcpConcurrent":true}))
        );
        next["rules"] = json!(["MATCH,B"]);
        assert!(general_patch(old, &next).is_none());
    }
}
