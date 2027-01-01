use super::*;
use crate::engine::{
    api::preview::{ProviderPayload, load_provider_payload},
    events::ProfileNode,
};
use ring::digest::{SHA256, digest};
use std::path::Path;

pub(super) struct WarmPreview {
    key: (String, u64, Option<String>, [u8; 32]),
    inspector: Arc<Inspector>,
}

struct Candidate {
    config: Value,
    nodes: Vec<ProfileNode>,
    partial: bool,
    share_links: Vec<(String, Value, String)>,
    unresolved: Vec<String>,
}

fn materialize_provider(provider: &Value, proxies: Vec<Value>) -> Value {
    let mut source = json!({"type": "inline", "payload": proxies});
    for key in [
        "filter",
        "exclude-filter",
        "exclude-type",
        "dialer-proxy",
        "override",
    ] {
        if !provider[key].is_null() {
            source[key] = provider[key].clone();
        }
    }
    source
}

fn finalize_candidate(
    mut config: Value,
    mut partial: bool,
    share_links: Vec<(String, Value, String)>,
    mut unresolved: Vec<String>,
) -> Result<Candidate> {
    let group = uuid::Uuid::new_v4().to_string();
    config["proxy-groups"] = json!([{"name": group, "type": "select", "include-all": true}]);
    let outcome = Proxies::preview_detailed(&config, None)?;
    if let Some(map) = config["proxy-providers"].as_object_mut() {
        for id in &outcome.unresolved_providers {
            map.remove(id);
            if !unresolved.contains(id) {
                unresolved.push(id.clone());
            }
            partial = true;
        }
        // Concord rejects an inline provider whose filter matches zero nodes.
        // Drop empty materialized providers so other nodes remain delay-testable.
        for (id, &count) in &outcome.provider_counts {
            if count == 0 {
                map.remove(id);
            }
        }
    }
    let nodes = outcome.proxies.proxies[&group]
        .all
        .iter()
        .map(|name| {
            let p = &outcome.proxies.proxies[name];
            ProfileNode {
                name: name.clone(),
                kind: p.kind.clone(),
                udp: p.udp,
            }
        })
        .collect();
    Ok(Candidate {
        config,
        nodes,
        partial,
        share_links,
        unresolved,
    })
}

// Never apply an unselected profile's listeners, rules, DNS or background downloads.
fn candidate_in(mut profile: Value, work_dir: Option<&Path>) -> Result<Candidate> {
    let mut partial = false;
    let mut share_links = Vec::new();
    let mut unresolved = Vec::new();
    let mut config = json!({"proxies":[], "proxy-providers":{}, "rules":["MATCH,REJECT"]});
    if profile["proxies"].is_array() {
        config["proxies"] = profile["proxies"].take();
    }
    if let Some(sources) = profile["proxy-providers"].as_object_mut() {
        for (id, provider) in sources {
            match load_provider_payload(provider, work_dir) {
                ProviderPayload::Proxies(proxies) => {
                    config["proxy-providers"][id] = materialize_provider(provider, proxies);
                }
                ProviderPayload::ShareLinks(lines) => {
                    share_links.push((id.clone(), provider.clone(), lines));
                }
                ProviderPayload::Unavailable => {
                    partial = true;
                    unresolved.push(id.clone());
                    // Concord uses inline `payload` on file/http providers as a
                    // fallback until the external source loads.
                    let fallback: Vec<Value> = array(provider, "payload")
                        .iter()
                        .filter(|v| v.is_object())
                        .cloned()
                        .collect();
                    if !fallback.is_empty() {
                        config["proxy-providers"][id] = materialize_provider(provider, fallback);
                    }
                }
            }
        }
    }
    finalize_candidate(config, partial, share_links, unresolved)
}

#[cfg(test)]
fn candidate(profile: Value) -> Result<(Value, Vec<ProfileNode>, bool)> {
    let built = candidate_in(profile, None)?;
    Ok((built.config, built.nodes, built.partial))
}

fn content_fingerprint(config: &Value) -> [u8; 32] {
    let bytes =
        serde_json::to_vec(&(&config["proxies"], &config["proxy-providers"])).unwrap_or_default();
    let hash = digest(&SHA256, &bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    out
}

// Inherit trusted delay and resolver settings from the user's control document
// without opening inbound ports, TUN, or fake-ip.
fn preview_runtime_config(
    mut config: Value,
    control: &Value,
    bypass_interface: Option<&str>,
) -> Value {
    for key in ["unified-delay", "tcp-concurrent", "ipv6"] {
        if let Some(flag) = control[key].as_bool() {
            config[key] = json!(flag);
        }
    }
    if let Some(iface) = control["interface-name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        config["interface-name"] = json!(iface);
    } else if control["tun"]["enable"] == true
        && let Some(iface) = bypass_interface.map(str::trim).filter(|s| !s.is_empty())
    {
        config["interface-name"] = json!(iface);
    }
    if let Some(mark) = control["routing-mark"].as_u64() {
        config["routing-mark"] = json!(mark);
    }
    if control["dns"]["enable"] == true
        && let Some(mut dns) = control["dns"].as_object().cloned()
    {
        crate::config::compile::strip_dns_listen(&mut dns);
        for key in ["fake-ip-range", "fake-ip-filter", "fake-ip-filter-mode"] {
            dns.remove(key);
        }
        dns.insert("enhanced-mode".into(), json!("normal"));
        dns.insert("respect-rules".into(), json!(false));
        config["dns"] = Value::Object(dns);
    }
    config
}

async fn live_has_all(rpc: &crate::engine::process::rpc::Rpc, names: &[String]) -> bool {
    let Ok(reply) = rpc.call("proxy.states", json!({"names": names})).await else {
        return false;
    };
    let Some(proxies) = reply["proxies"].as_array() else {
        return false;
    };
    let present: HashSet<&str> = proxies
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    names.iter().all(|name| present.contains(name.as_str()))
}

async fn merge_live_unresolved_providers(
    rpc: &crate::engine::process::rpc::Rpc,
    cand: &mut Candidate,
) {
    if cand.unresolved.is_empty() || !rpc.supports("proxy.groups") {
        return;
    }
    let Ok(groups) = rpc.call("proxy.groups", json!({})).await else {
        return;
    };
    let wanted: HashSet<&str> = cand.unresolved.iter().map(String::as_str).collect();
    let mut seen: HashSet<String> = cand.nodes.iter().map(|n| n.name.clone()).collect();
    let mut resolved_providers: HashSet<String> = HashSet::new();
    let mut added: Vec<ProfileNode> = Vec::new();
    for item in array(&groups, "nodes") {
        let Some(provider) = item["provider"].as_str() else {
            continue;
        };
        if !wanted.contains(provider) {
            continue;
        }
        let name = string(item, "name");
        if name.is_empty() || is_internal_probe_group(name) {
            continue;
        }
        resolved_providers.insert(provider.to_owned());
        if seen.insert(name.to_owned()) {
            added.push(ProfileNode {
                name: name.to_owned(),
                kind: string(item, "type").to_owned(),
                udp: item["udp"] == true,
            });
        }
    }
    if !added.is_empty() && rpc.supports("proxy.states") {
        let names: Vec<&str> = added.iter().map(|n| n.name.as_str()).collect();
        if let Ok(reply) = rpc.call("proxy.states", json!({"names": names})).await {
            let udp_map: HashMap<&str, bool> = array(&reply, "proxies")
                .iter()
                .filter_map(|p| Some((p["name"].as_str()?, p["udp"].as_bool()?)))
                .collect();
            for node in &mut added {
                if let Some(&udp) = udp_map.get(node.name.as_str()) {
                    node.udp = udp;
                }
            }
        }
    }
    cand.nodes.extend(added);
    cand.unresolved
        .retain(|id| !resolved_providers.contains(id));
    cand.partial = !cand.unresolved.is_empty();
}

async fn warm_inspector(
    cache: &Arc<tokio::sync::Mutex<Option<WarmPreview>>>,
    key: &(String, u64, Option<String>, [u8; 32]),
    assets: &std::path::Path,
    config: &Value,
) -> Result<Arc<Inspector>> {
    let mut guard = cache.lock().await;
    if let Some(warm) = guard.as_ref()
        && warm.key == *key
    {
        return Ok(Arc::clone(&warm.inspector));
    }
    // Drop any previous preview process before starting a new one.
    *guard = None;
    let inspector = Arc::new(Inspector::isolated(core::binary(assets)?).await?);
    storage::atomic_write(
        &inspector.dir.join("config.yaml"),
        &serde_json::to_vec(config)?,
    )?;
    inspector
        .rpc
        .call("config.apply", inspector.apply_params())
        .await?;
    *guard = Some(WarmPreview {
        key: key.clone(),
        inspector: Arc::clone(&inspector),
    });
    Ok(inspector)
}

impl Service {
    pub(super) fn cancel_preview(&mut self) {
        if let Some(task) = self.preview_job.take() {
            task.abort();
        }
        self.preview_cache = Arc::new(tokio::sync::Mutex::new(None));
    }

    pub(super) async fn profile_nodes(&mut self, serial: u64, id: String, names: Vec<String>) {
        if !names.is_empty()
            && let Some(task) = self.preview_job.take()
        {
            task.abort();
        }
        let work_dir = CoreFiles::work_dir(&self.ws, &self.catalog, &id).ok();
        let Ok(mut cand) = self
            .catalog
            .draft()
            .profile(&self.ws, &id)
            .and_then(|profile| candidate_in(profile, work_dir.as_deref()))
        else {
            self.emit(Event::ProfileDone(
                serial,
                Some("无法解析订阅，请检查本地内容或更新订阅".into()),
            ))
            .await;
            return;
        };
        if !cand.share_links.is_empty() {
            let pending = std::mem::take(&mut cand.share_links);
            match self.inspector().await {
                Ok(inspector) => {
                    for (prov_id, provider, lines) in pending {
                        match inspector.decode_share_links(&lines).await {
                            Ok(proxies) if !proxies.is_empty() => {
                                cand.config["proxy-providers"][&prov_id] =
                                    materialize_provider(&provider, proxies);
                            }
                            _ => {
                                cand.partial = true;
                                cand.unresolved.push(prov_id);
                            }
                        }
                    }
                    if let Ok(rebuilt) =
                        finalize_candidate(cand.config, cand.partial, Vec::new(), cand.unresolved)
                    {
                        cand = rebuilt;
                    } else {
                        self.emit(Event::ProfileDone(
                            serial,
                            Some("无法解析订阅，请检查本地内容或更新订阅".into()),
                        ))
                        .await;
                        return;
                    }
                }
                Err(_) => {
                    for (prov_id, _, _) in pending {
                        cand.partial = true;
                        cand.unresolved.push(prov_id);
                    }
                }
            }
        }
        let live_rpc = (id == self.catalog.current())
            .then_some(self.process.as_ref())
            .flatten()
            .and_then(|p| p.api.rpc.as_ref())
            .cloned();
        if let Some(rpc) = live_rpc.as_ref() {
            merge_live_unresolved_providers(rpc, &mut cand).await;
        }
        let Candidate {
            config,
            nodes,
            partial,
            ..
        } = cand;
        #[cfg(all(target_os = "macos", not(test)))]
        let bypass_interface = if self.tun_enabled() {
            tokio::task::spawn_blocking(crate::engine::network::primary_interface)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        #[cfg(not(all(target_os = "macos", not(test))))]
        let bypass_interface: Option<String> = None;
        let fingerprint = content_fingerprint(&config);
        let key = (
            id.clone(),
            self.revision,
            bypass_interface.clone(),
            fingerprint,
        );
        if names.is_empty() {
            if let Ok(mut guard) = self.preview_cache.try_lock()
                && guard.as_ref().is_some_and(|w| w.key != key)
            {
                *guard = None;
            }
            self.emit(Event::ProfileNodes(serial, nodes, partial)).await;
            return;
        }
        let runtime_config = preview_runtime_config(
            config,
            &effective_control(&self.catalog.control, self.tun_override),
            bypass_interface.as_deref(),
        );
        let live_rpc = live_rpc.filter(|r| {
            (r.supports("delay.run") || r.supports("delay.test")) && r.supports("proxy.states")
        });
        let cache = Arc::clone(&self.preview_cache);
        let tx = self.events.clone();
        let assets = self.assets.clone();
        let (url, ms) = self.delay_settings();
        self.preview_job = Some(tokio::spawn(async move {
            let result = async {
                let available: HashSet<_> = nodes.iter().map(|n| &n.name).collect();
                ensure!(names.iter().all(|n| available.contains(n)), "节点已变更");
                let mut pending = names.iter().cloned().collect();
                if let Some(rpc) = live_rpc.as_ref()
                    && live_has_all(rpc, &names).await
                {
                    run_delays(rpc, &names, &url, ms, &mut pending, &tx, |name, ms| {
                        Event::ProfileDelay(serial, name, ms)
                    })
                    .await?;
                } else {
                    let inspector = warm_inspector(&cache, &key, &assets, &runtime_config).await?;
                    if let Err(err) = run_delays(
                        &inspector.rpc,
                        &names,
                        &url,
                        ms,
                        &mut pending,
                        &tx,
                        |name, ms| Event::ProfileDelay(serial, name, ms),
                    )
                    .await
                    {
                        let mut guard = cache.lock().await;
                        if guard.as_ref().is_some_and(|w| w.key == key) {
                            *guard = None;
                        }
                        return Err(err);
                    }
                }
                ensure!(pending.is_empty(), "未完成测速");
                anyhow::Ok(())
            }
            .await;
            let error = result
                .err()
                .map(|_| "测速未完成，请检查节点配置和内核状态".into());
            let _ = tx.send(Event::ProfileDone(serial, error)).await;
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_omits_listeners_downloads_and_health_checks() -> Result<()> {
        let (config, nodes, partial) = candidate(json!({
            "mixed-port":7890,"tun":{"enable":true},"dns":{"enable":true},
            "proxy-providers":{
                "network":{"type":"http","url":"https://example.invalid"},
                "local":{"type":"inline","filter":"^one","override":{"additional-prefix":"local-"},
                    "health-check":{"enable":true},"payload":[{"name":"one","type":"ss","udp":true},{"name":"two","type":"http"}]}
            }
        }))?;
        assert!(partial);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "local-one");
        assert!(nodes[0].udp);
        for key in ["mixed-port", "tun", "dns"] {
            assert!(config.get(key).is_none());
        }
        assert!(config["proxy-providers"]["network"].is_null());
        assert!(config["proxy-providers"]["local"]["health-check"].is_null());
        Ok(())
    }

    #[test]
    fn preview_resolves_file_providers_from_work_dir_and_keeps_partial_on_missing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work)?;
        std::fs::write(
            work.join("huacloud-profile.yaml"),
            concat!(
                "mixed-port: 7890\n",
                "proxies:\n",
                "  - {name: 'HK-01', type: ss, server: hk.example, port: 443, udp: true}\n",
                "  - {name: 'JP-01', type: trojan, server: jp.example, port: 443}\n",
                "proxy-groups:\n",
                "  - {name: Proxy, type: select, proxies: [HK-01, JP-01]}\n",
                "rules:\n",
                "  - MATCH,Proxy\n",
            ),
        )?;
        std::fs::write(
            work.join("tmp-local.yaml"),
            "proxies:\n  - {name: 'Local-1', type: socks5, server: 127.0.0.1, port: 1080}\n",
        )?;

        let profile = json!({
            "proxy-providers": {
                "Flower_SS": {
                    "type": "file",
                    "path": "./huacloud-profile.yaml",
                    "interval": 300
                },
                "Local": {
                    "type": "file",
                    "path": "./tmp-local.yaml"
                }
            },
            "proxy-groups": [
                {"name": "Proxy", "type": "select", "use": ["Flower_SS", "Local"]}
            ],
            "rules": ["MATCH,Proxy"]
        });

        let built = candidate_in(profile.clone(), Some(&work))?;
        assert!(!built.partial);
        assert_eq!(
            built
                .nodes
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["HK-01", "JP-01", "Local-1"]
        );
        assert_eq!(
            built.config["proxy-providers"]["Flower_SS"]["type"],
            "inline"
        );
        assert!(built.config["proxy-providers"]["Flower_SS"]["interval"].is_null());
        assert!(built.config["proxy-providers"]["Flower_SS"]["path"].is_null());

        // Removing one file still previews nodes from the remaining provider and marks partial.
        std::fs::remove_file(work.join("tmp-local.yaml"))?;
        let degraded = candidate_in(profile, Some(&work))?;
        assert!(degraded.partial);
        assert_eq!(
            degraded
                .nodes
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["HK-01", "JP-01"]
        );
        assert!(degraded.config["proxy-providers"]["Local"].is_null());
        Ok(())
    }

    #[test]
    fn runtime_config_inherits_delay_and_sanitized_dns_from_control() -> Result<()> {
        let (base, _, _) = candidate(json!({
            "proxies": [{"name": "node", "type": "http", "server": "127.0.0.1", "port": 8080}],
            "dns": {"enable": true, "listen": "0.0.0.0:53", "nameserver": ["1.2.3.4"]}
        }))?;
        let control = json!({
            "unified-delay": true,
            "tcp-concurrent": true,
            "ipv6": false,
            "interface-name": "en0",
            "routing-mark": 6666,
            "dns": {
                "enable": true,
                "listen": "127.0.0.1:1053",
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["*"],
                "respect-rules": true,
                "default-nameserver": ["tls://223.5.5.5"],
                "nameserver": ["https://doh.pub/dns-query"],
                "proxy-server-nameserver": ["udp://127.0.0.1:1053"]
            }
        });
        let cfg = preview_runtime_config(base.clone(), &control, Some("en1"));
        assert_eq!(cfg["unified-delay"], true);
        assert_eq!(cfg["tcp-concurrent"], true);
        assert_eq!(cfg["ipv6"], false);
        assert_eq!(cfg["interface-name"], "en0");
        assert_eq!(cfg["routing-mark"], 6666);
        assert_eq!(cfg["dns"]["enable"], true);
        assert_eq!(cfg["dns"]["enhanced-mode"], "normal");
        assert_eq!(cfg["dns"]["respect-rules"], false);
        assert!(cfg["dns"].get("listen").is_none());
        assert!(cfg["dns"].get("proxy-server-nameserver").is_none());
        assert!(cfg["dns"].get("fake-ip-range").is_none());
        assert!(cfg["dns"].get("fake-ip-filter").is_none());
        assert_eq!(
            cfg["dns"]["nameserver"],
            json!(["https://doh.pub/dns-query"])
        );

        let tun_bypass =
            preview_runtime_config(base.clone(), &json!({"tun": {"enable": true}}), Some("en0"));
        assert_eq!(tun_bypass["interface-name"], "en0");

        let disabled_dns = preview_runtime_config(
            base,
            &json!({"unified-delay": false, "dns": {"enable": false}}),
            Some("en0"),
        );
        assert_eq!(disabled_dns["unified-delay"], false);
        assert!(disabled_dns.get("dns").is_none());
        assert!(disabled_dns.get("interface-name").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn profile_nodes_reads_file_providers_for_default_and_diff_work_dir() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (tx, mut rx) = mpsc::channel(8);
        let mut s = Service::new(ws, storage::assets()?, tx, watch::channel(None).1)?;

        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work)?;
        std::fs::write(
            work.join("huacloud-profile.yaml"),
            "proxies:\n  - {name: Flower-HK, type: ss, server: 127.0.0.1, port: 443, udp: true}\n",
        )?;
        std::fs::write(
            work.join("tmp-local.yaml"),
            "proxies:\n  - {name: Local-Home, type: socks5, server: 127.0.0.1, port: 1080}\n",
        )?;

        let mut draft = s.catalog.draft();
        let pid = draft.add(
            Kind::Profile,
            json!({"name": "FileProviders"}),
            concat!(
                "proxy-providers:\n",
                "  Flower_SS:\n",
                "    type: file\n",
                "    path: ./huacloud-profile.yaml\n",
                "    interval: 300\n",
                "  Local:\n",
                "    type: file\n",
                "    path: ./tmp-local.yaml\n",
                "proxy-groups:\n",
                "  - {name: Proxy, type: select, use: [Flower_SS, Local]}\n",
                "rules: ['MATCH,Proxy']\n",
            )
            .into(),
        )?;
        s.ws.stage(&draft.changes)?.commit()?;
        s.catalog = draft.catalog;

        s.handle(Action::ProfileNodes(1, pid.clone(), vec![]))
            .await?;
        let Some(Event::ProfileNodes(1, nodes, false)) = rx.recv().await else {
            anyhow::bail!("expected full nodes from file providers")
        };
        assert_eq!(
            nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            vec!["Flower-HK", "Local-Home"]
        );

        // Switching to diffWorkDir isolates each profile under work/<id>/.
        s.catalog.app["diffWorkDir"] = json!(true);
        let isolated = work.join(&pid);
        std::fs::create_dir_all(&isolated)?;
        std::fs::write(
            isolated.join("huacloud-profile.yaml"),
            "proxies:\n  - {name: Isolated-JP, type: trojan, server: 127.0.0.1, port: 443}\n",
        )?;
        s.handle(Action::ProfileNodes(2, pid, vec![])).await?;
        let Some(Event::ProfileNodes(2, nodes, true)) = rx.recv().await else {
            anyhow::bail!(
                "expected isolated file provider nodes with partial=true for missing tmp-local.yaml"
            )
        };
        assert_eq!(
            nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            vec!["Isolated-JP"]
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_inactive_profile_delay() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (tx, mut rx) = mpsc::channel(8);
        let mut s = Service::new(ws, storage::assets()?, tx, watch::channel(None).1)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut draft = s.catalog.draft();
        let first = draft.add(
            Kind::Profile,
            json!({"name":"active"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        let node = json!({"name":"sample","type":"http","server":"127.0.0.1","port":listener.local_addr()?.port()});
        let second=draft.add(Kind::Profile,json!({"name":"inactive"}),json!({
            "proxies":[node],"proxy-providers":{"inline":{"type":"inline","payload":[node],"override":{"additional-prefix":"other-"}}}
        }).to_string())?;
        s.ws.stage(&draft.changes)?.commit()?;
        s.catalog = draft.catalog;
        s.catalog.app["delayTestUrl"] = json!("http://127.0.0.1:1/probe");
        s.handle(Action::ProfileNodes(1, second.clone(), vec![]))
            .await?;
        let Some(Event::ProfileNodes(1, nodes, false)) = rx.recv().await else {
            anyhow::bail!("missing nodes")
        };
        assert_eq!(nodes.len(), 2);
        let serve = tokio::spawn(async move {
            // Serve 3 total connections: 2 for the first batch + 1 for the warm-cache re-test.
            for _ in 0..3 {
                let (mut conn, _) = listener.accept().await?;
                tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    let len = conn.read(&mut buf).await?;
                    assert!(buf[..len].starts_with(b"CONNECT 127.0.0.1:1 "));
                    // Simulate slow handshake before establishing tunnel.
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?;
                    // unified-delay sends two HTTP requests on the established tunnel.
                    for req in 0..2 {
                        let len = conn.read(&mut buf).await?;
                        if len == 0 {
                            break;
                        }
                        assert!(String::from_utf8_lossy(&buf[..len]).contains("/probe"));
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let conn_hdr = if req == 0 { "keep-alive" } else { "close" };
                        conn.write_all(
                            format!(
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    }
                    anyhow::Ok(())
                });
            }
            anyhow::Ok(())
        });
        let all_names: Vec<String> = nodes.into_iter().map(|n| n.name).collect();
        s.handle(Action::ProfileNodes(2, second.clone(), all_names))
            .await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut seen = HashSet::new();
            loop {
                match rx.recv().await {
                    Some(Event::ProfileDelay(2, name, ms)) => {
                        assert!(
                            ms > 0 && ms < 80,
                            "{name} delay {ms}ms should exclude 80ms handshake under unified-delay"
                        );
                        seen.insert(name);
                    }
                    Some(Event::ProfileDone(2, None)) => break,
                    _ => anyhow::bail!("unexpected preview response"),
                }
            }
            assert_eq!(seen.len(), 2);
            anyhow::Ok(())
        })
        .await??;
        // Re-testing a single node should reuse the warm preview inspector.
        let cached_dir = s
            .preview_cache
            .lock()
            .await
            .as_ref()
            .map(|w| w.inspector.dir.clone());
        assert!(cached_dir.is_some());
        s.handle(Action::ProfileNodes(3, second, vec!["sample".into()]))
            .await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match rx.recv().await {
                    Some(Event::ProfileDelay(3, name, ms)) => {
                        assert_eq!(name, "sample");
                        assert!(ms > 0 && ms < 80, "re-test delay {ms}ms unexpected");
                    }
                    Some(Event::ProfileDone(3, None)) => break,
                    _ => anyhow::bail!("unexpected re-test response"),
                }
            }
            anyhow::Ok(())
        })
        .await??;
        let reused_dir = s
            .preview_cache
            .lock()
            .await
            .as_ref()
            .map(|w| w.inspector.dir.clone());
        assert_eq!(cached_dir, reused_dir);
        serve.await??;
        assert_eq!(s.catalog.current(), first);
        assert!(s.process.is_none());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_file_provider_inactive_profile_delay() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let tmp = tempfile::tempdir()?;
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        std::fs::write(
            work.join("huacloud-profile.yaml"),
            format!(
                "proxies:\n  - {{name: flower-node, type: http, server: 127.0.0.1, port: {port}}}\nrules: ['MATCH,DIRECT']\n"
            ),
        )?;
        std::fs::write(
            work.join("tmp-local.yaml"),
            format!(
                "proxies:\n  - {{name: local-node, type: http, server: 127.0.0.1, port: {port}}}\n"
            ),
        )?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let (tx, mut rx) = mpsc::channel(8);
        let mut s = Service::new(ws, storage::assets()?, tx, watch::channel(None).1)?;
        let mut draft = s.catalog.draft();
        let _first = draft.add(
            Kind::Profile,
            json!({"name": "active"}),
            "rules: ['MATCH,DIRECT']".into(),
        )?;
        let second = draft.add(
            Kind::Profile,
            json!({"name": "file-sub"}),
            json!({
                "proxy-providers": {
                    "Flower_SS": {"type": "file", "path": "./huacloud-profile.yaml", "interval": 300},
                    "Local": {"type": "file", "path": "./tmp-local.yaml"}
                },
                "proxy-groups": [{"name": "Proxy", "type": "select", "use": ["Flower_SS", "Local"]}],
                "rules": ["MATCH,Proxy"]
            })
            .to_string(),
        )?;
        s.ws.stage(&draft.changes)?.commit()?;
        s.catalog = draft.catalog;
        s.catalog.app["delayTestUrl"] = json!("http://127.0.0.1:1/probe");

        s.handle(Action::ProfileNodes(1, second.clone(), vec![]))
            .await?;
        let Some(Event::ProfileNodes(1, nodes, false)) = rx.recv().await else {
            anyhow::bail!("missing file provider nodes")
        };
        let names: Vec<String> = nodes.into_iter().map(|n| n.name).collect();
        assert_eq!(names, vec!["flower-node", "local-node"]);

        let serve = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().await?;
                tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    let len = conn.read(&mut buf).await?;
                    assert!(buf[..len].starts_with(b"CONNECT 127.0.0.1:1 "));
                    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await?;
                    for req in 0..2 {
                        let len = conn.read(&mut buf).await?;
                        if len == 0 {
                            break;
                        }
                        let conn_hdr = if req == 0 { "keep-alive" } else { "close" };
                        conn.write_all(
                            format!(
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    }
                    anyhow::Ok(())
                });
            }
            anyhow::Ok(())
        });

        s.handle(Action::ProfileNodes(2, second, names)).await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut seen = HashSet::new();
            loop {
                match rx.recv().await {
                    Some(Event::ProfileDelay(2, name, ms)) => {
                        assert!(ms > 0, "{name} delay should be positive");
                        seen.insert(name);
                    }
                    Some(Event::ProfileDone(2, None)) => break,
                    _ => anyhow::bail!("unexpected file provider preview response"),
                }
            }
            assert_eq!(seen.len(), 2);
            anyhow::Ok(())
        })
        .await??;
        serve.await??;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_active_profile_reuses_live_core() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let tmp = tempfile::tempdir()?;
        let ws = Workspace::open(tmp.path().to_owned())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let before = Catalog::load(&ws)?;
        let mut draft = before.draft();
        draft.catalog.app["enableTrafficLogger"] = json!(false);
        draft.catalog.app["delayTestUrl"] = json!("http://127.0.0.1:1/probe");
        draft.catalog.control["mixed-port"] = json!(0);
        draft.catalog.control["port"] = json!(0);
        draft.catalog.control["socks-port"] = json!(0);
        let node = json!({"name":"sample","type":"http","server":"127.0.0.1","port":listener.local_addr()?.port()});
        let active = draft.add(
            Kind::Profile,
            json!({"name":"active"}),
            json!({
                "proxies": [node],
                "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["sample"]}],
                "rules": ["MATCH,DIRECT"]
            })
            .to_string(),
        )?;
        draft.save_indices(&before)?;
        ws.stage(&draft.changes)?.commit()?;
        let (tx, mut rx) = mpsc::channel(32);
        let mut s = Service::new(ws, storage::assets()?, tx, watch::channel(None).1)?;
        s.start().await?;
        assert!(s.process.is_some());
        let serve = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await?;
            let mut buf = [0; 1024];
            let len = conn.read(&mut buf).await?;
            assert!(buf[..len].starts_with(b"CONNECT 127.0.0.1:1 "));
            tokio::time::sleep(Duration::from_millis(80)).await;
            conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            for req in 0..2 {
                let len = conn.read(&mut buf).await?;
                if len == 0 {
                    break;
                }
                assert!(String::from_utf8_lossy(&buf[..len]).contains("/probe"));
                tokio::time::sleep(Duration::from_millis(15)).await;
                let conn_hdr = if req == 0 { "keep-alive" } else { "close" };
                conn.write_all(
                    format!(
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            }
            anyhow::Ok(())
        });
        s.handle(Action::ProfileNodes(1, active, vec!["sample".into()]))
            .await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut saw_delay = false;
            loop {
                match rx.recv().await {
                    Some(Event::ProfileDelay(1, name, ms)) => {
                        assert_eq!(name, "sample");
                        assert!(ms > 0 && ms < 80, "live delay {ms}ms unexpected");
                        saw_delay = true;
                    }
                    Some(Event::ProfileDone(1, None)) => break,
                    Some(_) => {}
                    None => anyhow::bail!("channel closed"),
                }
            }
            assert!(saw_delay);
            anyhow::Ok(())
        })
        .await??;
        serve.await??;
        // Must have reused the live core without spawning an isolated preview core.
        assert!(s.preview_cache.lock().await.is_none());
        s.stop().await?;
        Ok(())
    }
}
