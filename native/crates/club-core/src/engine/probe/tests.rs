use super::*;
use anyhow::Result;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn route_must_belong_to_this_socket_and_service() {
    let snapshot: Connections = serde_json::from_value(json!({"connections":[
        {"metadata":{"host":"example.org","sourceIP":"127.0.0.1","sourcePort":"54321"},"chains":["wrong host"]},
        {"metadata":{"host":"example.com","sourceIP":"127.0.0.1","sourcePort":"40000"},"chains":["wrong client"]},
        {"metadata":{"host":"example.com","sourceIP":"::ffff:127.0.0.1","sourcePort":"54321","destinationIP":"192.0.2.10"},"chains":["Tokyo","Smart","Default"]}
    ]})).unwrap();
    let addr = "127.0.0.1:54321".parse().unwrap();
    let mut routes = Routes::default();
    for c in &snapshot.connections {
        routes.observe(c);
    }
    let (tx, rx) = watch::channel(routes);
    assert_eq!(
        Routes::lookup(rx, addr, "EXAMPLE.com").await.as_deref(),
        Some("Tokyo")
    );
    drop(tx);
    assert_eq!(
        node(&snapshot, addr, "EXAMPLE.com").as_deref(),
        Some("Tokyo")
    );
    assert_eq!(node(&snapshot, addr, "example.net"), None);
    assert_eq!(
        node(&snapshot, "127.0.0.2:54321".parse().unwrap(), "example.com"),
        None
    );
}

#[tokio::test]
async fn probes_only_use_the_core_and_cancel_stale_batches() -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let api = Api::new("missing-private-socket".into());
    let (events, mut rx) = mpsc::channel(8);
    let request = |id| ServiceRequest {
        id,
        targets: vec![ServiceId::Builtin(Target::ChatGpt)],
        pid: 1,
        revision: 1,
    };
    let custom = Arc::new(BTreeMap::new());
    let mut worker = Worker::default();
    worker.start_services(
        request(10),
        Some((api, port)),
        Arc::clone(&custom),
        events.clone(),
        None,
    );
    let (socket, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
    let mut peer = BufReader::new(socket);
    let mut line = String::new();
    peer.read_line(&mut line).await?;
    assert_eq!(line, "CONNECT chat.openai.com:443 HTTP/1.1\r\n");
    worker.start_services(request(11), None, custom, events, None);
    let _ = peer
        .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
        .await;
    let Some(Event::Probe(11, ServiceId::Builtin(Target::ChatGpt), report)) =
        timeout(Duration::from_secs(2), rx.recv()).await?
    else {
        panic!("expected only the latest request")
    };
    assert_eq!(report, Report::default());
    worker.cancel();
    while worker.tasks.join_next().await.is_some() {}
    assert!(rx.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn expanding_the_dashboard_shares_four_probe_slots() -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let runtime = Some((
        Api::new("missing-private-socket".into()),
        listener.local_addr()?.port(),
    ));
    let (events, _rx) = mpsc::channel(8);
    let batch = |items: &[Target]| ServiceRequest {
        id: 10,
        targets: items.iter().copied().map(ServiceId::Builtin).collect(),
        pid: 1,
        revision: 1,
    };
    let custom = Arc::new(BTreeMap::new());
    let mut worker = Worker::default();
    worker.start_services(
        batch(&Target::SERVICES[..4]),
        runtime.clone(),
        Arc::clone(&custom),
        events.clone(),
        None,
    );
    let mut sockets = vec![];
    for _ in 0..4 {
        sockets.push(timeout(Duration::from_secs(5), listener.accept()).await??.0);
    }
    worker.start_services(batch(&Target::SERVICES[4..]), runtime, custom, events, None);
    assert!(
        timeout(Duration::from_millis(120), listener.accept())
            .await
            .is_err()
    );
    sockets.pop();
    let (mut next, _) = timeout(Duration::from_secs(2), listener.accept()).await??;
    let mut line = String::new();
    BufReader::new(&mut next).read_line(&mut line).await?;
    assert_eq!(
        line,
        "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\n"
    );
    worker.cancel();
    Ok(())
}

#[tokio::test]
#[ignore = "requires the prepared Concord sidecar and public service connectivity"]
async fn isolated_service_routes() -> Result<()> {
    use crate::{
        config::Catalog,
        engine::process::{CoreFiles, Process},
        storage::{Workspace, assets},
    };
    let tmp = tempfile::tempdir()?;
    let ws = Workspace::open(tmp.path().to_owned())?;
    let cfg = Catalog::load(&ws)?;
    let files = CoreFiles::locate(&ws, &assets()?, &cfg)?;
    let port = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await?
        .local_addr()?
        .port();
    let text = files.check(&json!({"mixed-port":port,"allow-lan":false,"dns":{"enable":false},"tun":{"enable":false},"rules":["MATCH,DIRECT"]})).await?;
    files.write_config(&text)?;
    let core = Process::start(files).await?;
    let (events, mut results) = mpsc::channel(20);
    let mut worker = Worker::default();
    let targets: Vec<_> = std::iter::once(ServiceId::EXIT)
        .chain(ServiceId::builtin_services())
        .collect();
    let count = targets.len();
    worker.start_services(
        ServiceRequest {
            id: 1,
            targets,
            pid: core.id().unwrap(),
            revision: 1,
        },
        Some((core.api.clone(), port)),
        Arc::new(BTreeMap::new()),
        events,
        None,
    );
    let mut matched = 0;
    for _ in 0..count {
        let Some(Event::Probe(_, target, r)) =
            timeout(Duration::from_secs(20), results.recv()).await?
        else {
            panic!("missing result")
        };
        eprintln!(
            "{target:?} {:?} ip={} country={} node={} network={:?} risk={}",
            r.support,
            r.ip.is_some(),
            r.country.is_some(),
            r.node.is_some(),
            r.network,
            r.risk.is_some()
        );
        if r.node.as_deref() == Some("DIRECT") {
            matched += 1;
        }
    }
    core.stop().await?;
    assert!(matched > 0);
    Ok(())
}

#[test]
fn trace_and_zone_take_only_the_service_reported_client_address() {
    use parse::response;
    let chat = response(
        Target::ChatGpt,
        200,
        "h=chat.openai.com\nip=2001:db8::11\nloc=jp\ncolo=NRT\n",
    );
    assert_eq!(chat.ip.unwrap().to_string(), "2001:db8::11");
    assert_eq!(chat.country.as_deref(), Some("JP"));
    assert_eq!(chat.support, Support::Reachable);
    let bili = response(
        Target::Bilibili,
        200,
        r#"{"code":0,"data":{"country":"中国香港","addr":"203.0.113.7","ip":"192.0.2.1"}}"#,
    );
    assert_eq!(bili.ip.unwrap().to_string(), "203.0.113.7");
    assert_eq!(bili.country.as_deref(), Some("HK"));
    assert_eq!(
        response(Target::Bilibili, 200, r#"{"code":-412}"#).support,
        Support::Restricted
    );
    let domestic = response(
        Target::Bilibili,
        200,
        r#"{"code":0,"data":{"country":"中国","country_code":86,"province":"广东","city":"深圳","addr":"203.0.113.1"}}"#,
    );
    assert_eq!(domestic.country.as_deref(), Some("CN"));
    assert_eq!(domestic.region.as_deref(), Some("广东"));
    assert_eq!(domestic.city.as_deref(), Some("深圳"));
    for fake in [
        "not an ip",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "ff02::1",
        "192.0.2.1:443",
        "fc00::1",
        "fe80::1",
        "::ffff:172.16.0.1",
        "10.0.0.12",
        "192.168.1.1",
        "100.100.0.11",
        "169.254.1.1",
        "198.18.0.1",
        "255.255.255.255",
    ] {
        let r = response(Target::Discord, 200, &format!("ip={fake}\nloc=XX\n"));
        assert_eq!(r, Report::default(), "{fake}");
    }
    assert_eq!(
        response(Target::Claude, 403, "ip=192.0.2.20\nloc=DE").ip,
        None
    );
    assert_eq!(
        response(Target::Claude, 200, "loc=HK\nip=192.0.2.20").support,
        Support::Unsupported
    );
    assert_eq!(
        response(
            Target::YouTube,
            200,
            r#"{"GL": "SG"} Premium is not available in your region"#
        )
        .support,
        Support::Unsupported
    );
    assert_eq!(
        response(Target::Netflix, 200, "<title>Netflix</title>").support,
        Support::Reachable
    );
    assert_eq!(
        response(Target::Google, 204, "").support,
        Support::Available
    );
    assert_eq!(
        response(Target::Google, 200, "login").support,
        Support::Reachable
    );
    let gemini_cn = response(Target::Gemini, 200, r#"prefix,2,1,200,"CHN",suffix"#);
    assert_eq!(gemini_cn.country.as_deref(), Some("CN"));
    assert_eq!(gemini_cn.support, Support::Unsupported);
    let gemini_jp = response(Target::Gemini, 200, r#"prefix,2,1,200,"JPN",suffix"#);
    assert_eq!(gemini_jp.country.as_deref(), Some("JP"));
    assert_eq!(gemini_jp.support, Support::Available);
    assert_eq!(
        response(Target::Antigravity, 404, "").support,
        Support::Reachable
    );
    assert_eq!(
        response(Target::Antigravity, 451, "").support,
        Support::Unsupported
    );
    assert_eq!(
        response(Target::GitHub, 200, "").support,
        Support::Reachable
    );
    assert_eq!(
        response(
            Target::Prime,
            200,
            r#"{"currentTerritory":"US","isServiceRestricted":true}"#
        )
        .support,
        Support::Unsupported
    );
    assert_eq!(
        response(
            Target::TikTok,
            200,
            r#"{"region":"NA","webapp.app-context":{"region":"JPN"}}"#
        )
        .country
        .as_deref(),
        Some("JP")
    );
}

#[test]
fn local_risk_requires_observed_flags_and_caps_at_100() {
    let mut data = json!({"ip":"203.0.113.9","location":{"country_code":"jp"},"company":{"type":"business"},"is_proxy":false,"is_tor":false});
    let lookup = |d: &serde_json::Value| parse::response(Target::Exit, 200, &d.to_string());
    let r = lookup(&data);
    assert_eq!(r.network, Some(Network::Business));
    assert_eq!(r.country.as_deref(), Some("JP"));
    assert_eq!(r.risk, None);
    data["is_vpn"] = json!(false);
    assert_eq!(lookup(&data).risk, Some(Risk::Estimated(10)));
    data["risk"] = json!({"is_mobile":true,"is_proxy":true,"is_vpn":false,"is_tor":false});
    let r = lookup(&data);
    assert_eq!(
        (r.network, r.risk),
        (Some(Network::Mobile), Some(Risk::Estimated(20)))
    );
    data["risk"]["is_datacenter"] = json!(true);
    assert_eq!(lookup(&data).network, Some(Network::Hosting));
    data["risk"]["is_tor"] = json!(true);
    assert_eq!(lookup(&data).risk, Some(Risk::Estimated(100)));
    data["ip"] = json!("not-an-address");
    assert_eq!(lookup(&data), Report::default());
}

#[test]
fn exit_uses_one_complete_location_and_isp_record() {
    let lookup = |v: serde_json::Value| parse::response(Target::Exit, 200, &v.to_string());
    let limited = lookup(json!({
        "ip":"203.0.113.1", "company":"ISP", "region":"Guangdong", "city":"Shenzhen"
    }));
    assert_eq!(limited.region.as_deref(), Some("Guangdong"));
    assert_eq!(limited.city.as_deref(), Some("Shenzhen"));
    let complete = lookup(json!({
        "ip":"2001:db8::1", "country_code":"CN", "subdivision":"Shanghai", "city":"Shanghai",
        "company":{"type":"isp"}, "privacy":{"is_proxy":false,"is_vpn":false,"is_tor":false}
    }));
    assert_eq!(complete.network, Some(Network::Residential));
    assert_eq!(complete.risk, Some(Risk::Estimated(0)));
    assert_eq!(complete.region.as_deref(), Some("Shanghai"));
    for pair in [
        [limited.clone(), complete.clone()],
        [complete.clone(), limited.clone()],
    ] {
        let chosen = parse::combine(&pair);
        assert_eq!(chosen.ip, limited.ip);
        assert_eq!(chosen.secondary_ipv6, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(chosen.city, limited.city);
        assert_eq!((chosen.risk, chosen.network), (None, None));
    }
    let nested = lookup(json!({
        "ip":"203.0.113.1", "location":{"country_code":"CN", "state":"Guangdong", "city":"Guangzhou"},
        "risk":{"is_proxy":false,"is_vpn":true,"is_tor":false}
    }));
    assert_eq!(nested.city.as_deref(), Some("Guangzhou"));
    let same = parse::combine(&[limited, nested]);
    assert_eq!(same.city.as_deref(), Some("Shenzhen"));
    assert_eq!(same.risk, Some(Risk::Estimated(15)));
    assert_eq!(same.country.as_deref(), Some("CN"));
}

#[test]
fn supplemental_exit_metadata_never_crosses_smart_egress_addresses() {
    let first = parse::response(
        Target::Exit,
        200,
        r#"{"ip":"203.0.113.7","risk":{"is_tor":false,"is_proxy":false,"is_vpn":true}}"#,
    );
    let extra = parse::response(
        Target::Exit,
        200,
        r#"{"ip":"203.0.113.8","country_code":"DE","privacy":{"is_hosting":true}}"#,
    );
    assert_eq!(parse::combine(&[first.clone(), extra.clone()]), first);
    let updated = parse::combine(&[
        first.clone(),
        Report {
            ip: first.ip,
            ..extra
        },
    ]);
    assert_eq!(
        (updated.network, updated.risk),
        (Some(Network::Hosting), Some(Risk::Estimated(40)))
    );
    assert_eq!(updated.country.as_deref(), Some("DE"));
}

#[tokio::test]
async fn ippure_is_primary_and_its_risk_is_not_a_quality_score() {
    let result = lookup_exit(|url| async move {
        assert_eq!(url, "https://my.ippure.com/v1/info");
        parse::ippure(r#"{"ip":"203.0.113.8","countryCode":"CN","region":"Guangdong","city":"Shenzhen","isResidential":true,"fraudScore":14}"#).unwrap()
    }).await;
    assert_eq!(result.risk, Some(Risk::IpPure(14)));
    assert_eq!(result.network, Some(Network::Residential));
    assert_eq!(result.country.as_deref(), Some("CN"));
    assert_eq!(result.city.as_deref(), Some("Shenzhen"));
    for invalid in [
        json!(-1),
        json!(101),
        json!(256),
        json!(null),
        json!("14"),
        json!(2.5),
    ] {
        let data = json!({"ip":"203.0.113.8","fraudScore":invalid,"isResidential":false});
        let partial = parse::ippure(&data.to_string()).unwrap();
        assert_eq!(partial.risk, None);
        assert_eq!(partial.network, Some(Network::Hosting));
    }
    assert!(parse::ippure(r#"{"ip":"127.0.0.1","fraudScore":0}"#).is_none());
    assert!(parse::ippure("invalid").is_none());
}

#[tokio::test]
async fn backups_preserve_ipv4_and_ignore_metadata_for_a_different_address() {
    let urls = std::cell::RefCell::new(Vec::new());
    let result = lookup_exit(|url| {
        urls.borrow_mut().push(url);
        std::future::ready(match url {
            "https://my.ippure.com/v1/info" => Report { support: Support::Timeout, ..Default::default() },
            "https://api.ipapi.is/" => parse::response(Target::Exit, 200, r#"{"ip":"203.0.113.1","region":"Guangdong","country":"China","city":"Shenzhen"}"#),
            "https://iplocate.io/api/lookup/" => parse::response(Target::Exit, 200, r#"{"ip":"2001:db8::1","country_code":"CN","subdivision":"Shanghai","city":"Shanghai","company":{"type":"isp"},"privacy":{"is_vpn":false,"is_proxy":false,"is_tor":false}}"#),
            "https://api.ipquery.io/?format=json" => parse::response(Target::Exit, 200, r#"{"ip":"203.0.113.1","location":{"country_code":"CN","state":"Guangdong","city":"Shenzhen"},"risk":{"is_proxy":true,"is_tor":false,"is_vpn":false}}"#),
            _ => panic!("unexpected source"),
        })
    }).await;
    assert_eq!(
        urls.into_inner(),
        [
            Target::Exit.url(),
            EXIT_BACKUPS[0],
            EXIT_BACKUPS[1],
            EXIT_BACKUPS[2]
        ]
    );
    assert_eq!(result.city.as_deref(), Some("Shenzhen"));
    assert_eq!(result.risk, Some(Risk::Estimated(20)));
    assert_eq!(result.network, None);
    assert_eq!(result.secondary_ipv6, Some("2001:db8::1".parse().unwrap()));
}

#[tokio::test]
async fn only_ipv6_is_still_usable_and_same_ip_votes_never_change_ippure_risk() {
    let primary = parse::ippure(r#"{"ip":"2001:db8::1","countryCode":"CN","region":"Shanghai","city":"Shanghai","fraudScore":14}"#).unwrap();
    let result = lookup_exit(|url| {
        std::future::ready(if url == Target::Exit.url() {
            primary.clone()
        } else {
            Report::default()
        })
    })
    .await;
    assert_eq!(result, primary);
    let mut backup = parse::response(
        Target::Exit,
        200,
        r#"{"ip":"2001:db8::1","country_code":"CN","region":"Guangdong","city":"Shenzhen","company":{"type":"hosting"}}"#,
    );
    backup.node = Some("Other".into());
    let combined = parse::combine(&[primary, backup.clone(), backup]);
    assert_eq!(combined.risk, Some(Risk::IpPure(14)));
    assert_eq!(combined.network, Some(Network::Hosting));
    assert_eq!(combined.node, None);
    assert_eq!(combined.city.as_deref(), Some("Shenzhen"));
    assert_eq!(combined.secondary_ipv6, None);
}

#[test]
fn service_id_preserves_legacy_json_and_validates_custom_slugs() {
    let expected = [
        (Target::GitHub, "github"),
        (Target::ChatGpt, "chatgpt"),
        (Target::Gemini, "gemini"),
        (Target::Claude, "claude"),
        (Target::Antigravity, "antigravity"),
        (Target::Google, "google"),
        (Target::Bilibili, "bilibili"),
        (Target::Spotify, "spotify"),
        (Target::YouTube, "youtube"),
        (Target::TikTok, "tiktok"),
        (Target::Discord, "discord"),
        (Target::Netflix, "netflix"),
        (Target::Disney, "disney"),
        (Target::Prime, "prime"),
    ];
    assert_eq!(expected.len(), Target::SERVICES.len());
    for (target, legacy) in expected {
        let id = ServiceId::Builtin(target);
        let serialized = serde_json::to_string(&id).unwrap();
        assert_eq!(serialized, format!(r#""{legacy}""#));
        let parsed: ServiceId = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, id);
        assert_eq!(id.as_str(), legacy);
    }

    assert!(serde_json::to_string(&ServiceId::EXIT).is_err());
    assert!(serde_json::from_str::<ServiceId>(r#""exit""#).is_err());
    assert!(serde_json::from_str::<ServiceId>(r#""unknown""#).is_err());

    let custom = ServiceId::custom("openai_api-v2").unwrap();
    assert_eq!(
        serde_json::to_string(&custom).unwrap(),
        r#""custom:openai_api-v2""#
    );
    assert_eq!(
        serde_json::from_str::<ServiceId>(r#""custom:openai_api-v2""#).unwrap(),
        custom
    );
    for bad in [
        "",
        "exit",
        "github",
        "MyApp",
        "bad:slug",
        "bad/slug",
        &"a".repeat(49),
    ] {
        assert!(!ServiceId::is_valid_custom_slug(bad), "should reject {bad}");
        assert!(ServiceId::custom(bad).is_err());
        assert!(serde_json::from_str::<ServiceId>(&format!(r#""custom:{bad}""#)).is_err());
    }

    assert_eq!(
        ServiceId::parse_lenient("ChatGPT"),
        Some(ServiceId::Builtin(Target::ChatGpt))
    );
    assert_eq!(
        ServiceId::parse_lenient("disney-plus"),
        Some(ServiceId::Builtin(Target::Disney))
    );
    assert_eq!(
        ServiceId::parse_lenient("prime-video"),
        Some(ServiceId::Builtin(Target::Prime))
    );
    assert_eq!(
        ServiceId::parse_lenient("custom:my-app"),
        Some(ServiceId::Custom("my-app".into()))
    );
}

#[test]
fn custom_service_validation_enforces_ssrf_and_budget_guardrails() {
    for preset in registry::starter_presets() {
        preset
            .validate()
            .unwrap_or_else(|e| panic!("preset {} invalid: {e}", preset.id));
    }
    let mut base = registry::starter_presets().remove(0);

    for bad_url in [
        "http://api.openai.com/",
        "https://localhost/test",
        "https://api.localhost/test",
        "https://127.0.0.1/test",
        "https://10.0.0.1/test",
        "https://172.16.0.1/test",
        "https://192.168.1.1/test",
        "https://100.64.0.1/test",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/test",
        "https://[fc00::1]/test",
        "https://[fe80::1]/test",
        "https://user:pass@api.openai.com/",
        "https://api.openai.com/#frag",
        "https://printer.local/",
        "https://metadata.internal/",
    ] {
        base.url = bad_url.into();
        assert!(
            base.validate().is_err(),
            "expected SSRF rejection for {bad_url}"
        );
    }
    base.url = "https://api.openai.com/v1/models".into();

    for bad_header in [
        "Host",
        "Proxy-Authorization",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Upgrade",
    ] {
        base.headers.clear();
        base.headers.insert(bad_header.into(), "evil".into());
        assert!(
            base.validate().is_err(),
            "expected header rejection for {bad_header}"
        );
    }
    base.headers.clear();

    base.body = Some("{}".into());
    base.method = HttpMethod::Get;
    assert!(base.validate().is_err());
    base.method = HttpMethod::Post;
    assert!(base.validate().is_ok());
    base.body = None;
    base.method = HttpMethod::Get;

    base.timeout_ms = 500;
    assert!(base.validate().is_err());
    base.timeout_ms = 20_000;
    assert!(base.validate().is_err());
    base.timeout_ms = 6_000;

    base.max_body_kb = 1024;
    assert!(base.validate().is_err());
    base.max_body_kb = 64;

    base.rules.available_regex = Some("[unclosed".into());
    assert!(base.validate().is_err());
    base.rules.available_regex = None;

    base.parser_js = Some("const x = 1;".into());
    assert!(base.validate().is_err());
    base.parser_js = Some("function parse(res) { return { support: 'available' }; }".into());
    assert!(base.validate().is_ok());
}

#[test]
fn custom_service_store_persists_crud_and_descriptors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(registry::CUSTOM_SERVICES_FILE);
    let mut store = CustomServiceStore::default();
    let preset = registry::starter_presets().remove(0);
    let saved = store.upsert(preset.clone())?;
    assert_eq!(saved.id, "openai-api");
    store.save_path(&path)?;

    let mut reloaded = CustomServiceStore::load_path(&path);
    assert_eq!(reloaded.list().len(), 1);
    assert!(
        reloaded
            .find(&ServiceId::Custom("openai-api".into()))
            .is_some()
    );
    assert!(reloaded.find_by_slug("custom:openai-api").is_some());

    let descriptors = registry::all_descriptors(&reloaded);
    assert_eq!(descriptors.len(), Target::SERVICES.len() + 1);
    assert_eq!(
        descriptors.last().unwrap().id,
        ServiceId::Custom("openai-api".into())
    );

    reloaded.toggle("custom:openai-api", false)?;
    assert!(reloaded.enabled().is_empty());
    reloaded.remove("openai-api")?;
    assert!(reloaded.list().is_empty());
    Ok(())
}

#[test]
fn custom_service_declarative_evaluator_matches_rules_and_regions() {
    let mut spec = registry::starter_presets()
        .into_iter()
        .find(|p| p.id == "perplexity")
        .unwrap();
    let headers = BTreeMap::new();

    let ok = executor::evaluate_custom_response(
        &spec,
        200,
        &spec.url,
        &headers,
        "h=www.perplexity.ai\nip=1.1.1.1\nloc=JP\n",
        42,
    );
    assert_eq!(ok.support, Support::Available);
    assert_eq!(ok.country.as_deref(), Some("JP"));
    assert_eq!(ok.ip.unwrap().to_string(), "1.1.1.1");
    assert_eq!(ok.delay_ms, Some(42));
    assert_eq!(ok.status_code, Some(200));

    let blocked = executor::evaluate_custom_response(
        &spec,
        200,
        &spec.url,
        &headers,
        "h=www.perplexity.ai\nip=127.0.0.1\nloc=HK\n",
        55,
    );
    assert_eq!(blocked.support, Support::Unsupported);
    assert_eq!(blocked.country.as_deref(), Some("HK"));
    assert_eq!(blocked.ip, None);

    spec.rules.region_regex = None;
    spec.rules.region_header = Some("cf-ipcountry".into());
    spec.rules.available_not_contains = vec!["captcha".into()];
    spec.rules.restricted_contains = vec!["captcha".into()];
    let mut hdrs = BTreeMap::new();
    hdrs.insert("cf-ipcountry".into(), "SG".into());
    let waf = executor::evaluate_custom_response(&spec, 200, &spec.url, &hdrs, "solve CAPTCHA", 19);
    assert_eq!(waf.support, Support::Restricted);
    assert_eq!(waf.country.as_deref(), Some("SG"));
}

#[test]
fn custom_service_quickjs_parser_sandbox_and_timeout() {
    let mut spec = registry::starter_presets().remove(0);
    spec.parser_js = Some(
        r#"function parse(res) {
            if (!Object.isFrozen(res) || !Object.isFrozen(res.headers)) {
                return { support: "failed", detail: "not-frozen" };
            }
            try { res.status = 999; } catch (_) {}
            if (res.status !== 200) return { support: "failed", detail: "mutated" };
            return {
                support: "available",
                region: "jp",
                ip: "1.1.1.1",
                detail: "via-js"
            };
        }"#
        .into(),
    );
    spec.validate().unwrap();
    let headers = BTreeMap::new();
    let report = executor::evaluate_custom_response(&spec, 200, &spec.url, &headers, "ok", 31);
    assert_eq!(report.support, Support::Available);
    assert_eq!(report.country.as_deref(), Some("JP"));
    assert_eq!(report.ip.unwrap().to_string(), "1.1.1.1");
    assert_eq!(report.detail.as_deref(), Some("via-js"));
    assert_eq!(report.status_code, Some(200));
    assert_eq!(report.delay_ms, Some(31));

    // Private IPs returned by JS parser must be dropped.
    spec.parser_js =
        Some(r#"function parse(res) { return { support: "available", ip: "127.0.0.1" }; }"#.into());
    let filtered = executor::evaluate_custom_response(&spec, 200, &spec.url, &headers, "", 10);
    assert_eq!(filtered.support, Support::Available);
    assert_eq!(filtered.ip, None);

    // Infinite loops must be aborted by QuickJS interrupt handler.
    spec.parser_js = Some("function parse(res) { while (true) {} }".into());
    let started = std::time::Instant::now();
    let timed_out = executor::evaluate_custom_response(&spec, 200, &spec.url, &headers, "", 10);
    assert_eq!(timed_out.support, Support::Failed);
    assert_eq!(timed_out.detail.as_deref(), Some("parser-error"));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn custom_service_quickjs_parser_deep_freezes_res_json() {
    let mut spec = registry::starter_presets().remove(0);
    spec.parser_js = Some(
        r#"function parse(res) {
            "use strict";
            if (!Object.isFrozen(res)
                || !Object.isFrozen(res.headers)
                || !Object.isFrozen(res.json)
                || !Object.isFrozen(res.json.nested)
                || !Object.isFrozen(res.json.nested.items)
                || !Object.isFrozen(res.json.nested.items[1])) {
                return { support: "failed", detail: "not-deep-frozen" };
            }
            let threw = 0;
            try { res.json.nested.flag = false; } catch (_) { threw++; }
            try { res.json.nested.items.push(99); } catch (_) { threw++; }
            try { res.json.nested.items[1].region = "CN"; } catch (_) { threw++; }
            if (threw !== 3 || res.json.nested.flag !== true || res.json.nested.items.length !== 2 || res.json.nested.items[1].region !== "JP") {
                return { support: "failed", detail: "mutated" };
            }
            return {
                support: "available",
                region: res.json.nested.items[1].region,
                detail: "deep-frozen-ok"
            };
        }"#
        .into(),
    );
    spec.validate().unwrap();
    let headers = BTreeMap::from([("content-type".into(), "application/json".into())]);
    let body = r#"{"nested":{"flag":true,"items":[1,{"region":"JP"}]}}"#;
    let report = executor::evaluate_custom_response(&spec, 200, &spec.url, &headers, body, 15);
    assert_eq!(report.support, Support::Available);
    assert_eq!(report.country.as_deref(), Some("JP"));
    assert_eq!(report.detail.as_deref(), Some("deep-frozen-ok"));
}

#[test]
fn google_cn_derivation_antigravity_override_and_blocked_regions() {
    let gem_cn = parse::response(Target::Gemini, 200, r#"prefix,2,1,200,"CHN",suffix"#);
    let gem_hk = parse::response(Target::Gemini, 200, r#"prefix,2,1,200,"HKG",suffix"#);
    let gem_jp = parse::response(Target::Gemini, 200, r#"prefix,2,1,200,"JPN",suffix"#);
    assert_eq!(gem_hk.country.as_deref(), Some("HK"));
    assert_eq!(gem_hk.support, Support::Unsupported);
    assert_eq!(
        parse::response(Target::ChatGpt, 200, "loc=CN\nip=1.1.1.1").support,
        Support::Unsupported
    );
    assert_eq!(
        parse::response(Target::ChatGpt, 200, "loc=HK\nip=1.1.1.1").support,
        Support::Unsupported
    );

    let yt_cn = Report {
        support: Support::Unsupported,
        country: Some("CN".into()),
        ..Report::default()
    };
    assert_eq!(
        executor::derive_google_cn(Some(&gem_cn), None),
        (Some("CN".into()), Some(true))
    );
    assert_eq!(
        executor::derive_google_cn(None, Some(&yt_cn)),
        (Some("CN".into()), Some(true))
    );
    assert_eq!(
        executor::derive_google_cn(Some(&gem_jp), Some(&yt_cn)),
        (Some("JP".into()), Some(false))
    );

    let mut ag = Report {
        support: Support::Reachable,
        ..Report::default()
    };
    executor::apply_google_geo_to_antigravity(&mut ag, Some("CN"), Some(true));
    assert_eq!(ag.support, Support::Unsupported);
    assert_eq!(ag.country.as_deref(), Some("CN"));
    assert_eq!(ag.detail.as_deref(), Some("google-cn"));

    let mut ag_ok = Report {
        support: Support::Reachable,
        ..Report::default()
    };
    executor::apply_google_geo_to_antigravity(&mut ag_ok, Some("JP"), Some(false));
    assert_eq!(ag_ok.support, Support::Available);
    assert_eq!(ag_ok.country.as_deref(), Some("JP"));
}

#[test]
fn probe_pool_injects_four_hidden_slots_and_authenticated_listeners() -> Result<()> {
    let pool = ProbePool::new()?;
    assert_eq!(pool.slots().len(), pool::SLOT_COUNT);
    let ports: std::collections::HashSet<u16> = pool.slots().iter().map(|s| s.port).collect();
    assert_eq!(ports.len(), pool::SLOT_COUNT);
    for spec in pool.slots() {
        assert!(pool::is_internal_probe_group(&spec.group));
        assert!(pool::is_internal_probe_listener(&spec.listener));
        assert!(spec.proxy_url().starts_with("http://club-probe-"));
    }
    assert!(!pool::is_internal_probe_group("Proxy"));
    assert!(!pool::is_internal_probe_listener("mixed"));

    let mut cfg = json!({
        "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["NodeA"]}],
        "listeners": [{"name": "user-in", "type": "http", "port": 9999}]
    });
    pool.inject_into_runtime(&mut cfg);
    pool.inject_into_runtime(&mut cfg);

    let groups = cfg["proxy-groups"].as_array().unwrap();
    let listeners = cfg["listeners"].as_array().unwrap();
    assert_eq!(groups.len(), 1 + pool::SLOT_COUNT);
    assert_eq!(listeners.len(), 1 + pool::SLOT_COUNT);
    for i in 0..pool::SLOT_COUNT {
        let g = &groups[1 + i];
        assert_eq!(g["hidden"], json!(true));
        assert_eq!(g["include-all"], json!(true));
        assert_eq!(g["empty-fallback"], json!("DIRECT"));
        let l = &listeners[1 + i];
        assert_eq!(l["listen"], json!("127.0.0.1"));
        assert_eq!(l["proxy"], g["name"]);
        assert_eq!(l["users"].as_array().unwrap().len(), 1);
    }

    pool.mark_faulty_listeners(&[json!({"service": pool.slots()[0].listener})]);
    Ok(())
}

#[test]
fn node_probe_cache_persists_evaluates_filters_and_snapshots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(cache::PROBE_CACHE_FILE);
    let mut store = NodeProbeCache::default();
    let now = 1_700_000_000_000i64;
    let custom_id = ServiceId::Custom("openai-api".into());

    store.record_delay("prof1", "JP-01", 85, now);
    store.record_exit(
        "prof1",
        "JP-01",
        &Report {
            support: Support::Available,
            ip: Some("1.1.1.1".parse().unwrap()),
            country: Some("JP".into()),
            network: Some(Network::Residential),
            risk: Some(Risk::IpPure(15)),
            ..Report::default()
        },
        now,
    );
    store.record_service(
        "prof1",
        "JP-01",
        ServiceId::Builtin(Target::Gemini),
        &Report {
            support: Support::Available,
            country: Some("JP".into()),
            ..Report::default()
        },
        now,
    );
    store.record_service(
        "prof1",
        "JP-01",
        ServiceId::Builtin(Target::ChatGpt),
        &Report {
            support: Support::Available,
            country: Some("JP".into()),
            ..Report::default()
        },
        now,
    );
    store.record_service(
        "prof1",
        "JP-01",
        custom_id.clone(),
        &Report {
            support: Support::Available,
            ..Report::default()
        },
        now,
    );

    // CN-routed node ("送中")
    store.record_delay("prof1", "US-CN", 120, now);
    store.record_service(
        "prof1",
        "US-CN",
        ServiceId::Builtin(Target::Gemini),
        &Report {
            support: Support::Unsupported,
            country: Some("CN".into()),
            ..Report::default()
        },
        now,
    );
    store.record_service(
        "prof1",
        "US-CN",
        ServiceId::Builtin(Target::ChatGpt),
        &Report {
            support: Support::Available,
            country: Some("US".into()),
            ..Report::default()
        },
        now,
    );
    store.record_service(
        "prof1",
        "US-CN",
        custom_id.clone(),
        &Report {
            support: Support::Available,
            ..Report::default()
        },
        now,
    );

    store.save_path(&path)?;
    let mut reloaded = NodeProbeCache::load_path(&path);

    let criteria = NodeFilterCriteria {
        no_google_cn: true,
        services: vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
            custom_id.clone(),
        ],
        max_risk: Some(30),
        max_delay_ms: Some(200),
        allowed_networks: vec![Network::Residential],
        max_age_sec: Some(600),
        ..Default::default()
    };
    assert_eq!(
        reloaded.evaluate("prof1", "JP-01", &criteria, now + 10_000),
        Some(true)
    );
    assert_eq!(
        reloaded.evaluate("prof1", "US-CN", &criteria, now + 10_000),
        Some(false)
    );
    assert_eq!(
        reloaded.evaluate("prof1", "MISSING", &criteria, now + 10_000),
        None
    );
    // Expired beyond max_age_sec -> None (needs re-probe)
    assert_eq!(
        reloaded.evaluate("prof1", "JP-01", &criteria, now + 700_000),
        None
    );

    let candidates = vec!["US-CN".into(), "JP-01".into(), "MISSING".into()];
    assert_eq!(
        reloaded.filter_nodes("prof1", &candidates, &criteria, now + 10_000),
        vec!["JP-01".to_owned()]
    );

    let purity_m = reloaded.to_purity_measurement("prof1", "JP-01", 60_000, now + 10_000);
    assert!(purity_m.is_some());
    assert_eq!(purity_m.unwrap().exit.risk, Some(Risk::IpPure(15)));

    let presets = registry::starter_presets();
    let snap = reloaded.to_js_snapshot("prof1", &presets);
    assert_eq!(snap["nodes"]["JP-01"]["googleCn"], json!(false));
    assert_eq!(snap["nodes"]["US-CN"]["googleCn"], json!(true));
    assert_eq!(
        snap["nodes"]["JP-01"]["services"]["custom:openai-api"]["support"],
        json!("available")
    );

    assert_eq!(reloaded.prune_older_than(500, now + 1_000), 2);
    assert!(reloaded.get("prof1", "JP-01").is_none());
    Ok(())
}

#[test]
fn pinned_stamp_ignores_route_version_changes_on_same_epoch() {
    let stamp = json!({"running": true, "epoch": 7, "version": 10});
    let same_epoch = json!({"running": true, "epoch": 7, "version": 42});
    let diff_epoch = json!({"running": true, "epoch": 8, "version": 42});
    let stopped = json!({"running": false, "epoch": 7, "version": 42});
    assert!(selected::check_pinned_stamp(&same_epoch, &stamp).is_ok());
    assert!(selected::check_pinned_stamp(&diff_epoch, &stamp).is_err());
    assert!(selected::check_pinned_stamp(&same_epoch, &stopped).is_err());
}
