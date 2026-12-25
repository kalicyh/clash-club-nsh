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
    let request = |id| Request {
        id,
        targets: vec![Target::ChatGpt],
        pid: 1,
        revision: 1,
    };
    let mut worker = Worker::default();
    worker.start(request(10), Some((api, port)), events.clone(), None);
    let (socket, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
    let mut peer = BufReader::new(socket);
    let mut line = String::new();
    peer.read_line(&mut line).await?;
    assert_eq!(line, "CONNECT chat.openai.com:443 HTTP/1.1\r\n");
    worker.start(request(11), None, events, None);
    let _ = peer
        .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
        .await;
    let Some(Event::Probe(11, Target::ChatGpt, report)) =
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
    let batch = |items: &[Target]| Request {
        id: 10,
        targets: items.to_vec(),
        pid: 1,
        revision: 1,
    };
    let mut worker = Worker::default();
    worker.start(
        batch(&Target::SERVICES[..4]),
        runtime.clone(),
        events.clone(),
        None,
    );
    let mut sockets = vec![];
    for _ in 0..4 {
        sockets.push(timeout(Duration::from_secs(5), listener.accept()).await??.0);
    }
    worker.start(batch(&Target::SERVICES[4..]), runtime, events, None);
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
    let targets: Vec<_> = std::iter::once(Target::Exit)
        .chain(Target::SERVICES)
        .collect();
    let count = targets.len();
    worker.start(
        Request {
            id: 1,
            targets,
            pid: core.id().unwrap(),
            revision: 1,
        },
        Some((core.api.clone(), port)),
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
