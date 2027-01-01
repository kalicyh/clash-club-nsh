use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn fetch(proxy: u16, target: u16) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await?;
    let host = format!("localhost:{target}");
    let request = format!(
        "POST http://{host}/private?token=secret HTTP/1.1\r\nHost: {host}\r\nCookie: private\r\nContent-Length: 4\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nping"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    Ok(buf)
}

async fn send(server: &TcpListener, proxy: u16, status: u16) -> Result<()> {
    let answer = async {
        let (mut stream, _) = server.accept().await?;
        let mut data = vec![];
        while !data.ends_with(b"ping") {
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await?;
            ensure!(n > 0 && data.len() < 8192, "test request unreadable");
            data.extend_from_slice(&buf[..n]);
        }
        stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nSet-Cookie: secret\r\nConnection: close\r\n\r\nsecret").as_bytes()).await?;
        Ok(())
    };
    let target = server.local_addr()?.port();
    let ((), bytes) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(answer, fetch(proxy, target))
    })
    .await??;
    assert!(bytes.ends_with(b"secret"));
    Ok(())
}

async fn read(rec: &mut Recorder, q: Query) -> Result<Arc<Report>> {
    rec.request(rec.id, q)?;
    timeout(Duration::from_secs(3), rec.next())
        .await?
        .context("session stopped")?
}

async fn closed(port: u16) -> Result<()> {
    timeout(Duration::from_secs(2), async {
        while TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires bundled Concord"]
async fn loopback_mitm_isolated_pages_timings_connections_and_both_bodies() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let target = server.local_addr()?.port();
    let mut rec = Recorder::start(storage::assets()?, target)?;
    let initial = timeout(Duration::from_secs(5), rec.next())
        .await?
        .unwrap()?;
    let port = initial.port;
    assert!(initial.rows.is_empty());
    assert!(rec.request(Uuid::new_v4(), Query::Detail(1)).is_err());
    let other = TcpListener::bind("127.0.0.1:0").await?;
    let _ = timeout(
        Duration::from_secs(1),
        fetch(port, other.local_addr()?.port()),
    )
    .await;
    assert!(
        timeout(Duration::from_millis(60), other.accept())
            .await
            .is_err()
    );
    for n in 0..7 {
        send(&server, port, if n == 6 { 404 } else { 201 }).await?
    }
    let page = read(
        &mut rec,
        Query::Page {
            before: None,
            errors: false,
        },
    )
    .await?;
    assert_eq!(page.rows.len(), 6);
    assert!(page.rows[0].summary.contains("404"));
    let older = read(
        &mut rec,
        Query::Page {
            before: Some(page.next.unwrap()),
            errors: false,
        },
    )
    .await?;
    assert_eq!(older.rows.len(), 1);
    assert!(!page.rows.contains(&older.rows[0]));
    assert!(
        read(&mut rec, Query::Detail(page.rows[0].id))
            .await
            .is_err()
    );
    let errors = read(
        &mut rec,
        Query::Page {
            before: None,
            errors: true,
        },
    )
    .await?;
    assert_eq!(errors.rows.len(), 1);
    let entry = &errors.rows[0];
    let id = entry.id;
    let conn = read(&mut rec, Query::Connection(entry.connection.unwrap())).await?;
    assert_eq!(conn.rows[0].id, id);
    let detail = read(&mut rec, Query::Detail(id)).await?;
    assert!(detail.note.contains("首字节"));
    let bodies = read(&mut rec, Query::Bodies(id)).await?;
    assert!(bodies.note.contains("4 B") && bodies.note.contains("6 B"));
    for report in [page, older, errors, conn, detail, bodies] {
        for text in [report.title.as_str(), &report.note, &report.rows[0].summary] {
            assert!(
                !["private", "secret", "Cookie", "ping"]
                    .iter()
                    .any(|key| text.contains(key))
            );
        }
    }
    drop(rec);
    closed(port).await
}

#[tokio::test]
#[ignore = "requires bundled Concord"]
async fn loopback_mitm_recorder_expires_without_queries() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let mut rec = Recorder::with_timeout(
        config::core::binary(&storage::assets()?)?,
        server.local_addr()?.port(),
        Duration::from_secs(2),
    )?;
    let first = rec.next().await.context("startup timeout")??;
    assert!(timeout(Duration::from_secs(4), rec.next()).await?.is_none());
    closed(first.port).await
}

#[tokio::test]
#[ignore = "requires bundled Concord"]
async fn loopback_mitm_retries_a_claimed_port_before_publishing_it() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let target = server.local_addr()?.port();
    let occupied = reserve(target)?;
    let first = occupied.local_addr()?.port();
    let binary = config::core::binary(&storage::assets()?)?;
    let (inspector, actual, health) = open(binary, target, occupied.try_clone()?).await?;
    assert_ne!(actual, first);
    assert!(healthy(&health.snapshot));
    send(&server, actual, 201).await?;
    drop(inspector);
    closed(actual).await?;
    assert!(TcpStream::connect(("127.0.0.1", first)).await.is_ok());
    Ok(())
}
