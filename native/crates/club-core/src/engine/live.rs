//! One connection subscription survives view changes while recording is enabled.
use super::{
    api::{Connection, Connections, Metadata, Summary},
    process::rpc::{Rpc, Subscription},
    usage::{Meter, Reading, Recorder},
};
use crate::config::{array, now, string};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::{Instant, timeout};

const CONNECTION_BATCH_MS: u64 = 30;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Delta {
    counters: Vec<Counter>,
    closed: Vec<u64>,
    ended: Vec<Value>,
}

// The RPC reader already decoded these objects. Re-deserializing Vec<Value>
// would allocate a second JSON tree for every connection in a snapshot.
fn take_opened(value: &mut Value) -> Result<Vec<Value>> {
    let key = if value.get("connections").is_some() {
        "connections"
    } else {
        "opened"
    };
    match value.get_mut(key).map(Value::take) {
        None => Ok(Vec::new()),
        Some(Value::Array(rows)) => Ok(rows),
        _ => anyhow::bail!("连接列表无效"),
    }
}
#[derive(Deserialize)]
struct Counter {
    id: u64,
    upload: u64,
    download: u64,
}

enum Row {
    Meter(Meter),
    Detail(i64, Box<Connection>),
}

impl Row {
    fn opened(v: &mut Value, details: bool) -> Result<(u64, Self)> {
        let id = v["id"].as_u64().context("连接编号缺失")?;
        let start = v["start"].as_i64().context("连接时间缺失")?;
        let time = chrono::DateTime::from_timestamp_millis(start).context("连接时间无效")?;
        let upload = v["upload"].as_u64().unwrap_or_default();
        let download = v["download"].as_u64().unwrap_or_default();
        fn take(v: &mut Value, key: &str) -> String {
            match v.get_mut(key).map(Value::take) {
                Some(Value::String(s)) => s,
                _ => String::new(),
            }
        }
        let host = take(v, "host");
        let process = take(v, "process");
        let source = take(v, "sourceIp");
        if !details {
            let outbound = array(v, "chains")
                .iter()
                .find_map(Value::as_str)
                .unwrap_or("DIRECT");
            let meter = Meter {
                id: id.to_string().into(),
                start,
                upload,
                download,
                outbound: outbound.into(),
                host: if host.is_empty() {
                    take(v, "destinationIp")
                } else {
                    host
                }
                .into(),
                process: process.into(),
                source: source.into(),
            };
            return Ok((id, Self::Meter(meter)));
        }
        let port = |k: &str| v[k].as_u64().map(|n| n.to_string()).unwrap_or_default();
        let source_port = port("sourcePort");
        let destination_port = port("destinationPort");
        let chains = match v.get_mut("chains").map(Value::take) {
            Some(Value::Array(nodes)) => nodes
                .into_iter()
                .filter_map(|n| match n {
                    Value::String(name) => Some(name),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let row = Connection {
            id: id.to_string(),
            start: time.to_rfc3339(),
            upload,
            download,
            rule: take(v, "rule"),
            rule_payload: take(v, "rulePayload"),
            chains,
            metadata: Metadata {
                network: take(v, "network"),
                kind: take(v, "inboundType"),
                source_ip: source,
                source_port,
                destination_ip: take(v, "destinationIp"),
                destination_port,
                host,
                process,
                process_path: take(v, "processPath"),
            },
            diagnostics: super::diagnostics::connection(v),
        };
        Ok((id, Self::Detail(start, Box::new(row))))
    }

    fn compact(&mut self) {
        let Self::Detail(start, row) = self else {
            return;
        };
        let metadata = &mut row.metadata;
        let host = if metadata.host.is_empty() {
            &mut metadata.destination_ip
        } else {
            &mut metadata.host
        };
        *self = Self::Meter(Meter {
            id: std::mem::take(&mut row.id).into(),
            start: *start,
            upload: row.upload,
            download: row.download,
            host: std::mem::take(host).into(),
            process: std::mem::take(&mut metadata.process).into(),
            source: std::mem::take(&mut metadata.source_ip).into(),
            outbound: row
                .chains
                .first_mut()
                .map_or_else(|| "DIRECT".into(), |v| std::mem::take(v).into()),
        })
    }

    fn id(&self) -> &str {
        match self {
            Self::Meter(m) => &m.id,
            Self::Detail(_, row) => &row.id,
        }
    }

    fn reading(&self) -> Reading<'_> {
        match self {
            Self::Meter(m) => Reading::from(m),
            Self::Detail(_, row) => Reading::from(row.as_ref()),
        }
    }

    fn counters(&mut self, c: &Counter) {
        match self {
            Self::Meter(m) => (m.upload, m.download) = (c.upload, c.download),
            Self::Detail(_, row) => (row.upload, row.download) = (c.upload, c.download),
        }
    }
}

pub(super) struct Live {
    rpc: Rpc,
    feed: Option<Subscription>,
    rows: BTreeMap<u64, Row>,
    details: bool,
    restore_pending: bool,
    pub routes: tokio::sync::watch::Sender<super::probe::Routes>,
    pub record: bool,
    pub dirty: bool,
    session: String,
    pub ledger: [u64; 2],
    pub last_end: String,
    pub interruptions: u64,
    pub audit_pending: bool,
    next_audit: Instant,
    next_resync: Instant,
    resync_backoff: Duration,
}

impl Live {
    pub async fn start(rpc: Rpc, mut db: Option<&mut Recorder>, details: bool) -> Result<Self> {
        let now_instant = Instant::now();
        let mut live = Self {
            rpc,
            feed: None,
            rows: BTreeMap::new(),
            details,
            restore_pending: false,
            routes: tokio::sync::watch::Sender::default(),
            record: db.is_some(),
            dirty: true,
            session: uuid::Uuid::new_v4().to_string(),
            ledger: [0; 2],
            last_end: String::new(),
            interruptions: 0,
            audit_pending: false,
            next_audit: now_instant + Duration::from_secs(5),
            next_resync: now_instant,
            resync_backoff: Duration::from_secs(1),
        };
        let result = async {
            if let Some(db) = db.as_deref_mut() {
                db.detail = [0; 2];
                live.audit(db).await?;
            }
            live.resync(db).await
        }
        .await;
        if let Err(error) = result {
            let _ = live.stop_meter().await;
            return Err(error);
        }
        Ok(live)
    }

    pub async fn resync(&mut self, db: Option<&mut Recorder>) -> Result<()> {
        self.feed = None;
        let counters = self.record || self.details;
        let mut feed = timeout(
            Duration::from_secs(2),
            self.rpc.subscribe(
                "connection.watch",
                json!({"counters":counters,"maxBatchMs":CONNECTION_BATCH_MS}),
            ),
        )
        .await??;
        self.apply(feed.snapshot.take(), db, true)?;
        self.feed = Some(feed);
        self.restore_pending = false;
        self.dirty = self.details;
        self.resync_backoff = Duration::from_secs(1);
        self.next_resync = Instant::now();
        Ok(())
    }

    pub async fn view(&mut self, details: bool) -> Result<()> {
        self.dirty = false;
        if self.details != details {
            self.details = details;
            // A route-only probe does not request running counters. It has
            // no recording baseline to preserve when moving to the table.
            if !self.record {
                return self.resync(None).await;
            }
            if !details {
                self.rows.values_mut().for_each(Row::compact);
            }
            self.restore_pending = details && !self.rows.is_empty();
        }
        if self.restore_pending {
            self.restore_details().await?;
        }
        self.dirty = details;
        Ok(())
    }

    // A second watch is used only for its initial metadata snapshot and
    // immediately cancelled. Never interrupt or advance the accounting feed:
    // opens, final counters and closes queued during this call still apply.
    async fn restore_details(&mut self) -> Result<()> {
        let mut snapshot = timeout(
            Duration::from_secs(2),
            self.rpc
                .subscribe("connection.watch", json!({"counters":false})),
        )
        .await??
        .snapshot;
        for mut entry in take_opened(&mut snapshot)? {
            let Some(Row::Meter(m)) = entry["id"].as_u64().and_then(|id| self.rows.get(&id)) else {
                continue;
            };
            let (id, mut row) = Row::opened(&mut entry, true)?;
            if entry["start"].as_i64() == Some(m.start) {
                row.counters(&Counter {
                    id,
                    upload: m.upload,
                    download: m.download,
                });
                self.rows.insert(id, row);
            }
        }
        self.restore_pending = false;
        self.dirty = true;
        Ok(())
    }

    pub fn connected(&self) -> bool {
        self.feed.is_some()
    }

    pub fn open_count(&self) -> Option<usize> {
        self.connected().then_some(self.rows.len())
    }

    pub async fn next(&mut self) -> Result<Vec<Value>> {
        let Some(feed) = &mut self.feed else {
            // The service's persistent timer drives retries even if select cancels this future.
            return std::future::pending().await;
        };
        let result = feed.next().await;
        if result.is_err() {
            self.feed = None;
            self.interruptions += 1;
        }
        result
    }

    pub fn apply(&mut self, mut value: Value, db: Option<&mut Recorder>, full: bool) -> Result<()> {
        let entries = take_opened(&mut value)?;
        let delta: Delta = serde_json::from_value(value)?;
        if full {
            self.rows.clear();
        }
        let observe = self.routes.receiver_count() > 0;
        let mut opened_ids = Vec::with_capacity(if self.record { entries.len() } else { 0 });
        for mut opened in entries {
            let (id, mut row) = Row::opened(&mut opened, self.details || observe)?;
            if let Some(reason) = opened["failure"]["kind"].as_str() {
                self.last_end = super::diagnostics::failure(id, reason);
            }
            if observe && let Row::Detail(_, c) = &row {
                self.routes.send_if_modified(|routes| routes.observe(c));
            }
            if !self.details {
                row.compact();
            }
            if self.record {
                opened_ids.push(id);
            }
            self.rows.insert(id, row);
        }
        for c in &delta.counters {
            if let Some(row) = self.rows.get_mut(&c.id) {
                row.counters(c);
            }
        }
        if let Some(db) = db.filter(|_| self.record) {
            // A repeated id reads the same final totals twice, so the second
            // delta is zero. No per-frame set or scan of unrelated rows.
            let changed = opened_ids
                .into_iter()
                .chain(delta.counters.iter().map(|c| c.id));
            db.changed(
                changed.filter_map(|id| self.rows.get(&id).map(Row::reading)),
                delta
                    .closed
                    .iter()
                    .filter_map(|id| self.rows.get(id).map(Row::id)),
                now(),
                full,
            )?;
        }
        for end in delta.ended {
            if matches!(string(&end, "reason"), "timeout" | "reset" | "error") {
                self.last_end = super::diagnostics::failure(
                    end["id"].as_u64().unwrap_or_default(),
                    string(&end, "reason"),
                );
            }
        }
        for id in delta.closed {
            self.rows.remove(&id);
        }
        self.dirty = self.details && !self.restore_pending;
        Ok(())
    }

    pub fn snapshot(&mut self, s: Summary) -> Connections {
        self.dirty = false;
        let mut connections = Vec::with_capacity(self.rows.len());
        for row in self.rows.values() {
            if let Row::Detail(_, value) = row {
                connections.push(value.as_ref().clone());
            }
        }
        Connections {
            connections,
            memory: s.memory,
            upload_total: s.upload_total,
            download_total: s.download_total,
        }
    }

    pub fn has_ledger(&self) -> bool {
        self.record
            && ["usage.take", "usage.ack", "usage.stop"]
                .iter()
                .all(|m| self.rpc.supports(m))
    }
    async fn audit(&mut self, db: &mut Recorder) -> Result<bool> {
        if !self.has_ledger() {
            db.flush(now())?;
            return Ok(false);
        }
        let batch = self.rpc.call("usage.take", json!({})).await?;
        let id = batch["id"].as_u64().context("流量批次无效")?;
        if id == 0 {
            db.flush(now())?;
            return Ok(false);
        }
        let mut bytes = [0u64; 2];
        for row in array(&batch, "entries") {
            bytes[0] += row["up"].as_u64().context("上行流量无效")?;
            bytes[1] += row["down"].as_u64().context("下行流量无效")?;
        }
        if db.audit(&self.session, id, bytes, now())? {
            self.ledger[0] += bytes[0];
            self.ledger[1] += bytes[1];
        }
        self.rpc.call("usage.ack", json!({"id":id})).await?;
        Ok(true)
    }

    pub async fn check(&mut self, mut db: Option<&mut Recorder>) -> Result<()> {
        let now_instant = Instant::now();
        if !self.connected()
            && now_instant >= self.next_resync
            && self.resync(db.as_deref_mut()).await.is_err()
        {
            self.next_resync = Instant::now() + self.resync_backoff;
            self.resync_backoff = (self.resync_backoff * 2).min(Duration::from_secs(30));
        }
        if self.restore_pending && self.connected() && Instant::now() >= self.next_resync {
            if self.restore_details().await.is_err() {
                self.next_resync = Instant::now() + self.resync_backoff;
                self.resync_backoff = (self.resync_backoff * 2).min(Duration::from_secs(30));
            } else {
                self.resync_backoff = Duration::from_secs(1);
            }
        }
        if self.record
            && let Some(db) = db
            && Instant::now() >= self.next_audit
        {
            self.next_audit = Instant::now() + Duration::from_secs(5);
            // A delayed ledger or lost ack must not suspend source-IP accounting.
            self.audit_pending = !matches!(
                timeout(Duration::from_secs(2), self.audit(db)).await,
                Ok(Ok(_))
            );
            if self.audit_pending {
                db.flush(now())?;
            }
        }
        Ok(())
    }

    pub async fn finish(&mut self, db: &mut Recorder) -> Result<()> {
        if !self.record {
            return Ok(());
        }
        // Allow one batch plus scheduling slack for queued closes. Continuous
        // traffic must not keep restarting the wait before the final snapshot.
        let window = Duration::from_millis(CONNECTION_BATCH_MS + 5);
        let deadline = Instant::now() + 2 * window;
        while Instant::now() < deadline
            && let Ok(Ok(rows)) =
                tokio::time::timeout_at(deadline.min(Instant::now() + window), self.next()).await
        {
            for row in rows {
                self.apply(row, Some(db), false)?;
            }
        }
        self.resync(Some(db)).await?;
        db.flush(now())?;
        if self.has_ledger() {
            for _ in 0..8 {
                if !self.audit(db).await? {
                    break;
                }
            }
        }
        Ok(())
    }

    pub async fn stop_meter(&self) -> Result<()> {
        if self.has_ledger() {
            timeout(
                Duration::from_millis(500),
                self.rpc.call("usage.stop", json!({})),
            )
            .await??;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::loopback::*;
    use crate::engine::usage::{Dimension, Range};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn compact_and_visible_rows_preserve_the_same_meter_dimensions() -> Result<()> {
        for host in ["", "example.invalid"] {
            let input = json!({
                "id": 91, "start": 1200, "upload": 22, "download": 3, "host": host,
                "destinationIp": "192.0.2.4", "sourceIp": "::1", "process": "app",
                "chains": ["node", "group"], "network": "tcp", "rule": "Match",
                "sourcePort": 5555, "processPath": "/tmp/app", "dnsQueries": [1, 2]
            });
            for details in [true, false] {
                let (_, mut row) = Row::opened(&mut input.clone(), details)?;
                row.compact();
                let Row::Meter(m) = row else {
                    panic!("retained connection detail")
                };
                assert_eq!((&*m.id, m.start, m.upload, m.download), ("91", 1200, 22, 3));
                assert_eq!(
                    (&*m.source, &*m.process, &*m.outbound),
                    ("::1", "app", "node")
                );
                assert_eq!(&*m.host, if host.is_empty() { "192.0.2.4" } else { host });
            }
        }
        Ok(())
    }

    #[test]
    fn partial_counters_keep_other_baselines_and_audit_replays_are_idempotent() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = now();
        let mut db = Recorder::open(&tmp.path().join("usage.db"), t)?;
        let row = |id, upload| {
            Row::opened(&mut json!({"id":id,"start":t,"upload":upload}), false).map(|r| r.1)
        };
        db.changed(
            [&row(1, 1)?, &row(2, 2)?].into_iter().map(Row::reading),
            std::iter::empty(),
            t,
            true,
        )?;
        db.changed(
            [&row(1, 5)?].into_iter().map(Row::reading),
            ["1"].into_iter(),
            t,
            false,
        )?;
        db.changed(
            [&row(2, 6)?].into_iter().map(Row::reading),
            std::iter::empty(),
            t,
            false,
        )?;
        db.changed(
            [&row(2, 6)?].into_iter().map(Row::reading),
            std::iter::empty(),
            t,
            true,
        )?;
        assert_eq!(db.detail, [11, 0]);
        assert!(db.audit("a", 1, [11, 0], t)?);
        assert!(!db.audit("a", 1, [11, 0], t)?);
        assert!(db.audit("b", 1, [11, 0], t)?);
        assert_eq!(db.report(Range::Hour, Dimension::Source, t)?.upload, 11);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn loopback_restoring_details_does_not_advance_the_accounting_feed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (core, port) = start(tmp.path(), json!({"rules":["MATCH,DIRECT"]})).await?;
        let mut db = Recorder::open(&tmp.path().join("usage.db"), now())?;
        let mut live = Live::start(core.api.ipc()?.clone(), Some(&mut db), false).await?;
        let feed = live.feed.as_ref().unwrap().id();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        timeout(Duration::from_secs(10), async {
            let (mut a, mut b) = pair(port, &target).await?;
            a.write_all(&[1; 32]).await?;
            b.read_exact(&mut [0; 32]).await?;
            while db.detail[0] < 32 {
                for event in live.next().await? {
                    live.apply(event, Some(&mut db), false)?;
                }
            }
            assert!(live.rows.values().all(|r| matches!(r, Row::Meter(_))));
            // Leave final totals for a short connection and more bytes on
            // the long one queued while the UI fetches its own snapshot.
            let (mut x, mut y) = pair(port, &target).await?;
            y.write_all(&[2; 128]).await?;
            x.read_exact(&mut [0; 128]).await?;
            drop((x, y));
            a.write_all(&[1; 64]).await?;
            b.read_exact(&mut [0; 64]).await?;
            live.view(true).await?;
            assert_eq!(live.feed.as_ref().unwrap().id(), feed);
            let snapshot = live.snapshot(Summary::default());
            assert_eq!(snapshot.connections.len(), 1);
            let row = &snapshot.connections[0];
            assert_eq!(row.upload, 32);
            assert_eq!(
                row.metadata.destination_port,
                target.local_addr()?.port().to_string()
            );
            assert_eq!(db.detail, [32, 0]);
            live.view(false).await?;
            drop((a, b));
            while !live.rows.is_empty() || db.detail[1] < 128 {
                for event in live.next().await? {
                    live.apply(event, Some(&mut db), false)?;
                }
            }
            anyhow::Ok(())
        })
        .await??;
        live.finish(&mut db).await?;
        live.stop_meter().await?;
        assert_eq!(db.detail, [96, 128]);
        assert_eq!(live.ledger, db.detail);
        core.stop().await
    }

    #[tokio::test]
    #[ignore = "requires prepared Concord sidecar"]
    async fn short_loopback_connections_match_ledger_and_traffic() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (core, port) = start(tmp.path(), json!({"rules":["MATCH,DIRECT"]})).await?;
        let rpc = core.api.rpc.clone().unwrap();
        let mut db = Recorder::open(&tmp.path().join("usage.db"), now())?;
        let mut live = Live::start(rpc.clone(), Some(&mut db), false).await?;
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        timeout(Duration::from_secs(10), async {
            for _ in 0..50 {
                let (mut a, mut b) = pair(port, &target).await?;
                let mut buf = [0; 1024];
                a.write_all(&[1; 1024]).await?;
                b.read_exact(&mut buf).await?;
                b.write_all(&buf).await?;
                a.read_exact(&mut buf).await?;
            }
            // Leave queued closes for finish(), as when quitting during traffic.
            anyhow::Ok(())
        })
        .await??;
        live.finish(&mut db).await?;
        live.stop_meter().await?;
        assert_eq!(db.detail, [51200; 2]);
        assert_eq!(live.ledger, db.detail);
        let report = db.report(Range::Hour, Dimension::Source, now())?;
        assert_eq!(report.rows, vec![("127.0.0.1".into(), 51200, 51200)]);
        let feed = rpc
            .subscribe("traffic.watch", json!({"intervalMs":1000}))
            .await?;
        assert_eq!(feed.snapshot["totalUp"], 51200);
        assert_eq!(feed.snapshot["totalDown"], 51200);
        assert_eq!(
            rpc.call("core.stats", json!({"view":"detail"})).await?["connections"]["open"],
            0
        );
        core.stop().await
    }
}
