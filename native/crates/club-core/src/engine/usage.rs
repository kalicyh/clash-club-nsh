//! Same buckets and file layout as traffic/database-worker.ts. Only moving
//! connections create samples. Batch by dimension before touching SQLite.
pub mod insights;
use super::api::{Connection, Connections, Snapshot, Summary};
use anyhow::{Result, ensure};
use rusqlite::{Connection as Database, params};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::{collections::HashMap, path::Path};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const TIERS: [(i64, i64); 3] = [(5 * MINUTE, 25 * HOUR), (HOUR, 8 * DAY), (DAY, 31 * DAY)];
const MAX_PENDING: usize = 6700;
const FLUSH_THRESHOLD: usize = 1667;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Range {
    Hour,
    #[default]
    Day,
    Week,
    Month,
}
impl Range {
    pub fn duration(self) -> i64 {
        match self {
            Self::Hour => HOUR,
            Self::Day => DAY,
            Self::Week => 7 * DAY,
            Self::Month => 30 * DAY,
        }
    }
    fn resolution(self) -> i64 {
        match self {
            Self::Hour | Self::Day => 5 * MINUTE,
            Self::Week => HOUR,
            Self::Month => DAY,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Dimension {
    #[default]
    Host,
    Process,
    Outbound,
    Source,
}
impl Dimension {
    fn column(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Process => "process",
            Self::Outbound => "outbound",
            Self::Source => "source_ip",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub rows: Vec<(String, u64, u64)>,
    pub points: Vec<(i64, u64, u64)>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Hash, PartialEq, Eq)]
struct Key<S = String> {
    bucket: i64,
    source: S,
    host: S,
    outbound: S,
    process: S,
}

// Hash the borrowed fields, then allocate only once per unique bucket.
impl hashbrown::Equivalent<Key> for Key<&str> {
    fn equivalent(&self, k: &Key) -> bool {
        self.bucket == k.bucket
            && self.source == k.source
            && self.host == k.host
            && self.outbound == k.outbound
            && self.process == k.process
    }
}

impl Key<&str> {
    fn owned(&self) -> Key {
        Key {
            bucket: self.bucket,
            source: self.source.to_owned(),
            host: self.host.to_owned(),
            outbound: self.outbound.to_owned(),
            process: self.process.to_owned(),
        }
    }
}

#[derive(Default)]
struct Totals {
    up: u64,
    down: u64,
    count: u64,
}

// In the background, borrow from the WebSocket frame for one pass. Only
// running counters and the aggregated dimension keys survive this call.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct MeterMetadata<'a> {
    #[serde(borrow)]
    host: Cow<'a, str>,
    #[serde(borrow)]
    process: Cow<'a, str>,
    #[serde(borrow, rename = "sourceIP")]
    source: Cow<'a, str>,
    #[serde(borrow, rename = "destinationIP")]
    destination: Cow<'a, str>,
}

#[derive(Deserialize)]
struct Link<'a>(#[serde(borrow)] Cow<'a, str>);

// Only the first element is used as the outbound. Consume remaining chain
// entries without allocating a vector per connection.
struct Outbound<'a>(Option<Link<'a>>);

impl<'de: 'a, 'a> Deserialize<'de> for Outbound<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct First;
        impl<'de> serde::de::Visitor<'de> for First {
            type Value = Outbound<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of proxy names")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let first = seq.next_element::<Link<'de>>()?;
                if first.is_some() {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                }
                Ok(Outbound(first))
            }
        }
        d.deserialize_seq(First)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MeterEntry<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    #[serde(borrow)]
    start: Cow<'a, str>,
    upload: u64,
    download: u64,
    #[serde(borrow)]
    chains: Option<Outbound<'a>>,
    #[serde(borrow)]
    metadata: MeterMetadata<'a>,
}

pub struct Counters<'a>(Snapshot<MeterEntry<'a>>);

impl<'a> Counters<'a> {
    pub fn decode(frame: &'a [u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(frame).map(Self)
    }
    pub fn summary(&self) -> Summary {
        Summary::from(&self.0)
    }
}

// Concord supplies a timestamp in milliseconds. Keep it numeric until the
// user actually opens a connection detail, including across counter batches.
enum Start<'a> {
    Millis(i64),
    Text(&'a str),
}

pub(super) struct Reading<'a> {
    id: &'a str,
    start: Start<'a>,
    upload: u64,
    download: u64,
    host: &'a str,
    process: &'a str,
    source: &'a str,
    outbound: &'a str,
}

pub(super) struct Meter {
    pub id: Box<str>,
    pub start: i64,
    pub upload: u64,
    pub download: u64,
    pub host: Box<str>,
    pub process: Box<str>,
    pub source: Box<str>,
    pub outbound: Box<str>,
}

impl<'a> From<&'a Meter> for Reading<'a> {
    fn from(c: &'a Meter) -> Self {
        Self {
            id: &c.id,
            start: Start::Millis(c.start),
            upload: c.upload,
            download: c.download,
            host: &c.host,
            process: &c.process,
            source: &c.source,
            outbound: &c.outbound,
        }
    }
}

impl<'a> From<&'a Connection> for Reading<'a> {
    fn from(c: &'a Connection) -> Self {
        Self {
            id: &c.id,
            start: Start::Text(&c.start),
            upload: c.upload,
            download: c.download,
            host: c.host(),
            process: &c.metadata.process,
            source: &c.metadata.source_ip,
            outbound: c.chains.first().map_or("DIRECT", String::as_str),
        }
    }
}

impl<'a> From<&'a MeterEntry<'_>> for Reading<'a> {
    fn from(c: &'a MeterEntry<'_>) -> Self {
        let m = &c.metadata;
        Self {
            id: &c.id,
            start: Start::Text(&c.start),
            upload: c.upload,
            download: c.download,
            host: if m.host.is_empty() {
                &m.destination
            } else {
                &m.host
            },
            process: &m.process,
            source: &m.source,
            outbound: c
                .chains
                .as_ref()
                .and_then(|v| v.0.as_ref())
                .map_or("DIRECT", |v| v.0.as_ref()),
        }
    }
}

pub struct Recorder {
    db: Database,
    since: i64,
    generation: u64,
    previous: HashMap<Box<str>, (u64, u64, u64)>,
    pending: hashbrown::HashMap<Key, Totals, std::hash::RandomState>,
    pub(super) detail: [u64; 2],
    last_cleanup: i64,
    last_flush: i64,
    last_shrink: i64,
}

impl Recorder {
    pub fn open(path: &Path, now: i64) -> Result<Self> {
        let mut db = Database::open(path)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        ensure!(version <= 1, "流量数据库版本过高");
        db.execute_batch("PRAGMA busy_timeout=2000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            PRAGMA cache_size=-512; PRAGMA journal_size_limit=4194304;
            CREATE TABLE IF NOT EXISTS traffic_usage(
                resolution INTEGER NOT NULL, bucket INTEGER NOT NULL, source_ip TEXT NOT NULL,
                host TEXT NOT NULL,outbound TEXT NOT NULL,process TEXT NOT NULL,upload INTEGER NOT NULL,
                download INTEGER NOT NULL,samples INTEGER NOT NULL,
                PRIMARY KEY (resolution,bucket,source_ip,host,outbound,process)
            ) WITHOUT ROWID, STRICT;
            CREATE TABLE IF NOT EXISTS traffic_usage_batches(id TEXT PRIMARY KEY,created_at INTEGER NOT NULL) WITHOUT ROWID, STRICT;
            CREATE TABLE IF NOT EXISTS concord_audit(
                session TEXT PRIMARY KEY,batch INTEGER NOT NULL,updated INTEGER NOT NULL,
                up INTEGER NOT NULL,down INTEGER NOT NULL
            ) WITHOUT ROWID, STRICT;
            PRAGMA user_version=1;")?;
        insights::init(&mut db, now)?;
        Ok(Self {
            db,
            since: now,
            generation: 0,
            previous: HashMap::new(),
            pending: Default::default(),
            detail: [0; 2],
            last_cleanup: now,
            last_flush: now,
            last_shrink: now,
        })
    }
    pub fn record(&mut self, snapshot: &Connections, now: i64) -> Result<()> {
        self.aggregate(snapshot.connections.iter().map(Reading::from), now, true)
    }
    pub fn record_counters(&mut self, counters: &Counters<'_>, now: i64) -> Result<()> {
        self.aggregate(counters.0.connections.iter().map(Reading::from), now, true)
    }
    // The ledger has coarser time buckets and no source IP. Keep it separate
    // from detailed traffic, even when a lost acknowledgement replays a batch.
    pub(super) fn audit(
        &mut self,
        session: &str,
        id: u64,
        bytes: [u64; 2],
        now: i64,
    ) -> Result<bool> {
        self.flush(now)?;
        Ok(self.db.execute(
            "INSERT INTO concord_audit VALUES(?,?,?,?,?)
            ON CONFLICT(session) DO UPDATE SET batch=excluded.batch,updated=excluded.updated,
                up=up+excluded.up,down=down+excluded.down WHERE excluded.batch>batch",
            params![session, id, now, bytes[0], bytes[1]],
        )? == 1)
    }

    pub(super) fn changed<'a>(
        &mut self,
        rows: impl Iterator<Item = Reading<'a>>,
        closed: impl Iterator<Item = &'a str>,
        now: i64,
        full: bool,
    ) -> Result<()> {
        self.aggregate(rows, now, full)?;
        for id in closed {
            self.previous.remove(id);
        }
        self.trim_baselines();
        Ok(())
    }

    fn trim_baselines(&mut self) {
        if self.previous.capacity() > 4096 && self.previous.len() * 4 < self.previous.capacity() {
            self.previous.shrink_to_fit()
        }
    }

    fn aggregate<'a>(
        &mut self,
        entries: impl Iterator<Item = Reading<'a>>,
        now: i64,
        full: bool,
    ) -> Result<()> {
        self.generation += 1;
        for c in entries {
            let (up, down) = if let Some(prev) = self.previous.get_mut(c.id) {
                let (up, down, _) = *prev;
                *prev = (c.upload, c.download, self.generation);
                (c.upload.saturating_sub(up), c.download.saturating_sub(down))
            } else {
                self.previous
                    .insert(c.id.into(), (c.upload, c.download, self.generation));
                let new = match c.start {
                    Start::Millis(t) => t >= self.since,
                    Start::Text(s) => chrono::DateTime::parse_from_rfc3339(s)
                        .is_ok_and(|t| t.timestamp_millis() >= self.since),
                };
                if new { (c.upload, c.download) } else { (0, 0) }
            };
            if up == 0 && down == 0 {
                continue;
            }
            if self.pending.len() >= MAX_PENDING {
                self.flush(now)?;
            }
            fn or<'a>(s: &'a str, default: &'static str) -> &'a str {
                if s.is_empty() { default } else { s }
            }
            let key = Key {
                bucket: bucket(now, 5 * MINUTE),
                source: or(c.source, "Inner"),
                host: or(c.host, "Unknown"),
                outbound: c.outbound,
                process: or(c.process, "Unknown"),
            };
            let entry = match self.pending.entry_ref(&key) {
                hashbrown::hash_map::EntryRef::Occupied(e) => e.into_mut(),
                hashbrown::hash_map::EntryRef::Vacant(e) => {
                    e.insert_with_key(key.owned(), Totals::default())
                }
            };
            self.detail[0] += up;
            self.detail[1] += down;
            entry.up += up;
            entry.down += down;
            entry.count += 1;
        }
        if full {
            self.previous
                .retain(|_, (_, _, generation)| *generation == self.generation);
            self.trim_baselines();
        }
        if self.pending.len() >= FLUSH_THRESHOLD || now - self.last_flush >= 5000 {
            self.flush(now)?;
        }
        Ok(())
    }
    pub fn flush(&mut self, now: i64) -> Result<()> {
        let cleanup = now - self.last_cleanup > HOUR;
        // Release oversized buckets after a quiet interval. Reuse the table
        // during sustained bursts that flush multiple times per interval.
        if self.pending.is_empty()
            && self.pending.capacity() > FLUSH_THRESHOLD
            && now - self.last_flush >= 5000
        {
            self.pending = Default::default();
        }
        if self.pending.is_empty() && !cleanup {
            // Release SQLite page cache pages after 60s of idle traffic.
            if now - self.last_flush >= MINUTE && now - self.last_shrink >= MINUTE {
                let _ = self.db.execute_batch("PRAGMA shrink_memory;");
                self.last_shrink = now;
            }
            return Ok(());
        }
        let tx = self.db.transaction()?;
        {
            let mut upsert=tx.prepare_cached("INSERT INTO traffic_usage VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(resolution,bucket,source_ip,host,outbound,process) DO UPDATE SET
            upload=upload+excluded.upload, download=download+excluded.download, samples=samples+excluded.samples")?;
            let mut batch = insights::Batch::default();
            for (key, v) in &self.pending {
                batch.add(key.bucket, &key.host, &key.outbound, v.up + v.down)?;
                for (interval, _) in TIERS {
                    upsert.execute(params![
                        interval,
                        bucket(key.bucket, interval),
                        key.source,
                        key.host,
                        key.outbound,
                        key.process,
                        v.up,
                        v.down,
                        v.count
                    ])?;
                }
            }
            batch.write(&tx)?;
        }
        if cleanup {
            insights::cleanup(&tx, now)?;
            tx.execute("DELETE FROM concord_audit WHERE updated<?", [now - DAY])?;
            for (res, keep) in TIERS {
                tx.execute(
                    "DELETE FROM traffic_usage WHERE resolution=? AND bucket<?",
                    params![res, now - keep],
                )?;
            }
        }
        tx.commit()?;
        if cleanup {
            self.last_cleanup = now
        }
        self.pending.clear();
        self.last_flush = now;
        Ok(())
    }
    pub fn report(&mut self, range: Range, dimension: Dimension, now: i64) -> Result<Report> {
        self.flush(now)?;
        let mut report = Report::default();
        let width = range.resolution();
        let end = bucket(now, width);
        let start = end - range.duration() + width;
        let mut series=self.db.prepare("SELECT bucket,SUM(upload),SUM(download) FROM traffic_usage WHERE resolution=? AND bucket BETWEEN ? AND ? GROUP BY bucket ORDER BY bucket")?;
        let mut values = series.query(params![width, start, end])?;
        let mut next = values.next()?;
        for t in (start..=end).step_by(width as usize) {
            let (up, down) = if let Some(row) = next.as_ref()
                && row.get::<_, i64>(0)? == t
            {
                let pair = (row.get(1)?, row.get(2)?);
                next = values.next()?;
                pair
            } else {
                (0, 0)
            };
            report.upload += up;
            report.download += down;
            report.points.push((t, up, down));
        }
        let mut stmt=self.db.prepare(&format!("SELECT {0},SUM(upload),SUM(download) FROM traffic_usage WHERE resolution=? AND bucket BETWEEN ? AND ? GROUP BY {0} ORDER BY SUM(upload)+SUM(download) DESC,{0} LIMIT 500",dimension.column()))?;
        report.rows = stmt
            .query_map(params![width, start, end], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(report)
    }
}

fn bucket(t: i64, width: i64) -> i64 {
    t.div_euclid(width) * width
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::api::{Connection, Metadata};
    #[test]
    fn releases_burst_capacity_after_the_last_close_and_a_quiet_flush() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = chrono::Utc::now().timestamp_millis();
        let mut db = Recorder::open(&tmp.path().join("traffic.db"), t)?;
        db.previous.reserve(5000);
        db.pending.reserve(5000);
        db.previous.insert("last".into(), (1, 1, 0));
        db.changed(std::iter::empty(), ["last"].into_iter(), t, false)?;
        assert_eq!(db.previous.capacity(), 0);
        db.flush(t)?;
        assert!(db.pending.capacity() >= 5000);
        db.flush(t + 5000)?;
        assert_eq!(db.pending.capacity(), 0);
        Ok(())
    }

    #[test]
    fn compact_and_full_frames_share_totals_and_delta_history() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = chrono::DateTime::parse_from_rfc3339("2026-04-15T12:00:00Z")?.timestamp_millis();
        let mut db = Recorder::open(&tmp.path().join("compact.db"), t)?;
        let raw=br#"{"uploadTotal":100,"downloadTotal":200,"memory":300,"connections":[
          {"id":"a","start":"2020-04-01T12:00:00Z","chains":["Exit","Group"],"metadata":{"destinationIP":"192.0.2.4","sourceIP":"127.0.0.1","process":"C:\\app"}},
          {"id":"b","chains":null,"metadata":{"host":"example.invalid"}}
        ]}"#;
        let mut full: Connections = serde_json::from_slice(raw)?;
        let compact = Counters::decode(raw)?;
        assert!(matches!(compact.0.connections[0].id, Cow::Borrowed(_)));
        assert!(matches!(
            compact.0.connections[0].metadata.process,
            Cow::Owned(_)
        ));
        assert!(
            Summary::from(&full) == compact.summary() && compact.summary() == Summary::decode(raw)?
        );
        assert_eq!(compact.summary().count, 2);
        assert_eq!(compact.summary().memory, 300);
        db.record_counters(&compact, t)?;
        full.connections[0].download = 200;
        full.connections[1].upload = 100;
        db.record(&full, t + 1000)?;
        let json = std::str::from_utf8(raw)?
            .replace(r#""id":"a""#, r#""id":"a","download":300"#)
            .replace(r#""id":"b""#, r#""id":"b","upload":150"#);
        db.record_counters(&Counters::decode(json.as_bytes())?, t + 2000)?;
        let report = db.report(Range::Day, Dimension::Outbound, t + 2000)?;
        let stats = db.insights(t + 2000)?;
        assert_eq!(stats.month.routes, [300, 150, 0]);
        assert_eq!(stats.month.domains, [("example.invalid".into(), 150)]);
        assert_eq!(
            report.rows,
            vec![("Exit".into(), 0, 300), ("DIRECT".into(), 150, 0)]
        );
        for empty in [r#"{"connections":null}"#, r#"{"connections":[]}"#, "{}"] {
            assert_eq!(Summary::decode(empty.as_bytes())?.count, 0);
            assert_eq!(Counters::decode(empty.as_bytes())?.summary().count, 0);
        }
        Ok(())
    }

    #[test]
    fn counts_only_connections_started_after_recording_began_on_first_sample() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = chrono::DateTime::parse_from_rfc3339("2026-01-01T12:00:00Z")?.timestamp_millis();
        let mut db = Recorder::open(&tmp.path().join("start.db"), t)?;
        let counters=Counters::decode(br#"{"connections":[
            {"id":"existing","start":"2026-01-01T11:59:59Z","download":700,"chains":[]},
            {"id":"new","start":"2026-01-01T12:00:00.123Z","upload":5,"download":100,"chains":["DIRECT"]}
        ]}"#)?;
        db.record_counters(&counters, t + 1000)?;
        let report = db.report(Range::Hour, Dimension::Host, t + 1000)?;
        assert_eq!((report.upload, report.download), (5, 100));
        Ok(())
    }

    #[test]
    fn records_deltas_only_and_preserves_history() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = chrono::Utc::now().timestamp_millis();
        let mut db = Recorder::open(&tmp.path().join("traffic.db"), t)?;
        let mut snap = Connections {
            connections: vec![Connection {
                id: "test".into(),
                upload: 500,
                download: 200,
                metadata: Metadata {
                    host: "example.test".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        db.record(&snap, t)?;
        snap.connections[0].upload += 21;
        snap.connections[0].download += 999;
        db.record(&snap, t + 1000)?;
        db.record(&snap, t + 2000)?;
        snap.connections.clear();
        db.record(&snap, t + 3000)?;
        for range in [Range::Hour, Range::Day, Range::Week, Range::Month] {
            let report = db.report(range, Dimension::Host, t + 3000)?;
            assert_eq!((report.upload, report.download), (21, 999));
            assert_eq!(report.rows[0].0, "example.test");
        }
        Ok(())
    }

    #[test]
    fn bounds_sqlite_cache_and_shrinks_after_idle_minute() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t = chrono::Utc::now().timestamp_millis();
        let mut db = Recorder::open(&tmp.path().join("cache.db"), t)?;
        let cache_size: i64 = db.db.pragma_query_value(None, "cache_size", |r| r.get(0))?;
        assert_eq!(cache_size, -512);
        let initial_shrink = db.last_shrink;
        db.flush(t + 30_000)?;
        assert_eq!(db.last_shrink, initial_shrink);
        db.flush(t + MINUTE)?;
        assert_eq!(db.last_shrink, t + MINUTE);
        Ok(())
    }
}
