//! Local calendar rollups. Only the three anonymous route totals outlive the month.
use super::{HOUR, Recorder};
use anyhow::{Context, Result};
use chrono::{DateTime, Datelike, Local, NaiveDate};
use rusqlite::{Connection, params};
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Period {
    pub routes: [u64; 3],
    pub previous: u64,
    pub domains: Vec<(String, u64)>,
    pub nodes: Vec<(String, u64)>,
}

#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Insights {
    pub today: Period,
    pub month: Period,
    pub year: i32,
    pub days: Vec<u64>,
}

fn local_day(ms: i64) -> Result<NaiveDate> {
    Ok(DateTime::from_timestamp_millis(ms)
        .context("流量时间无效")?
        .with_timezone(&Local)
        .date_naive())
}

// Use local calendar dates, including when a UTC bucket crosses the end of a month.
#[derive(Default)]
pub(super) struct Batch {
    totals: HashMap<(i32, &'static str, String), u64>,
    last: Option<(i64, i32)>,
}

impl Batch {
    pub(super) fn add(&mut self, bucket: i64, host: &str, node: &str, bytes: u64) -> Result<()> {
        let day = match self.last {
            Some((time, day)) if time == bucket => day,
            _ => local_day(bucket)?.num_days_from_ce(),
        };
        self.last = Some((bucket, day));
        let route = match node {
            "DIRECT" => "direct",
            "REJECT" | "REJECT-DROP" => "reject",
            _ => "proxy",
        };
        *self.totals.entry((day, "route", route.into())).or_default() += bytes;
        *self.totals.entry((day, "node", node.into())).or_default() += bytes;
        let host = host.trim_end_matches('.');
        if !host.is_empty() && host != "Unknown" && host.parse::<IpAddr>().is_err() {
            *self
                .totals
                .entry((day, "domain", host.to_ascii_lowercase()))
                .or_default() += bytes;
        }
        Ok(())
    }

    pub(super) fn write(self, db: &Connection) -> Result<()> {
        let mut insert = db.prepare_cached(
            "INSERT INTO portrait_usage VALUES(?,?,?,?)
            ON CONFLICT(kind,day,name) DO UPDATE SET bytes=bytes+excluded.bytes",
        )?;
        for ((day, kind, name), bytes) in self.totals {
            insert.execute(params![kind, day, name, bytes])?;
        }
        Ok(())
    }
}

pub(super) fn init(db: &mut Connection, now: i64) -> Result<()> {
    if db.table_exists(None, "portrait_usage")? {
        return Ok(());
    }
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE portrait_usage(
        kind TEXT NOT NULL, day INTEGER NOT NULL, name TEXT NOT NULL, bytes INTEGER NOT NULL,
        PRIMARY KEY(kind,day,name)) WITHOUT ROWID, STRICT;",
    )?;
    // Recover recent history from one resolution only. Older UTC daily totals
    // cannot be accurately assigned to a local calendar date.
    {
        let mut query=tx.prepare("SELECT bucket,host,outbound,upload+download FROM traffic_usage WHERE resolution=? ORDER BY bucket")?;
        let mut rows = query.query([HOUR])?;
        let mut batch = Batch::default();
        while let Some(row) = rows.next()? {
            batch.add(
                row.get(0)?,
                row.get_ref(1)?.as_str()?,
                row.get_ref(2)?.as_str()?,
                row.get(3)?,
            )?;
            if batch.totals.len() >= super::MAX_PENDING {
                std::mem::take(&mut batch).write(&tx)?;
            }
        }
        batch.write(&tx)?;
    }
    cleanup(&tx, now)?;
    tx.commit()?;
    Ok(())
}

pub(super) fn cleanup(db: &Connection, now: i64) -> Result<()> {
    let today = local_day(now)?;
    let month = today.with_day(1).unwrap().num_days_from_ce();
    db.execute(
        "DELETE FROM portrait_usage WHERE kind IN ('domain','node') AND day < ?",
        [month],
    )?;
    db.execute(
        "DELETE FROM portrait_usage WHERE kind='route' AND day < ?",
        [today.num_days_from_ce() - 365],
    )?;
    Ok(())
}

impl Recorder {
    pub fn insights(&mut self, now: i64) -> Result<Insights> {
        self.flush(now)?;
        let today = local_day(now)?;
        let year = today.year();
        let start = today.with_ordinal(1).unwrap();
        let month = today.with_day(1).unwrap();
        let previous = month.pred_opt().unwrap().with_day(1).unwrap();
        let mut info = Insights {
            year,
            days: vec![0; if today.leap_year() { 366 } else { 365 }],
            ..Default::default()
        };
        let mut query = self.db.prepare_cached(
            "SELECT day,name,bytes FROM portrait_usage WHERE kind='route' AND day BETWEEN ? AND ?",
        )?;
        let mut rows = query.query([
            start.min(previous).num_days_from_ce(),
            today.num_days_from_ce(),
        ])?;
        while let Some(row) = rows.next()? {
            let day: i32 = row.get(0)?;
            let route = match row.get_ref(1)?.as_str()? {
                "direct" => 1,
                "reject" => 2,
                _ => 0,
            };
            let bytes: u64 = row.get(2)?;
            if day >= start.num_days_from_ce() {
                info.days[(day - start.num_days_from_ce()) as usize] += bytes;
            }
            if day == today.num_days_from_ce() {
                info.today.routes[route] += bytes;
            }
            if day == today.num_days_from_ce() - 1 {
                info.today.previous += bytes;
            }
            if day >= month.num_days_from_ce() {
                info.month.routes[route] += bytes;
            } else if day >= previous.num_days_from_ce() {
                info.month.previous += bytes;
            }
        }
        let mut top = self.db.prepare_cached(
            "SELECT name,SUM(bytes) AS total FROM portrait_usage
            WHERE kind=? AND day BETWEEN ? AND ? GROUP BY name ORDER BY total DESC,name LIMIT 5",
        )?;
        for (period, from) in [(&mut info.today, today), (&mut info.month, month)] {
            for (kind, list) in [("domain", &mut period.domains), ("node", &mut period.nodes)] {
                *list = top
                    .query_map(
                        params![kind, from.num_days_from_ce(), today.num_days_from_ce()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?
                    .collect::<rusqlite::Result<_>>()?;
            }
        }
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn noon(y: i32, m: u32, d: u32) -> i64 {
        Local
            .with_ymd_and_hms(y, m, d, 12, 0, 0)
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn local_calendar_and_rankings_survive_a_year_boundary() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("stats.db");
        let t = noon(2024, 1, 1);
        let mut db = Recorder::open(&path, t)?;
        let mut batch = Batch::default();
        batch.add(noon(2023, 12, 31), "prior.test", "DIRECT", 100)?;
        batch.add(t, "Example.Test.", "DIRECT", 200)?;
        batch.add(t, "example.test", "Exit", 75)?;
        batch.add(t, "::1", "REJECT-DROP", 9)?;
        batch.add(t, "192.0.2.1", "REJECT", 1)?;
        batch.write(&db.db)?;
        let stats = db.insights(t)?;
        assert_eq!(stats.today.routes, [75, 200, 10]);
        assert_eq!(stats.today.previous, 100);
        assert_eq!(stats.month.previous, 100);
        assert_eq!(stats.days.len(), 366);
        assert_eq!(stats.days[0], 285);
        assert_eq!(stats.today.domains, [("example.test".into(), 275)]);
        assert_eq!(stats.month.nodes[0], ("DIRECT".into(), 200));
        drop(db);
        let later = noon(2024, 1, 2);
        let mut db = Recorder::open(&path, later)?;
        let mut batch = Batch::default();
        for i in 1..=7 {
            batch.add(later, &format!("{i}.test"), "Exit", i)?;
        }
        batch.write(&db.db)?;
        let stats = db.insights(later)?;
        assert_eq!(stats.today.previous, 285);
        assert_eq!(stats.today.domains.len(), 5);
        assert_eq!(stats.today.domains[0], ("7.test".into(), 7));
        assert_eq!(stats.month.domains[0], ("example.test".into(), 275));
        assert_eq!(stats.month.routes, [103, 200, 10]);
        let feb = db.insights(noon(2024, 2, 29))?;
        assert_eq!(feb.month.previous, 313);
        assert!(feb.month.domains.is_empty());
        assert_eq!(feb.days.iter().sum::<u64>(), 313);
        assert_eq!(
            db.db.query_row(
                "SELECT count(*) FROM portrait_usage WHERE kind!='route'",
                [],
                |r| r.get::<_, u64>(0)
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn existing_history_is_imported_once_from_the_hourly_tier() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("legacy.db");
        let t = noon(2026, 12, 10);
        let db = Recorder::open(&path, t)?;
        db.db.execute_batch("DROP TABLE portrait_usage")?;
        for (resolution, _) in super::super::TIERS {
            db.db.execute(
                "INSERT INTO traffic_usage VALUES(?,?,'','test.invalid','DIRECT','',2,3,1)",
                params![resolution, t],
            )?;
        }
        drop(db);
        for _ in 0..2 {
            let stats = Recorder::open(&path, t)?.insights(t)?;
            assert_eq!(stats.today.routes, [0, 5, 0]);
            assert_eq!(stats.today.domains, [("test.invalid".into(), 5)]);
        }
        Ok(())
    }
}
