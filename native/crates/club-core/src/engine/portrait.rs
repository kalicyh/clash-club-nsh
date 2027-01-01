//! Local aggregates only. A flight is one uninterrupted listening core session.
use super::api::{Api, Summary};
use crate::storage::{self, Workspace};
use anyhow::Result;
use chrono::{Local, Timelike};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const FILE: &str = "portrait.json";

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Switches {
    pub on: u64,
    pub off: u64,
}

impl Switches {
    fn observe(&mut self, old: &mut bool, active: bool) -> bool {
        if *old == active {
            return false;
        }
        *old = active;
        let count = if active { &mut self.on } else { &mut self.off };
        *count = count.saturating_add(1);
        true
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Portrait {
    pub since: String,
    pub departures: [u64; 4],
    pub visits: BTreeMap<String, u64>,
    pub seconds: u64,
    pub longest: u64,
    pub upload: u64,
    pub download: u64,
    pub proxy: Switches,
    pub tun: Switches,
    #[serde(skip)]
    pub unsaved: bool,
}

impl Portrait {
    pub fn flights(&self) -> u64 {
        self.departures.iter().copied().fold(0, u64::saturating_add)
    }
}

struct Flight {
    pid: u32,
    start: Instant,
    last_country: Option<String>,
    upload: u64,
    download: u64,
}

#[derive(Default)]
pub(super) struct Logbook {
    totals: Portrait,
    flight: Option<Flight>,
    proxy: bool,
    tun: bool,
    read_failed: bool,
}

impl Logbook {
    pub fn load(ws: &Workspace) -> Self {
        let loaded = ws.read(FILE).and_then(|text| {
            Ok(text
                .map(|s| serde_json::from_str::<Portrait>(&s))
                .transpose()?)
        });
        let mut book = Self::default();
        match loaded {
            Ok(Some(totals)) => book.totals = totals,
            Ok(None) => (),
            Err(_) => {
                book.read_failed = true;
                book.totals.unsaved = true;
            }
        }
        book
    }

    pub fn snapshot(&self) -> Portrait {
        let mut result = self.totals.clone();
        if let Some(f) = &self.flight {
            let seconds = f.start.elapsed().as_secs();
            result.seconds = result.seconds.saturating_add(seconds);
            result.longest = result.longest.max(seconds);
            result.upload = result.upload.saturating_add(f.upload);
            result.download = result.download.saturating_add(f.download);
        }
        result
    }

    pub fn save(&mut self, ws: &Workspace) {
        // A damaged file must not prevent startup or be silently overwritten.
        if self.read_failed {
            return;
        }
        let write = || -> Result<()> {
            storage::atomic_write(
                &storage::child(&ws.root, FILE)?,
                &serde_json::to_vec(&self.snapshot())?,
            )
        };
        self.totals.unsaved = write().is_err();
    }

    pub fn observe(&mut self, listening_pid: Option<u32>, proxy: bool, tun: bool) -> bool {
        let mut changed = self.totals.proxy.observe(&mut self.proxy, proxy);
        changed |= self
            .totals
            .tun
            .observe(&mut self.tun, listening_pid.is_some() && tun);
        if self.flight.as_ref().map(|f| f.pid) == listening_pid {
            return changed;
        }
        self.totals = self.snapshot();
        self.flight = listening_pid.map(|pid| {
            let now = Local::now();
            if self.totals.since.is_empty() {
                self.totals.since = now.format("%Y.%m.%d").to_string();
            }
            let n = &mut self.totals.departures[now.hour() as usize / 6];
            *n = n.saturating_add(1);
            Flight {
                pid,
                start: Instant::now(),
                last_country: None,
                upload: 0,
                download: 0,
            }
        });
        true
    }

    pub fn arrive(&mut self, pid: u32, code: String) -> bool {
        let Some(f) = &mut self.flight else {
            return false;
        };
        if f.pid != pid || f.last_country.as_ref() == Some(&code) {
            return false;
        }
        let n = self.totals.visits.entry(code.clone()).or_default();
        *n = n.saturating_add(1);
        f.last_country = Some(code);
        true
    }

    pub fn reset_counters(&mut self) {
        if let Some(f) = &mut self.flight {
            self.totals.upload = self
                .totals
                .upload
                .saturating_add(std::mem::take(&mut f.upload));
            self.totals.download = self
                .totals
                .download
                .saturating_add(std::mem::take(&mut f.download));
        }
    }

    pub fn sample(&mut self, summary: Summary) {
        if let Some(f) = &mut self.flight {
            f.upload = f.upload.max(summary.upload_total);
            f.download = f.download.max(summary.download_total);
        }
    }

    // Other pages and hidden windows need no continuous connection feed.
    // Bound the last read so an unresponsive core can't hold up shutdown.
    pub async fn final_sample(&mut self, api: &Api) {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Totals {
            upload_total: u64,
            download_total: u64,
        }
        if self.flight.is_some()
            && let Some(rpc) = &api.rpc
            && rpc.supports("traffic.watch")
            && let Ok(Ok(feed)) = tokio::time::timeout(
                Duration::from_millis(300),
                rpc.subscribe("traffic.watch", serde_json::json!({})),
            )
            .await
        {
            self.sample(Summary {
                upload_total: feed.snapshot["totalUp"].as_u64().unwrap_or_default(),
                download_total: feed.snapshot["totalDown"].as_u64().unwrap_or_default(),
                ..Default::default()
            });
            return;
        }
        if self.flight.is_some()
            && let Ok(Ok(totals)) = tokio::time::timeout(
                Duration::from_millis(300),
                api.get::<Totals>("/connections"),
            )
            .await
        {
            self.sample(Summary {
                upload_total: totals.upload_total,
                download_total: totals.download_total,
                ..Default::default()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listening_sessions_and_actual_changes_count() {
        let mut book = Logbook::default();
        assert!(!book.observe(None, false, true));
        assert!(!book.arrive(11, "US".into()));
        assert!(book.observe(Some(11), true, true));
        assert!(!book.observe(Some(11), true, true));
        assert!(book.arrive(11, "JP".into()));
        assert!(!book.arrive(11, "JP".into()));
        assert!(book.arrive(11, "SG".into()));
        assert!(book.arrive(11, "JP".into()));
        assert!(book.observe(Some(11), false, true));
        assert!(book.observe(None, false, false));
        assert!(!book.observe(None, false, false));
        assert!(book.observe(Some(12), false, false));
        assert!(!book.arrive(11, "US".into()));
        assert!(book.arrive(12, "JP".into()));
        let p = book.snapshot();
        assert_eq!(p.flights(), 2);
        assert_eq!(p.visits, [("JP".into(), 3), ("SG".into(), 1)].into());
        assert_eq!((p.tun.on, p.tun.off, p.proxy.on, p.proxy.off), (1, 1, 1, 1));
    }

    #[test]
    fn cumulative_readings_survive_checkpoints_and_restart() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let ws = Workspace::open(temp.path().to_owned())?;
        let mut book = Logbook::load(&ws);
        book.observe(Some(7), false, false);
        book.flight.as_mut().unwrap().start -= Duration::from_secs(90);
        let sample = |n| Summary {
            upload_total: n,
            download_total: n * 2,
            ..Default::default()
        };
        for n in [30, 30, 50, 45] {
            book.sample(sample(n));
            book.save(&ws);
        }
        book.observe(None, false, false);
        book.save(&ws);
        let mut book = Logbook::load(&ws);
        book.observe(Some(7), false, false);
        book.sample(sample(10));
        let p = book.snapshot();
        assert_eq!(p.flights(), 2);
        assert!(p.longest >= 90 && p.seconds >= p.longest);
        assert_eq!((p.upload, p.download), (60, 120));
        assert!(!p.since.is_empty() && !p.unsaved);
        Ok(())
    }

    #[test]
    fn damaged_history_is_preserved() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let ws = Workspace::open(temp.path().to_owned())?;
        std::fs::write(ws.root.join(FILE), "broken")?;
        let mut book = Logbook::load(&ws);
        book.observe(Some(2), false, false);
        book.save(&ws);
        assert!(book.snapshot().unsaved);
        assert_eq!(ws.read(FILE)?.as_deref(), Some("broken"));
        Ok(())
    }
}
