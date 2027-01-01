//! The log subscription belongs to the core, not the current telemetry view.
use super::{
    api::Api,
    events::{Event, LOG_HISTORY, Log},
};
use crate::{
    config::{Catalog, string},
    storage::{child, private_dir},
};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, mpsc},
    task::JoinHandle,
    time::sleep,
};

fn has_tailscale_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("tskey-")
        || lower.contains("login.tailscale.com/")
        || lower.contains("to authenticate")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("mkey:")
        || lower.contains("nodekey:")
        || lower.contains("privkey:")
        || lower.contains("authkey")
        || lower.contains("auth-key")
}

fn is_safe_tailscale_diagnostic(text: &str) -> bool {
    if has_tailscale_secret(text) {
        return false;
    }
    let Some((_, rest)) = text.split_once("[Tailscale]") else {
        return false;
    };
    let detail = if let Some(after) = rest.strip_prefix('(') {
        let Some((_, after)) = after.split_once(") ") else {
            return false;
        };
        after
    } else if let Some(after) = rest.strip_prefix(' ') {
        after
    } else {
        return false;
    };
    [
        "the route ",
        "state: ",
        "start failed: ",
        "stopped: ",
        "login failed: ",
        "bad netmap digest: ",
        "bad login report: ",
        "resolving ",
        "preparing a socket failed: ",
        "send ended: ",
        "stack send task ended abnormally: ",
        "remembering the tailnet's DNS suffixes failed: ",
    ]
    .iter()
    .any(|prefix| detail.starts_with(prefix))
}

// Script output and login challenges may contain credentials. Filter the
// original message before either the history queue or disk receives it.
fn public_text(text: &str) -> &str {
    if text.contains("[MITM]") {
        "[MITM] 本地诊断内容已隐藏"
    } else if text.contains("[tsnet]")
        || text.contains("tskey-")
        || text.contains("login.tailscale.com/")
        || (text.contains("[Tailscale]") && !is_safe_tailscale_diagnostic(text))
    {
        "[Tailscale] 组网详情已隐藏"
    } else {
        text
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Options {
    level: &'static str,
    file_limit: Option<u64>,
}

impl Options {
    fn from_catalog(c: &Catalog, viewing: bool) -> Option<Self> {
        let level = match string(&c.control, "log-level") {
            "silent" => return None,
            "debug" => "debug",
            "warning" => "warning",
            "error" => "error",
            _ => "info",
        };
        let file_limit = (c.app["disableCoreLog"] != true).then(|| {
            let mib = c.app["maxLogFileSize"].as_u64().unwrap_or(10).max(1);
            // Current and previous files share the configured disk budget.
            mib.saturating_mul(1024 * 1024) / 2
        });
        (viewing || file_limit.is_some()).then_some(Self { level, file_limit })
    }
}

#[derive(Default)]
struct Pending {
    entries: Mutex<VecDeque<Log>>,
    ready: Notify,
}

impl Pending {
    fn push(&self, entry: Log) {
        let mut logs = self.entries.lock().unwrap();
        if logs.len() == LOG_HISTORY {
            logs.pop_back();
        }
        logs.push_front(entry);
        self.ready.notify_one();
    }

    async fn next(&self) -> Event {
        loop {
            let notified = self.ready.notified();
            {
                let mut logs = self.entries.lock().unwrap();
                if logs.len() == 1 {
                    return Event::Log(logs.pop_front().unwrap());
                } else if !logs.is_empty() {
                    return Event::LogHistory(std::mem::take(&mut *logs));
                }
            }
            notified.await;
        }
    }
}

type Writer = mpsc::Sender<(u64, String)>;

// The macOS child emits startup failures before log.watch is available.
// Keep draining both pipes across reloads, even while file logging is off.
#[cfg(target_os = "macos")]
#[derive(Default, Clone)]
pub(super) struct CoreOutput(Arc<Mutex<Option<(u64, Writer)>>>);

#[cfg(target_os = "macos")]
impl CoreOutput {
    pub(super) fn capture(
        &self,
        stream: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        source: &'static str,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
        let output = self.clone();
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                match (&mut stream).take(8192).read_until(b'\n', &mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        output
                            .write(source, String::from_utf8_lossy(&line).trim_end())
                            .await
                    }
                }
            }
        });
    }

    pub(super) async fn exit(&self, status: std::process::ExitStatus) {
        self.write("exit", &status.to_string()).await;
    }

    pub(super) async fn write(&self, source: &str, text: &str) {
        let writer = self.0.lock().unwrap().clone();
        if let Some((limit, tx)) = writer {
            let text = public_text(text);
            let now = chrono::Local::now().format("%F %T");
            let _ = tx.send((limit, format!("{now} [{source}] {text}\n"))).await;
        }
    }
}

#[derive(Default)]
pub(super) struct Logs {
    #[cfg(target_os = "macos")]
    output: CoreOutput,
    reader: Option<(Options, JoinHandle<()>)>,
    pending: Arc<Pending>,
    writer: Option<Writer>,
}

enum LogFeed {
    Native(super::process::rpc::Subscription),
    Fallback(Box<super::api::Feed>),
}

impl LogFeed {
    async fn open(api: &Api, level: &str) -> Result<Self> {
        if let Some(rpc) = api.rpc.as_ref().filter(|r| r.supports("log.watch"))
            && let Ok(feed) = rpc
                .subscribe("log.watch", serde_json::json!({"level":level}))
                .await
        {
            return Ok(Self::Native(feed));
        }
        Ok(Self::Fallback(Box::new(
            api.stream(&format!("/logs?level={level}")).await?,
        )))
    }

    async fn read(&mut self) -> Result<Vec<Value>> {
        match self {
            Self::Native(feed) => feed.next().await,
            Self::Fallback(feed) => {
                let mut row = feed.read::<Value>().await?;
                Ok(vec![
                    serde_json::json!({"level":row["type"].take(),"text":row["payload"].take()}),
                ])
            }
        }
    }
}

impl Logs {
    #[cfg(target_os = "macos")]
    pub(super) fn output(
        &mut self,
        c: &Catalog,
        root: &Path,
        events: &mpsc::Sender<Event>,
    ) -> CoreOutput {
        let limit = Options::from_catalog(c, false).and_then(|options| options.file_limit);
        *self.output.0.lock().unwrap() = limit.map(|limit| {
            let tx = self
                .writer
                .get_or_insert_with(|| start_writer(root, events.clone()));
            (limit, tx.clone())
        });
        self.output.clone()
    }

    pub fn sync(
        &mut self,
        api: &Api,
        c: &Catalog,
        viewing: bool,
        root: &Path,
        events: &mpsc::Sender<Event>,
    ) {
        #[cfg(target_os = "macos")]
        self.output(c, root, events);
        let options = Options::from_catalog(c, viewing);
        if self.reader.as_ref().map(|(opts, _)| *opts) == options {
            return;
        }
        self.stop();
        let Some(options) = options else { return };
        let writer = options.file_limit.map(|limit| {
            let sender = self
                .writer
                .get_or_insert_with(|| start_writer(root, events.clone()));
            (limit, sender.clone())
        });
        let api = api.clone();
        let pending = self.pending.clone();
        let task = tokio::spawn(async move {
            let mut retry = 1;
            loop {
                if let Ok(mut feed) = LogFeed::open(&api, options.level).await {
                    while let Ok(entries) = feed.read().await {
                        retry = 1;
                        for entry in entries {
                            let now = entry["time"]
                                .as_i64()
                                .and_then(chrono::DateTime::from_timestamp_millis)
                                .map(|time| time.with_timezone(&chrono::Local))
                                .unwrap_or_else(chrono::Local::now);
                            let log = Log {
                                time: now.format("%H:%M:%S").to_string(),
                                level: string(&entry, "level").chars().take(16).collect(),
                                text: public_text(string(&entry, "text"))
                                    .chars()
                                    .take(2048)
                                    .collect(),
                            };
                            if let Some((limit, tx)) = &writer {
                                let line = format!(
                                    "{} {} [{}] {}\n",
                                    now.date_naive(),
                                    log.time,
                                    log.level.replace(['\r', '\n'], " "),
                                    log.text.replace(['\r', '\n'], " ")
                                );
                                let _ = tx.send((*limit, line)).await;
                            }
                            pending.push(log);
                        }
                    }
                }
                sleep(Duration::from_secs(retry)).await;
                retry = (retry * 2).min(15);
            }
        });
        self.reader = Some((options, task));
    }

    pub async fn next(&self) -> Event {
        self.pending.next().await
    }

    pub fn stop(&mut self) {
        if let Some((_, reader)) = self.reader.take() {
            reader.abort();
        }
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        self.stop();
    }
}

// One writer survives reloads. Its bounded queue drains on shutdown, without
// blocking either the UI or the single-threaded network service on file IO.
fn start_writer(root: &Path, events: mpsc::Sender<Event>) -> Writer {
    let root = root.to_owned();
    let (tx, mut rx) = mpsc::channel::<(u64, String)>(128);
    tokio::task::spawn_blocking(move || {
        let mut file = LogFile::default();
        let mut failed = false;
        while let Some((limit, line)) = rx.blocking_recv() {
            if file.append(&root, limit, line.as_bytes()).is_err() {
                file = LogFile::default();
                if !failed {
                    let _ = events.try_send(Event::Failure(
                        "无法写入 logs/core.log，请检查磁盘空间和目录权限。".into(),
                    ));
                    failed = true;
                }
            } else {
                failed = false;
            }
        }
    });
    tx
}

#[derive(Default)]
struct LogFile {
    file: Option<File>,
    size: u64,
}

impl LogFile {
    fn append(&mut self, root: &Path, limit: u64, line: &[u8]) -> Result<()> {
        ensure!(line.len() as u64 <= limit, "单条日志过大");
        if self.file.is_none() {
            private_dir(&child(root, "logs")?)?;
            let path = child(root, "logs/core.log")?;
            if path.try_exists()? {
                let meta = path.metadata()?;
                ensure!(meta.is_file(), "日志路径不是普通文件");
                self.size = meta.len();
            }
        }
        if self.size.saturating_add(line.len() as u64) > limit {
            self.file.take();
            let path = child(root, "logs/core.log")?;
            let previous = child(root, "logs/core.log.1")?;
            fs::rename(path, previous)?;
            self.size = 0;
        }
        if self.file.is_none() {
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let file = options.open(child(root, "logs/core.log")?)?;
            ensure!(file.metadata()?.is_file(), "日志路径不是普通文件");
            self.file = Some(file);
        }
        self.file.as_mut().unwrap().write_all(line)?;
        self.size += line.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_output_and_login_links_stay_out_of_log_history() {
        for line in [
            "[MITM] script: secret",
            "[Tailscale] https://login.example/secret",
            "[Tailscale](TAILSCALE) to authenticate, visit: http://127.0.0.1:8080/register/mkey:secret",
            "[Tailscale](TAILSCALE) login failed: dial https://control.example/secret",
            "[Tailscale](TAILSCALE) arbitrary userlogf secret",
            "[tsnet] raw line secret",
            "see https://login.tailscale.com/secret",
            "tskey-auth-secret",
        ] {
            assert!(!public_text(line).contains("secret"), "{line}");
        }
        for safe in [
            "started",
            "[Tailscale] the route 192.168.9.0/24 of router is left out: it overlaps this device's own network 192.168.9.101/24",
            "[Tailscale](TAILSCALE) state: Running",
            "[Tailscale] start failed: library missing",
        ] {
            assert_eq!(public_text(safe), safe);
        }
    }
    use crate::storage::Workspace;
    use serde_json::json;

    #[tokio::test]
    #[ignore = "requires bundled Concord"]
    async fn loopback_log_watch_receives_connection() -> Result<()> {
        use crate::engine::loopback::{pair, start};
        let dir = tempfile::tempdir()?;
        let (core, port) = start(dir.path(), json!({"rules":["MATCH,DIRECT"]})).await?;
        let mut feed = LogFeed::open(&core.api, "info").await?;
        assert!(matches!(feed, LogFeed::Native(_)));
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let _pair = pair(port, &target).await?;
        let batch = tokio::time::timeout(Duration::from_secs(3), feed.read()).await??;
        assert!(batch.iter().any(|r| r["level"] == "info"
            && r["time"].is_number()
            && string(r, "text").contains(&target.local_addr().unwrap().to_string())));
        drop(feed);
        core.stop().await
    }

    #[test]
    fn log_policy_honors_silence_opt_out_and_disk_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut c = Catalog::load(&Workspace::open(dir.path().into())?)?;
        let hidden = Options::from_catalog(&c, false).unwrap();
        assert_eq!(hidden.level, "info");
        assert_eq!(hidden.file_limit, Some(5 * 1024 * 1024));
        assert!(Options::from_catalog(&c, true) == Some(hidden));
        c.app["maxLogFileSize"] = json!(1);
        c.control["log-level"] = json!("warning");
        let options = Options::from_catalog(&c, false).unwrap();
        assert_eq!(options.file_limit, Some(512 * 1024));
        assert_eq!(options.level, "warning");
        c.app["disableCoreLog"] = json!(true);
        assert!(Options::from_catalog(&c, false).is_none());
        assert!(
            Options::from_catalog(&c, true)
                .unwrap()
                .file_limit
                .is_none()
        );
        c.control["log-level"] = json!("silent");
        assert!(Options::from_catalog(&c, true).is_none());
        c.app["disableCoreLog"] = json!(false);
        assert!(Options::from_catalog(&c, true).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn log_backlog_is_bounded_and_delivered_newest_first_once() {
        let pending = Pending::default();
        for i in 0..LOG_HISTORY + 8 {
            pending.push(Log {
                text: i.to_string(),
                ..Default::default()
            });
        }
        let Event::LogHistory(logs) = pending.next().await else {
            panic!()
        };
        assert_eq!(logs.len(), LOG_HISTORY);
        assert_eq!(logs[0].text, (LOG_HISTORY + 7).to_string());
        assert_eq!(logs[LOG_HISTORY - 1].text, "8");
        pending.push(Log {
            text: "live".into(),
            ..Default::default()
        });
        assert!(matches!(pending.next().await, Event::Log(log) if log.text == "live"));
    }

    #[test]
    fn log_file_appends_across_restarts_and_rotates_within_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let current = root.join("logs/core.log");
        let previous = root.join("logs/core.log.1");
        LogFile::default().append(root, 8, b"one\n")?;
        let mut file = LogFile::default();
        file.append(root, 8, b"two\n")?;
        assert_eq!(fs::read(&current)?, b"one\ntwo\n");
        assert!(!previous.exists());
        file.append(root, 8, b"three\n")?;
        assert_eq!(fs::read(&previous)?, b"one\ntwo\n");
        file.append(root, 8, b"four\n")?;
        assert_eq!(fs::read(&previous)?, b"three\n");
        assert_eq!(fs::read(&current)?, b"four\n");
        assert_eq!(fs::read_dir(root.join("logs"))?.count(), 2);
        assert!(file.append(root, 8, b"too large").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [current, previous, root.join("logs")] {
                assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn log_file_rejects_links_including_rotation_targets() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let outside = root.join("other");
        fs::write(&outside, b"keep")?;
        for item in ["logs", "logs/core.log", "logs/core.log.1"] {
            if item != "logs" {
                private_dir(&root.join("logs"))?;
            }
            let link = root.join(item);
            symlink(&outside, &link)?;
            let mut file = LogFile::default();
            if item.ends_with(".1") {
                file.append(root, 4, b"one\n")?;
            }
            assert!(file.append(root, 4, b"two\n").is_err());
            assert_eq!(fs::read(&outside)?, b"keep");
            assert!(link.is_symlink());
            fs::remove_file(link)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn log_writer_recovers_after_a_path_failure_and_drains_on_close() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(root.join("logs"), b"occupied")?;
        let (events, mut rx) = mpsc::channel(2);
        let writer = start_writer(root, events);
        writer.send((10, "skip\n".into())).await?;
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await?;
        assert!(matches!(event, Some(Event::Failure(_))));
        fs::remove_file(root.join("logs"))?;
        writer.send((10, "good\n".into())).await?;
        drop(writer);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await?
                .is_none()
        );
        assert_eq!(fs::read(root.join("logs/core.log"))?, b"good\n");
        Ok(())
    }
}
