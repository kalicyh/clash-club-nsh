//! Local OS transport for `club-daemon` ↔ `clash-club-ui` IPC.
//!
//! - Unix (macOS / Linux): Unix domain socket inside a `0700` directory with
//!   mode `0600`, plus kernel `peer_cred().uid() == geteuid()` verification.
//! - Windows: local-only Named Pipe (`reject_remote_clients(true)`).
use anyhow::{Context, Result, ensure};
use club_core::storage::{atomic_write, private_dir};
use ring::digest::{SHA256, digest};
use std::{
    path::{Path, PathBuf},
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const SOCKET_NAME: &str = "daemon.sock";
pub const SESSION_KEY_FILE: &str = "session.key";
pub const ENDPOINT_FILE: &str = "daemon.endpoint";

#[cfg(unix)]
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

pub fn runtime_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}

pub fn session_key_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join(SESSION_KEY_FILE)
}

pub fn endpoint_file_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join(ENDPOINT_FILE)
}

fn dir_hash(data_dir: &Path) -> String {
    let canonical = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    let raw = canonical.to_string_lossy();
    let d = digest(&SHA256, raw.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &d.as_ref()[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the deterministic IPC endpoint address for a given Clash Club data
/// directory. On Unix, prefers `<data_dir>/runtime/daemon.sock` and falls back
/// to a short `0700` directory under `$TMPDIR` if the path would approach the
/// OS `sun_path` limit (104 bytes on macOS).
pub fn endpoint_address(data_dir: &Path) -> String {
    #[cfg(unix)]
    {
        let preferred = runtime_dir(data_dir).join(SOCKET_NAME);
        if preferred.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
            return preferred.to_string_lossy().into_owned();
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let short = std::env::temp_dir()
            .join(format!("cc-{uid}-{}", dir_hash(data_dir)))
            .join("d.sock");
        short.to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\ClashClubDaemon-{}", dir_hash(data_dir))
    }
}

/// Persists the daemon's session key (mode `0600` on Unix) and endpoint string
/// inside `<data_dir>/runtime/` (mode `0700`).
pub fn write_session_files(data_dir: &Path, endpoint: &str, token: &str) -> Result<()> {
    let dir = runtime_dir(data_dir);
    private_dir(&dir)?;
    let key_path = session_key_path(data_dir);
    atomic_write(&key_path, token.as_bytes()).context("无法写入 IPC 会话密钥")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let ep_path = endpoint_file_path(data_dir);
    atomic_write(&ep_path, endpoint.as_bytes()).context("无法写入 IPC 端点路径")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ep_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Reads a previously published session key and endpoint for single-instance
/// discovery or manual UI attachment.
pub fn read_session_files(data_dir: &Path) -> Result<(String, String)> {
    let ep_path = endpoint_file_path(data_dir);
    let endpoint = std::fs::read_to_string(&ep_path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| endpoint_address(data_dir));
    let token = std::fs::read_to_string(session_key_path(data_dir))
        .context("无法读取 IPC 会话密钥")?
        .trim()
        .to_owned();
    ensure!(!token.is_empty(), "IPC 会话密钥为空");
    Ok((endpoint, token))
}

/// Removes the runtime socket/session files owned by the current daemon.
pub fn cleanup_session_files(data_dir: &Path, endpoint: &str) {
    let _ = std::fs::remove_file(session_key_path(data_dir));
    let _ = std::fs::remove_file(endpoint_file_path(data_dir));
    #[cfg(unix)]
    {
        let sock = Path::new(endpoint);
        let _ = std::fs::remove_file(sock);
    }
    #[cfg(not(unix))]
    let _ = endpoint;
}

/// Unified async local IPC stream returned by [`IpcListener::accept`] and
/// [`connect`].
pub struct IpcStream {
    #[cfg(unix)]
    inner: tokio::net::UnixStream,
    #[cfg(windows)]
    inner: WindowsStream,
}

#[cfg(windows)]
enum WindowsStream {
    Server(tokio::net::windows::named_pipe::NamedPipeServer),
    Client(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for IpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
        #[cfg(windows)]
        match &mut self.inner {
            WindowsStream::Server(s) => Pin::new(s).poll_read(cx, buf),
            WindowsStream::Client(c) => Pin::new(c).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        #[cfg(windows)]
        match &mut self.inner {
            WindowsStream::Server(s) => Pin::new(s).poll_write(cx, buf),
            WindowsStream::Client(c) => Pin::new(c).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        #[cfg(windows)]
        match &mut self.inner {
            WindowsStream::Server(s) => Pin::new(s).poll_flush(cx),
            WindowsStream::Client(c) => Pin::new(c).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
        #[cfg(windows)]
        match &mut self.inner {
            WindowsStream::Server(s) => Pin::new(s).poll_shutdown(cx),
            WindowsStream::Client(c) => Pin::new(c).poll_shutdown(cx),
        }
    }
}

pub struct IpcListener {
    endpoint: String,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl IpcListener {
    pub fn bind(endpoint: impl Into<String>) -> Result<Self> {
        let endpoint = endpoint.into();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = Path::new(&endpoint);
            if let Some(parent) = path.parent() {
                private_dir(parent)?;
            }
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            let listener = tokio::net::UnixListener::bind(path)
                .with_context(|| format!("无法绑定守护进程 IPC 套接字: {endpoint}"))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("无法设置 IPC 套接字权限: {endpoint}"))?;
            Ok(Self { endpoint, listener })
        }
        #[cfg(windows)]
        {
            let next = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&endpoint)
                .with_context(|| format!("无法创建守护进程命名管道: {endpoint}"))?;
            Ok(Self { endpoint, next })
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn accept(&mut self) -> Result<IpcStream> {
        #[cfg(unix)]
        {
            let (stream, _) = self.listener.accept().await?;
            verify_peer_uid(&stream)?;
            Ok(IpcStream { inner: stream })
        }
        #[cfg(windows)]
        {
            self.next.connect().await?;
            let replacement = tokio::net::windows::named_pipe::ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.endpoint)?;
            let connected = std::mem::replace(&mut self.next, replacement);
            Ok(IpcStream {
                inner: WindowsStream::Server(connected),
            })
        }
    }
}

#[cfg(unix)]
impl Drop for IpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.endpoint);
    }
}

#[cfg(unix)]
fn verify_peer_uid(stream: &tokio::net::UnixStream) -> Result<()> {
    let cred = stream.peer_cred().context("无法获取 IPC 对端身份")?;
    // SAFETY: geteuid has no preconditions.
    let expected = unsafe { libc::geteuid() };
    ensure!(
        cred.uid() == expected,
        "拒绝来自其他用户的 IPC 连接 (uid={} != {})",
        cred.uid(),
        expected
    );
    Ok(())
}

/// Connects to a running `club-daemon` IPC endpoint.
pub async fn connect(endpoint: &str) -> Result<IpcStream> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(endpoint)
            .await
            .with_context(|| format!("无法连接守护进程 IPC: {endpoint}"))?;
        verify_peer_uid(&stream)?;
        Ok(IpcStream { inner: stream })
    }
    #[cfg(windows)]
    {
        let client = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(endpoint)
            .with_context(|| format!("无法连接守护进程命名管道: {endpoint}"))?;
        Ok(IpcStream {
            inner: WindowsStream::Client(client),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientMsg, PROTOCOL_VERSION, ServerMsg, generate_session_token, read_msg,
        verify_session_token, write_msg,
    };

    #[tokio::test]
    async fn unix_listener_accepts_same_uid_and_authenticates_token() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let endpoint = endpoint_address(tmp.path());
        let token = generate_session_token()?;
        write_session_files(tmp.path(), &endpoint, &token)?;
        let (discovered_ep, discovered_tok) = read_session_files(tmp.path())?;
        assert_eq!(discovered_ep, endpoint);
        assert_eq!(discovered_tok, token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = std::fs::metadata(session_key_path(tmp.path()))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        let mut listener = IpcListener::bind(&endpoint)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sock_mode = std::fs::metadata(&endpoint)?.permissions().mode() & 0o777;
            assert_eq!(sock_mode, 0o600);
        }

        let expected = token.clone();
        let server = tokio::spawn(async move {
            // Connection 1: bad token -> Rejected
            let mut s1 = listener.accept().await?;
            match read_msg::<_, ClientMsg>(&mut s1).await?.unwrap() {
                ClientMsg::Hello { token, .. } => {
                    assert!(!verify_session_token(&expected, &token));
                    write_msg(
                        &mut s1,
                        &ServerMsg::Rejected {
                            reason: "invalid token".into(),
                        },
                    )
                    .await?;
                }
                _ => panic!("expected Hello"),
            }
            // Connection 2: valid token -> Welcome
            let mut s2 = listener.accept().await?;
            match read_msg::<_, ClientMsg>(&mut s2).await?.unwrap() {
                ClientMsg::Hello { token, .. } => {
                    assert!(verify_session_token(&expected, &token));
                    write_msg(
                        &mut s2,
                        &ServerMsg::Welcome {
                            protocol_version: PROTOCOL_VERSION,
                            daemon_pid: std::process::id(),
                            snapshot: Box::default(),
                        },
                    )
                    .await?;
                }
                _ => panic!("expected Hello"),
            }
            Ok::<_, anyhow::Error>(())
        });

        let mut bad_client = connect(&endpoint).await?;
        write_msg(
            &mut bad_client,
            &ClientMsg::Hello {
                protocol_version: PROTOCOL_VERSION,
                token: "deadbeef".into(),
                page: None,
                client_pid: std::process::id(),
            },
        )
        .await?;
        assert!(matches!(
            read_msg::<_, ServerMsg>(&mut bad_client).await?.unwrap(),
            ServerMsg::Rejected { .. }
        ));

        let mut good_client = connect(&endpoint).await?;
        write_msg(
            &mut good_client,
            &ClientMsg::Hello {
                protocol_version: PROTOCOL_VERSION,
                token,
                page: None,
                client_pid: std::process::id(),
            },
        )
        .await?;
        assert!(matches!(
            read_msg::<_, ServerMsg>(&mut good_client).await?.unwrap(),
            ServerMsg::Welcome { .. }
        ));

        server.await??;
        cleanup_session_files(tmp.path(), &endpoint);
        assert!(!session_key_path(tmp.path()).exists());
        Ok(())
    }
}
