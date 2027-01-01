//! Concord embedded-mode host IPC (`concord <ipc-address>`):
//! length-prefixed HMAC-SHA256 session handshake followed by JSON-RPC 2.0.
use anyhow::{Context, Result, bail, ensure};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::{
    path::Path,
    pin::Pin,
    process::Stdio,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    process::{Child, Command},
    time::timeout,
};

const LABEL: &[u8] = b"concord-ipc/1";
const NONCE_LEN: usize = 16;
const PROOF_LEN: usize = 32;
const MAX_FRAME: usize = 64 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
use super::rpc::Rpc;

#[cfg(unix)]
type LocalStream = tokio::net::UnixStream;
#[cfg(windows)]
type LocalStream = tokio::net::windows::named_pipe::NamedPipeServer;

pub struct IpcStream(LocalStream);

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("无法生成随机数"))?;
    Ok(buf)
}

fn compute_proof(token: &[u8], role: u8, initiator: &[u8], responder: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(LABEL);
    ctx.update(&[role]);
    ctx.update(initiator);
    ctx.update(responder);
    ctx.sign()
}

fn verify_proof(
    token: &[u8],
    role: u8,
    initiator: &[u8],
    responder: &[u8],
    claimed: &[u8],
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    let mut data = Vec::with_capacity(LABEL.len() + 1 + initiator.len() + responder.len());
    data.extend_from_slice(LABEL);
    data.push(role);
    data.extend_from_slice(initiator);
    data.extend_from_slice(responder);
    hmac::verify(&key, &data, claimed).map_err(|_| anyhow::anyhow!("内核 IPC 认证失败"))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(io: &mut W, body: &[u8]) -> Result<()> {
    ensure!(body.len() <= MAX_FRAME, "IPC 消息过大");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(body);
    io.write_all(&frame).await?;
    io.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(io: &mut R) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    io.read_exact(&mut header).await?;
    let len = u32::from_le_bytes(header) as usize;
    ensure!(len <= MAX_FRAME, "IPC 消息过大");
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    Ok(body)
}

async fn respond_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    token: &[u8],
) -> Result<()> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let theirs = read_frame(io).await?;
        ensure!(theirs.len() == NONCE_LEN, "内核握手格式错误");
        let ours = random_bytes::<NONCE_LEN>()?;
        let tag = compute_proof(token, 2, &theirs, &ours);
        let mut reply = Vec::with_capacity(NONCE_LEN + PROOF_LEN);
        reply.extend_from_slice(&ours);
        reply.extend_from_slice(tag.as_ref());
        write_frame(io, &reply).await?;
        let claimed = read_frame(io).await?;
        ensure!(claimed.len() == PROOF_LEN, "内核握手格式错误");
        verify_proof(token, 1, &theirs, &ours, &claimed)
    })
    .await
    .context("内核 IPC 握手超时")?
}

/// Client-side (`concord_ipc::initiate`) handshake helper for test fixtures.
pub async fn initiate_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    token: &[u8],
) -> Result<()> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let ours = random_bytes::<NONCE_LEN>()?;
        write_frame(io, &ours).await?;
        let reply = read_frame(io).await?;
        ensure!(reply.len() == NONCE_LEN + PROOF_LEN, "握手格式错误");
        let (theirs, claimed) = reply.split_at(NONCE_LEN);
        verify_proof(token, 2, &ours, theirs, claimed)?;
        let tag = compute_proof(token, 1, &ours, theirs);
        write_frame(io, tag.as_ref()).await
    })
    .await
    .context("握手超时")?
}

pub struct ConcordRpc {
    pub(super) client: Rpc,
    task: tokio::task::JoinHandle<()>,
    #[cfg(unix)]
    _socket_dir: tempfile::TempDir,
}

impl ConcordRpc {
    pub async fn spawn(binary: &Path, dir: &Path, capture_output: bool) -> Result<(Child, Self)> {
        let token = uuid::Uuid::new_v4().simple().to_string();

        #[cfg(unix)]
        let (socket_dir, address, listener) = {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::Builder::new()
                .prefix("concord-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")?;
            let path = tmp.path().join("ipc.sock");
            let listener = tokio::net::UnixListener::bind(&path)?;
            (tmp, path.to_string_lossy().into_owned(), listener)
        };

        #[cfg(windows)]
        let (address, server) = {
            let path = format!(r"\\.\pipe\ClashClubConcord-{}", uuid::Uuid::new_v4());
            let server = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&path)?;
            (path, server)
        };

        let mut cmd = Command::new(binary);
        cmd.arg(&address)
            .env_remove("CONCORD_TSNET_LIB")
            .current_dir(dunce::simplified(dir))
            .stdin(Stdio::piped())
            .stdout(if capture_output {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(if capture_output {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);

        let mut child = cmd.spawn().context("无法启动 Concord 内核")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(format!("{token}\n").as_bytes())
                .await
                .context("无法写入 Concord 会话令牌")?;
            stdin.shutdown().await.ok();
        }

        #[cfg(unix)]
        let mut stream = {
            let accept = async {
                tokio::select! {
                    res = listener.accept() => {
                        let (stream, _) = res?;
                        Ok(IpcStream(stream))
                    }
                    status = child.wait() => {
                        let status = status?;
                        bail!("内核启动时退出 ({status})，请检查配置和内核日志");
                    }
                }
            };
            timeout(HANDSHAKE_TIMEOUT, accept)
                .await
                .context("等待 Concord 连接超时")??
        };

        #[cfg(windows)]
        let mut stream = {
            let accept = async {
                tokio::select! {
                    res = server.connect() => {
                        res?;
                        Ok(IpcStream(server))
                    }
                    status = child.wait() => {
                        let status = status?;
                        bail!("内核启动时退出 ({status})，请检查配置和内核日志");
                    }
                }
            };
            timeout(HANDSHAKE_TIMEOUT, accept)
                .await
                .context("等待 Concord 连接超时")??
        };

        respond_handshake(&mut stream, token.as_bytes()).await?;

        let (client, task) = Rpc::connect(stream);
        let mut rpc = Self {
            client,
            task,
            #[cfg(unix)]
            _socket_dir: socket_dir,
        };
        let hello = rpc.hello().await?;
        if let Some(methods) = hello.get("methods") {
            rpc.client.methods = serde_json::from_value::<Vec<String>>(methods.clone())?.into();
        }
        Ok((child, rpc))
    }

    pub async fn hello(&mut self) -> Result<Value> {
        self.call(
            "core.hello",
            json!({
                "protocol": { "min": 1, "max": 1 },
                "client": {
                    "name": "clash-club",
                    "version": env!("CLASH_CLUB_VERSION")
                },
                "capabilities": []
            }),
        )
        .await
    }
}

impl std::ops::Deref for ConcordRpc {
    type Target = Rpc;
    fn deref(&self) -> &Rpc {
        &self.client
    }
}

impl Drop for ConcordRpc {
    fn drop(&mut self) {
        self.task.abort();
    }
}
