//! Isolated sidecar fixtures. No system proxy, TUN, DNS or external traffic.
use super::process::{CoreFiles, Process};
use crate::{
    config::Catalog,
    storage::{Workspace, assets},
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
pub async fn start(root: &std::path::Path, cfg: Value) -> Result<(Process, u16)> {
    start_in(&Workspace::open(root.to_owned())?, cfg).await
}

pub async fn start_in(ws: &Workspace, mut cfg: Value) -> Result<(Process, u16)> {
    let files = CoreFiles::locate(ws, &assets()?, &Catalog::load(ws)?)?;
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    cfg.as_object_mut().unwrap().extend(json!({"mixed-port":port,"allow-lan":false,"dns":{"enable":false},"tun":{"enable":false},"find-process-mode":"off"}).as_object().unwrap().clone());
    files.write_config(&files.check(&cfg).await?)?;
    Ok((Process::start(files).await?, port))
}
pub async fn pair(port: u16, target: &TcpListener) -> Result<(TcpStream, TcpStream)> {
    let mut a = BufReader::new(TcpStream::connect(("127.0.0.1", port)).await?);
    let addr = target.local_addr()?;
    a.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await?;
    let mut line = String::new();
    a.read_line(&mut line).await?;
    ensure!(line.contains("200"), "CONNECT failed {line}");
    while line != "\r\n" {
        line.clear();
        ensure!(a.read_line(&mut line).await? > 0, "CONNECT closed");
    }
    Ok((a.into_inner(), target.accept().await?.0))
}
