use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use config::{array, string};
use serde_json::Value;

const PAGE: usize = 6;

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Row {
    pub id: u64,
    pub connection: Option<u64>,
    pub summary: String,
}

fn row(v: &Value) -> Result<Row> {
    let id = v["id"].as_u64().context("记录编号无效")?;
    ensure!(string(v, "host") == "localhost", "忽略非本机记录");
    let method = match string(v, "method") {
        m @ ("GET" | "POST" | "PUT" | "HEAD" | "DELETE" | "OPTIONS" | "PATCH" | "TRACE") => m,
        _ => "其他",
    };
    let status = if v["pending"] == true {
        "等待中".into()
    } else if let Some(n) = v["status"].as_u64().filter(|s| (100..600).contains(s)) {
        n.to_string()
    } else {
        "失败".into()
    };
    let ms = v["duration"].as_u64().unwrap_or_default();
    let up = v["request-size"].as_u64().unwrap_or_default();
    let down = v["response-size"].as_u64().unwrap_or_default();
    Ok(Row {
        id,
        connection: v["connection-id"].as_u64(),
        summary: format!("#{id}  {method} · {status} · {ms} ms · 发送 {up} B / 接收 {down} B"),
    })
}

fn body(v: &Value) -> Result<String> {
    let b = &v["result"];
    if b.is_null() {
        return Ok("未保留或已过期".into());
    }
    let encoded = b["data"].as_str().context("正文数据格式错误")?;
    ensure!(
        encoded.len() <= 4 * (64 * 1024_usize).div_ceil(3),
        "正文超出本机检查限额"
    );
    let data = STANDARD.decode(encoded).context("正文解码失败")?;
    ensure!(data.len() <= 64 * 1024, "正文超出本机检查限额");
    let kind = if !string(b, "encoding").is_empty() {
        "仍有编码"
    } else if data.is_empty() {
        "空"
    } else if std::str::from_utf8(&data).is_ok() {
        "UTF-8"
    } else {
        "二进制"
    };
    let truncated = if b["truncated"] == true {
        " · 已截断"
    } else {
        ""
    };
    Ok(format!("{} B · {kind}{truncated}", data.len()))
}

#[cfg(test)]
#[test]
fn body_statistics_check_decoded_size_and_hide_bytes() -> Result<()> {
    let limit = 64 * 1024;
    let stats =
        |n| body(&json!({"result":{"data":STANDARD.encode(vec![0xff; n]),"truncated":true}}));
    assert_eq!(stats(limit)?, "65536 B · 二进制 · 已截断");
    // A 64 KiB + 1 byte body fits the same number of Base64 quanta.
    assert!(stats(limit + 1).is_err());
    assert!(stats(limit + 3).is_err());
    assert!(body(&json!({"result":{"data":"?"}})).is_err());
    assert_eq!(body(&json!({"result":null}))?, "未保留或已过期");
    Ok(())
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Report {
    pub id: Uuid,
    pub port: u16,
    pub target: u16,
    pub until: String,
    pub title: String,
    pub errors: bool,
    pub next: Option<u64>,
    pub rows: Vec<Row>,
    pub note: String,
}

impl Report {
    pub(super) fn new(id: Uuid, port: u16, target: u16, until: String) -> Self {
        Self {
            id,
            port,
            target,
            until,
            title: String::new(),
            errors: false,
            next: None,
            rows: Vec::new(),
            note: String::new(),
        }
    }

    fn contains(&self, id: u64) -> Result<()> {
        ensure!(
            self.rows.iter().any(|e| e.id == id),
            "记录已变化，请刷新列表"
        );
        Ok(())
    }

    pub(super) async fn read(&mut self, rpc: &Rpc, query: Query) -> Result<()> {
        match query {
            Query::Page { before, errors } => {
                let mut params = json!({"limit":PAGE,"filter":{"hosts":["localhost"]}});
                if let Some(n) = before {
                    params["before"] = json!(n)
                }
                if errors {
                    params["filter"]["statuses"] = json!(["4xx", "5xx", "failed"])
                }
                let raw = call(rpc, "mitm.query", params, "读取测试记录失败").await?;
                ensure!(raw["capturing"] == true, "临时内核未开启记录");
                let entries = raw["exchanges"].as_array().context("内核未返回测试记录")?;
                let rows = entries.iter().take(PAGE).map(row).collect::<Result<_>>()?;
                let held = raw["held"].as_u64().unwrap_or_default();
                let matched = raw["matched"].as_u64().unwrap_or_default();
                self.title = if errors {
                    format!("异常 {matched} 条 · 共保留 {held} 条")
                } else {
                    format!("共保留 {held} 条")
                };
                self.next = raw["next"].as_u64();
                self.errors = errors;
                self.rows = rows;
                self.note.clear();
            }
            Query::Connection(connection) => {
                ensure!(
                    self.rows.iter().any(|r| r.connection == Some(connection)),
                    "连接已变化，请刷新列表"
                );
                let answer = call(
                    rpc,
                    "mitm.exchanges",
                    json!({"connection":connection}),
                    "连接已过期，请刷新列表",
                )
                .await?;
                let raw = &answer["result"];
                let list = raw["exchanges"].as_array().context("未返回连接记录")?;
                self.rows = list.iter().take(64).map(row).collect::<Result<_>>()?;
                let state = if raw["closed"] == true {
                    "已结束"
                } else {
                    "活跃"
                };
                self.title = format!("连接 #{connection} · {state} · {} 条", self.rows.len());
                self.next = None;
                self.note.clear();
            }
            Query::Detail(id) => {
                self.contains(id)?;
                let answer = call(rpc, "mitm.exchange", json!({"id":id}), "读取详情失败").await?;
                let raw = &answer["result"];
                ensure!(
                    raw["id"] == id && string(raw, "host") == "localhost",
                    "记录已过期"
                );
                let protocol = match string(raw, "proto") {
                    p @ ("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0") => p,
                    _ => "HTTP",
                };
                let ttfb = raw["ttfb"].as_u64().unwrap_or_default();
                let count = |key: &str| raw[key].as_object().map_or(0, |v| v.len());
                let (sent, received) = (count("request-header"), count("response-header"));
                let actions = array(raw, "actions").len();
                self.note = format!(
                    "#{id} · {protocol} · 首字节 {ttfb} ms · 请求头 {sent} 项 · 响应头 {received} 项 · 处理动作 {actions} 项"
                );
            }
            Query::Bodies(id) => {
                self.contains(id)?;
                let read = |response: bool| {
                    call(
                        rpc,
                        "mitm.body",
                        json!({"id":id,"response":response}),
                        "读取正文统计失败",
                    )
                };
                let (request, response) = tokio::try_join!(read(false), read(true))?;
                self.note = format!(
                    "#{id} · 请求正文 {} · 响应正文 {}",
                    body(&request)?,
                    body(&response)?
                );
            }
        }
        Ok(())
    }
}
