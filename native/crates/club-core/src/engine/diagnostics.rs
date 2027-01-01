//! Present bounded, non-sensitive summaries. Raw errors, subjects and paths
//! may contain subscription URLs or credentials.
use super::{live::Live, process::Process, usage::Recorder};
use crate::config::{array, string};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    fmt::Write,
    time::{Duration, Instant},
};

pub fn warnings(reply: &Value) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for warning in array(reply, "warnings") {
        let category = match string(warning, "code") {
            "proxy_quarantined" => "节点已隔离",
            "group_members_dropped" => "组成员已移除",
            "group_refused" => "代理组不可用",
            "group_default_ignored" => "默认选项已忽略",
            "provider_emptied" => "提供者为空",
            "listener_skipped" | "listener_option" => "监听配置异常",
            "not_applied" | "dhcp_as_system" => "DNS 配置回退",
            "out_of_range" => "值超出范围",
            "unsupported_key" => "不支持的设置",
            _ => "其他配置告警",
        };
        *counts.entry(category).or_insert(0usize) += 1;
    }
    counts
        .into_iter()
        .map(|(k, v)| format!("{k} × {v}"))
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(super) fn core(
    p: &Process,
    v: &Value,
    live: Option<&Live>,
    db: Option<&Recorder>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for f in &p.faults {
        let reason = match string(f, "reason") {
            "address_in_use" => "端口被占用",
            "address_not_available" => "地址不可用",
            "permission_denied" => "权限不足",
            _ => "启动失败",
        };
        lines.push(format!("{}  ·  {reason}", string(f, "service")));
    }
    if !p.warnings.is_empty() {
        lines.push(p.warnings.clone());
    }
    if lines.is_empty() {
        lines.push("未报告监听故障或配置告警".into());
    }
    if let (Some(workers), Some(tasks)) = (
        v["runtime"]["workers"].as_u64(),
        v["runtime"]["aliveTasks"].as_u64(),
    ) {
        lines.push(format!("工作线程 {workers}    活动任务 {tasks}"));
    }
    if let (Some(open), Some(udp)) = (
        v["connections"]["open"].as_u64(),
        v["connections"]["udpFlows"].as_u64(),
    ) {
        lines.push(format!("活动连接 {open}    UDP 流 {udp}"));
    }
    let cache = &v["dns"]["mainCache"];
    if let (Some(used), Some(limit)) = (cache["used"].as_u64(), cache["limit"].as_u64()) {
        lines.push(format!("DNS 主缓存 {used} / {limit}"));
    }
    if let Some(l) = live {
        if !l.connected() {
            lines.push("连接订阅中断，正在重试".into());
        } else if l.interruptions > 0 {
            lines.push(format!(
                "连接订阅已恢复 {} 次，中断期间关闭的连接可能缺少明细",
                l.interruptions
            ));
        }
        if !l.last_end.is_empty() {
            lines.push(l.last_end.clone());
        }
        if let Some(db) = db
            && l.has_ledger()
        {
            lines.push(format!(
                "本次记录明细    ↑ {} B    ↓ {} B",
                db.detail[0], db.detail[1]
            ));
            lines.push(format!(
                "内核账本    ↑ {} B    ↓ {} B",
                l.ledger[0], l.ledger[1]
            ));
            lines.push(
                if l.audit_pending {
                    "账本核对失败，正在重试。连接明细仍在记录。"
                } else {
                    "账本每 5 秒核对，采样时刻不同会有暂时差额。"
                }
                .into(),
            );
        }
    }
    lines
}

const DNS_TTL: Duration = Duration::from_secs(60);
const DNS_CAPACITY: usize = 1024;

#[derive(Default, Clone)]
pub struct DnsBatch(VecDeque<(u64, Instant, String)>);

impl serde::Serialize for DnsBatch {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let now = Instant::now();
        let rows: Vec<(u64, u64, &str)> = self
            .0
            .iter()
            .map(|(id, at, text)| {
                let elapsed_ms = now.saturating_duration_since(*at).as_millis() as u64;
                (*id, elapsed_ms, text.as_str())
            })
            .collect();
        serde::Serialize::serialize(&rows, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for DnsBatch {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows: Vec<(u64, u64, String)> = serde::Deserialize::deserialize(deserializer)?;
        let now = Instant::now();
        let entries = rows
            .into_iter()
            .map(|(id, elapsed_ms, text)| {
                let at = now
                    .checked_sub(Duration::from_millis(elapsed_ms))
                    .unwrap_or(now);
                (id, at, text)
            })
            .collect();
        Ok(Self(entries))
    }
}

impl DnsBatch {
    pub fn push(&mut self, row: &Value) {
        let Some(id) = row["id"].as_u64().filter(|id| *id != 0) else {
            return;
        };
        if self.0.len() == DNS_CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back((id, Instant::now(), dns(row)));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Default, Clone)]
pub struct DnsIndex {
    order: VecDeque<(u64, Instant)>,
    by_id: HashMap<u64, String>,
}

impl DnsIndex {
    fn evict(&mut self) {
        if let Some((id, _)) = self.order.pop_front() {
            self.by_id.remove(&id);
        }
    }

    pub fn stale(&self) -> bool {
        self.order
            .front()
            .is_some_and(|(_, t)| t.elapsed() >= DNS_TTL)
    }

    pub fn expire(&mut self) {
        while self.stale() {
            self.evict();
        }
    }

    pub fn extend(&mut self, batch: DnsBatch) {
        self.expire();
        for (id, t, text) in batch.0 {
            if t.elapsed() >= DNS_TTL || self.by_id.contains_key(&id) {
                continue;
            }
            if self.order.len() == DNS_CAPACITY {
                self.evict();
            }
            self.order.push_back((id, t));
            self.by_id.insert(id, text);
        }
    }

    pub fn recent(&self) -> String {
        self.order
            .iter()
            .rev()
            .take(5)
            .filter_map(|(id, _)| self.by_id.get(id).map(String::as_str))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct Phases {
    rule: Option<u64>,
    micros: [Option<u64>; 4],
    queries: Box<[u64]>,
}
pub fn connection(v: &Value) -> Phases {
    let t = &v["timing"];
    let ids = array(v, "dnsQueries");
    let elapsed = |from: &str, to: &str| t[to].as_u64()?.checked_sub(t[from].as_u64()?);
    Phases {
        rule: v["ruleIndex"].as_u64(),
        micros: [
            elapsed("dnsStart", "dnsEnd"),
            elapsed("dialStart", "connected"),
            elapsed("connected", "tls"),
            elapsed("dialStart", "dialEnd"),
        ],
        queries: ids[ids.len().saturating_sub(64)..]
            .iter()
            .filter_map(Value::as_u64)
            .collect(),
    }
}
impl Phases {
    pub fn append(&self, out: &mut String, dns: &DnsIndex) {
        if let Some(index) = self.rule {
            let _ = write!(out, "\n规则序号    {}", index.saturating_add(1));
        }
        for (label, duration) in ["DNS 解析", "首跳建连", "首跳握手", "出站就绪"]
            .into_iter()
            .zip(self.micros)
        {
            if let Some(us) = duration {
                let _ = write!(out, "\n{label}    {:.2} ms", us as f64 / 1000.);
            }
        }
        if !self.queries.is_empty() {
            out.push_str("\nDNS 查询   ");
            for id in &self.queries {
                let _ = write!(out, " #{id}");
            }
            for id in &self.queries {
                if let Some(line) = dns.by_id.get(id) {
                    let _ = write!(out, "\n查询详情    {line}");
                }
            }
        }
    }
}

pub fn failure(id: u64, reason: &str) -> String {
    let why = match reason {
        "timeout" => "超时",
        "reset" => "连接被重置",
        "refused" => "连接被拒绝",
        "unreachable" => "目标不可达",
        "dns" => "DNS 解析失败",
        "handshake" => "握手失败",
        _ => "连接失败",
    };
    format!("最近异常连接 #{id}    {why}")
}

pub fn dns(v: &Value) -> String {
    let outcome = if !string(v, "error").is_empty() {
        "查询失败"
    } else if v["cached"] == true {
        "缓存命中"
    } else {
        match string(v, "rcode").to_ascii_uppercase().as_str() {
            "NOERROR" => "成功",
            "SERVFAIL" => "服务失败",
            "NXDOMAIN" => "域名不存在",
            "REFUSED" => "拒绝",
            _ => "其他响应",
        }
    };
    let initiator = match string(v, "initiator") {
        "app" => "应用",
        "rule" => "规则",
        "direct" => "直连",
        "proxy" => "代理",
        _ => "其他",
    };
    let query = match string(v, "type") {
        ty @ ("A" | "AAAA" | "HTTPS" | "SVCB" | "CNAME" | "PTR" | "MX" | "TXT" | "NS" | "SRV"
        | "SOA" | "CAA") => ty,
        _ => "其他类型",
    };
    format!(
        "#{}    {}    {}    {}    {} ms",
        v["id"].as_u64().unwrap_or_default(),
        query,
        initiator,
        outcome,
        v["delay"].as_i64().unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn dns_keeps_multiple_matches_without_private_data_and_expires() {
        let mut batch = DnsBatch::default();
        for id in 1..=DNS_CAPACITY + 2 {
            batch.push(
                &json!({"id":id,"domain":"private","upstream":"private","answers":["private"],
              "error":"private","type":"private","initiator":"private","delay":"private"}),
            );
        }
        let mut index = DnsIndex::default();
        index.extend(batch);
        assert_eq!(index.by_id.len(), DNS_CAPACITY);
        assert!(!index.by_id.contains_key(&2));
        let mut line = String::new();
        connection(&json!({"dnsQueries":(1..=13).collect::<Vec<_>>()})).append(&mut line, &index);
        assert_eq!(line.matches("查询详情").count(), 11);
        assert!(!line.contains("private"));
        assert_eq!(index.recent().lines().count(), 5);
        index.order.front_mut().unwrap().1 -= DNS_TTL;
        index.expire();
        assert!(!index.by_id.contains_key(&3));
        assert!(index.by_id.contains_key(&4));
    }

    #[test]
    fn diagnostics_show_timings_and_categories_without_raw_errors() {
        let v = json!({"ruleIndex":0,"timing":{"dnsStart":100,"dnsEnd":1350,"dialStart":1400,"connected":2100,"tls":2000},"dnsQueries":[4]});
        let mut line = String::new();
        let mut batch = DnsBatch::default();
        batch.push(&json!({"id":4,"type":"A","cached":true}));
        let mut index = DnsIndex::default();
        index.extend(batch);
        connection(&v).append(&mut line, &index);
        assert!(
            line.contains("规则序号    1")
                && line.contains("1.25 ms")
                && line.contains("0.70 ms")
                && line.contains("#4")
                && line.contains("缓存命中")
                && !line.contains("握手")
        );
        let warning =
            json!({"code":"listener_skipped","message":"secret","key":"secret","path":"secret"});
        assert_eq!(
            warnings(&json!({"warnings":[warning,warning]})),
            "监听配置异常 × 2"
        );
        assert!(!dns(&json!({"domain":"secret","upstream":"secret","error":"secret","answers":["secret"]})).contains("secret"));
    }
}
