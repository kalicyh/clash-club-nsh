//! Unified persistent per-profile node probe cache (`probe-cache.json`).
//! Shared across Purity scans, Right-click Node Probes, Dynamic Filter Proxy Groups,
//! and JS override `main(config, ctx)` read-only context snapshots.
use super::{
    Network, NodeProbeResult, Report, Risk, ServiceId, Support, Target, executor, parse, purity,
    registry::CustomServiceSpec,
};
use crate::storage::{Workspace, atomic_write, read_limited};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    path::Path,
};

pub const PROBE_CACHE_FILE: &str = "probe-cache.json";
pub const MAX_NODES_PER_PROFILE: usize = 2000;
pub const MAX_CACHE_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitProbeRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<u8>,
    #[serde(default)]
    pub risk_estimated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tor: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abuse: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
    pub checked_at: i64,
}

impl ExitProbeRecord {
    pub fn from_report(report: &Report, checked_at: i64) -> Self {
        let (risk, risk_estimated) = match report.risk {
            Some(Risk::IpPure(v)) => (Some(v.min(100)), false),
            Some(Risk::Estimated(v)) => (Some(v.min(100)), true),
            None => (None, false),
        };
        Self {
            ip: report.ip,
            secondary_ipv6: report.secondary_ipv6,
            country: report.country.clone(),
            region: report.region.clone(),
            city: report.city.clone(),
            network: report.network,
            risk,
            risk_estimated,
            operator: report.operator.clone(),
            vpn: report.vpn,
            proxy: report.proxy,
            tor: report.tor,
            abuse: report.abuse,
            listed: report.listed,
            delay_ms: report.delay_ms,
            checked_at,
        }
    }

    pub fn purity(&self) -> Option<u8> {
        self.risk.map(|r| 100u8.saturating_sub(r.min(100)))
    }

    pub fn to_report(&self) -> Report {
        Report {
            support: if self.ip.is_some() {
                Support::Available
            } else {
                Support::Failed
            },
            country: self.country.clone(),
            region: self.region.clone(),
            city: self.city.clone(),
            ip: self.ip,
            network: self.network,
            risk: self.risk.map(|v| {
                if self.risk_estimated {
                    Risk::Estimated(v)
                } else {
                    Risk::IpPure(v)
                }
            }),
            secondary_ipv6: self.secondary_ipv6,
            operator: self.operator.clone(),
            vpn: self.vpn,
            proxy: self.proxy,
            tor: self.tor,
            abuse: self.abuse,
            listed: self.listed,
            node: None,
            delay_ms: self.delay_ms,
            status_code: None,
            detail: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceProbeRecord {
    pub support: Support,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub checked_at: i64,
}

impl ServiceProbeRecord {
    pub fn from_report(report: &Report, checked_at: i64) -> Self {
        Self {
            support: report.support,
            region: report.country.clone(),
            ip: report.ip,
            delay_ms: report.delay_ms,
            status_code: report.status_code,
            detail: report.detail.clone(),
            checked_at,
        }
    }

    pub fn to_report(&self) -> Report {
        Report {
            support: self.support,
            country: self.region.clone(),
            ip: self.ip,
            delay_ms: self.delay_ms,
            status_code: self.status_code,
            detail: self.detail.clone(),
            ..Report::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeProbeRecord {
    pub name: String,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitProbeRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_cn: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_geo_at: Option<i64>,
    #[serde(default)]
    pub services: BTreeMap<ServiceId, ServiceProbeRecord>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeFilterCriteria {
    #[serde(default)]
    pub no_google_cn: bool,
    #[serde(default)]
    pub exclude_google_cn: bool,
    #[serde(default)]
    pub services: Vec<ServiceId>,
    #[serde(default)]
    pub any_services: Vec<ServiceId>,
    #[serde(default)]
    pub accept_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_purity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delay_ms: Option<u32>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub excluded_countries: Vec<String>,
    #[serde(default)]
    pub allowed_google_regions: Vec<String>,
    #[serde(default)]
    pub allowed_networks: Vec<Network>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_sec: Option<u64>,
}

fn fresh(checked_at: i64, max_age_ms: Option<i64>, now_ms: i64) -> bool {
    match max_age_ms {
        Some(limit) => now_ms.saturating_sub(checked_at) <= limit,
        None => true,
    }
}

pub(crate) fn support_passes(id: &ServiceId, support: Support, accept_reachable: bool) -> bool {
    match support {
        Support::Available => true,
        Support::Reachable => {
            accept_reachable
                || matches!(
                    id,
                    ServiceId::Builtin(Target::Google | Target::GitHub | Target::Antigravity)
                )
        }
        _ => false,
    }
}

fn country_in_list(code: &str, list: &[String]) -> bool {
    let norm = parse::normalize_country_code(code).unwrap_or_else(|| code.to_ascii_uppercase());
    list.iter().any(|item| {
        parse::normalize_country_code(item).unwrap_or_else(|| item.trim().to_ascii_uppercase())
            == norm
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedCache {
    #[serde(default = "cache_version")]
    version: u8,
    #[serde(default)]
    profiles: BTreeMap<String, BTreeMap<String, NodeProbeRecord>>,
}

fn cache_version() -> u8 {
    1
}

#[derive(Clone, Debug, Default)]
pub struct NodeProbeCache {
    profiles: BTreeMap<String, BTreeMap<String, NodeProbeRecord>>,
}

impl NodeProbeCache {
    pub fn load(ws: &Workspace) -> Self {
        Self::load_path(&ws.root.join(PROBE_CACHE_FILE))
    }

    pub fn load_path(path: &Path) -> Self {
        let Ok(bytes) = read_limited(path, MAX_CACHE_FILE_BYTES) else {
            return Self::default();
        };
        let Ok(mut persisted) = serde_json::from_slice::<PersistedCache>(&bytes) else {
            return Self::default();
        };
        for map in persisted.profiles.values_mut() {
            trim_profile_map(map);
        }
        Self {
            profiles: persisted.profiles,
        }
    }

    pub fn save(&self, ws: &Workspace) -> Result<()> {
        self.save_path(&ws.root.join(PROBE_CACHE_FILE))
    }

    pub fn save_path(&self, path: &Path) -> Result<()> {
        let mut payload = PersistedCache {
            version: 1,
            profiles: self.profiles.clone(),
        };
        let mut bytes = serde_json::to_vec(&payload)?;
        while bytes.len() as u64 > MAX_CACHE_FILE_BYTES {
            let oldest = payload
                .profiles
                .iter()
                .flat_map(|(pid, nodes)| {
                    nodes
                        .iter()
                        .map(move |(node, rec)| (rec.updated_at, pid.clone(), node.clone()))
                })
                .min_by_key(|(ts, _, _)| *ts);
            let Some((_, pid, node)) = oldest else {
                break;
            };
            if let Some(nodes) = payload.profiles.get_mut(&pid) {
                nodes.remove(&node);
                if nodes.is_empty() {
                    payload.profiles.remove(&pid);
                }
            }
            bytes = serde_json::to_vec(&payload)?;
        }
        ensure!(
            bytes.len() as u64 <= MAX_CACHE_FILE_BYTES,
            "节点探测缓存超过大小上限"
        );
        atomic_write(path, &bytes).context("无法保存节点探测缓存")
    }

    pub fn get(&self, profile_id: &str, node: &str) -> Option<&NodeProbeRecord> {
        self.profiles.get(profile_id)?.get(node)
    }

    pub fn profile_records(&self, profile_id: &str) -> Option<&BTreeMap<String, NodeProbeRecord>> {
        self.profiles.get(profile_id)
    }

    fn entry_mut(&mut self, profile_id: &str, node: &str, now_ms: i64) -> &mut NodeProbeRecord {
        let map = self.profiles.entry(profile_id.to_owned()).or_default();
        if !map.contains_key(node) && map.len() >= MAX_NODES_PER_PROFILE {
            evict_oldest_node(map);
        }
        let rec = map
            .entry(node.to_owned())
            .or_insert_with(|| NodeProbeRecord {
                name: node.to_owned(),
                updated_at: now_ms,
                ..NodeProbeRecord::default()
            });
        rec.updated_at = rec.updated_at.max(now_ms);
        rec
    }

    pub fn record_delay(&mut self, profile_id: &str, node: &str, delay_ms: u32, now_ms: i64) {
        let rec = self.entry_mut(profile_id, node, now_ms);
        rec.delay_ms = Some(delay_ms);
        rec.delay_at = Some(now_ms);
    }

    pub fn record_exit(&mut self, profile_id: &str, node: &str, report: &Report, now_ms: i64) {
        let rec = self.entry_mut(profile_id, node, now_ms);
        rec.exit = Some(ExitProbeRecord::from_report(report, now_ms));
    }

    pub fn record_service(
        &mut self,
        profile_id: &str,
        node: &str,
        service_id: ServiceId,
        report: &Report,
        now_ms: i64,
    ) {
        if service_id.is_exit() {
            self.record_exit(profile_id, node, report, now_ms);
            return;
        }
        let rec = self.entry_mut(profile_id, node, now_ms);
        rec.services.insert(
            service_id.clone(),
            ServiceProbeRecord::from_report(report, now_ms),
        );
        if matches!(
            service_id,
            ServiceId::Builtin(Target::Gemini | Target::YouTube)
        ) {
            let gem = rec
                .services
                .get(&ServiceId::Builtin(Target::Gemini))
                .map(ServiceProbeRecord::to_report);
            let yt = rec
                .services
                .get(&ServiceId::Builtin(Target::YouTube))
                .map(ServiceProbeRecord::to_report);
            let (region, is_cn) = executor::derive_google_cn(gem.as_ref(), yt.as_ref());
            if region.is_some() {
                rec.google_region = region;
                rec.google_cn = is_cn;
                rec.google_geo_at = Some(now_ms);
            }
        }
    }

    pub fn record_google_geo(
        &mut self,
        profile_id: &str,
        node: &str,
        region: Option<String>,
        is_cn: Option<bool>,
        now_ms: i64,
    ) {
        if region.is_none() && is_cn.is_none() {
            return;
        }
        let rec = self.entry_mut(profile_id, node, now_ms);
        rec.google_region = region;
        rec.google_cn = is_cn;
        rec.google_geo_at = Some(now_ms);
    }

    pub fn record_probe_result(&mut self, profile_id: &str, result: &NodeProbeResult, now_ms: i64) {
        if let Some(exit) = &result.exit {
            self.record_exit(profile_id, &result.node, exit, now_ms);
        }
        for (id, report) in &result.services {
            self.record_service(profile_id, &result.node, id.clone(), report, now_ms);
        }
        if result.google_region.is_some() || result.google_cn.is_some() {
            self.record_google_geo(
                profile_id,
                &result.node,
                result.google_region.clone(),
                result.google_cn,
                now_ms,
            );
        }
    }

    pub fn sync_from_purity(
        &mut self,
        profile_id: &str,
        node: &str,
        measurement: &purity::Measurement,
        now_ms: i64,
    ) {
        self.record_exit(profile_id, node, &measurement.exit, now_ms);
    }

    pub fn to_purity_measurement(
        &self,
        profile_id: &str,
        node: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Option<purity::Measurement> {
        let exit = self.get(profile_id, node)?.exit.as_ref()?;
        if !fresh(exit.checked_at, Some(ttl_ms), now_ms) {
            return None;
        }
        let report = exit.to_report();
        report.ip.map(|_| purity::Measurement::from_report(report))
    }

    pub fn has_fresh_service(
        &self,
        profile_id: &str,
        node: &str,
        id: &ServiceId,
        ttl_ms: i64,
        now_ms: i64,
    ) -> bool {
        self.get(profile_id, node)
            .and_then(|r| r.services.get(id))
            .is_some_and(|s| fresh(s.checked_at, Some(ttl_ms), now_ms))
    }

    pub fn has_fresh_exit(&self, profile_id: &str, node: &str, ttl_ms: i64, now_ms: i64) -> bool {
        self.get(profile_id, node)
            .and_then(|r| r.exit.as_ref())
            .is_some_and(|e| e.ip.is_some() && fresh(e.checked_at, Some(ttl_ms), now_ms))
    }

    pub fn has_fresh_google_geo(
        &self,
        profile_id: &str,
        node: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> bool {
        self.get(profile_id, node).is_some_and(|r| {
            r.google_cn.is_some()
                && r.google_geo_at
                    .is_some_and(|at| fresh(at, Some(ttl_ms), now_ms))
        })
    }

    pub fn clear_profile(&mut self, profile_id: &str) {
        self.profiles.remove(profile_id);
    }

    pub fn clear_all(&mut self) {
        self.profiles.clear();
    }

    pub fn prune_older_than(&mut self, max_age_ms: i64, now_ms: i64) -> usize {
        let mut removed = 0;
        self.profiles.retain(|_, map| {
            let before = map.len();
            map.retain(|_, rec| now_ms.saturating_sub(rec.updated_at) <= max_age_ms);
            removed += before - map.len();
            !map.is_empty()
        });
        removed
    }

    /// Evaluates `criteria` against a cached node record.
    /// Returns:
    /// - `Some(false)` as soon as any required condition definitely fails on fresh data
    /// - `None` if required observations are missing or stale
    /// - `Some(true)` if every condition passes on fresh data.
    pub fn evaluate(
        &self,
        profile_id: &str,
        node: &str,
        criteria: &NodeFilterCriteria,
        now_ms: i64,
    ) -> Option<bool> {
        let rec = self.get(profile_id, node)?;
        let max_age_ms = criteria
            .max_age_sec
            .map(|s| i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX));
        let mut incomplete = false;

        // 1. Delay threshold
        if let Some(max_delay) = criteria.max_delay_ms {
            match (rec.delay_ms, rec.delay_at) {
                (Some(ms), Some(at)) if fresh(at, max_age_ms, now_ms) => {
                    if ms == 0 || ms > max_delay {
                        return Some(false);
                    }
                }
                (Some(ms), None) if fresh(rec.updated_at, max_age_ms, now_ms) => {
                    if ms == 0 || ms > max_delay {
                        return Some(false);
                    }
                }
                _ => incomplete = true,
            }
        }

        // 2. Google CN ("送中") and Google region checks
        if criteria.no_google_cn
            || criteria.exclude_google_cn
            || !criteria.allowed_google_regions.is_empty()
        {
            let geo_fresh = rec.google_geo_at.unwrap_or(rec.updated_at);
            if fresh(geo_fresh, max_age_ms, now_ms) && rec.google_cn.is_some() {
                if criteria.no_google_cn && rec.google_cn != Some(false) {
                    return Some(false);
                }
                if criteria.exclude_google_cn && rec.google_cn == Some(true) {
                    return Some(false);
                }
                if !criteria.allowed_google_regions.is_empty() {
                    let Some(region) = rec.google_region.as_deref() else {
                        return Some(false);
                    };
                    if !country_in_list(region, &criteria.allowed_google_regions) {
                        return Some(false);
                    }
                }
            } else if criteria.no_google_cn || !criteria.allowed_google_regions.is_empty() {
                incomplete = true;
            }
        }

        // 3. Exit / Risk / Purity / Network / Country checks
        let needs_exit = criteria.max_risk.is_some()
            || criteria.min_purity.is_some()
            || !criteria.allowed_countries.is_empty()
            || !criteria.excluded_countries.is_empty()
            || !criteria.allowed_networks.is_empty();
        if needs_exit {
            match rec
                .exit
                .as_ref()
                .filter(|e| fresh(e.checked_at, max_age_ms, now_ms))
            {
                Some(exit) => {
                    if let Some(max_risk) = criteria.max_risk {
                        match exit.risk {
                            Some(r) if r > max_risk => return Some(false),
                            None => incomplete = true,
                            _ => {}
                        }
                    }
                    if let Some(min_purity) = criteria.min_purity {
                        match exit.purity() {
                            Some(p) if p < min_purity => return Some(false),
                            None => incomplete = true,
                            _ => {}
                        }
                    }
                    if !criteria.allowed_networks.is_empty() {
                        match exit.network {
                            Some(n) if !criteria.allowed_networks.contains(&n) => {
                                return Some(false);
                            }
                            None => incomplete = true,
                            _ => {}
                        }
                    }
                    if !criteria.allowed_countries.is_empty() {
                        match exit.country.as_deref() {
                            Some(c) if !country_in_list(c, &criteria.allowed_countries) => {
                                return Some(false);
                            }
                            None => incomplete = true,
                            _ => {}
                        }
                    }
                    if !criteria.excluded_countries.is_empty()
                        && let Some(c) = exit.country.as_deref()
                        && country_in_list(c, &criteria.excluded_countries)
                    {
                        return Some(false);
                    }
                }
                None => incomplete = true,
            }
        }

        // 4. Required services (AND)
        for id in &criteria.services {
            match rec
                .services
                .get(id)
                .filter(|s| fresh(s.checked_at, max_age_ms, now_ms))
            {
                Some(entry) => {
                    if !support_passes(id, entry.support, criteria.accept_reachable) {
                        return Some(false);
                    }
                }
                None => incomplete = true,
            }
        }

        // 5. Any services (OR)
        if !criteria.any_services.is_empty() {
            let mut any_pass = false;
            let mut any_missing = false;
            for id in &criteria.any_services {
                match rec
                    .services
                    .get(id)
                    .filter(|s| fresh(s.checked_at, max_age_ms, now_ms))
                {
                    Some(entry) => {
                        if support_passes(id, entry.support, criteria.accept_reachable) {
                            any_pass = true;
                            break;
                        }
                    }
                    None => any_missing = true,
                }
            }
            if !any_pass {
                if any_missing {
                    incomplete = true;
                } else {
                    return Some(false);
                }
            }
        }

        if incomplete { None } else { Some(true) }
    }

    pub fn filter_nodes(
        &self,
        profile_id: &str,
        candidates: &[String],
        criteria: &NodeFilterCriteria,
        now_ms: i64,
    ) -> Vec<String> {
        candidates
            .iter()
            .filter(|name| self.evaluate(profile_id, name, criteria, now_ms) == Some(true))
            .cloned()
            .collect()
    }

    /// Produces a read-only JSON snapshot for JS override `main(config, ctx)` (`ctx.probe`).
    pub fn to_js_snapshot(&self, profile_id: &str, custom_services: &[CustomServiceSpec]) -> Value {
        let mut nodes_map = serde_json::Map::new();
        let mut updated_at: i64 = 0;
        if let Some(records) = self.profiles.get(profile_id) {
            for (name, rec) in records {
                updated_at = updated_at.max(rec.updated_at);
                let mut svc_map = serde_json::Map::new();
                for (id, svc) in &rec.services {
                    svc_map.insert(
                        id.as_str().into_owned(),
                        json!({
                            "support": svc.support,
                            "region": svc.region,
                            "ip": svc.ip.map(|ip| ip.to_string()),
                            "delayMs": svc.delay_ms,
                            "statusCode": svc.status_code,
                            "detail": svc.detail,
                            "checkedAt": svc.checked_at,
                        }),
                    );
                }
                let exit = rec.exit.as_ref();
                nodes_map.insert(
                    name.clone(),
                    json!({
                        "name": rec.name,
                        "testedAt": rec.updated_at,
                        "delayMs": rec.delay_ms,
                        "exitIp": exit.and_then(|e| e.ip).map(|ip| ip.to_string()),
                        "country": exit.and_then(|e| e.country.as_deref()),
                        "region": exit.and_then(|e| e.region.as_deref()),
                        "city": exit.and_then(|e| e.city.as_deref()),
                        "network": exit.and_then(|e| e.network),
                        "risk": exit.and_then(|e| e.risk),
                        "purity": exit.and_then(ExitProbeRecord::purity),
                        "googleRegion": rec.google_region,
                        "googleCn": rec.google_cn,
                        "services": svc_map,
                    }),
                );
            }
        }
        let mut services: Vec<Value> = Target::SERVICES
            .into_iter()
            .map(|t| {
                json!({
                    "id": t.id_str(),
                    "name": t.name(),
                    "builtin": true,
                })
            })
            .collect();
        for spec in custom_services.iter().filter(|s| s.enabled) {
            services.push(json!({
                "id": spec.service_id().as_str(),
                "name": spec.name,
                "builtin": false,
            }));
        }
        json!({
            "updatedAt": updated_at,
            "nodes": nodes_map,
            "services": services,
        })
    }
}

fn evict_oldest_node(map: &mut BTreeMap<String, NodeProbeRecord>) {
    if let Some(oldest_key) = map
        .iter()
        .min_by_key(|(_, rec)| rec.updated_at)
        .map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
}

fn trim_profile_map(map: &mut BTreeMap<String, NodeProbeRecord>) {
    while map.len() > MAX_NODES_PER_PROFILE {
        evict_oldest_node(map);
    }
}
