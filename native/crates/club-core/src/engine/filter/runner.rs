//! Scheduled / on-demand Dynamic Filter Proxy Group execution runner:
//! candidate collection -> latency pre-filter -> cache-aware ProbePool sweep
//! -> criteria evaluation + consecutive-failure hysteresis.
use super::{
    CandidateScope, DEFAULT_TEST_URL, EmptyFallbackPolicy, FilterGroupRule,
    FilterGroupRuntimeState, FilterRejectBucket, FilterRunProgress, compile_filter_regex,
    is_info_node, is_reserved_outbound,
};
use crate::{
    config::string,
    engine::{
        api::Proxies,
        probe::{
            CustomServiceStore, NodeProbeCache, NodeProbeRecord, NodeProbeResult, ProbePool,
            ServiceId, Support, Target, cache::support_passes, is_internal_probe_group, parse,
        },
        process::rpc::Rpc,
    },
};
use anyhow::{Result, bail};
use futures_util::{StreamExt, stream};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{mpsc, watch};

const PREFILTER_CONCURRENCY: usize = 16;

/// Computes the RPC delay timeout used during dynamic filter pre-filtering.
/// Keeps a 5s floor so tight `max_delay_ms` thresholds do not cause Concord to
/// mark alive-but-slower nodes as globally dead (`alive = false, delay = 0`).
pub(crate) fn prefilter_delay_timeout_ms(max_delay_ms: Option<u32>) -> u64 {
    max_delay_ms
        .map(|ms| u64::from(ms).clamp(5_000, 15_000))
        .unwrap_or(5_000)
}

/// Small scan-duration grace margin deducted from cache TTL / recheck windows
/// during scheduled sweeps when the window is at least `interval_minutes` (and
/// at least 5 minutes), preventing nodes probed near the end of the previous
/// sweep from missing expiry by a few seconds and waiting an entire extra
/// interval.
const SCHEDULED_TTL_GRACE_MS: i64 = 2 * 60_000;

/// Computes the effective normal probe cache TTL (ms) for a filter run.
/// Manual runs (`force_refresh = true`) always return 0 to force fresh probing.
pub(crate) fn effective_cache_ttl_ms(rule: &FilterGroupRule, force_refresh: bool) -> i64 {
    if force_refresh || rule.cache_ttl_minutes == 0 {
        return 0;
    }
    let raw_ms = i64::from(rule.cache_ttl_minutes).saturating_mul(60_000);
    if rule.cache_ttl_minutes >= 5
        && rule.interval_minutes > 0
        && rule.cache_ttl_minutes >= rule.interval_minutes
    {
        raw_ms.saturating_sub(SCHEDULED_TTL_GRACE_MS)
    } else {
        raw_ms
    }
}

/// Computes the effective cooldown window (ms) for deterministically rejected
/// nodes on a filter run. Returns 0 on manual refresh or when disabled (`0`).
pub(crate) fn effective_failed_recheck_ms(rule: &FilterGroupRule, force_refresh: bool) -> i64 {
    if force_refresh || rule.failed_recheck_minutes == 0 {
        return 0;
    }
    let raw_ms = i64::from(rule.failed_recheck_minutes).saturating_mul(60_000);
    if rule.failed_recheck_minutes >= 5
        && rule.interval_minutes > 0
        && rule.failed_recheck_minutes >= rule.interval_minutes
    {
        raw_ms.saturating_sub(SCHEDULED_TTL_GRACE_MS)
    } else {
        raw_ms
    }
}

fn within_window(checked_at: i64, window_ms: i64, now_ms: i64) -> bool {
    window_ms > 0 && now_ms.saturating_sub(checked_at) <= window_ms
}

fn country_in_list(code: &str, list: &[String]) -> bool {
    let norm = parse::normalize_country_code(code).unwrap_or_else(|| code.to_ascii_uppercase());
    list.iter().any(|item| {
        parse::normalize_country_code(item).unwrap_or_else(|| item.trim().to_ascii_uppercase())
            == norm
    })
}

fn is_deterministic_service_failure(
    id: &ServiceId,
    support: Support,
    accept_reachable: bool,
) -> bool {
    match support {
        Support::Unsupported | Support::Restricted => true,
        Support::Reachable => {
            !accept_reachable
                && !matches!(
                    id,
                    ServiceId::Builtin(Target::Google | Target::GitHub | Target::Antigravity)
                )
        }
        Support::Available | Support::Timeout | Support::Failed => false,
    }
}

/// Returns `true` iff `record` proves the node deterministically fails the
/// **current** `rule` based on observations recorded within `window_ms`.
///
/// Transient failures (`Support::Timeout`, `Support::Failed`, missing records,
/// failed exit probes with `ip == None`, or `delay_ms == 0`) NEVER trigger
/// deterministic rejection so they keep rechecking on the normal interval.
pub(crate) fn is_deterministically_rejected(
    rule: &FilterGroupRule,
    record: &NodeProbeRecord,
    window_ms: i64,
    now_ms: i64,
) -> bool {
    if window_ms <= 0 {
        return false;
    }

    // 1. Google CN ("送中") and allowed Google regions.
    if rule.require_not_google_cn || !rule.allowed_google_regions.is_empty() {
        let geo_at = record.google_geo_at.unwrap_or(record.updated_at);
        if within_window(geo_at, window_ms, now_ms) {
            if rule.require_not_google_cn && record.google_cn == Some(true) {
                return true;
            }
            if !rule.allowed_google_regions.is_empty()
                && let Some(region) = record.google_region.as_deref()
                && !country_in_list(region, &rule.allowed_google_regions)
            {
                return true;
            }
        }
    }

    // 2. Service unlock criteria (AND / OR).
    if !rule.services.is_empty() {
        let failed_deterministically = |id: &ServiceId| {
            record.services.get(id).is_some_and(|entry| {
                within_window(entry.checked_at, window_ms, now_ms)
                    && is_deterministic_service_failure(id, entry.support, rule.accept_reachable)
            })
        };
        if rule.match_any_service {
            if rule.services.iter().all(failed_deterministically) {
                return true;
            }
        } else if rule.services.iter().any(failed_deterministically) {
            return true;
        }
    }

    // 3. Exit criteria (risk / network / country).
    if rule.needs_exit_probe()
        && let Some(exit) = record.exit.as_ref()
        && exit.ip.is_some()
        && within_window(exit.checked_at, window_ms, now_ms)
    {
        if let Some(max_risk) = rule.max_risk
            && exit.risk.is_some_and(|r| r > max_risk)
        {
            return true;
        }
        if !rule.allowed_networks.is_empty()
            && exit
                .network
                .is_some_and(|n| !rule.allowed_networks.contains(&n))
        {
            return true;
        }
        if !rule.allowed_countries.is_empty()
            && exit
                .country
                .as_deref()
                .is_some_and(|c| !country_in_list(c, &rule.allowed_countries))
        {
            return true;
        }
    }

    false
}

/// Splits `candidates` into `(active_to_probe, cooldown_skipped)`.
/// Candidates that are NOT in `prev_state`'s matched set and are
/// deterministically rejected within `effective_failed_recheck_ms` skip BOTH
/// delay pre-filtering and `ProbePool` HTTPS probing on non-forced runs.
pub(crate) fn partition_cooldown_candidates(
    rule: &FilterGroupRule,
    profile_id: &str,
    candidates: &[CandidateNode],
    cache: &NodeProbeCache,
    prev_state: Option<&FilterGroupRuntimeState>,
    force_refresh: bool,
    now_ms: i64,
) -> (Vec<CandidateNode>, Vec<CandidateNode>) {
    let failed_recheck_ms = effective_failed_recheck_ms(rule, force_refresh);
    if failed_recheck_ms <= 0 {
        return (candidates.to_vec(), Vec::new());
    }
    let prev_matched: HashSet<&str> = prev_state
        .map(|s| {
            s.matched_static
                .iter()
                .map(String::as_str)
                .chain(
                    s.matched_provider_nodes
                        .values()
                        .flat_map(|list| list.iter().map(String::as_str)),
                )
                .collect()
        })
        .unwrap_or_default();

    let mut active = Vec::with_capacity(candidates.len());
    let mut skipped = Vec::new();
    for cand in candidates {
        let on_cooldown = !prev_matched.contains(cand.name.as_str())
            && cache.get(profile_id, &cand.name).is_some_and(|rec| {
                is_deterministically_rejected(rule, rec, failed_recheck_ms, now_ms)
            });
        if on_cooldown {
            skipped.push(cand.clone());
        } else {
            active.push(cand.clone());
        }
    }
    (active, skipped)
}

/// Plans which services and whether exit info must be probed for an alive node.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_node_probe(
    rule: &FilterGroupRule,
    profile_id: &str,
    node: &str,
    req_services: &[ServiceId],
    need_exit: bool,
    cache: &NodeProbeCache,
    force_refresh: bool,
    now_ms: i64,
) -> (Vec<ServiceId>, bool) {
    let ttl_ms = effective_cache_ttl_ms(rule, force_refresh);
    let missing_services: Vec<ServiceId> = req_services
        .iter()
        .filter(|id| ttl_ms == 0 || !cache.has_fresh_service(profile_id, node, id, ttl_ms, now_ms))
        .cloned()
        .collect();
    let missing_exit =
        need_exit && (ttl_ms == 0 || !cache.has_fresh_exit(profile_id, node, ttl_ms, now_ms));
    (missing_services, missing_exit)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateNode {
    pub name: String,
    pub provider: Option<String>,
}

#[derive(Clone, Debug)]
pub struct FilterRunOutcome {
    pub rule_id: String,
    pub profile_id: String,
    pub delays: BTreeMap<String, u32>,
    pub probe_results: Vec<NodeProbeResult>,
    pub next_state: FilterGroupRuntimeState,
    pub membership_changed: bool,
}

fn is_leaf_proxy(name: &str, runtime_proxies: &Proxies) -> bool {
    if name.trim().is_empty() || is_reserved_outbound(name) || is_internal_probe_group(name) {
        return false;
    }
    match runtime_proxies.proxies.get(name) {
        Some(proxy) => !proxy.is_group(),
        None => false,
    }
}

/// Collects candidate leaf proxy nodes for `rule` from Concord's live proxy table
/// and provider member lists, excluding built-ins, proxy groups, internal probe slots,
/// optional subscription info nodes, and applying include/exclude regexes + optional
/// `max_candidates` cap (`0` = unlimited).
///
/// Returns `(candidates, total_scope_count)` where `total_scope_count` is the count
/// matching scope, info-node filter, and include/exclude regexes BEFORE applying
/// `max_candidates`.
pub fn collect_candidates_with_total(
    rule: &FilterGroupRule,
    runtime_proxies: &Proxies,
    provider_members: &BTreeMap<String, Vec<String>>,
) -> (Vec<CandidateNode>, usize) {
    let mut node_to_provider: HashMap<&str, &str> = HashMap::new();
    for (prov, members) in provider_members {
        for member in members {
            node_to_provider
                .entry(member.as_str())
                .or_insert(prov.as_str());
        }
    }

    let mut raw_candidates: Vec<CandidateNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_leaf = |name: &str, explicit_provider: Option<&str>| {
        if !is_leaf_proxy(name, runtime_proxies) {
            return;
        }
        if seen.insert(name.to_owned()) {
            let provider = explicit_provider
                .or_else(|| node_to_provider.get(name).copied())
                .map(str::to_owned);
            raw_candidates.push(CandidateNode {
                name: name.to_owned(),
                provider,
            });
        }
    };

    match &rule.scope {
        CandidateScope::AllNodes => {
            for name in runtime_proxies.proxies.keys() {
                push_leaf(name, None);
            }
            for (prov, members) in provider_members {
                for member in members {
                    push_leaf(member, Some(prov.as_str()));
                }
            }
        }
        CandidateScope::Groups { names } => {
            let mut visited_groups = HashSet::new();
            let mut stack: Vec<String> = names.iter().rev().cloned().collect();
            while let Some(group_name) = stack.pop() {
                if !visited_groups.insert(group_name.clone()) {
                    continue;
                }
                let Some(group) = runtime_proxies.proxies.get(&group_name) else {
                    continue;
                };
                for member in &group.all {
                    if is_leaf_proxy(member, runtime_proxies) {
                        push_leaf(member, None);
                    } else if runtime_proxies
                        .proxies
                        .get(member)
                        .is_some_and(|p| !p.all.is_empty())
                    {
                        stack.push(member.clone());
                    }
                }
            }
        }
        CandidateScope::Providers { names } => {
            for prov in names {
                if let Some(members) = provider_members.get(prov) {
                    for member in members {
                        push_leaf(member, Some(prov.as_str()));
                    }
                }
            }
        }
    }

    let include_re = rule
        .include_regex
        .as_deref()
        .and_then(|p| compile_filter_regex(p).ok());
    let exclude_re = rule
        .exclude_regex
        .as_deref()
        .and_then(|p| compile_filter_regex(p).ok());

    let mut filtered: Vec<CandidateNode> = raw_candidates
        .into_iter()
        .filter(|c| {
            if rule.exclude_info_nodes && is_info_node(&c.name) {
                return false;
            }
            if let Some(re) = &include_re
                && !re.is_match(&c.name).unwrap_or(false)
            {
                return false;
            }
            if let Some(re) = &exclude_re
                && re.is_match(&c.name).unwrap_or(false)
            {
                return false;
            }
            true
        })
        .collect();
    let total_scope_count = filtered.len();
    if rule.max_candidates > 0 {
        filtered.truncate(usize::from(rule.max_candidates));
    }
    (filtered, total_scope_count)
}

/// Convenience wrapper returning only the collected candidate nodes.
pub fn collect_candidates(
    rule: &FilterGroupRule,
    runtime_proxies: &Proxies,
    provider_members: &BTreeMap<String, Vec<String>>,
) -> Vec<CandidateNode> {
    collect_candidates_with_total(rule, runtime_proxies, provider_members).0
}

fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
    cancel.is_some_and(|rx| *rx.borrow())
}

async fn prefilter_delays(
    rpc: &Rpc,
    names: &[String],
    url: &str,
    timeout_ms: u64,
    cancel: Option<&watch::Receiver<bool>>,
) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    if names.is_empty() || is_cancelled(cancel) {
        return out;
    }
    let timeout_ms = timeout_ms.clamp(1_000, 15_000);
    if rpc.supports("delay.run") {
        let mut pending: HashSet<String> = names.iter().cloned().collect();
        if let Ok(mut feed) = rpc
            .subscribe(
                "delay.run",
                json!({
                    "proxies": names,
                    "url": url,
                    "timeout": timeout_ms,
                    "concurrency": PREFILTER_CONCURRENCY,
                }),
            )
            .await
        {
            while !pending.is_empty() && !is_cancelled(cancel) {
                let Ok(Ok(batch)) =
                    tokio::time::timeout(Duration::from_millis(timeout_ms + 3_000), feed.next())
                        .await
                else {
                    break;
                };
                for item in batch {
                    match string(&item, "type") {
                        "result" => {
                            let name = string(&item, "name");
                            let value = item["value"]
                                .as_i64()
                                .and_then(|v| u32::try_from(v).ok())
                                .unwrap_or(0);
                            if pending.remove(name) {
                                out.insert(name.to_owned(), value);
                            }
                        }
                        "done" => return out,
                        _ => {}
                    }
                }
            }
            return out;
        }
    }

    if rpc.supports("delay.test") {
        let results: Vec<(String, u32)> = stream::iter(names.iter().cloned())
            .map(|name| async move {
                if is_cancelled(cancel) {
                    return (name, 0);
                }
                let val = rpc
                    .call(
                        "delay.test",
                        json!({"proxy": name, "url": url, "timeout": timeout_ms}),
                    )
                    .await
                    .ok()
                    .and_then(|v| v["value"].as_i64())
                    .and_then(|d| u32::try_from(d).ok())
                    .unwrap_or(0);
                (name, val)
            })
            .buffer_unordered(PREFILTER_CONCURRENCY)
            .collect()
            .await;
        for (name, delay) in results {
            out.insert(name, delay);
        }
    }
    out
}

fn bump_reject_bucket(
    buckets: &mut BTreeMap<String, (String, usize)>,
    key: impl Into<String>,
    label: impl Into<String>,
) {
    let key = key.into();
    let entry = buckets.entry(key).or_insert_with(|| (label.into(), 0));
    entry.1 += 1;
}

fn service_display_name(id: &ServiceId, custom_services: Option<&CustomServiceStore>) -> String {
    match id {
        ServiceId::Builtin(target) => target.name().to_owned(),
        ServiceId::Custom(slug) => custom_services
            .and_then(|store| store.find_by_slug(slug))
            .map(|spec| spec.name.clone())
            .unwrap_or_else(|| slug.clone()),
    }
}

fn is_fresh_age(checked_at: i64, max_age_ms: Option<i64>, now_ms: i64) -> bool {
    match max_age_ms {
        Some(limit) => now_ms.saturating_sub(checked_at) <= limit,
        None => true,
    }
}

fn tally_alive_record_failures(
    buckets: &mut BTreeMap<String, (String, usize)>,
    rule: &FilterGroupRule,
    rec: Option<&NodeProbeRecord>,
    max_age_ms: Option<i64>,
    now_ms: i64,
    custom_services: Option<&CustomServiceStore>,
) {
    if let Some(max_delay) = rule.max_delay_ms
        && let Some(r) = rec
    {
        let delay_at = r.delay_at.unwrap_or(r.updated_at);
        if is_fresh_age(delay_at, max_age_ms, now_ms) {
            if r.delay_ms == Some(0) {
                bump_reject_bucket(buckets, "unreachable", "超时/不通");
            } else if r.delay_ms.is_some_and(|ms| ms > max_delay) {
                bump_reject_bucket(buckets, "high-delay", "延迟过高");
            }
        }
    }

    if rule.require_not_google_cn {
        let fresh_google_cn = rec.and_then(|r| {
            let at = r.google_geo_at.unwrap_or(r.updated_at);
            is_fresh_age(at, max_age_ms, now_ms)
                .then_some(r.google_cn)
                .flatten()
        });
        match fresh_google_cn {
            Some(true) => bump_reject_bucket(buckets, "google-cn", "已送中"),
            None => bump_reject_bucket(buckets, "google-geo-unknown", "送中未知"),
            Some(false) => {}
        }
    }

    if !rule.allowed_google_regions.is_empty() {
        let fresh_region = rec.and_then(|r| {
            let at = r.google_geo_at.unwrap_or(r.updated_at);
            is_fresh_age(at, max_age_ms, now_ms)
                .then_some(r.google_region.as_deref())
                .flatten()
        });
        if !fresh_region.is_some_and(|reg| country_in_list(reg, &rule.allowed_google_regions)) {
            bump_reject_bucket(buckets, "google-region", "Google 地区不符");
        }
    }

    let fresh_exit = rec
        .and_then(|r| r.exit.as_ref())
        .filter(|e| is_fresh_age(e.checked_at, max_age_ms, now_ms));

    if let Some(max_risk) = rule.max_risk
        && !fresh_exit
            .and_then(|e| e.risk)
            .is_some_and(|r| r <= max_risk)
    {
        bump_reject_bucket(buckets, "high-risk", "高风险");
    }

    if !rule.allowed_networks.is_empty()
        && !fresh_exit
            .and_then(|e| e.network)
            .is_some_and(|n| rule.allowed_networks.contains(&n))
    {
        bump_reject_bucket(buckets, "network", "网络类型不符");
    }

    if !rule.allowed_countries.is_empty()
        && !fresh_exit
            .and_then(|e| e.country.as_deref())
            .is_some_and(|c| country_in_list(c, &rule.allowed_countries))
    {
        bump_reject_bucket(buckets, "country", "出口地区不符");
    }

    if !rule.services.is_empty() {
        let svc_passed = |id: &ServiceId| {
            rec.and_then(|r| r.services.get(id))
                .filter(|s| is_fresh_age(s.checked_at, max_age_ms, now_ms))
                .is_some_and(|s| support_passes(id, s.support, rule.accept_reachable))
        };
        if !rule.match_any_service {
            for id in &rule.services {
                if !svc_passed(id) {
                    let display_name = service_display_name(id, custom_services);
                    bump_reject_bucket(
                        buckets,
                        format!("svc:{}", id.as_str()),
                        format!("{display_name} 不可用"),
                    );
                }
            }
        } else if !rule.services.iter().any(svc_passed) {
            for id in &rule.services {
                let display_name = service_display_name(id, custom_services);
                bump_reject_bucket(
                    buckets,
                    format!("svc:{}", id.as_str()),
                    format!("{display_name} 不可用"),
                );
            }
        }
    }
}

fn tally_cooldown_record_failures(
    buckets: &mut BTreeMap<String, (String, usize)>,
    rule: &FilterGroupRule,
    rec: Option<&NodeProbeRecord>,
    now_ms: i64,
    custom_services: Option<&CustomServiceStore>,
) {
    let mut tallied = 0usize;
    if let Some(r) = rec {
        if rule.require_not_google_cn && r.google_cn == Some(true) {
            bump_reject_bucket(buckets, "google-cn", "已送中");
            tallied += 1;
        }
        if !rule.allowed_google_regions.is_empty()
            && r.google_region
                .as_deref()
                .is_some_and(|reg| !country_in_list(reg, &rule.allowed_google_regions))
        {
            bump_reject_bucket(buckets, "google-region", "Google 地区不符");
            tallied += 1;
        }
        if let Some(exit) = r.exit.as_ref().filter(|e| e.ip.is_some()) {
            if let Some(max_risk) = rule.max_risk
                && exit.risk.is_some_and(|risk| risk > max_risk)
            {
                bump_reject_bucket(buckets, "high-risk", "高风险");
                tallied += 1;
            }
            if !rule.allowed_networks.is_empty()
                && exit
                    .network
                    .is_some_and(|n| !rule.allowed_networks.contains(&n))
            {
                bump_reject_bucket(buckets, "network", "网络类型不符");
                tallied += 1;
            }
            if !rule.allowed_countries.is_empty()
                && exit
                    .country
                    .as_deref()
                    .is_some_and(|c| !country_in_list(c, &rule.allowed_countries))
            {
                bump_reject_bucket(buckets, "country", "出口地区不符");
                tallied += 1;
            }
        }
        if !rule.services.is_empty() {
            let any_passed = rule.services.iter().any(|id| {
                r.services
                    .get(id)
                    .is_some_and(|s| support_passes(id, s.support, rule.accept_reachable))
            });
            if !rule.match_any_service || !any_passed {
                for id in &rule.services {
                    if r.services
                        .get(id)
                        .is_some_and(|s| !support_passes(id, s.support, rule.accept_reachable))
                    {
                        let display_name = service_display_name(id, custom_services);
                        bump_reject_bucket(
                            buckets,
                            format!("svc:{}", id.as_str()),
                            format!("{display_name} 不可用"),
                        );
                        tallied += 1;
                    }
                }
            }
        }
    }
    if tallied == 0 {
        tally_alive_record_failures(buckets, rule, rec, None, now_ms, custom_services);
    }
}

/// Pure hysteresis + empty-fallback + reject-reason breakdown evaluation step
/// (unit-testable without RPC).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with_hysteresis(
    rule: &FilterGroupRule,
    profile_id: &str,
    candidates: &[CandidateNode],
    alive_set: &HashSet<String>,
    delays: &BTreeMap<String, u32>,
    cooldown_skipped: &HashSet<String>,
    cache: &NodeProbeCache,
    custom_services: Option<&CustomServiceStore>,
    prev_state: Option<&FilterGroupRuntimeState>,
    total_scope_count: usize,
    now_ms: i64,
) -> (FilterGroupRuntimeState, bool) {
    let criteria = rule.to_criteria();
    let max_age_ms = criteria
        .max_age_sec
        .map(|s| i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX));
    let prev_matched: HashSet<&str> = prev_state
        .map(|s| {
            s.matched_static
                .iter()
                .map(String::as_str)
                .chain(
                    s.matched_provider_nodes
                        .values()
                        .flat_map(|list| list.iter().map(String::as_str)),
                )
                .collect()
        })
        .unwrap_or_default();
    let prev_fails = prev_state
        .map(|s| &s.consecutive_failures)
        .cloned()
        .unwrap_or_default();
    let fail_threshold = rule.fail_threshold.max(1);

    let mut matched_static = Vec::new();
    let mut matched_provider_nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut consecutive_failures = BTreeMap::new();

    for cand in candidates {
        let passed = alive_set.contains(&cand.name)
            && cache.evaluate(profile_id, &cand.name, &criteria, now_ms) == Some(true);
        if passed {
            match &cand.provider {
                Some(prov) => matched_provider_nodes
                    .entry(prov.clone())
                    .or_default()
                    .push(cand.name.clone()),
                None => matched_static.push(cand.name.clone()),
            }
        } else if prev_matched.contains(cand.name.as_str()) {
            let fails = prev_fails
                .get(&cand.name)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if fails < fail_threshold {
                consecutive_failures.insert(cand.name.clone(), fails);
                match &cand.provider {
                    Some(prov) => matched_provider_nodes
                        .entry(prov.clone())
                        .or_default()
                        .push(cand.name.clone()),
                    None => matched_static.push(cand.name.clone()),
                }
            }
        }
    }

    // Tally reject breakdown for every candidate NOT in the matched set (before
    // KeepLast empty-fallback restoration, so 0-match runs still explain why every
    // candidate failed).
    let matched_names: HashSet<&str> = matched_static
        .iter()
        .map(String::as_str)
        .chain(
            matched_provider_nodes
                .values()
                .flat_map(|list| list.iter().map(String::as_str)),
        )
        .collect();
    let mut buckets: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for cand in candidates {
        if matched_names.contains(cand.name.as_str()) {
            continue;
        }
        if !alive_set.contains(&cand.name) {
            if cooldown_skipped.contains(&cand.name) {
                tally_cooldown_record_failures(
                    &mut buckets,
                    rule,
                    cache.get(profile_id, &cand.name),
                    now_ms,
                    custom_services,
                );
            } else {
                let delay = delays
                    .get(&cand.name)
                    .copied()
                    .or_else(|| {
                        if delays.is_empty() {
                            cache.get(profile_id, &cand.name).and_then(|r| r.delay_ms)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                if delay == 0 {
                    bump_reject_bucket(&mut buckets, "unreachable", "超时/不通");
                } else if rule.max_delay_ms.is_some_and(|m| delay > m) {
                    bump_reject_bucket(&mut buckets, "high-delay", "延迟过高");
                } else {
                    bump_reject_bucket(&mut buckets, "unreachable", "超时/不通");
                }
            }
        } else {
            tally_alive_record_failures(
                &mut buckets,
                rule,
                cache.get(profile_id, &cand.name),
                max_age_ms,
                now_ms,
                custom_services,
            );
        }
    }
    let mut reject_summary: Vec<FilterRejectBucket> = buckets
        .into_iter()
        .filter(|(_, (_, count))| *count > 0)
        .map(|(key, (label, count))| FilterRejectBucket { key, label, count })
        .collect();
    reject_summary.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));

    let mut used_fallback = false;
    if matched_static.is_empty() && matched_provider_nodes.is_empty() {
        used_fallback = true;
        if rule.empty_fallback == EmptyFallbackPolicy::KeepLast
            && let Some(prev) = prev_state
        {
            let cand_map: HashMap<&str, Option<&str>> = candidates
                .iter()
                .map(|c| (c.name.as_str(), c.provider.as_deref()))
                .collect();
            for name in &prev.matched_static {
                if matches!(cand_map.get(name.as_str()), Some(None)) {
                    matched_static.push(name.clone());
                }
            }
            for (prov, nodes) in &prev.matched_provider_nodes {
                for name in nodes {
                    if matches!(cand_map.get(name.as_str()), Some(Some(p)) if *p == prov.as_str()) {
                        matched_provider_nodes
                            .entry(prov.clone())
                            .or_default()
                            .push(name.clone());
                    }
                }
            }
        }
    }

    let membership_changed = match prev_state {
        Some(prev) => {
            prev.matched_static != matched_static
                || prev.matched_provider_nodes != matched_provider_nodes
        }
        None => true,
    };

    let next_state = FilterGroupRuntimeState {
        matched_static,
        matched_provider_nodes,
        consecutive_failures,
        last_run_at: now_ms,
        last_applied_at: prev_state.map_or(0, |s| s.last_applied_at),
        last_candidate_count: candidates.len(),
        total_scope_count: total_scope_count.max(candidates.len()),
        reject_summary,
        last_error: None,
        used_fallback,
        pending_apply: prev_state.is_some_and(|s| s.pending_apply) || membership_changed,
    };
    (next_state, membership_changed)
}

/// Executes a full dynamic filter sweep for a single `FilterGroupRule`:
/// 1) Deterministic-failure cooldown skip (scheduled runs only; skipped when `force_refresh`)
/// 2) Latency pre-filter (`delay.run` / `delay.test`) to skip dead/slow nodes
/// 3) Cache-aware concurrent service + exit probing via `ProbePool`
/// 4) Criteria evaluation + consecutive-failure hysteresis + diff detection.
#[allow(clippy::too_many_arguments)]
pub async fn run_filter_rule(
    rpc: &Rpc,
    pool: &ProbePool,
    rule: &FilterGroupRule,
    profile_id: &str,
    candidates: Vec<CandidateNode>,
    total_scope_count: usize,
    custom_services: &CustomServiceStore,
    cache_snapshot: &NodeProbeCache,
    prev_state: Option<&FilterGroupRuntimeState>,
    force_refresh: bool,
    progress_tx: Option<mpsc::Sender<FilterRunProgress>>,
    cancel: Option<watch::Receiver<bool>>,
) -> Result<FilterRunOutcome> {
    let total = candidates.len();
    if let Some(tx) = &progress_tx {
        let _ = tx
            .send(FilterRunProgress {
                running: true,
                completed: 0,
                total,
            })
            .await;
    }

    let started_ms = crate::config::now();
    if candidates.is_empty() {
        let empty_delays = BTreeMap::new();
        let empty_skipped = HashSet::new();
        let (next_state, membership_changed) = evaluate_with_hysteresis(
            rule,
            profile_id,
            &candidates,
            &HashSet::new(),
            &empty_delays,
            &empty_skipped,
            cache_snapshot,
            Some(custom_services),
            prev_state,
            total_scope_count,
            started_ms,
        );
        return Ok(FilterRunOutcome {
            rule_id: rule.id.clone(),
            profile_id: profile_id.to_owned(),
            delays: BTreeMap::new(),
            probe_results: Vec::new(),
            next_state,
            membership_changed,
        });
    }

    let (active_candidates, cooldown_skipped) = partition_cooldown_candidates(
        rule,
        profile_id,
        &candidates,
        cache_snapshot,
        prev_state,
        force_refresh,
        started_ms,
    );
    let cooldown_skipped_set: HashSet<String> =
        cooldown_skipped.iter().map(|c| c.name.clone()).collect();
    let cooldown_count = cooldown_skipped.len();
    if cooldown_count > 0
        && let Some(tx) = &progress_tx
    {
        let _ = tx
            .send(FilterRunProgress {
                running: true,
                completed: cooldown_count.min(total),
                total,
            })
            .await;
    }

    let names: Vec<String> = active_candidates.iter().map(|c| c.name.clone()).collect();
    let test_url = rule.test_url.as_deref().unwrap_or(DEFAULT_TEST_URL);
    let delay_timeout = prefilter_delay_timeout_ms(rule.max_delay_ms);
    let delays = if names.is_empty() {
        BTreeMap::new()
    } else {
        prefilter_delays(rpc, &names, test_url, delay_timeout, cancel.as_ref()).await
    };
    if is_cancelled(cancel.as_ref()) {
        bail!("定时筛选任务已取消");
    }

    let mut working_cache = if force_refresh {
        NodeProbeCache::default()
    } else {
        cache_snapshot.clone()
    };
    let delay_now = crate::config::now();
    for (name, ms) in &delays {
        working_cache.record_delay(profile_id, name, *ms, delay_now);
    }

    // If the core supports neither delay.run nor delay.test (delays empty), treat
    // all active (non-cooldown) candidates as alive; otherwise skip dead (0 ms)
    // and over-threshold nodes.
    let alive_candidates: Vec<CandidateNode> = if active_candidates.is_empty() {
        Vec::new()
    } else if delays.is_empty() {
        active_candidates.clone()
    } else {
        active_candidates
            .iter()
            .filter(|c| {
                let ms = delays.get(&c.name).copied().unwrap_or(0);
                ms > 0 && rule.max_delay_ms.is_none_or(|limit| ms <= limit)
            })
            .cloned()
            .collect()
    };
    let alive_set: HashSet<String> = alive_candidates.iter().map(|c| c.name.clone()).collect();

    let skipped_count = total.saturating_sub(alive_candidates.len());
    let completed = Arc::new(AtomicUsize::new(skipped_count));
    if let Some(tx) = &progress_tx {
        let _ = tx
            .send(FilterRunProgress {
                running: true,
                completed: skipped_count,
                total,
            })
            .await;
    }

    let req_services = rule.required_services();
    let need_exit = rule.needs_exit_probe();
    let concurrency = usize::from(rule.probe_concurrency.clamp(1, 8));
    let cache_for_checks = Arc::new(working_cache.clone());

    let probe_results: Vec<NodeProbeResult> = stream::iter(alive_candidates)
        .map(|cand| {
            let req_services = &req_services;
            let cache_for_checks = Arc::clone(&cache_for_checks);
            let completed = Arc::clone(&completed);
            let progress_tx = progress_tx.clone();
            let cancel = cancel.clone();
            async move {
                if is_cancelled(cancel.as_ref()) {
                    return None;
                }
                let now_ms = crate::config::now();
                let (missing_services, missing_exit) = plan_node_probe(
                    rule,
                    profile_id,
                    &cand.name,
                    req_services,
                    need_exit,
                    &cache_for_checks,
                    force_refresh,
                    now_ms,
                );
                let probed = if missing_services.is_empty() && !missing_exit {
                    None
                } else {
                    pool.probe_node_services(
                        rpc,
                        &cand.name,
                        &missing_services,
                        custom_services,
                        missing_exit,
                    )
                    .await
                    .ok()
                };
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(tx) = progress_tx {
                    let _ = tx
                        .send(FilterRunProgress {
                            running: true,
                            completed: done.min(total),
                            total,
                        })
                        .await;
                }
                probed
            }
        })
        .buffer_unordered(concurrency)
        .filter_map(std::future::ready)
        .collect()
        .await;

    if is_cancelled(cancel.as_ref()) {
        bail!("定时筛选任务已取消");
    }

    let finished_ms = crate::config::now();
    for res in &probe_results {
        working_cache.record_probe_result(profile_id, res, finished_ms);
    }

    let (next_state, membership_changed) = evaluate_with_hysteresis(
        rule,
        profile_id,
        &candidates,
        &alive_set,
        &delays,
        &cooldown_skipped_set,
        &working_cache,
        Some(custom_services),
        prev_state,
        total_scope_count,
        finished_ms,
    );

    if let Some(tx) = &progress_tx {
        let _ = tx
            .send(FilterRunProgress {
                running: false,
                completed: total,
                total,
            })
            .await;
    }

    Ok(FilterRunOutcome {
        rule_id: rule.id.clone(),
        profile_id: profile_id.to_owned(),
        delays,
        probe_results,
        next_state,
        membership_changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        api::Proxy,
        probe::{Report, ServiceId, Support, Target},
    };

    fn make_proxies() -> Proxies {
        let mut map = BTreeMap::new();
        map.insert(
            "Proxy".into(),
            Proxy {
                kind: "Selector".into(),
                all: vec!["JP-01".into(), "US-01".into(), "SubGroup".into()],
                ..Default::default()
            },
        );
        map.insert(
            "SubGroup".into(),
            Proxy {
                kind: "URLTest".into(),
                all: vec!["SG-01".into(), "剩余流量：10GB".into()],
                ..Default::default()
            },
        );
        map.insert(
            "__club_probe_slot_0".into(),
            Proxy {
                kind: "Selector".into(),
                all: vec!["JP-01".into()],
                hidden: true,
                ..Default::default()
            },
        );
        for leaf in ["JP-01", "US-01", "SG-01", "剩余流量：10GB", "Prov-JP"] {
            map.insert(
                leaf.into(),
                Proxy {
                    kind: "Shadowsocks".into(),
                    ..Default::default()
                },
            );
        }
        let mut out = Proxies::default();
        out.proxies = map;
        out
    }

    #[test]
    fn collect_candidates_filters_groups_internal_slots_info_nodes_and_scopes() {
        let proxies = make_proxies();
        let providers = BTreeMap::from([("AirA".into(), vec!["Prov-JP".into()])]);

        let mut rule = FilterGroupRule::ai_clean_preset();
        let all = collect_candidates(&rule, &proxies, &providers);
        let names: Vec<_> = all.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"JP-01"));
        assert!(names.contains(&"Prov-JP"));
        assert!(!names.contains(&"Proxy"));
        assert!(!names.contains(&"__club_probe_slot_0"));
        assert!(!names.contains(&"剩余流量：10GB"));
        assert_eq!(
            all.iter()
                .find(|c| c.name == "Prov-JP")
                .unwrap()
                .provider
                .as_deref(),
            Some("AirA")
        );

        rule.scope = CandidateScope::Groups {
            names: vec!["Proxy".into()],
        };
        let grouped = collect_candidates(&rule, &proxies, &providers);
        let gnames: Vec<_> = grouped.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(gnames, vec!["JP-01", "US-01", "SG-01"]);

        rule.scope = CandidateScope::Providers {
            names: vec!["AirA".into()],
        };
        let prov_only = collect_candidates(&rule, &proxies, &providers);
        assert_eq!(prov_only.len(), 1);
        assert_eq!(prov_only[0].name, "Prov-JP");
    }

    #[test]
    fn hysteresis_retains_node_until_fail_threshold_and_preserves_keep_last() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.services = vec![ServiceId::Builtin(Target::Gemini)];
        rule.fail_threshold = 2;
        rule.empty_fallback = EmptyFallbackPolicy::KeepLast;

        let cands = vec![
            CandidateNode {
                name: "JP-01".into(),
                provider: None,
            },
            CandidateNode {
                name: "Prov-US".into(),
                provider: Some("AirA".into()),
            },
        ];
        let now = 1_700_000_000_000i64;
        let mut cache = NodeProbeCache::default();
        cache.record_service(
            "p1",
            "JP-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Prov-US",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("US".into()),
                ..Report::default()
            },
            now,
        );

        let alive = HashSet::from(["JP-01".into(), "Prov-US".into()]);
        let empty_delays = BTreeMap::new();
        let empty_skipped = HashSet::new();
        let (state1, changed1) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            None,
            cands.len(),
            now,
        );
        assert!(changed1);
        assert_eq!(state1.matched_static, vec!["JP-01"]);
        assert_eq!(
            state1.matched_provider_nodes.get("AirA").unwrap(),
            &vec!["Prov-US".to_owned()]
        );

        // First failure on JP-01 -> kept via hysteresis (consecutive_failures == 1 < 2).
        cache.record_service(
            "p1",
            "JP-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            now + 1000,
        );
        let (state2, changed2) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state1),
            cands.len(),
            now + 1000,
        );
        assert!(!changed2);
        assert_eq!(state2.matched_static, vec!["JP-01"]);
        assert_eq!(state2.consecutive_failures.get("JP-01"), Some(&1));

        // Second consecutive failure on JP-01 -> evicted!
        let (state3, changed3) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state2),
            cands.len(),
            now + 2000,
        );
        assert!(changed3);
        assert!(state3.matched_static.is_empty());
        assert_eq!(
            state3.matched_provider_nodes.get("AirA").unwrap(),
            &vec!["Prov-US".to_owned()]
        );

        // If ALL nodes fail past threshold, KeepLast retains last non-empty set with used_fallback=true.
        let empty_alive = HashSet::new();
        let (state4, _) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &empty_alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state3),
            cands.len(),
            now + 3000,
        );
        // Prov-US had 1st failure so still kept via hysteresis; 2nd failure triggers KeepLast fallback!
        let (state5, _) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &empty_alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state4),
            cands.len(),
            now + 4000,
        );
        assert!(state5.used_fallback);
        assert_eq!(
            state5.matched_provider_nodes.get("AirA").unwrap(),
            &vec!["Prov-US".to_owned()]
        );
    }

    #[test]
    fn hysteresis_preserves_pending_apply_across_unchanged_runs_until_applied() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.services = vec![ServiceId::Builtin(Target::Gemini)];
        rule.fail_threshold = 1;

        let cands = vec![
            CandidateNode {
                name: "JP-01".into(),
                provider: None,
            },
            CandidateNode {
                name: "US-01".into(),
                provider: None,
            },
        ];
        let now = 1_700_000_000_000i64;
        let mut cache = NodeProbeCache::default();
        cache.record_service(
            "p1",
            "JP-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            now,
        );
        let alive = HashSet::from(["JP-01".into(), "US-01".into()]);
        let empty_delays = BTreeMap::new();
        let empty_skipped = HashSet::new();

        // Initial run changes membership -> pending_apply = true.
        let (mut state1, changed1) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            None,
            cands.len(),
            now,
        );
        assert!(changed1);
        assert!(state1.pending_apply);

        // Simulate successful apply clearing pending_apply.
        state1.last_applied_at = now;
        state1.pending_apply = false;

        // Second run adds US-01 (debounced, not applied yet) -> pending_apply = true.
        cache.record_service(
            "p1",
            "US-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("US".into()),
                ..Report::default()
            },
            now + 10_000,
        );
        let (state2, changed2) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state1),
            cands.len(),
            now + 10_000,
        );
        assert!(changed2);
        assert!(state2.pending_apply);
        assert_eq!(state2.last_applied_at, now);

        // Third run yields identical membership (changed3 == false) -> pending_apply MUST stay true!
        let (mut state3, changed3) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state2),
            cands.len(),
            now + 20_000,
        );
        assert!(!changed3);
        assert!(state3.pending_apply);

        // Once applied, a fourth identical run keeps pending_apply == false.
        state3.last_applied_at = now + 600_000;
        state3.pending_apply = false;
        let (state4, changed4) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive,
            &empty_delays,
            &empty_skipped,
            &cache,
            None,
            Some(&state3),
            cands.len(),
            now + 610_000,
        );
        assert!(!changed4);
        assert!(!state4.pending_apply);
    }

    #[test]
    fn force_refresh_ignores_cache_ttl_and_failed_recheck_cooldown() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.interval_minutes = 60;
        rule.cache_ttl_minutes = 60;
        rule.failed_recheck_minutes = 1440;
        rule.services = vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
        ];
        rule.max_risk = Some(40);

        let t0 = 1_700_000_000_000i64;
        let now = t0 + 10 * 60_000; // 10 minutes later (within both 60m TTL and 1440m cooldown)
        let mut cache = NodeProbeCache::default();
        let exit_ok = Report {
            support: Support::Available,
            ip: Some("1.2.3.4".parse().unwrap()),
            country: Some("JP".into()),
            risk: Some(crate::engine::probe::Risk::IpPure(10)),
            ..Report::default()
        };
        cache.record_service(
            "p1",
            "JP-OK",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "JP-OK",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_exit("p1", "JP-OK", &exit_ok, t0);

        cache.record_service(
            "p1",
            "CN-BAD",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            t0,
        );

        let cands = vec![
            CandidateNode {
                name: "JP-OK".into(),
                provider: None,
            },
            CandidateNode {
                name: "CN-BAD".into(),
                provider: None,
            },
        ];
        let req_services = rule.required_services();
        let need_exit = rule.needs_exit_probe();

        // Scheduled run (force_refresh = false): CN-BAD skipped by cooldown, JP-OK uses cache.
        let (active_sched, skipped_sched) =
            partition_cooldown_candidates(&rule, "p1", &cands, &cache, None, false, now);
        assert_eq!(active_sched.len(), 1);
        assert_eq!(active_sched[0].name, "JP-OK");
        assert_eq!(skipped_sched.len(), 1);
        assert_eq!(skipped_sched[0].name, "CN-BAD");
        let (miss_svcs, miss_exit) = plan_node_probe(
            &rule,
            "p1",
            "JP-OK",
            &req_services,
            need_exit,
            &cache,
            false,
            now,
        );
        assert!(miss_svcs.is_empty());
        assert!(!miss_exit);

        // Manual run (force_refresh = true): bypasses BOTH cooldown and cache TTL for all nodes.
        let (active_manual, skipped_manual) =
            partition_cooldown_candidates(&rule, "p1", &cands, &cache, None, true, now);
        assert_eq!(active_manual.len(), 2);
        assert!(skipped_manual.is_empty());
        for node in ["JP-OK", "CN-BAD"] {
            let (miss_svcs, miss_exit) = plan_node_probe(
                &rule,
                "p1",
                node,
                &req_services,
                need_exit,
                &cache,
                true,
                now,
            );
            assert_eq!(miss_svcs, req_services);
            assert!(miss_exit);
        }
    }

    #[test]
    fn same_value_ttl_boundary_reprobes_node_checked_58_5_minutes_ago() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.interval_minutes = 60;
        rule.cache_ttl_minutes = 60;
        rule.services = vec![ServiceId::Builtin(Target::Gemini)];

        assert_eq!(effective_cache_ttl_ms(&rule, false), 58 * 60_000);
        assert_eq!(effective_cache_ttl_ms(&rule, true), 0);

        let t0 = 1_700_000_000_000i64;
        let mut cache = NodeProbeCache::default();
        cache.record_service(
            "p1",
            "JP-01",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        let req_services = rule.required_services();

        // 50 minutes ago: still fresh, uses cache.
        let (miss_50, _) = plan_node_probe(
            &rule,
            "p1",
            "JP-01",
            &req_services,
            false,
            &cache,
            false,
            t0 + 50 * 60_000,
        );
        assert!(miss_50.is_empty());

        // 58.5 minutes ago: exceeds 58m effective TTL -> IS re-probed on scheduled run.
        let (miss_58_5, _) = plan_node_probe(
            &rule,
            "p1",
            "JP-01",
            &req_services,
            false,
            &cache,
            false,
            t0 + 58 * 60_000 + 30_000,
        );
        assert_eq!(miss_58_5, vec![ServiceId::Builtin(Target::Gemini)]);

        // When cache_ttl_minutes < interval_minutes or interval_minutes == 0, no grace is deducted.
        rule.cache_ttl_minutes = 30;
        assert_eq!(effective_cache_ttl_ms(&rule, false), 30 * 60_000);
        rule.cache_ttl_minutes = 60;
        rule.interval_minutes = 0;
        assert_eq!(effective_cache_ttl_ms(&rule, false), 60 * 60_000);
    }

    #[test]
    fn deterministic_rejection_skips_within_1440_min_and_reprobes_after() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.interval_minutes = 60;
        rule.cache_ttl_minutes = 60;
        rule.failed_recheck_minutes = 1440;
        rule.require_not_google_cn = true;
        rule.services = vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
        ];
        rule.accept_reachable = false;
        rule.max_risk = Some(40);

        let t0 = 1_700_000_000_000i64;
        let mut cache = NodeProbeCache::default();

        // 1. Google CN ("送中")
        cache.record_service(
            "p1",
            "CN-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            t0,
        );

        // 2. Service Unsupported (non-CN)
        cache.record_service(
            "p1",
            "Unsupported-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("US".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Unsupported-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Unsupported,
                ..Report::default()
            },
            t0,
        );

        // 3. Service Restricted
        cache.record_service(
            "p1",
            "Restricted-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Restricted-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Restricted,
                ..Report::default()
            },
            t0,
        );

        // 4. Reachable when accept_reachable == false
        cache.record_service(
            "p1",
            "Reachable-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Reachable-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Reachable,
                ..Report::default()
            },
            t0,
        );

        // 5. Exit risk exceeds max_risk
        cache.record_service(
            "p1",
            "Risky-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Risky-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            t0,
        );
        cache.record_exit(
            "p1",
            "Risky-Node",
            &Report {
                support: Support::Available,
                ip: Some("5.6.7.8".parse().unwrap()),
                country: Some("JP".into()),
                risk: Some(crate::engine::probe::Risk::IpPure(85)),
                ..Report::default()
            },
            t0,
        );

        // 6. Previously matched node (hysteresis candidate) MUST NOT be skipped.
        cache.record_service(
            "p1",
            "PrevMatched-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Unsupported,
                ..Report::default()
            },
            t0,
        );
        let prev_state = FilterGroupRuntimeState {
            matched_static: vec!["PrevMatched-Node".into()],
            ..Default::default()
        };

        let cands: Vec<CandidateNode> = [
            "CN-Node",
            "Unsupported-Node",
            "Restricted-Node",
            "Reachable-Node",
            "Risky-Node",
            "PrevMatched-Node",
        ]
        .into_iter()
        .map(|n| CandidateNode {
            name: n.into(),
            provider: None,
        })
        .collect();

        // At 120 minutes and 1400 minutes: all 5 non-matched rejected nodes are skipped (0 probes).
        for elapsed_min in [120i64, 1400i64] {
            let now = t0 + elapsed_min * 60_000;
            let (active, skipped) = partition_cooldown_candidates(
                &rule,
                "p1",
                &cands,
                &cache,
                Some(&prev_state),
                false,
                now,
            );
            let active_names: Vec<_> = active.iter().map(|c| c.name.as_str()).collect();
            let skipped_names: Vec<_> = skipped.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(active_names, vec!["PrevMatched-Node"]);
            assert_eq!(
                skipped_names,
                vec![
                    "CN-Node",
                    "Unsupported-Node",
                    "Restricted-Node",
                    "Reachable-Node",
                    "Risky-Node",
                ]
            );

            // Cooldown-skipped nodes remain excluded in evaluate_with_hysteresis and NEVER
            // misreport as unreachable when their cached rejection reason is known.
            let alive = HashSet::from(["PrevMatched-Node".into()]);
            let empty_delays = BTreeMap::new();
            let skipped_set: HashSet<String> = skipped.iter().map(|c| c.name.clone()).collect();
            let (next_state, _) = evaluate_with_hysteresis(
                &rule,
                "p1",
                &cands,
                &alive,
                &empty_delays,
                &skipped_set,
                &cache,
                None,
                Some(&prev_state),
                cands.len(),
                now,
            );
            assert_eq!(next_state.last_candidate_count, 6);
            assert_eq!(next_state.total_scope_count, 6);
            assert!(
                !next_state
                    .reject_summary
                    .iter()
                    .any(|b| b.key == "unreachable"),
                "cooldown-skipped nodes must not misreport as unreachable: {:?}",
                next_state.reject_summary
            );
            assert!(
                next_state
                    .reject_summary
                    .iter()
                    .any(|b| b.key == "google-cn" && b.count == 1)
            );
            assert!(
                next_state
                    .reject_summary
                    .iter()
                    .any(|b| b.key == "high-risk" && b.count == 1)
            );
            for rejected in &skipped_names {
                assert!(!next_state.matched_static.iter().any(|m| m == rejected));
            }
        }

        // At 1440 minutes (1 day): cooldown expires and every node IS scheduled for re-probing.
        let after_day = t0 + 1440 * 60_000;
        let (active_after, skipped_after) = partition_cooldown_candidates(
            &rule,
            "p1",
            &cands,
            &cache,
            Some(&prev_state),
            false,
            after_day,
        );
        assert_eq!(active_after.len(), 6);
        assert!(skipped_after.is_empty());
        let req_services = rule.required_services();
        let (miss_svcs, miss_exit) = plan_node_probe(
            &rule,
            "p1",
            "CN-Node",
            &req_services,
            true,
            &cache,
            false,
            after_day,
        );
        assert_eq!(miss_svcs, req_services);
        assert!(miss_exit);

        // failed_recheck_minutes == 0 disables cooldown immediately.
        rule.failed_recheck_minutes = 0;
        let (active_disabled, skipped_disabled) = partition_cooldown_candidates(
            &rule,
            "p1",
            &cands,
            &cache,
            Some(&prev_state),
            false,
            t0 + 120 * 60_000,
        );
        assert_eq!(active_disabled.len(), 6);
        assert!(skipped_disabled.is_empty());
    }

    #[test]
    fn transient_failures_do_not_get_1440_min_cooldown() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.interval_minutes = 60;
        rule.cache_ttl_minutes = 60;
        rule.failed_recheck_minutes = 1440;
        rule.require_not_google_cn = true;
        rule.services = vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
        ];
        rule.max_risk = Some(40);

        let t0 = 1_700_000_000_000i64;
        let mut cache = NodeProbeCache::default();

        // 1. Timeout on Gemini
        cache.record_service(
            "p1",
            "Timeout-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Timeout,
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Timeout-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            t0,
        );

        // 2. Failed on ChatGPT
        cache.record_service(
            "p1",
            "Failed-Node",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("US".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Failed-Node",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Failed,
                ..Report::default()
            },
            t0,
        );

        // 3. Dead delay (delay_ms == 0) with no deterministic rejection
        cache.record_delay("p1", "Dead-Delay-Node", 0, t0);

        // 4. Failed exit probe (ip == None)
        cache.record_exit(
            "p1",
            "Exit-Failed-Node",
            &Report {
                support: Support::Failed,
                ip: None,
                ..Report::default()
            },
            t0,
        );

        let cands: Vec<CandidateNode> = [
            "Timeout-Node",
            "Failed-Node",
            "Dead-Delay-Node",
            "Exit-Failed-Node",
        ]
        .into_iter()
        .map(|n| CandidateNode {
            name: n.into(),
            provider: None,
        })
        .collect();

        // After 60 minutes (normal interval), NONE of the transient failures are on cooldown,
        // and all of them are re-probed!
        let after_hour = t0 + 60 * 60_000;
        let (active, skipped) =
            partition_cooldown_candidates(&rule, "p1", &cands, &cache, None, false, after_hour);
        assert_eq!(active.len(), 4);
        assert!(skipped.is_empty());

        let req_services = rule.required_services();
        for node in [
            "Timeout-Node",
            "Failed-Node",
            "Dead-Delay-Node",
            "Exit-Failed-Node",
        ] {
            let (miss_svcs, miss_exit) = plan_node_probe(
                &rule,
                "p1",
                node,
                &req_services,
                true,
                &cache,
                false,
                after_hour,
            );
            assert_eq!(
                miss_svcs, req_services,
                "expected {node} to re-probe services"
            );
            assert!(miss_exit, "expected {node} to re-probe exit");
        }
    }

    #[test]
    fn editing_rule_criteria_clears_stale_1440_min_cooldown_immediately() {
        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.interval_minutes = 60;
        rule.cache_ttl_minutes = 60;
        rule.failed_recheck_minutes = 1440;
        rule.require_not_google_cn = true;
        rule.services = vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
        ];
        rule.accept_reachable = false;
        rule.max_risk = Some(40);

        let t0 = 1_700_000_000_000i64;
        let now = t0 + 120 * 60_000;
        let mut cache = NodeProbeCache::default();

        // Node A: Gemini Available (JP), ChatGPT Unsupported, low risk.
        cache.record_service(
            "p1",
            "Node-A",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Available,
                country: Some("JP".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Node-A",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Unsupported,
                ..Report::default()
            },
            t0,
        );
        cache.record_exit(
            "p1",
            "Node-A",
            &Report {
                support: Support::Available,
                ip: Some("1.1.1.1".parse().unwrap()),
                country: Some("JP".into()),
                risk: Some(crate::engine::probe::Risk::IpPure(15)),
                ..Report::default()
            },
            t0,
        );

        // Node B: both Gemini and ChatGPT Unsupported (non-CN).
        cache.record_service(
            "p1",
            "Node-B",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("HK".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Node-B",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Unsupported,
                ..Report::default()
            },
            t0,
        );

        // Node C: Gemini Unsupported (HK), ChatGPT Timeout (transient).
        cache.record_service(
            "p1",
            "Node-C",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("HK".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Node-C",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Timeout,
                ..Report::default()
            },
            t0,
        );

        let cands = vec![
            CandidateNode {
                name: "Node-A".into(),
                provider: None,
            },
            CandidateNode {
                name: "Node-B".into(),
                provider: None,
            },
            CandidateNode {
                name: "Node-C".into(),
                provider: None,
            },
        ];

        // Initially (AND [Gemini, ChatGPT]): all 3 deterministically fail -> all 3 skipped.
        let (active0, skipped0) =
            partition_cooldown_candidates(&rule, "p1", &cands, &cache, None, false, now);
        assert!(active0.is_empty());
        assert_eq!(skipped0.len(), 3);

        // Edit 1: remove ChatGPT from rule.services -> Node-A is no longer stuck in cooldown!
        let mut edited_services = rule.clone();
        edited_services.services = vec![ServiceId::Builtin(Target::Gemini)];
        let (active1, skipped1) =
            partition_cooldown_candidates(&edited_services, "p1", &cands, &cache, None, false, now);
        assert_eq!(
            active1.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["Node-A"]
        );
        assert_eq!(
            skipped1.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["Node-B", "Node-C"]
        );

        // Edit 2: switch to OR (match_any_service = true) on [Gemini, ChatGPT]:
        // - Node-A passes Gemini -> NOT skipped
        // - Node-B deterministically failed BOTH -> still skipped
        // - Node-C had transient Timeout on ChatGPT -> NOT skipped
        let mut edited_or = rule.clone();
        edited_or.match_any_service = true;
        let (active2, skipped2) =
            partition_cooldown_candidates(&edited_or, "p1", &cands, &cache, None, false, now);
        assert_eq!(
            active2.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["Node-A", "Node-C"]
        );
        assert_eq!(
            skipped2.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["Node-B"]
        );
    }

    #[test]
    fn collect_candidates_unlimited_zero_cap_collects_all_180_nodes_and_reports_total_scope() {
        let mut proxies = Proxies::default();
        for idx in 0..180 {
            proxies.proxies.insert(
                format!("Node-{idx:03}"),
                Proxy {
                    kind: "Shadowsocks".into(),
                    ..Default::default()
                },
            );
        }
        // Add an info node that should be excluded before total_scope_count.
        proxies.proxies.insert(
            "剩余流量：500GB".into(),
            Proxy {
                kind: "Shadowsocks".into(),
                ..Default::default()
            },
        );
        let providers = BTreeMap::new();

        // Default max_candidates == 0 collects all 180 nodes.
        let mut rule = FilterGroupRule::ai_clean_preset();
        assert_eq!(rule.max_candidates, 0);
        let (all, total) = collect_candidates_with_total(&rule, &proxies, &providers);
        assert_eq!(all.len(), 180);
        assert_eq!(total, 180);

        // Legacy cap max_candidates == 60 truncates candidates to 60 while preserving total_scope_count = 180.
        rule.max_candidates = 60;
        let (capped, total_capped) = collect_candidates_with_total(&rule, &proxies, &providers);
        assert_eq!(capped.len(), 60);
        assert_eq!(total_capped, 180);
    }

    #[test]
    fn reject_summary_tallies_alive_unreachable_high_delay_and_cooldown_skipped() {
        use crate::engine::probe::{Network, Risk, starter_presets};

        let mut custom_store = CustomServiceStore::default();
        let cursor = starter_presets()
            .into_iter()
            .find(|s| s.id == "cursor")
            .unwrap();
        custom_store.upsert(cursor).unwrap();

        let mut rule = FilterGroupRule::ai_clean_preset();
        rule.services = vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
            ServiceId::Custom("cursor".into()),
        ];
        rule.max_delay_ms = Some(500);
        rule.max_risk = Some(40);
        rule.allowed_networks = vec![Network::Residential];
        rule.allowed_countries = vec!["JP".into(), "US".into()];
        rule.allowed_google_regions = vec!["JP".into(), "US".into()];
        rule.fail_threshold = 1;

        let t0 = 1_700_000_000_000i64;
        let now = t0 + 180 * 60_000; // 3 hours after t0 (> 60m TTL, < 1440m cooldown)
        let mut cache = NodeProbeCache::default();

        // 1. Pass-Node: passes every check cleanly.
        cache.record_delay("p1", "Pass-Node", 120, now);
        cache.record_exit(
            "p1",
            "Pass-Node",
            &Report {
                support: Support::Available,
                ip: Some("1.1.1.1".parse().unwrap()),
                country: Some("JP".into()),
                network: Some(Network::Residential),
                risk: Some(Risk::IpPure(10)),
                ..Report::default()
            },
            now,
        );
        for sid in &rule.services {
            cache.record_service(
                "p1",
                "Pass-Node",
                sid.clone(),
                &Report {
                    support: Support::Available,
                    country: Some("JP".into()),
                    ..Report::default()
                },
                now,
            );
        }

        // 2. Alive-Fail: google_cn=true, high risk, wrong network/country, Gemini & Cursor failing.
        cache.record_delay("p1", "Alive-Fail", 100, now);
        cache.record_exit(
            "p1",
            "Alive-Fail",
            &Report {
                support: Support::Available,
                ip: Some("2.2.2.2".parse().unwrap()),
                country: Some("SG".into()),
                network: Some(Network::Hosting),
                risk: Some(Risk::IpPure(85)),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-Fail",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-Fail",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-Fail",
            ServiceId::Custom("cursor".into()),
            &Report {
                support: Support::Restricted,
                ..Report::default()
            },
            now,
        );

        // 3. Alive-GeoUnknown: google_cn is None (Gemini timed out), ChatGPT & Cursor ok, exit ok.
        cache.record_delay("p1", "Alive-GeoUnknown", 90, now);
        cache.record_exit(
            "p1",
            "Alive-GeoUnknown",
            &Report {
                support: Support::Available,
                ip: Some("3.3.3.3".parse().unwrap()),
                country: Some("US".into()),
                network: Some(Network::Residential),
                risk: Some(Risk::IpPure(5)),
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-GeoUnknown",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Timeout,
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-GeoUnknown",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            now,
        );
        cache.record_service(
            "p1",
            "Alive-GeoUnknown",
            ServiceId::Custom("cursor".into()),
            &Report {
                support: Support::Available,
                ..Report::default()
            },
            now,
        );

        // 4. Cooldown-CN: cached at t0 (3h ago), google_cn=true + ChatGPT Unsupported.
        cache.record_service(
            "p1",
            "Cooldown-CN",
            ServiceId::Builtin(Target::Gemini),
            &Report {
                support: Support::Unsupported,
                country: Some("CN".into()),
                ..Report::default()
            },
            t0,
        );
        cache.record_service(
            "p1",
            "Cooldown-CN",
            ServiceId::Builtin(Target::ChatGpt),
            &Report {
                support: Support::Unsupported,
                ..Report::default()
            },
            t0,
        );

        // 5. Dead-Node (delay == 0) and 6. Slow-Node (delay == 920 > 500).
        let cands: Vec<CandidateNode> = [
            "Pass-Node",
            "Alive-Fail",
            "Alive-GeoUnknown",
            "Cooldown-CN",
            "Dead-Node",
            "Slow-Node",
        ]
        .into_iter()
        .map(|n| CandidateNode {
            name: n.into(),
            provider: None,
        })
        .collect();

        let alive_set = HashSet::from([
            "Pass-Node".into(),
            "Alive-Fail".into(),
            "Alive-GeoUnknown".into(),
        ]);
        let delays = BTreeMap::from([
            ("Pass-Node".into(), 120),
            ("Alive-Fail".into(), 100),
            ("Alive-GeoUnknown".into(), 90),
            ("Dead-Node".into(), 0),
            ("Slow-Node".into(), 920),
        ]);
        let cooldown_skipped = HashSet::from(["Cooldown-CN".into()]);

        let (state, _) = evaluate_with_hysteresis(
            &rule,
            "p1",
            &cands,
            &alive_set,
            &delays,
            &cooldown_skipped,
            &cache,
            Some(&custom_store),
            None,
            180,
            now,
        );

        assert_eq!(state.matched_static, vec!["Pass-Node"]);
        assert_eq!(state.last_candidate_count, 6);
        assert_eq!(state.total_scope_count, 180);

        let by_key: BTreeMap<&str, (&str, usize)> = state
            .reject_summary
            .iter()
            .map(|b| (b.key.as_str(), (b.label.as_str(), b.count)))
            .collect();
        // Alive-Fail + Alive-GeoUnknown + Cooldown-CN all failed Gemini -> 3
        assert_eq!(by_key.get("svc:gemini"), Some(&("Gemini 不可用", 3)));
        // Alive-Fail + Cooldown-CN -> google-cn == 2 (Cooldown-CN NOT misreported as unreachable!)
        assert_eq!(by_key.get("google-cn"), Some(&("已送中", 2)));
        assert_eq!(by_key.get("unreachable"), Some(&("超时/不通", 1)));
        assert_eq!(by_key.get("high-delay"), Some(&("延迟过高", 1)));
        assert_eq!(by_key.get("google-geo-unknown"), Some(&("送中未知", 1)));
        assert_eq!(by_key.get("google-region"), Some(&("Google 地区不符", 3)));
        assert_eq!(by_key.get("high-risk"), Some(&("高风险", 1)));
        assert_eq!(by_key.get("network"), Some(&("网络类型不符", 1)));
        assert_eq!(by_key.get("country"), Some(&("出口地区不符", 1)));
        assert_eq!(by_key.get("svc:chatgpt"), Some(&("ChatGPT 不可用", 1)));
        assert_eq!(by_key.get("svc:custom:cursor"), Some(&("Cursor 不可用", 1)));

        // Sorted by count desc, then label asc.
        for pair in state.reject_summary.windows(2) {
            assert!(
                pair[0].count > pair[1].count
                    || (pair[0].count == pair[1].count && pair[0].label <= pair[1].label),
                "reject_summary not sorted: {:?}",
                state.reject_summary
            );
        }
    }

    #[test]
    fn prefilter_delay_timeout_keeps_five_second_floor() {
        assert_eq!(prefilter_delay_timeout_ms(None), 5_000);
        assert_eq!(prefilter_delay_timeout_ms(Some(300)), 5_000);
        assert_eq!(prefilter_delay_timeout_ms(Some(1_500)), 5_000);
        assert_eq!(prefilter_delay_timeout_ms(Some(8_000)), 8_000);
        assert_eq!(prefilter_delay_timeout_ms(Some(30_000)), 15_000);
    }
}
