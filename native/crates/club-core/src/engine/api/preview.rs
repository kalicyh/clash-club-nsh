//! Only project display fields. A subscription must never supply a live
//! selection, fixed node, health check or delay history.
use super::{API_LIMIT, Proxies, Proxy, Rule, Value};
use crate::{
    config::{
        aggregate::{filters, matches_any},
        array,
        local::{Form, Section},
        string,
    },
    storage::{DOCUMENT_LIMIT, read_limited, strip_confined_prefix},
};
use anyhow::{Result, ensure};
use fancy_regex::{Regex, RegexBuilder};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fmt::Write as _,
    fs,
    path::{Component, Path, PathBuf},
};

const MAX_REWRITTEN_NAME_BYTES: usize = 64 * 1024;

impl Rule {
    // Use the same rule syntax as the local editor. Bound the work even for
    // very large subscriptions, but leave room for the final catch-all rule.
    pub fn preview(config: &Value) -> std::sync::Arc<[Self]> {
        let rules = array(config, "rules");
        let mut rows = Vec::with_capacity(3);
        let first = rules.iter().enumerate().take(32);
        let last = rules
            .iter()
            .enumerate()
            .next_back()
            .filter(|(i, _)| *i >= 32);
        for (index, raw) in first.chain(last) {
            let Some(text) = raw.as_str().filter(|s| s.len() <= 512) else {
                continue;
            };
            if text.chars().any(char::is_control) {
                continue;
            }
            let Ok(rule) = Form::open(Section::Rules, Some(raw)) else {
                continue;
            };
            let catch_all = rule.kind == "MATCH";
            if matches!(rule.kind.as_str(), "" | "AND" | "OR" | "NOT" | "SUB-RULE")
                || rule.pattern.contains(',')
                || catch_all != rule.pattern.is_empty()
                || rule.target.is_empty()
            {
                continue;
            }
            if rows.len() == 3 {
                if !catch_all {
                    continue;
                }
                rows.pop();
            }
            rows.push(Self {
                kind: rule.kind,
                payload: rule.pattern,
                proxy: rule.target,
                index: Some(index),
                ..Default::default()
            });
            if catch_all {
                break;
            }
        }
        rows.into()
    }
}

/// Standard RFC 1321 MD5 hex digest, used only to locate Concord's default
/// cached HTTP provider filename (`proxies/<md5(url)>`) on disk.
pub(crate) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut data = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (
        0x6745_2301u32,
        0xefcd_ab89u32,
        0x98ba_dcfeu32,
        0x1032_5476u32,
    );
    for chunk in data.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*word);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

/// Confines a provider file path inside Concord's working directory (`home`),
/// matching Concord's `HomeDir::confine` and `confine_source` rules:
/// supports `./foo.yaml`, subdirectories, and absolute paths under `home`,
/// while rejecting `..` escapes, symlinks, `etag-cache`, and non-files.
pub(crate) fn confine_provider_path(home: &Path, raw: &str) -> Option<PathBuf> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw);
    let mut parts: Vec<OsString> = Vec::new();
    if candidate.is_absolute() {
        let canonical_home = fs::canonicalize(home).ok();
        let rel = [Some(home), canonical_home.as_deref()]
            .into_iter()
            .flatten()
            .find_map(|root| strip_confined_prefix(candidate, root))?;
        for comp in rel.components() {
            match comp {
                Component::Normal(part) => parts.push(part.to_os_string()),
                Component::CurDir => {}
                _ => return None,
            }
        }
    } else {
        for comp in candidate.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => parts.push(part.to_os_string()),
                Component::ParentDir => {
                    parts.pop()?;
                }
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
    }
    if parts.is_empty()
        || parts[0]
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case("etag-cache"))
    {
        return None;
    }
    let mut cur = home.to_path_buf();
    for part in parts {
        cur.push(part);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let meta = fs::symlink_metadata(&cur).ok()?;
    meta.is_file().then_some(cur)
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum WinRoot {
    Disk(u8),
    Unc(String, String),
}

#[cfg(any(windows, test))]
fn win_segment_eq(a: &str, b: &str) -> bool {
    a == b || a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

#[cfg(any(windows, test))]
fn normalize_win_segments(rest: &str, verbatim: bool) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    if verbatim {
        for part in rest.split('\\') {
            if part.is_empty() {
                continue;
            }
            if part == "." || part == ".." || part.contains('/') {
                return None;
            }
            out.push(part);
        }
    } else {
        for part in rest.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => {
                    out.pop()?;
                }
                other => out.push(other),
            }
        }
    }
    Some(out)
}

#[cfg(any(windows, test))]
fn parse_windows_absolute(raw: &str) -> Option<(WinRoot, Vec<&str>)> {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.len() >= 4
            && rest[..4].eq_ignore_ascii_case("UNC\\")
            && let Some(after_unc) = rest.get(4..)
        {
            let mut parts = after_unc.split('\\');
            let server = parts.next().filter(|s| !s.is_empty() && !s.contains('/'))?;
            let share = parts.next().filter(|s| !s.is_empty() && !s.contains('/'))?;
            let mut segs = Vec::new();
            for part in parts {
                if part.is_empty() {
                    continue;
                }
                if part == "." || part == ".." || part.contains('/') {
                    return None;
                }
                segs.push(part);
            }
            return Some((
                WinRoot::Unc(server.to_lowercase(), share.to_lowercase()),
                segs,
            ));
        }
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            let segs = normalize_win_segments(&rest[3..], true)?;
            return Some((WinRoot::Disk(b[0].to_ascii_uppercase()), segs));
        }
        return None;
    }
    if raw.starts_with(r"\\.\") {
        return None;
    }
    if let Some(rest) = raw.strip_prefix(r"\\").or_else(|| raw.strip_prefix("//")) {
        let mut parts = rest.split(['/', '\\']);
        let server = parts.next().filter(|s| !s.is_empty())?;
        let share = parts.next().filter(|s| !s.is_empty())?;
        let mut segs = Vec::new();
        for part in parts {
            match part {
                "" | "." => {}
                ".." => {
                    segs.pop()?;
                }
                other => segs.push(other),
            }
        }
        return Some((
            WinRoot::Unc(server.to_lowercase(), share.to_lowercase()),
            segs,
        ));
    }
    let b = raw.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        let segs = normalize_win_segments(&raw[3..], false)?;
        return Some((WinRoot::Disk(b[0].to_ascii_uppercase()), segs));
    }
    None
}

#[cfg(any(windows, test))]
fn is_windows_non_relative(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with('\\')
        || raw.starts_with('/')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

/// Normalizes a provider's `path` into a clean Windows-native relative path
/// (without leading `./` or forward slashes) when it stays within `homes`.
/// Returns `None` for escaping, reserved (`etag-cache`), or outside paths so
/// Concord's own confinement still rejects them unchanged.
#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_provider_path_str(homes: &[&str], raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let rel: Vec<&str> = if is_windows_non_relative(raw) {
        let (raw_root, raw_parts) = parse_windows_absolute(raw)?;
        let mut matched = None;
        for home in homes {
            let Some((home_root, home_parts)) = parse_windows_absolute(home) else {
                continue;
            };
            if raw_root == home_root
                && raw_parts.len() > home_parts.len()
                && raw_parts[..home_parts.len()]
                    .iter()
                    .zip(&home_parts)
                    .all(|(a, b)| win_segment_eq(a, b))
            {
                matched = Some(raw_parts[home_parts.len()..].to_vec());
                break;
            }
        }
        matched?
    } else {
        normalize_win_segments(raw, false)?
    };
    if rel.is_empty()
        || rel[0].eq_ignore_ascii_case("etag-cache")
        || rel.iter().any(|part| part.contains(':'))
    {
        return None;
    }
    Some(rel.join("\\"))
}

#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_provider_path(home: &Path, raw: &str) -> Option<String> {
    let canonical = fs::canonicalize(home).ok();
    let mut homes: Vec<&str> = Vec::with_capacity(2);
    if let Some(s) = home.to_str() {
        homes.push(s);
    }
    if let Some(s) = canonical.as_deref().and_then(Path::to_str)
        && !homes.contains(&s)
    {
        homes.push(s);
    }
    normalize_windows_provider_path_str(&homes, raw)
}

pub(crate) fn provider_cache_path(home: &Path, source: &Value) -> Option<PathBuf> {
    match string(source, "type") {
        "file" => confine_provider_path(home, string(source, "path")),
        "http" => {
            let path = string(source, "path").trim();
            if !path.is_empty() {
                confine_provider_path(home, path)
            } else {
                let url = string(source, "url").trim();
                if url.is_empty() {
                    None
                } else {
                    confine_provider_path(home, &format!("proxies/{}", md5_hex(url.as_bytes())))
                }
            }
        }
        _ => None,
    }
}

pub(crate) enum ProviderPayload {
    Proxies(Vec<Value>),
    ShareLinks(String),
    Unavailable,
}

/// Loads a provider's raw proxy entries strictly from inline YAML or an already
/// existing file under `work_dir` (never triggering network downloads).
pub(crate) fn load_provider_payload(source: &Value, work_dir: Option<&Path>) -> ProviderPayload {
    match string(source, "type") {
        "inline" => ProviderPayload::Proxies(
            array(source, "payload")
                .iter()
                .filter(|v| v.is_object())
                .cloned()
                .collect(),
        ),
        "file" | "http" => {
            let Some(dir) = work_dir else {
                return ProviderPayload::Unavailable;
            };
            let Some(path) = provider_cache_path(dir, source) else {
                return ProviderPayload::Unavailable;
            };
            let limit = source["size-limit"]
                .as_u64()
                .filter(|n| *n > 0)
                .map_or(DOCUMENT_LIMIT, |n| n.min(DOCUMENT_LIMIT));
            let Ok(bytes) = read_limited(&path, limit) else {
                return ProviderPayload::Unavailable;
            };
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let age_key = string(source, "age-secret-key");
                let parsed = if !age_key.is_empty() {
                    crate::config::subscription::profile(
                        text,
                        &serde_json::json!({"ageSecretKey": age_key}),
                    )
                } else {
                    crate::config::parse(text)
                };
                if let Ok(mut doc) = parsed
                    && let Some(Value::Array(items)) = doc.get_mut("proxies").map(Value::take)
                {
                    return ProviderPayload::Proxies(
                        items.into_iter().filter(Value::is_object).collect(),
                    );
                }
                if let Some(lines) = crate::config::subscription::link_text(text) {
                    return ProviderPayload::ShareLinks(lines.into_owned());
                }
                return ProviderPayload::Unavailable;
            }
            let lossy = String::from_utf8_lossy(&bytes);
            if let Some(lines) = crate::config::subscription::link_text(&lossy) {
                return ProviderPayload::ShareLinks(lines.into_owned());
            }
            ProviderPayload::Unavailable
        }
        _ => ProviderPayload::Unavailable,
    }
}

fn node(item: &Value, udp_override: Option<bool>) -> Proxy {
    Proxy {
        kind: string(item, "type").into(),
        udp: udp_override.unwrap_or(item["udp"] == true),
        hidden: item["hidden"] == true,
        ..Default::default()
    }
}

fn exclude_types(config: &Value) -> Vec<&str> {
    let raw = string(config, "exclude-type");
    if raw.is_empty() {
        Vec::new()
    } else {
        raw.split('|').filter(|s| !s.is_empty()).collect()
    }
}

fn type_excluded(excluded: &[&str], kind: &str) -> bool {
    !excluded.is_empty()
        && (kind.is_empty() || excluded.iter().any(|t| t.eq_ignore_ascii_case(kind)))
}

fn compile_rewrite_regex(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .backtrack_limit(50_000)
        .delegate_size_limit(2 * 1024 * 1024)
        .build()
        .ok()
}

fn parse_rewrites(edits: &Value) -> Option<Vec<(Regex, String)>> {
    let raw = &edits["proxy-name"];
    if raw.is_null() {
        return Some(Vec::new());
    }
    let items = raw.as_array()?;
    let mut rewrites = Vec::with_capacity(items.len());
    for item in items {
        let pattern = item.get("pattern")?.as_str()?;
        let target = item.get("target")?.as_str()?;
        rewrites.push((compile_rewrite_regex(pattern)?, target.to_owned()));
    }
    Some(rewrites)
}

fn expand_replacement(
    text: &str,
    template: &str,
    matched: std::ops::Range<usize>,
    caps: &fancy_regex::Captures<'_, str>,
    out: &mut String,
    limit: usize,
) -> Option<()> {
    let mut append = |piece: &str| -> Option<()> {
        if out.len().checked_add(piece.len())? > limit {
            return None;
        }
        out.push_str(piece);
        Some(())
    };
    let mut pos = 0;
    while let Some(found) = template.get(pos..).and_then(|rest| rest.find('$')) {
        let dollar = pos + found;
        if found > 0 {
            append(&template[pos..dollar])?;
        }
        let tail = template.get(dollar + 1..).unwrap_or_default();
        if let Some(braced) = tail.strip_prefix('{') {
            if let Some(close) = braced.find('}') {
                let token = &braced[..close];
                let rest = &braced[close + 1..];
                if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
                    let idx: usize = token.parse().ok()?;
                    if let Some(m) = caps.get(idx) {
                        append(m.as_str())?;
                    }
                    pos = template.len() - rest.len();
                    continue;
                }
                if !token.is_empty()
                    && token.chars().all(|c| c.is_alphanumeric() || c == '_')
                    && let Some(m) = caps.name(token)
                {
                    append(m.as_str())?;
                    pos = template.len() - rest.len();
                    continue;
                }
            }
            append("$")?;
            pos = dollar + 1;
        } else if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let digits_len = tail.bytes().take_while(u8::is_ascii_digit).count();
            let idx: usize = tail[..digits_len].parse().ok()?;
            if let Some(m) = caps.get(idx) {
                append(m.as_str())?;
            }
            pos = dollar + 1 + digits_len;
        } else if let Some(first) = tail.chars().next() {
            match first {
                '$' => append("$")?,
                '&' => append(&text[matched.clone()])?,
                '`' => append(&text[..matched.start])?,
                '\'' => append(&text[matched.end..])?,
                '+' => {
                    if let Some(last) = (1..caps.len()).rev().find_map(|i| caps.get(i)) {
                        append(last.as_str())?;
                    }
                }
                '_' => append(text)?,
                _ => {
                    append("$")?;
                    pos = dollar + 1;
                    continue;
                }
            }
            pos = dollar + 1 + first.len_utf8();
        } else {
            append("$")?;
            pos = dollar + 1;
        }
    }
    if pos < template.len() {
        append(&template[pos..])?;
    }
    Some(())
}

fn apply_rewrite(re: &Regex, text: &str, template: &str, limit: usize) -> Option<String> {
    let mut out = String::new();
    let (mut start, mut end) = (0, 0);
    while let Some(caps) = re.captures_from_pos(text, start).ok()? {
        let m = caps.get(0)?;
        let prefix = text.get(end..m.start())?;
        if out.len().checked_add(prefix.len())? > limit {
            return None;
        }
        out.push_str(prefix);
        end = m.end();
        expand_replacement(text, template, m.range(), &caps, &mut out, limit)?;
        start = if m.start() == m.end() {
            let Some(ch) = text.get(m.end()..).and_then(|s| s.chars().next()) else {
                break;
            };
            m.end() + ch.len_utf8()
        } else {
            m.end()
        };
    }
    let suffix = text.get(end..)?;
    if out.len().checked_add(suffix.len())? > limit {
        return None;
    }
    out.push_str(suffix);
    Some(out)
}

fn matcher(config: &Value) -> Result<impl Fn(&str) -> Result<bool>> {
    let include = filters(string(config, "filter"), "保留")?;
    let exclude = filters(string(config, "exclude-filter"), "排除")?;
    Ok(move |name: &str| {
        Ok((include.is_empty() || matches_any(&include, name)?) && !matches_any(&exclude, name)?)
    })
}

pub(crate) struct PreviewOutcome {
    pub proxies: Proxies,
    pub provider_counts: HashMap<String, usize>,
    pub unresolved_providers: Vec<String>,
}

impl Proxies {
    pub fn preview(config: &Value) -> Result<Self> {
        Self::preview_in(config, None)
    }

    pub fn preview_in(config: &Value, work_dir: Option<&Path>) -> Result<Self> {
        Self::preview_detailed(config, work_dir).map(|outcome| outcome.proxies)
    }

    pub(crate) fn preview_detailed(
        config: &Value,
        work_dir: Option<&Path>,
    ) -> Result<PreviewOutcome> {
        let mut result = Self::default();
        let mut nodes = Vec::new();
        let mut order = Vec::new();
        let mut providers: HashMap<&str, Vec<String>> = HashMap::new();
        let mut provider_order: Vec<&str> = Vec::new();
        let mut provider_counts: HashMap<String, usize> = HashMap::new();
        let mut unresolved_providers: Vec<String> = Vec::new();
        // Bound expansion when many groups include the same large set.
        let mut remaining = API_LIMIT;
        let mut account = |bytes: usize| -> Result<()> {
            ensure!(
                bytes + size_of::<String>() <= remaining,
                "代理组过大，无法预览全部节点"
            );
            remaining -= bytes + size_of::<String>();
            Ok(())
        };
        for item in array(config, "proxies") {
            let name = string(item, "name");
            if !name.is_empty() {
                nodes.push(name);
                result.proxies.insert(name.into(), node(item, None));
            }
        }
        let sources = config["proxy-providers"].as_object();
        for (id, source) in sources.into_iter().flatten() {
            let ProviderPayload::Proxies(payload) = load_provider_payload(source, work_dir) else {
                unresolved_providers.push(id.clone());
                continue;
            };
            let edits = &source["override"];
            let Some(rewrites) = parse_rewrites(edits) else {
                unresolved_providers.push(id.clone());
                continue;
            };
            let Ok(include) = filters(string(source, "filter"), "保留") else {
                unresolved_providers.push(id.clone());
                continue;
            };
            let Ok(exclude) = filters(string(source, "exclude-filter"), "排除") else {
                unresolved_providers.push(id.clone());
                continue;
            };
            let excluded_types = exclude_types(source);
            let prefix = string(edits, "additional-prefix");
            let suffix = string(edits, "additional-suffix");
            let udp_override = edits["udp"].as_bool();
            let mut seen = HashSet::new();
            let mut names = Vec::new();
            let mut failed_rewrite = false;
            let pass_count = include.len().max(1);
            'passes: for pass in 0..pass_count {
                let part = include.get(pass);
                for item in &payload {
                    let orig_name = string(item, "name");
                    if orig_name.is_empty()
                        || type_excluded(&excluded_types, string(item, "type"))
                        || matches_any(&exclude, orig_name)?
                    {
                        continue;
                    }
                    if let Some(re) = part
                        && !re
                            .is_match(orig_name)
                            .map_err(|_| anyhow::anyhow!("筛选表达式过于复杂"))?
                    {
                        continue;
                    }
                    if !seen.insert(orig_name.to_owned()) {
                        continue;
                    }
                    let mut rewritten = orig_name.to_owned();
                    for (re, target) in &rewrites {
                        let Some(next) =
                            apply_rewrite(re, &rewritten, target, MAX_REWRITTEN_NAME_BYTES)
                        else {
                            failed_rewrite = true;
                            break 'passes;
                        };
                        rewritten = next;
                    }
                    let final_len = prefix.len() + rewritten.len() + suffix.len();
                    account(final_len)?;
                    let final_name = if prefix.is_empty() && suffix.is_empty() {
                        rewritten
                    } else {
                        format!("{prefix}{rewritten}{suffix}")
                    };
                    result
                        .proxies
                        .entry(final_name.clone())
                        .or_insert_with(|| node(item, udp_override));
                    names.push(final_name);
                }
            }
            if failed_rewrite {
                unresolved_providers.push(id.clone());
                continue;
            }
            provider_counts.insert(id.clone(), names.len());
            provider_order.push(id.as_str());
            providers.insert(id.as_str(), names);
        }
        for item in array(config, "proxy-groups") {
            let name = string(item, "name");
            if name.is_empty() {
                continue;
            }
            let mut group = node(item, None);
            let mut seen = HashSet::new();
            let mut add = |member: &str| -> Result<()> {
                if !member.is_empty() && !seen.contains(member) {
                    account(member.len())?;
                    seen.insert(member.to_owned());
                    group.all.push(member.to_owned());
                }
                Ok(())
            };
            for member in array(item, "proxies").iter().filter_map(Value::as_str) {
                add(member)?;
            }
            let matches = matcher(item)?;
            let excluded_types = exclude_types(item);
            let allows_type =
                |member: &str, proxies: &std::collections::BTreeMap<String, Proxy>| {
                    if excluded_types.is_empty() {
                        return true;
                    }
                    proxies
                        .get(member)
                        .is_some_and(|p| !type_excluded(&excluded_types, &p.kind))
                };
            if item["include-all"] == true || item["include-all-proxies"] == true {
                for &member in &nodes {
                    if allows_type(member, &result.proxies) && matches(member)? {
                        add(member)?;
                    }
                }
            }
            let all_sources = item["include-all"] == true || item["include-all-providers"] == true;
            for id in array(item, "use").iter().filter_map(Value::as_str).chain(
                sources
                    .filter(|_| all_sources)
                    .into_iter()
                    .flat_map(|s| s.keys().map(String::as_str)),
            ) {
                if let Some(members) = providers.get(id) {
                    for member in members {
                        if allows_type(member, &result.proxies) && matches(member)? {
                            add(member)?;
                        }
                    }
                } else {
                    group.pending_members = true;
                }
            }
            order.push(name.to_string());
            result.proxies.insert(name.into(), group);
        }
        let has_any_nodes = !nodes.is_empty()
            || provider_order
                .iter()
                .any(|id| providers.get(id).is_some_and(|list| !list.is_empty()));
        if has_any_nodes && !result.proxies.contains_key("GLOBAL") {
            let mut seen = HashSet::new();
            let mut all = Vec::new();
            for name in order
                .iter()
                .map(String::as_str)
                .chain(nodes.iter().copied())
                .chain(
                    provider_order
                        .iter()
                        .filter_map(|id| providers.get(id))
                        .flat_map(|list| list.iter().map(String::as_str)),
                )
            {
                if seen.insert(name) {
                    all.push(name.to_owned());
                }
            }
            result.proxies.insert(
                "GLOBAL".into(),
                Proxy {
                    kind: "select".into(),
                    all,
                    ..Default::default()
                },
            );
            order.push("GLOBAL".into());
        }
        result.preview_order = Some(order);
        Ok(PreviewOutcome {
            proxies: result,
            provider_counts,
            unresolved_providers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rule_preview_preserves_real_targets_and_skips_ambiguous_rows() {
        assert!(Rule::preview(&json!({})).is_empty());
        let rows = Rule::preview(
            &json!({"rules": [null, "malformed", "DOMAIN,,REJECT", "MATCH,",
            "AND,((NETWORK,TCP),(DST-PORT,443)),DIRECT", "SUB-RULE,(NETWORK,TCP),nested",
            "IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve", "RULE-SET,ads,REJECT,src,no-resolve",
            "MATCH,自动选择", "MATCH,unreachable"]}),
        );
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].payload, "192.0.2.0/24");
        assert_eq!(rows[0].proxy, "DIRECT");
        assert_eq!(rows[1].proxy, "REJECT");
        assert_eq!(rows[2].proxy, "自动选择");
    }

    #[test]
    fn rule_preview_keeps_the_last_match_in_large_subscriptions() {
        let mut rules = vec![json!("DOMAIN-SUFFIX,example.org,DIRECT"); 1000];
        rules.push(json!("MATCH,Proxy"));
        let rows = Rule::preview(&json!({"rules": rules}));
        assert_eq!(
            rows.iter().map(|r| r.index.unwrap()).collect::<Vec<_>>(),
            [0, 1, 1000]
        );
        assert_eq!(rows[2].kind, "MATCH");
        assert_eq!(rows[2].proxy, "Proxy");
    }

    #[test]
    fn md5_hex_matches_rfc_1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    #[test]
    fn confine_provider_path_allows_local_work_files_and_rejects_escapes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path().join("work");
        fs::create_dir_all(home.join("providers"))?;
        fs::create_dir_all(home.join("etag-cache"))?;
        fs::write(home.join("huacloud-profile.yaml"), "proxies: []")?;
        fs::write(home.join("providers/sub.yaml"), "proxies: []")?;
        fs::write(home.join("etag-cache/entry"), "proxies: []")?;
        fs::write(tmp.path().join("outside.yaml"), "proxies: []")?;

        assert_eq!(
            confine_provider_path(&home, "./huacloud-profile.yaml"),
            Some(home.join("huacloud-profile.yaml"))
        );
        assert_eq!(
            confine_provider_path(&home, "huacloud-profile.yaml"),
            Some(home.join("huacloud-profile.yaml"))
        );
        assert_eq!(
            confine_provider_path(&home, "./providers/../huacloud-profile.yaml"),
            Some(home.join("huacloud-profile.yaml"))
        );
        assert_eq!(
            confine_provider_path(&home, "providers/sub.yaml"),
            Some(home.join("providers/sub.yaml"))
        );
        let abs_inside = home.join("huacloud-profile.yaml");
        assert_eq!(
            confine_provider_path(&home, abs_inside.to_str().unwrap()),
            Some(abs_inside)
        );

        assert!(confine_provider_path(&home, "../outside.yaml").is_none());
        assert!(
            confine_provider_path(&home, tmp.path().join("outside.yaml").to_str().unwrap())
                .is_none()
        );
        assert!(confine_provider_path(&home, "etag-cache/entry").is_none());
        assert!(confine_provider_path(&home, "./ETAG-CACHE/entry").is_none());
        assert!(confine_provider_path(&home, ".").is_none());
        assert!(confine_provider_path(&home, "").is_none());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path().join("outside.yaml"), home.join("link.yaml"))?;
            assert!(confine_provider_path(&home, "./link.yaml").is_none());
        }
        Ok(())
    }

    #[test]
    fn normalize_windows_provider_path_handles_slashes_verbatim_and_case() {
        let verbatim = r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work";
        let unc = r"\\?\UNC\fileserver\share\clash-club\work";

        assert_eq!(
            normalize_windows_provider_path_str(&[verbatim], "./api-huacloud-profile.yaml"),
            Some("api-huacloud-profile.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(&[verbatim], "./tmp-local.yaml"),
            Some("tmp-local.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(&[verbatim], r".\tmp-local.yaml"),
            Some("tmp-local.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(&[verbatim], "./providers/sub.yaml"),
            Some(r"providers\sub.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(
                &[verbatim],
                "./providers/../api-huacloud-profile.yaml"
            ),
            Some("api-huacloud-profile.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(
                &[verbatim],
                r"C:\Users\Alice\AppData\Roaming\clash-club\work\api-huacloud-profile.yaml"
            ),
            Some("api-huacloud-profile.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(
                &[verbatim],
                "c:/users/alice/appdata/roaming/clash-club/work/providers/sub.yaml"
            ),
            Some(r"providers\sub.yaml".into())
        );
        assert_eq!(
            normalize_windows_provider_path_str(
                &[unc],
                r"\\FILESERVER\Share\clash-club\work\tmp-local.yaml"
            ),
            Some("tmp-local.yaml".into())
        );

        for rejected in [
            "",
            ".",
            "../outside.yaml",
            "providers/../../outside.yaml",
            "./etag-cache/item",
            "ETAG-CACHE\\item",
            r"C:\Users\Alice\outside.yaml",
            r"C:\Users\Alice\AppData\Roaming\clash-club\work_other\api-huacloud-profile.yaml",
            "C:relative.yaml",
            "/root-relative.yaml",
            r"\root-relative.yaml",
            r"\\?\C:\Users\Alice\AppData\Roaming\clash-club\work\./api-huacloud-profile.yaml",
            "foo.yaml:stream",
        ] {
            assert_eq!(
                normalize_windows_provider_path_str(&[verbatim], rejected),
                None,
                "expected None for {rejected:?}"
            );
        }
    }

    #[test]
    fn preview_in_loads_file_and_cached_http_providers_with_filters_and_renames() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let work = tmp.path().join("work");
        fs::create_dir_all(work.join("proxies"))?;
        fs::write(
            work.join("huacloud-profile.yaml"),
            concat!(
                "mixed-port: 7890\n",
                "proxies:\n",
                "  - {name: 'HK-01', type: ss, server: hk.example, port: 443, udp: false}\n",
                "  - {name: 'JP-02', type: http, server: jp.example, port: 8080}\n",
                "proxy-groups:\n",
                "  - {name: Ignored, type: select, proxies: [HK-01]}\n",
                "rules:\n",
                "  - MATCH,Ignored\n",
            ),
        )?;
        fs::write(
            work.join("tmp-local.yaml"),
            "proxies:\n  - {name: 'Home-SG', type: trojan, server: sg.example, port: 443, udp: true}\n",
        )?;
        let http_url = "https://sub.example.invalid/nodes.yaml";
        fs::write(
            work.join("proxies").join(md5_hex(http_url.as_bytes())),
            "proxies:\n  - {name: 'US-01', type: vless, server: us.example, port: 443}\n",
        )?;

        let cfg = json!({
            "proxy-providers": {
                "Flower_SS": {
                    "type": "file",
                    "path": "./huacloud-profile.yaml",
                    "interval": 300,
                    "exclude-type": "HTTP",
                    "override": {
                        "udp": true,
                        "additional-prefix": "[FS] ",
                        "proxy-name": [{"pattern": "^([A-Z]+)-(\\d+)$", "target": "$1 #$2"}]
                    }
                },
                "Local": {
                    "type": "file",
                    "path": "./tmp-local.yaml"
                },
                "CachedHttp": {
                    "type": "http",
                    "url": http_url
                },
                "UncachedHttp": {
                    "type": "http",
                    "url": "https://missing.example.invalid/sub.yaml"
                }
            },
            "proxy-groups": [
                {"name": "All", "type": "select", "use": ["Flower_SS", "Local", "CachedHttp"]},
                {"name": "WithMissing", "type": "select", "use": ["Local", "UncachedHttp"]}
            ]
        });

        let outcome = Proxies::preview_detailed(&cfg, Some(&work))?;
        assert_eq!(outcome.unresolved_providers, vec!["UncachedHttp"]);
        let all = &outcome.proxies.proxies["All"];
        assert!(!all.pending_members);
        assert_eq!(all.all, vec!["[FS] HK #01", "Home-SG", "US-01"]);
        assert!(outcome.proxies.proxies["[FS] HK #01"].udp);
        assert_eq!(outcome.proxies.proxies["[FS] HK #01"].kind, "ss");
        assert!(!outcome.proxies.proxies.contains_key("JP-02"));

        let missing = &outcome.proxies.proxies["WithMissing"];
        assert!(missing.pending_members);
        assert_eq!(missing.all, vec!["Home-SG"]);

        // Provider-only configs still synthesize GLOBAL for global-mode preview.
        let global = &outcome.proxies.proxies["GLOBAL"];
        assert!(global.all.contains(&"[FS] HK #01".to_owned()));
        assert!(global.all.contains(&"Home-SG".to_owned()));
        Ok(())
    }
}
