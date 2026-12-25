//! Public status/region markers and IP quality weights follow the FlClash
//! service_status / Concord checks. A reachable website alone does not
//! establish access to a paid catalogue, an account or a particular model.
use super::{Network, Report, Risk, Support, Target};
use serde_json::Value;
use std::net::IpAddr;

fn country(raw: &str) -> Option<String> {
    let code = match raw.trim() {
        "中国" | "中国大陆" | "China" | "CHN" => "CN",
        "中国香港" | "香港" | "HKG" => "HK",
        "中国澳门" | "澳门" | "MAC" => "MO",
        "中国台湾" | "台湾" | "TWN" => "TW",
        "日本" | "JPN" => "JP",
        "美国" | "USA" => "US",
        "韩国" | "KOR" => "KR",
        "新加坡" | "SGP" => "SG",
        "英国" | "GBR" => "GB",
        "加拿大" | "CAN" => "CA",
        "德国" | "DEU" => "DE",
        "法国" | "FRA" => "FR",
        "澳大利亚" | "AUS" => "AU",
        "印度" | "IND" => "IN",
        "马来西亚" | "MYS" => "MY",
        "荷兰" | "NLD" => "NL",
        "俄罗斯" | "RUS" => "RU",
        "BLR" => "BY",
        "CUB" => "CU",
        "IRN" => "IR",
        "PRK" => "KP",
        "SYR" => "SY",
        text => text,
    }
    .to_ascii_uppercase();
    (code.len() == 2
        && code.bytes().all(|b| b.is_ascii_uppercase())
        && !matches!(code.as_str(), "XX" | "ZZ"))
    .then_some(code)
}

fn ip(value: &str) -> Option<IpAddr> {
    let addr = value.trim().parse::<IpAddr>().ok()?.to_canonical();
    let local = match addr {
        IpAddr::V4(v) => {
            let [first, second, ..] = v.octets();
            v.is_private()
                || v.is_link_local()
                || first == 0
                || first >= 240
                || (first == 100 && (64..128).contains(&second))
                || (first == 198 && (18..=19).contains(&second))
        }
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    };
    (!local && !addr.is_loopback() && !addr.is_unspecified() && !addr.is_multicast())
        .then_some(addr)
}

fn network(data: &Value, risk: &Value) -> Option<Network> {
    let kind = [&data["company"]["type"], &data["asn"]["type"]]
        .into_iter()
        .find_map(|v| match v.as_str()? {
            "hosting" => Some(Network::Hosting),
            "isp" | "residential" => Some(Network::Residential),
            "business" | "banking" | "government" | "education" => Some(Network::Business),
            "mobile" => Some(Network::Mobile),
            _ => None,
        });
    if risk["is_datacenter"] == true || risk["is_hosting"] == true || kind == Some(Network::Hosting)
    {
        Some(Network::Hosting)
    } else if risk["is_mobile"] == true {
        Some(Network::Mobile)
    } else {
        kind
    }
}

fn network_penalty(network: Option<Network>) -> u8 {
    match network {
        Some(Network::Business) => 10,
        Some(Network::Hosting) => 25,
        _ => 0,
    }
}

fn estimated_risk(risk: &Value, network: Option<Network>) -> Option<Risk> {
    let mut score = network_penalty(network);
    for (flag, penalty) in [("is_vpn", 15), ("is_proxy", 20), ("is_tor", 70)] {
        if risk[flag].as_bool()? {
            score = score.saturating_add(penalty);
        }
    }
    if risk["is_abuser"] == true {
        score = score.saturating_add(55);
    }
    Some(Risk::Estimated(score.min(100)))
}

fn locality(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    (!text.is_empty()
        && text.chars().count() <= 48
        && text
            .chars()
            .all(|c| c.is_alphabetic() || " .-'’·".contains(c)))
    .then(|| text.to_owned())
}

pub(super) fn ippure(body: &str) -> Option<Report> {
    let data: Value = serde_json::from_str(body).ok()?;
    let mut report = exit(&data)?;
    report.country = data["countryCode"]
        .as_str()
        .and_then(country)
        .or(report.country);
    report.network = data["isResidential"]
        .as_bool()
        .map(|residential| {
            if residential {
                Network::Residential
            } else {
                Network::Hosting
            }
        })
        .or(report.network);
    report.risk = data["fraudScore"]
        .as_u64()
        .filter(|&n| n <= 100)
        .map(|n| Risk::IpPure(n as u8))
        .or(report.risk);
    Some(report)
}

fn exit(data: &Value) -> Option<Report> {
    let addr = ip(data["ip"].as_str()?)?;
    let risk = ["risk", "privacy"]
        .into_iter()
        .map(|key| &data[key])
        .find(|v| v.is_object())
        .unwrap_or(data);
    let network = network(data, risk);
    Some(Report {
        support: Support::Available,
        ip: Some(addr),
        network,
        risk: estimated_risk(risk, network),
        country: data["location"]["country_code"]
            .as_str()
            .or_else(|| data["country_code"].as_str())
            .and_then(country)
            .or_else(|| data["country"].as_str().and_then(country)),
        region: locality(&data["location"]["state"])
            .or_else(|| locality(&data["subdivision"]))
            .or_else(|| locality(&data["region"])),
        city: locality(&data["location"]["city"]).or_else(|| locality(&data["city"])),
        ..Report::default()
    })
}

// Keep the first observation for each family, including its actual route.
// More complete metadata from a different address must never replace it.
pub(super) fn combine(observations: &[Report]) -> Report {
    let Some((ip, first)) = observations
        .iter()
        .filter_map(|r| Some((r.ip?, r)))
        .min_by_key(|(ip, _)| ip.is_ipv6())
    else {
        return Report::default();
    };
    let mut result = first.clone();
    if ip.is_ipv4() {
        result.secondary_ipv6 = observations.iter().find_map(|r| match r.ip {
            Some(IpAddr::V6(ip)) => Some(ip),
            _ => None,
        });
    }
    let same = observations.iter().filter(|r| r.ip == first.ip);
    result.country = same.clone().find_map(|r| r.country.clone());
    let compatible = same.filter(|r| r.country.is_none() || r.country == result.country);
    result.network = compatible.clone().find_map(|r| r.network);
    result.risk = compatible.clone().find_map(|r| match r.risk? {
        // IPPure already supplies the final risk index. Only local estimates
        // need a penalty if another source filled in the network type.
        Risk::Estimated(n) if r.network.is_none() => Some(Risk::Estimated(
            n.saturating_add(network_penalty(result.network)).min(100),
        )),
        risk if r.network.is_none() || r.network == result.network => Some(risk),
        _ => None,
    });
    // Prefer a corroborated province/city pair. Break ties in provider order.
    let location = compatible
        .clone()
        .rev()
        .max_by_key(|r| {
            let votes = compatible
                .clone()
                .filter(|other| {
                    r.city.is_some() && r.region == other.region && r.city == other.city
                })
                .count();
            (votes, r.city.is_some(), r.region.is_some())
        })
        .unwrap_or(first);
    result.region = location.region.clone();
    result.city = location.city.clone();
    result
}

// Only inspect specific fields. Never render untrusted page text in the UI.
fn field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let tail = body
        .split_once(&format!("\"{key}\""))?
        .1
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    Some(tail.strip_prefix('"')?.split_once('"')?.0)
}

fn region(body: &str, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| field(body, k).and_then(country))
}

pub(super) fn response(target: Target, status: u16, body: &str) -> Report {
    use Support::*;
    use Target::*;
    let mut r = Report {
        support: match status {
            200..=299 => Reachable,
            401 | 403 | 429 => Restricted,
            451 => Unsupported,
            _ => Failed,
        },
        ..Report::default()
    };
    if target == Antigravity {
        r.support = match status {
            200..=299 | 401 | 403 | 404 => Reachable,
            429 => Restricted,
            451 => Unsupported,
            _ => Failed,
        };
        return r;
    }
    if !(200..300).contains(&status) {
        if body.contains("unsupported_country") || body.contains("unsupported_region") {
            r.support = Unsupported;
        }
        return r;
    }
    match target {
        Exit => {
            return serde_json::from_str(body)
                .ok()
                .as_ref()
                .and_then(exit)
                .unwrap_or_default();
        }
        Google if status == 204 => r.support = Available,
        Google | GitHub | Antigravity => (),
        ChatGpt | Claude | Discord => {
            let trace = |key: &str| body.lines().find_map(|l| l.strip_prefix(key));
            r.country = trace("loc=").and_then(country);
            r.ip = trace("ip=").and_then(ip);
            if r.ip.is_none() && r.country.is_none() {
                r.support = Failed;
            }
            if target == Claude
                && matches!(
                    r.country.as_deref(),
                    Some("AF" | "BY" | "CN" | "CU" | "HK" | "IR" | "KP" | "MO" | "RU" | "SY")
                )
            {
                r.support = Unsupported;
            }
        }
        Bilibili => {
            let v: Value = serde_json::from_str(body).unwrap_or_default();
            let data = &v["data"];
            if v["code"] == 0 && data.is_object() {
                r.ip = data["addr"].as_str().and_then(ip);
                r.region = locality(&data["province"]);
                r.city = locality(&data["city"]);
                r.country = ["country_code", "country"]
                    .iter()
                    .find_map(|k| data[*k].as_str().and_then(country));
            } else {
                r.support = if v["code"] == -412 {
                    Restricted
                } else {
                    Failed
                };
            }
        }
        YouTube => {
            r.country = region(body, &["GL", "countryCode", "country_code"]);
            let text = body.to_ascii_lowercase();
            if text.contains("premium is not available in your") {
                r.support = Unsupported;
            } else if text.contains("youtube premium") || text.contains("spunlimited") {
                r.support = Available;
            }
        }
        Gemini => {
            r.country = body
                .split_once(",2,1,200,\"")
                .and_then(|(_, v)| country(v.get(..3)?));
            if matches!(
                r.country.as_deref(),
                Some("CN" | "RU" | "BY" | "CU" | "IR" | "KP" | "SY")
            ) {
                r.support = Unsupported;
            } else if r.country.is_some() {
                r.support = Available;
            }
        }
        Spotify => {
            r.country = region(body, &["countryCode"]);
            if body
                .to_ascii_lowercase()
                .contains("not available in your country")
            {
                r.support = Unsupported;
            } else if r.country.is_some() {
                r.support = Available;
            }
        }
        Prime => {
            r.country = region(body, &["currentTerritory"]);
            if body.contains("\"isServiceRestricted\":true") {
                r.support = Unsupported;
            } else if r.country.is_some() {
                r.support = Available;
            }
        }
        TikTok => {
            r.country = body
                .split_once("\"webapp.app-context\"")
                .and_then(|(_, v)| region(v.split('}').next()?, &["region"]));
            if body.contains("not available in your region") {
                r.support = Unsupported;
            }
        }
        Netflix | Disney => {
            r.country = region(body, &["currentCountry", "countryCode"]);
            if body.contains("\"inSupportedLocation\":false")
                || body.to_ascii_lowercase().contains("not available in your")
            {
                r.support = Unsupported;
            } else if body.contains("\"inSupportedLocation\":true") {
                r.support = Available;
            }
        }
    }
    r
}
