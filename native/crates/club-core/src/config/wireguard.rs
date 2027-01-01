//! WireGuard and Loon imports. UI forms, decoded QR payloads and MCP share
//! conversion and validation. Configuration values never appear in errors.
use super::{Draft, Kind, yaml};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fields {
    pub private_key: String,
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub udp: Option<bool>,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Peer {
    pub endpoint: String,
    pub public_key: String,
    #[serde(default)]
    pub pre_shared_key: String,
    #[serde(rename = "allowedIPs")]
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub reserved: Option<[u8; 3]>,
}

type Map = HashMap<String, String>;
fn get<'a>(fields: &'a Map, key: &str) -> &'a str {
    fields.get(key).map_or("", String::as_str)
}
pub fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
fn number(s: &str) -> Result<Option<u16>> {
    if s.is_empty() {
        return Ok(None);
    }
    ensure!(
        s.bytes().all(|x| x.is_ascii_digit()),
        "请输入 0 至 65535 的整数"
    );
    Ok(Some(s.parse().context("数值超出范围")?))
}

fn split(s: &str) -> Result<Vec<&str>> {
    let mut out = vec![];
    let mut from = 0;
    let mut close = vec![];
    let mut quote = None;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '[' => close.push(']'),
            '{' => close.push('}'),
            ']' | '}' => ensure!(close.pop() == Some(c), "Loon 括号不匹配"),
            ',' if close.is_empty() => {
                out.push(s[from..i].trim());
                from = i + 1
            }
            _ => {}
        }
    }
    ensure!(quote.is_none() && close.is_empty(), "Loon 配置不完整");
    out.push(s[from..].trim());
    out.retain(|s| !s.is_empty());
    Ok(out)
}

fn loon_fields(s: &str) -> Result<Map> {
    split(s)?
        .into_iter()
        .map(|pair| {
            let (k, v) = pair.split_once('=').context("Loon 字段格式不正确")?;
            let v = v.trim();
            let val = unpack(v, '"', '"')
                .or_else(|| unpack(v, '\'', '\''))
                .unwrap_or(v);
            Ok((k.trim().to_ascii_lowercase(), val.to_owned()))
        })
        .collect()
}

fn unpack(s: &str, open: char, close: char) -> Option<&str> {
    s.strip_prefix(open)?.strip_suffix(close)
}

fn loon(name: &str, s: &str) -> Result<(String, Fields)> {
    let m = loon_fields(s)?;
    let combined = |a, b| {
        [get(&m, a), get(&m, b)]
            .iter()
            .flat_map(|s| list(s))
            .collect()
    };
    let keepalive = number(get(&m, "keepalive"))?.or(Some(45));
    let udp = match get(&m, "udp").to_ascii_lowercase().as_str() {
        "false" => Some(false),
        "true" | "" => Some(true),
        _ => bail!("无效的 UDP 开关"),
    };
    let mut peers = vec![];
    for text in split(unpack(get(&m, "peers"), '[', ']').context("缺少 Loon peers")?)? {
        let p = loon_fields(unpack(text, '{', '}').context("无效的 Loon peer")?)?;
        let reserved = p
            .get("reserved")
            .map(|s| serde_json::from_str::<[u8; 3]>(s))
            .transpose()
            .context("reserved 需要三个字节")?;
        peers.push(Peer {
            endpoint: get(&p, "endpoint").into(),
            public_key: get(&p, "public-key").into(),
            pre_shared_key: get(&p, "preshared-key").into(),
            allowed_ips: list(get(&p, "allowed-ips")),
            persistent_keepalive: keepalive,
            reserved,
        });
    }
    Ok((
        name.trim().to_owned(),
        Fields {
            private_key: get(&m, "private-key").into(),
            addresses: combined("interface-ip", "interface-ipv6"),
            dns: combined("dns", "dnsv6"),
            mtu: number(get(&m, "mtu"))?.or(Some(1280)),
            udp,
            peers,
        },
    ))
}

pub fn parse(text: &str) -> Result<(String, Fields)> {
    ensure!(text.len() < 512 * 1024, "WireGuard 配置过大");
    let mut text = text.trim_start_matches('\u{feff}').trim();
    while let Some(s) = ["&#x20;", "&#32;", "&nbsp;"]
        .iter()
        .find_map(|p| text.strip_prefix(p))
    {
        text = s.trim_start()
    }
    if let Some((name, body)) = text.split_once('=')
        && !name.contains('\n')
        && let Some((kind, params)) = body.split_once(',')
        && kind.trim().eq_ignore_ascii_case("wireguard")
    {
        return loon(name, params);
    }
    let mut sections: Vec<Map> = vec![];
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if (sections.is_empty() && line.eq_ignore_ascii_case("[interface]"))
            || (!sections.is_empty() && line.eq_ignore_ascii_case("[peer]"))
        {
            sections.push(Map::new());
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .context("请检查 [Interface] 和 [Peer]")?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        ensure!(!v.is_empty(), "WireGuard 字段不能为空");
        let supported = if sections.len() == 1 {
            matches!(
                k.as_str(),
                "address"
                    | "privatekey"
                    | "dns"
                    | "mtu"
                    | "listenport"
                    | "fwmark"
                    | "table"
                    | "preup"
                    | "postup"
                    | "predown"
                    | "postdown"
                    | "saveconfig"
            )
        } else {
            matches!(
                k.as_str(),
                "publickey" | "presharedkey" | "endpoint" | "allowedips" | "persistentkeepalive"
            )
        };
        ensure!(supported, "WireGuard 配置包含不支持的字段");
        let target = sections.last_mut().context("缺少 [Interface]")?;
        if matches!(k.as_str(), "address" | "dns" | "allowedips")
            && let Some(prev) = target.get_mut(&k)
        {
            prev.push(',');
            prev.push_str(v);
        } else {
            target.insert(k, v.to_owned());
        }
    }
    let interface = sections.first().context("缺少 [Interface]")?;
    let peers = sections
        .iter()
        .skip(1)
        .map(|p| {
            let keep = get(p, "persistentkeepalive");
            Ok(Peer {
                endpoint: get(p, "endpoint").into(),
                public_key: get(p, "publickey").into(),
                pre_shared_key: get(p, "presharedkey").into(),
                allowed_ips: list(get(p, "allowedips")),
                persistent_keepalive: if keep.eq_ignore_ascii_case("off") {
                    None
                } else {
                    number(keep)?
                },
                reserved: None,
            })
        })
        .collect::<Result<_>>()?;
    Ok((
        "WireGuard".into(),
        Fields {
            private_key: get(interface, "privatekey").into(),
            addresses: list(get(interface, "address")),
            dns: list(get(interface, "dns")),
            mtu: number(get(interface, "mtu"))?,
            udp: None,
            peers,
        },
    ))
}

fn key(v: &str) -> Result<&str> {
    let s = v.trim();
    ensure!(
        s.len() == 44
            && s.strip_suffix('=').is_some_and(|k| k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))),
        "请检查 WireGuard 密钥格式"
    );
    Ok(s)
}
fn address(v: &str) -> Result<IpAddr> {
    if v.contains('/') {
        Ok(v.parse::<ipnet::IpNet>().context("请检查 CIDR")?.addr())
    } else {
        Ok(v.parse().context("请检查 IP 地址")?)
    }
}
fn endpoint(v: &str) -> Result<(&str, u16)> {
    let (host, port) = v
        .trim()
        .rsplit_once(':')
        .context("Endpoint 需要主机和端口")?;
    let host = if let Some(ip) = unpack(host, '[', ']') {
        ip.parse::<Ipv6Addr>().context("IPv6 地址格式不正确")?;
        ip
    } else {
        ensure!(
            host.len() <= 254
                && host
                    .trim_end_matches('.')
                    .split('.')
                    .all(|label| !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "Endpoint 主机无效"
        );
        host
    };
    Ok((
        host,
        number(port)?
            .filter(|n| *n > 0)
            .context("端口需要在 1 至 65535 之间")?,
    ))
}

impl Fields {
    pub fn generate(&self, name: &str) -> Result<Value> {
        ensure!(
            (1..=2).contains(&self.addresses.len()),
            "请输入一个 IPv4 或 IPv6 地址，或各一个"
        );
        ensure!((1..=32).contains(&self.peers.len()), "需要 1 至 32 个 Peer");
        let mut node = json!({"name":name.trim(),"type":"wireguard","private-key":key(&self.private_key)?,"udp":self.udp.unwrap_or(true)});
        for addr in &self.addresses {
            let addr = addr.trim();
            let k = if address(addr)?.is_ipv4() {
                "ip"
            } else {
                "ipv6"
            };
            ensure!(
                node[k].is_null() || node[k] == addr,
                "每种 IP 只能有一个接口地址"
            );
            node[k] = json!(addr);
        }
        let mut peers = vec![];
        let keepalive = self.peers[0].persistent_keepalive.unwrap_or_default();
        for p in &self.peers {
            ensure!(
                p.persistent_keepalive.unwrap_or_default() == keepalive,
                "所有 Peer 需要相同的保活间隔"
            );
            let (server, port) = endpoint(&p.endpoint)?;
            ensure!(
                (1..=128).contains(&p.allowed_ips.len()),
                "请检查 AllowedIPs"
            );
            let allowed = p
                .allowed_ips
                .iter()
                .map(|s| {
                    let s = s.trim();
                    let ip = address(s)?;
                    Ok(if s.contains('/') {
                        s.to_owned()
                    } else {
                        format!("{s}/{}", if ip.is_ipv4() { 32 } else { 128 })
                    })
                })
                .collect::<Result<Vec<String>>>()?;
            let mut peer = json!({"server":server,"port":port,"public-key":key(&p.public_key)?,"allowed-ips":allowed});
            if !p.pre_shared_key.trim().is_empty() {
                peer["pre-shared-key"] = json!(key(&p.pre_shared_key)?)
            }
            if let Some(bytes) = p.reserved {
                peer["reserved"] = json!(bytes)
            }
            peers.push(peer);
        }
        node["peers"] = Value::Array(peers);
        if let Some(mtu) = self.mtu {
            node["mtu"] = json!(mtu)
        }
        if keepalive > 0 {
            node["persistent-keepalive"] = json!(keepalive)
        }
        let dns: Vec<_> = self
            .dns
            .iter()
            .map(|v| v.trim())
            .filter(|s| s.parse::<IpAddr>().is_ok())
            .collect();
        if !dns.is_empty() {
            node["dns"] = json!(dns);
            node["remote-dns-resolve"] = json!(true)
        }
        Ok(json!({"proxies+":[node]}))
    }

    pub fn import(
        &self,
        draft: &mut Draft,
        name: &str,
        global: bool,
        profile: Option<&str>,
    ) -> Result<String> {
        if let Some(pid) = profile {
            draft.catalog.item(Kind::Profile, pid)?;
        }
        let source = yaml(&self.generate(name)?)?;
        let id = draft.add(
            Kind::Override,
            json!({"name":name,"global":global,"ext":"yaml"}),
            source,
        )?;
        if let Some(pid) = profile {
            draft.attach(&id, pid, true)?
        }
        Ok(id)
    }
}

pub fn decode_qr(data: &[u8]) -> Result<String> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(data)).with_guessed_format()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(80 * 1024 * 1024);
    reader.limits(limits);
    let gray = reader
        .decode()
        .context("请使用 PNG 或 JPEG 图片")?
        .into_luma8();
    let mut decoder = quircs::Quirc::default();
    for code in decoder
        .identify(gray.width() as usize, gray.height() as usize, &gray)
        .flatten()
    {
        if let Ok(data) = code.decode()
            && let Ok(text) = String::from_utf8(data.payload)
            && parse(&text).is_ok()
        {
            return Ok(text);
        }
    }
    bail!("未找到 WireGuard 配置二维码")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> String {
        let key = "A".repeat(43) + "=";
        format!(
            "[Interface]\r\nPrivateKey={key}\r\nAddress=10.0.0.2/24\nAddress=fd00::2/64\nDNS=1.1.1.1,example.test\nPostUp=ignored\n[Peer]\nPublicKey={key}\nEndpoint=[2001:db8::1]:51820 # ok\nAllowedIPs=10.0.0.0/24\nAllowedIPs=fd00::/64\nPersistentKeepalive=25"
        )
    }
    #[test]
    fn dual_stack_and_invalid_input() -> Result<()> {
        let (_, fields) = parse(&config())?;
        let out = fields.generate("demo")?;
        let n = &out["proxies+"][0];
        assert_eq!(n["ipv6"], "fd00::2/64");
        assert_eq!(n["peers"][0]["server"], "2001:db8::1");
        assert_eq!(
            n["peers"][0]["allowed-ips"],
            json!(["10.0.0.0/24", "fd00::/64"])
        );
        assert_eq!(n["dns"], json!(["1.1.1.1"]));
        assert!(!out.to_string().contains("ignored"));
        for bad in [
            config().replace("51820", "65536"),
            config().replace("/64", "/129"),
            config().replace("AAAA", "!!"),
        ] {
            assert!(parse(&bad)?.1.generate("demo").is_err());
        }
        assert!(parse("https://example.com").is_err());
        Ok(())
    }
    #[test]
    fn loon_with_peers() -> Result<()> {
        let k = "B".repeat(42) + "A=";
        let text = format!(
            "&#x20;SZ = WireGuard,interface-ip=10.0.0.1,private-key=\"{k}\",udp=false,peers=[{{public-key={k},endpoint=wg.example.test:99,allowed-ips=\"10.0.0.0/8,fd00::/64\",reserved=[1,2,3]}},{{public-key={k},endpoint=192.0.2.2:51820,allowed-ips=\"192.168.1.1\"}}]"
        );
        let (name, f) = parse(&text)?;
        assert_eq!(name, "SZ");
        let out = f.generate(&name)?;
        let n = &out["proxies+"][0];
        assert_eq!(n["mtu"], 1280);
        assert_eq!(n["persistent-keepalive"], 45);
        assert_eq!(n["udp"], false);
        assert_eq!(n["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(n["peers"][1]["allowed-ips"], json!(["192.168.1.1/32"]));
        assert!(parse(&text[..text.len() - 1]).is_err());
        Ok(())
    }
    #[test]
    fn real_qr_roundtrip() -> Result<()> {
        let qr = qrcode::QrCode::new(config())?;
        let w = qr.width() as u32;
        let img = image::GrayImage::from_fn((w + 8) * 5, (w + 8) * 5, |x, y| {
            let a = x / 5;
            let b = y / 5;
            let black = (4..w + 4).contains(&a)
                && (4..w + 4).contains(&b)
                && qr[((a - 4) as usize, (b - 4) as usize)] == qrcode::Color::Dark;
            image::Luma([if black { 0 } else { 255 }])
        });
        let mut bytes = std::io::Cursor::new(Vec::new());
        img.write_to(&mut bytes, image::ImageFormat::Png)?;
        assert_eq!(decode_qr(bytes.get_ref())?, config());
        Ok(())
    }
}
