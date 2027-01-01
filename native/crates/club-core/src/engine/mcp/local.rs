use super::{Call, Error, Reply, Service, tools::page};
use crate::{
    config::{
        Document, Kind, array,
        local::{outbounds, rename},
        parse, string, yaml,
    },
    engine::process::CoreFiles,
};
use serde_json::{Value, json};
use std::collections::HashSet;

fn editable(ty: &str) -> Vec<&'static str> {
    let mut fields = vec!["name"];
    if matches!(
        ty,
        "anytls"
            | "gost-relay"
            | "http"
            | "hysteria"
            | "hysteria2"
            | "masque"
            | "mieru"
            | "openvpn"
            | "shadowquic"
            | "snell"
            | "socks5"
            | "ss"
            | "ssh"
            | "ssr"
            | "sudoku"
            | "trojan"
            | "trusttunnel"
            | "tuic"
            | "vless"
            | "vmess"
            | "wireguard"
    ) {
        fields.extend(["server", "port"])
    }
    if matches!(
        ty,
        "anytls"
            | "easytier"
            | "gost-relay"
            | "masque"
            | "mieru"
            | "openvpn"
            | "snell"
            | "socks5"
            | "ss"
            | "ssr"
            | "tailscale"
            | "trojan"
            | "trusttunnel"
            | "vless"
            | "vmess"
            | "wireguard"
            | "zerotier"
    ) {
        fields.push("udp")
    }
    if matches!(
        ty,
        "anytls"
            | "gost-relay"
            | "http"
            | "hysteria2"
            | "mieru"
            | "openvpn"
            | "shadowquic"
            | "socks5"
            | "ss"
            | "ssh"
            | "ssr"
            | "trojan"
            | "trusttunnel"
            | "tuic"
    ) {
        fields.push("password")
    }
    if matches!(ty, "tuic" | "vmess" | "vless") {
        fields.push("uuid")
    }
    fields
}

fn edit_rule(cfg: &mut Value, args: &Value, out: &[String]) -> Result<(), Error> {
    let i = args["index"].as_u64().ok_or(Error::Invalid)? as usize;
    let action = string(args, "action");
    if cfg["rules"].is_null() {
        cfg["rules"] = json!([])
    }
    let list = cfg["rules"].as_array_mut().ok_or(Error::Validation)?;
    if i > list.len() || (action != "add" && i == list.len()) {
        return Err(Error::NotFound);
    }
    if action == "remove" {
        list.remove(i);
        return Ok(());
    }
    let rule = &args["rule"];
    let target = string(rule, "target");
    if !out.iter().any(|n| n == target) {
        return Err(Error::Invalid);
    }
    let mut fields = vec![string(rule, "type")];
    if rule["type"] != "MATCH" {
        fields.push(string(rule, "payload"))
    }
    fields.push(target);
    if rule["noResolve"] == true {
        fields.push("no-resolve")
    }
    let v = json!(fields.join(","));
    if action == "add" {
        list.insert(i, v)
    } else {
        list[i] = v
    }
    Ok(())
}

impl Service {
    pub(super) async fn local(&mut self, call: &Call) -> Reply {
        let tool = call.tool.name;
        let a = &call.args;
        let id = string(a, "profileId");
        let profile = self
            .catalog
            .item(Kind::Profile, id)
            .map_err(|_| Error::NotFound)?;
        if id != self.catalog.current()
            || id == "default"
            || profile["type"] != "local"
            || profile["pluginId"].is_string()
        {
            return Err(Error::Conflict);
        }
        let doc = Document::Profile(id.into());
        let raw = self
            .catalog
            .read(&self.ws, &doc)
            .map_err(|_| Error::NotFound)?;
        let mut cfg = parse(&raw).map_err(|_| Error::Validation)?;
        let out = outbounds(&cfg);
        let name = string(a, "name");
        if matches!(tool, "list_local_rules" | "edit_local_rule") {
            let revision = self.mcp.revision(id, &cfg["rules"]);
            if tool == "list_local_rules" {
                let mut value = page(
                    a,
                    array(&cfg, "rules")
                        .iter()
                        .enumerate()
                        .map(|(index, r)| json!({"index":index,"rule":r.as_str()})),
                );
                value["revision"] = json!(revision);
                value["outbounds"] = json!(out);
                return Ok(value);
            }
            if a["revision"] != revision {
                return Err(Error::Conflict);
            }
            edit_rule(&mut cfg, a, &out)?;
        } else {
            let node = tool.ends_with("_node");
            let key = if node { "proxies" } else { "proxy-groups" };
            let target = cfg[key]
                .as_array_mut()
                .and_then(|v| v.iter_mut().find(|v| v["name"] == name))
                .ok_or(Error::NotFound)?;
            let revision = self.mcp.revision(id, target);
            let kind = string(target, "type");
            let fields = editable(kind);
            match tool {
                "get_local_node" => {
                    return Ok(
                        json!({"name":name,"type":kind,"revision":revision,"editableFields":fields,
                    "server":target["server"].as_str(),"port":target["port"].as_u64(),"udp":target["udp"].as_bool()}),
                    );
                }
                "get_local_group" => {
                    return Ok(
                        json!({"name":name,"type":kind,"revision":revision,"hidden":target["hidden"].as_bool(),
                    "proxies":array(target,"proxies").iter().filter_map(Value::as_str).collect::<Vec<_>>(),"availableOutbounds":out}),
                    );
                }
                "edit_local_node" | "edit_local_group" => {}
                _ => return Err(Error::Invalid),
            }
            if a["revision"] != revision {
                return Err(Error::Conflict);
            }
            let patch = a["patch"].as_object().ok_or(Error::Invalid)?;
            if node && patch.keys().any(|k| !fields.contains(&k.as_str())) {
                return Err(Error::Invalid);
            }
            let new = a["patch"]["name"].as_str().unwrap_or(name).trim();
            if new != name && out.iter().any(|o| o == new) {
                return Err(Error::Duplicate);
            }
            let mut seen = HashSet::new();
            for member in array(&a["patch"], "proxies")
                .iter()
                .filter_map(Value::as_str)
            {
                if member == name || !seen.insert(member) || !out.iter().any(|o| o == member) {
                    return Err(Error::Invalid);
                }
            }
            for (k, v) in patch {
                target[k] = v.clone()
            }
            target["name"] = json!(new);
            if new != name {
                rename(&mut cfg, name, new);
            }
        }
        let mut d = self.catalog.draft();
        d.edit(&doc, yaml(&cfg).map_err(|_| Error::Validation)?)
            .map_err(|_| Error::Validation)?;
        if self.process.is_none() {
            let config = d.compile(&self.ws).map_err(|_| Error::Validation)?;
            CoreFiles::locate(&self.ws, &self.assets, &d.catalog)
                .map_err(|_| Error::Core)?
                .check(&config)
                .await
                .map_err(|_| Error::Validation)?;
        }
        if self
            .catalog
            .read(&self.ws, &doc)
            .map_err(|_| Error::Conflict)?
            != raw
        {
            return Err(Error::Conflict);
        }
        self.apply(d, true).await.map_err(|_| Error::Validation)?;
        Ok(json!({"success":true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rename_targets_and_preserve_payloads() {
        let mut cfg = json!({"proxies":[{"name":"Node","dialer-proxy":"A"}],"proxy-groups":[{"name":"G","proxies":["A"]}],
            "rules":["DOMAIN,A,A","MATCH,A","IP-CIDR,10.0.0.0/8,A,no-resolve","SUB-RULE,(NETWORK,TCP),A"],
            "sub-rules":{"x":["MATCH,A"]}});
        rename(&mut cfg, "A", "B");
        assert_eq!(cfg["proxies"][0]["dialer-proxy"], "B");
        assert_eq!(cfg["proxy-groups"][0]["proxies"][0], "B");
        assert_eq!(
            cfg["rules"],
            json!([
                "DOMAIN,A,B",
                "MATCH,B",
                "IP-CIDR,10.0.0.0/8,B,no-resolve",
                "SUB-RULE,(NETWORK,TCP),A"
            ])
        );
        assert_eq!(cfg["sub-rules"]["x"][0], "MATCH,B");
    }
}
