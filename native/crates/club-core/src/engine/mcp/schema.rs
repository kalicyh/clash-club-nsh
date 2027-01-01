//! A single source for discovery and validation of our closed tool schemas.
//! Only the keywords used here are supported. Domain checks run in the actor.
use crate::config::{array, string};
use serde_json::{Value, json};
use std::sync::OnceLock;

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub write: bool,
    pub schema: Value,
}

fn text(max: u64) -> Value {
    json!({"type":"string","minLength":1,"maxLength":max})
}
fn int(min: u64, max: u64) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max})
}
fn choices(opts: &[&str]) -> Value {
    json!({"type":"string","enum":opts})
}
fn list(items: Value, min: u64, max: u64) -> Value {
    json!({"type":"array","minItems":min,"maxItems":max,"items":items})
}
fn object(fields: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":fields,"required":required,"additionalProperties":false})
}
fn patch(fields: Value) -> Value {
    let mut value = object(fields, &[]);
    value["minProperties"] = json!(1);
    value
}

pub fn tools() -> &'static [Tool] {
    static TOOLS: OnceLock<Vec<Tool>> = OnceLock::new();
    TOOLS.get_or_init(||{
        let name=text(256);
        let id=text(128);
        let rev=json!({"type":"string","minLength":64,"maxLength":64});
        let flag=json!({"type":"boolean"});
        let profile=patch(json!({"name":name,"autoUpdate":flag,"interval":int(1,35791),"useProxy":flag,"updateTimeout":int(1,300)}));
        let node=patch(json!({"name":name,"server":text(253),"port":int(1,65535),"udp":flag,"password":{"type":"string","maxLength":4096},"uuid":text(36)}));
        let group=patch(json!({"name":name,"proxies":list(name.clone(),1,200),"hidden":flag}));
        let provider=choices(&["proxy","rule"]);
        let rule=object(json!({
            "type":choices(&["DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","IP-CIDR","IP-CIDR6","GEOIP","SRC-IP-CIDR","SRC-PORT","DST-PORT","PROCESS-NAME","NETWORK","MATCH"]),
            "payload":text(1024),"target":name,"noResolve":flag
        }),&["type","target"]);
        let peer=object(json!({"endpoint":text(260),"publicKey":text(44),"preSharedKey":text(44),
            "allowedIPs":list(text(64),1,128),"persistentKeepalive":int(0,65535),"reserved":list(int(0,255),3,3)}),
            &["endpoint","publicKey","allowedIPs"]);
        let fields=object(json!({"privateKey":text(44),"addresses":list(text(64),1,2),"dns":list(text(64),1,128),
            "mtu":int(0,65535),"udp":flag,"peers":list(peer,1,32)}), &["privateKey","addresses","peers"]);
        let mut tools=Vec::new();
        let mut add=|name,description,write,paged,mut properties:Value,required:&[&str]| {
            if paged {
                properties["offset"]=int(0,100000);
                properties["limit"]=int(1,200);
            }
            tools.push(Tool{name,description,write,schema:object(properties,required)});
        };
        add("get_state","Read app, core, active profile and permission state.",false,false,json!({}),&[]);
        add("list_profiles","List saved profiles with their editing revisions.",false,true,json!({}),&[]);
        add("get_core_version","Read the running Concord version.",false,false,json!({}),&[]);
        add("list_proxy_groups","List proxy groups and current selections.",false,true,json!({}),&[]);
        add("list_group_members","List members and last delays of a proxy group.",false,true,json!({"group":name}),&["group"]);
        add("list_purity_scores","List cached node IP purity scores from recent checks.",false,true,json!({"minScore":int(0,100)}),&[]);
        add("list_rules","List runtime rules and the current revision.",false,true,json!({}),&[]);
        add("list_providers","List provider metadata without URLs.",false,true,json!({"kind":provider}),&["kind"]);
        add("test_proxy_delay","Test one existing group member with the saved test URL.",false,false,json!({"group":name,"proxy":name}),&["group","proxy"]);
        add("select_profile","切换当前订阅",true,false,json!({"profileId":id}),&["profileId"]);
        add("update_profile","更新指定的远程订阅",true,false,json!({"profileId":id}),&["profileId"]);
        add("select_proxy","切换代理组节点",true,false,json!({"group":name,"proxy":name}),&["group","proxy"]);
        add("reset_proxy_selection","取消代理组固定选择",true,false,json!({"group":name}),&["group"]);
        add("set_proxy_mode","切换代理模式",true,false,json!({"mode":choices(&["rule","global","direct"])}),&["mode"]);
        add("set_rule_enabled","更改运行时规则状态",true,false,json!({"index":int(0,100000),"revision":rev,"enabled":flag}),&["index","revision","enabled"]);
        add("update_provider","更新现有资源",true,false,json!({"name":name,"kind":provider}),&["name","kind"]);
        add("close_connections","关闭指定代理组的连接，未指定时关闭全部连接",true,false,json!({"group":name}),&[]);
        add("reload_config","重新加载当前配置",true,false,json!({}),&[]);
        add("restart_core","重启内核",true,false,json!({}),&[]);
        add("edit_profile","编辑订阅名称或更新选项",true,false,json!({"profileId":id,"revision":rev,"patch":profile}),&["profileId","revision","patch"]);
        add("import_wireguard_override","导入 WireGuard 覆写，config 与 fields 二选一",true,false,json!({"profileId":id,"name":name,"config":text(65536),"fields":fields,"global":flag}),&[]);
        for (read,edit,title,schema) in [
            ("get_local_node","edit_local_node","编辑本地节点",node),
            ("get_local_group","edit_local_group","编辑本地代理组",group)
        ] {
            add(read,"Read a local entry and its editing revision.",false,false,json!({"profileId":id,"name":name}),&["profileId","name"]);
            add(edit,title,true,false,json!({"profileId":id,"name":name,"revision":rev,"patch":schema}),&["profileId","name","revision","patch"]);
        }
        add("list_local_rules","List local rules, available outbounds and revision.",false,true,json!({"profileId":id}),&["profileId"]);
        add("edit_local_rule","编辑本地路由规则",true,false,json!({"profileId":id,"revision":rev,"action":choices(&["add","edit","remove"]),"index":int(0,100000),"rule":rule}),&["profileId","revision","action","index"]);
        tools
    })
}

fn allowed(s: &Value, v: &Value) -> bool {
    match string(s, "type") {
        "object" => v.as_object().is_some_and(|map| {
            map.len() >= s["minProperties"].as_u64().unwrap_or(0) as usize
                && array(s, "required")
                    .iter()
                    .all(|key| map.contains_key(key.as_str().unwrap()))
                && map
                    .iter()
                    .all(|(key, value)| allowed(&s["properties"][key], value))
        }),
        "array" => v.as_array().is_some_and(|a| {
            (s["minItems"].as_u64().unwrap()..=s["maxItems"].as_u64().unwrap())
                .contains(&(a.len() as u64))
                && a.iter().all(|x| allowed(&s["items"], x))
        }),
        "integer" => v.as_u64().is_some_and(|n| {
            (s["minimum"].as_u64().unwrap()..=s["maximum"].as_u64().unwrap()).contains(&n)
        }),
        "boolean" => v.is_boolean(),
        "string" => v.as_str().is_some_and(|t| {
            let n = t.chars().count() as u64;
            n >= s["minLength"].as_u64().unwrap_or(0)
                && n <= s["maxLength"].as_u64().unwrap_or(u64::MAX)
                && (s["enum"].is_null() || array(s, "enum").contains(v))
        }),
        _ => false,
    }
}

fn plain(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(|c|c.is_control() || matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}

impl Tool {
    pub fn accepts(&self, a: &Value) -> bool {
        if !allowed(&self.schema, a) {
            return false;
        }
        for key in ["name", "group", "proxy"] {
            if let Some(v) = a[key].as_str()
                && !plain(v)
            {
                return false;
            }
        }
        if a["profileId"]
            .as_str()
            .is_some_and(|id| crate::storage::checked_id(id).is_err())
            || a["revision"].as_str().is_some_and(|x| {
                !x.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
            || a["patch"]["name"]
                .as_str()
                .is_some_and(|s| !plain(s) || s.contains(','))
            || a["patch"]["server"].as_str().is_some_and(|s| {
                !s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".:[]_-".contains(&c))
            })
            || a["patch"]["uuid"]
                .as_str()
                .is_some_and(|s| uuid::Uuid::parse_str(s).is_err())
            || array(&a["patch"], "proxies")
                .iter()
                .any(|s| !plain(s.as_str().unwrap()) || s.as_str().unwrap().contains(','))
        {
            return false;
        }
        if self.name == "import_wireguard_override" {
            return a["config"].is_string() != a["fields"].is_object()
                && !string(a, "name").contains(',');
        }
        if self.name == "edit_local_rule" {
            let rule = &a["rule"];
            if a["action"] == "remove" {
                return rule.is_null();
            }
            let payload = string(rule, "payload");
            let target = string(rule, "target");
            if !plain(target) || target.contains(',') {
                return false;
            }
            if rule["type"] == "MATCH" {
                return payload.is_empty() && rule["noResolve"] != true;
            }
            return plain(payload)
                && !payload.contains([',', '(', ')'])
                && (rule["noResolve"] != true
                    || matches!(
                        string(rule, "type"),
                        "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "SRC-IP-CIDR"
                    ));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unique_and_closed() {
        let mut seen = std::collections::HashSet::new();
        for tool in tools() {
            assert!(seen.insert(tool.name));
            assert!(!tool.accepts(&json!({"confirm":true})));
        }
        assert_eq!(seen.len(), 27);
        let tool = tools().iter().find(|t| t.name == "list_profiles").unwrap();
        assert!(tool.accepts(&json!({"offset":10,"limit":200})));
        assert!(!tool.accepts(&json!({"limit":201})));
        let purity = tools()
            .iter()
            .find(|t| t.name == "list_purity_scores")
            .unwrap();
        assert!(!purity.write);
        assert!(purity.accepts(&json!({})));
        assert!(purity.accepts(&json!({"minScore":76,"offset":0,"limit":50})));
        assert!(!purity.accepts(&json!({"minScore":101})));
    }
}
