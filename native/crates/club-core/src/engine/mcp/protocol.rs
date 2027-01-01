use super::{Call, Error, Policy, Reply, schema::tools};
use crate::config::string;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use std::{convert::Infallible, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const LIMIT: usize = 1024 * 1024;
type ResponseBody = Response<Full<Bytes>>;

pub struct Server {
    pub policy: watch::Sender<Policy>,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort()
    }
}

impl Server {
    pub fn start(socket: TcpListener, initial: Policy, requests: mpsc::Sender<Call>) -> Self {
        let (policy, state) = watch::channel(initial);
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                    result=socket.accept()=>{
                        let Ok((socket,addr))=result else {break};
                        if !addr.ip().is_loopback(){continue}
                        let busy=tasks.len()>=16;
                        if tasks.len()>=18 {continue}
                        let policy=state.clone();
                        let tx=requests.clone();
                        tasks.spawn(async move {
                            let f=service_fn(move |request| {
                                let tx=tx.clone();
                                let access=policy.borrow().clone();
                                async move{
                                    let r=if busy {status(StatusCode::TOO_MANY_REQUESTS)}
                                    else {serve(request,access,tx).await};
                                    Ok::<_,Infallible>(r)
                                }
                            });
                            let conn = http1::Builder::new()
                                .keep_alive(false)
                                .timer(TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(5))
                                .max_buf_size(32 * 1024)
                                .serve_connection(TokioIo::new(socket), f);
                            let _=timeout(Duration::from_secs(175),conn).await;
                        });
                    }
                }
            }
        });
        Self { policy, task }
    }
}

fn status(code: StatusCode) -> ResponseBody {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = code;
    if code == StatusCode::METHOD_NOT_ALLOWED {
        r.headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    }
    if code == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
    }
    r
}

fn json_response(value: Value) -> ResponseBody {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(value.to_string())))
        .unwrap()
}

fn failure(id: &Value, code: i32, message: &str) -> ResponseBody {
    json_response(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
}

fn content(result: Reply) -> Value {
    match result {
        Ok(v) => {
            let payload = json!({"content":[{"type":"text","text":v.to_string()}],"structuredContent":{"result":v}});
            if payload.to_string().len() > LIMIT {
                return content(Err(Error::TooLarge));
            }
            payload
        }
        Err(e) => {
            let (code, message) = e.details();
            json!({"isError":true,"content":[{"type":"text","text":format!("{code}: {message}")}],
                "structuredContent":{"error":{"code":code,"message":message}}})
        }
    }
}

fn check_headers(headers: &hyper::HeaderMap, policy: &Policy) -> Result<(), StatusCode> {
    let one = |k: header::HeaderName| {
        let values = headers.get_all(k);
        let mut values = values.iter();
        let first = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(first)
    };
    if headers.contains_key(header::ORIGIN)
        || !one(header::HOST).is_some_and(|h| {
            ["127.0.0.1", "localhost", "[::1]"]
                .iter()
                .any(|name| h == format!("{name}:{}", policy.port))
        })
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let token = one(header::AUTHORIZATION)
        .and_then(|s| s.split_once(' '))
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("Bearer"))
        .map(|(_, t)| t.trim())
        .unwrap_or_default();
    if token.is_empty() || !bool::from(policy.token.as_bytes().ct_eq(token.as_bytes())) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn serve(
    req: Request<Incoming>,
    policy: Policy,
    requests: mpsc::Sender<Call>,
) -> ResponseBody {
    if let Err(e) = check_headers(req.headers(), &policy) {
        return status(e);
    }
    if req
        .uri()
        .path_and_query()
        .is_none_or(|p| p.as_str() != "/mcp")
    {
        return status(StatusCode::NOT_FOUND);
    }
    if req.method() != Method::POST {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_none_or(|s| !s.trim().eq_ignore_ascii_case("application/json"))
    {
        return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|s| s.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|n| n > LIMIT)
    {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = match timeout(
        Duration::from_secs(10),
        Limited::new(req.into_body(), LIMIT).collect(),
    )
    .await
    {
        Ok(Ok(v)) => v.to_bytes(),
        Ok(Err(_)) => return status(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return status(StatusCode::REQUEST_TIMEOUT),
    };
    let Ok(r) = serde_json::from_slice::<Value>(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    rpc(r, policy, requests).await
}

async fn rpc(r: Value, policy: Policy, requests: mpsc::Sender<Call>) -> ResponseBody {
    let id = &r["id"];
    let method = string(&r, "method");
    if r["jsonrpc"] != "2.0" || method.is_empty() {
        return failure(&Value::Null, -32600, "Invalid request");
    }
    if method.starts_with("notifications/") && r.get("id").is_none() {
        return status(StatusCode::ACCEPTED);
    }
    if !id.is_string() && !id.is_number() {
        return failure(&Value::Null, -32600, "Invalid id");
    }
    let params = &r["params"];
    let result = match method {
        "initialize" => {
            let version = match string(params, "protocolVersion") {
                v @ ("2025-03-26" | "2025-06-18" | "2025-11-25") => v,
                _ => "2025-11-25",
            };
            json!({"protocolVersion":version,"capabilities":{"tools":{}},
                "serverInfo":{"name":"clash-club","version":env!("CLASH_CLUB_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => {
            let items:Vec<_>=tools().iter().map(|tool|{
                let mode=if !tool.write {""}else if !policy.write {" · 只读模式，写入已关闭"}
                    else if policy.auto { " · 已允许免确认写入" } else {" · 需要本机确认"};
                json!({"name":tool.name,"description":format!("{}{mode}",tool.description),
                      "inputSchema":tool.schema,"annotations":{"readOnlyHint":!tool.write,"destructiveHint":tool.write,
                      "openWorldHint":matches!(tool.name,"test_proxy_delay"|"update_profile"|"update_provider"|"restart_core"|"reload_config")}})
            }).collect();
            json!({"tools":items})
        }
        "tools/call" => {
            let Some(tool) = tools().iter().find(|t| t.name == string(params, "name")) else {
                return failure(id, -32602, "Unknown tool");
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !tool.accepts(&args) {
                content(Err(Error::Invalid))
            } else if tool.write && !policy.write {
                content(Err(Error::ReadOnly))
            } else {
                let (reply, wait) = oneshot::channel();
                let call = Call {
                    policy,
                    tool,
                    args,
                    reply,
                };
                if requests.try_send(call).is_err() {
                    content(Err(Error::Busy))
                } else {
                    content(match timeout(Duration::from_secs(155), wait).await {
                        Ok(Ok(result)) => result,
                        Ok(Err(_)) => Err(Error::Unauthorized),
                        Err(_) => Err(Error::Timeout),
                    })
                }
            }
        }
        _ => return failure(id, -32601, "Method not found"),
    };
    json_response(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_host_and_authorization() {
        let policy = Policy {
            port: 28765,
            token: "test-only".into(),
            write: false,
            auto: false,
        };
        let mut h = hyper::HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:28765".parse().unwrap());
        assert_eq!(check_headers(&h, &policy), Err(StatusCode::UNAUTHORIZED));
        h.insert(header::AUTHORIZATION, "Bearer test-only".parse().unwrap());
        assert_eq!(check_headers(&h, &policy), Ok(()));
        h.insert(header::ORIGIN, "null".parse().unwrap());
        assert_eq!(check_headers(&h, &policy), Err(StatusCode::FORBIDDEN));
        h.remove(header::ORIGIN);
        h.insert(header::HOST, "example.invalid:28765".parse().unwrap());
        assert_eq!(check_headers(&h, &policy), Err(StatusCode::FORBIDDEN));
    }
}
