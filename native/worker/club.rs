// Linked only into the macOS desktop worker. The privileged service receives
// the resolved network plan, never a profile, subscription or filesystem path.
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

use concord_tun::route::{IfaceInfo, Os, Step, plan_desktop};
use concord_tun::{StartError, StartStep, TunOptions};
use serde_json::{Value, json};

#[cfg(not(test))]
unsafe extern "C" {
    fn ClubNetworkRequest(json: *const c_char, out_fd: *mut c_int) -> *mut c_char;
    fn ClubNetworkSetDisconnectHandler(callback: extern "C" fn());
    fn free(ptr: *mut c_void);
}

#[cfg(test)]
#[allow(non_snake_case)]
mod isolated {
    use super::*;

    pub(super) fn ClubNetworkRequest(_: *const c_char, _: *mut c_int) -> *mut c_char {
        std::ptr::null_mut()
    }
    pub(super) unsafe fn ClubNetworkSetDisconnectHandler(_: extern "C" fn()) {}
    pub(super) fn free(_: *mut c_void) {
        unreachable!()
    }
}
#[cfg(test)]
use isolated::*;

static ACTIVE: AtomicBool = AtomicBool::new(false);

extern "C" fn disconnected() {
    if ACTIVE.load(Ordering::Acquire) {
        // A descriptor without its route owner is no longer a healthy TUN.
        // Let the existing supervisor reapply the entire generation.
        std::process::exit(75);
    }
}

fn plan(options: &TunOptions) -> Value {
    let address: Vec<_> = options
        .inet4_address
        .iter()
        .chain(&options.inet6_address)
        .map(ToString::to_string)
        .collect();
    let mut routes = Vec::new();
    let mut dns = Vec::new();
    // Interface name and index are assigned by the daemon after plan validation.
    let iface = IfaceInfo {
        name: String::new(),
        index: 0,
    };
    let plan = plan_desktop(Os::Mac, options, &iface);
    for warning in plan.warnings {
        tracing::warn!("{warning}");
    }
    for step in plan.steps {
        match step {
            Step::Route(route) => routes.push(route.dest.to_string()),
            Step::Dns { servers, .. } => dns = servers,
            _ => {}
        }
    }
    let mut request =
        json!({"op":"tun.open", "mtu":options.mtu, "address":address, "routes":routes, "dns":dns});
    if let Some(device) = options.device.as_deref()
        && let Some(unit) = device.strip_prefix("utun")
        && !unit.is_empty()
        && unit.bytes().all(|c| c.is_ascii_digit())
        && let Some(fields) = request.as_object_mut()
    {
        fields.insert("device".into(), json!(device));
    }
    request
}

fn request(message: Value) -> io::Result<Option<OwnedFd>> {
    let input = CString::new(serde_json::to_vec(&message)?)?;
    let mut fd = -1;
    // SAFETY: input and fd live through the synchronous call. Client.m transfers
    // a malloc-allocated NUL-terminated response and an optional duplicated fd.
    let (reply, fd) = unsafe {
        let response = ClubNetworkRequest(input.as_ptr(), &mut fd);
        let fd = (fd >= 0).then(|| OwnedFd::from_raw_fd(fd));
        if response.is_null() {
            return Err(io::Error::other("network service unavailable"));
        }
        let reply = serde_json::from_slice::<Value>(CStr::from_ptr(response).to_bytes());
        free(response.cast());
        (reply?, fd)
    };
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(io::Error::other(
            reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("invalid network service response")
                .to_owned(),
        ));
    }
    Ok(fd)
}

pub(super) struct Lease;

fn failure(step: StartStep, error: io::Error) -> StartError {
    StartError {
        step,
        kind: error.kind(),
        detail: error.to_string(),
    }
}

impl Lease {
    pub(super) async fn open(options: &TunOptions) -> Result<(Self, OwnedFd), StartError> {
        let message = plan(options);
        tokio::task::spawn_blocking(move || {
            // SAFETY: this callback has static lifetime and never unwinds.
            unsafe { ClubNetworkSetDisconnectHandler(disconnected) };
            let fd = request(message)?;
            ACTIVE.store(true, Ordering::Release);
            let lease = Lease;
            Ok((
                lease,
                fd.ok_or_else(|| io::Error::other("missing utun descriptor"))?,
            ))
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
        .map_err(|err| failure(StartStep::Device, err))
    }

    pub(super) async fn activate(self) -> Result<Self, StartError> {
        tokio::task::spawn_blocking(move || {
            request(json!({"op":"tun.activate"}))?;
            Ok(self)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
        .map_err(|err| failure(StartStep::Routes, err))
    }

    pub(super) async fn release(self) {
        let _ = tokio::task::spawn_blocking(move || drop(self)).await;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
        if let Err(error) = request(json!({"op":"tun.close"})) {
            tracing::error!("network service could not release TUN: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_tun::Prefix;

    #[test]
    fn service_gets_only_effective_routes() {
        let mut options = TunOptions {
            mtu: 1500,
            device: Some("utun1500".into()),
            auto_route: true,
            inet4_address: Prefix::parse("198.18.0.1/30").into_iter().collect(),
            route_address: Prefix::parse("10.0.0.0/8").into_iter().collect(),
            route_exclude_address: Prefix::parse("10.0.0.0/9").into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(
            plan(&options),
            json!({
                "op":"tun.open","device":"utun1500","mtu":1500,"address":["198.18.0.1/30"],
                "routes":["10.128.0.0/9","198.18.0.0/30"],"dns":["198.18.0.2"]
            })
        );
        options.device = Some("not-a-utun".into());
        options.auto_route = false;
        options.route_address.clear();
        let request = plan(&options);
        assert!(request.get("device").is_none());
        assert_eq!(request.get("dns"), Some(&json!([])));
        assert_eq!(request.get("routes"), Some(&json!([])));
    }
}
