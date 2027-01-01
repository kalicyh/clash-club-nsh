//! Cross-platform OS network change monitoring and macOS privileged network bridge.
//!
//! - macOS: `nw_path_monitor` + `IORegisterForSystemPower` (`Client.m`) plus XPC daemon bridge.
//! - Linux: Netlink `NETLINK_ROUTE` + parent-directory `inotify` on `/etc/resolv.conf`
//!   + `CLOCK_BOOTTIME - CLOCK_MONOTONIC` suspend/resume detection.
//! - Windows: IP Helper (`NotifyUnicastIpAddressChange`, `NotifyRouteChange2`,
//!   `NotifyIpInterfaceChange`) + `PowerRegisterSuspendResumeNotification`.
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "windows", test))]
mod windows;

#[cfg(all(target_os = "macos", not(test)))]
pub(super) use macos::{apply, primary_interface};
#[cfg(target_os = "macos")]
pub(super) use macos::{
    authorized, current, disconnected, ensure_service, link_changed, path_changed,
    set_background_active,
};

#[cfg(not(target_os = "macos"))]
mod non_macos {
    use std::{
        net::IpAddr,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    static PATH_CHANGED: AtomicBool = AtomicBool::new(false);
    static LINK_CHANGED: AtomicBool = AtomicBool::new(false);
    static FALLBACK_PATH: Mutex<Option<(Instant, [Option<IpAddr>; 2])>> = Mutex::new(None);

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(super) fn mark_changed() {
        PATH_CHANGED.store(true, Ordering::Release);
        LINK_CHANGED.store(true, Ordering::Release);
    }

    fn ensure_os_monitor() -> bool {
        #[cfg(target_os = "linux")]
        {
            super::linux::ensure_monitor()
        }
        #[cfg(target_os = "windows")]
        {
            super::windows::ensure_monitor()
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            false
        }
    }

    fn fallback_route_changed() -> bool {
        let Ok(mut guard) = FALLBACK_PATH.lock() else {
            return false;
        };
        if guard
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(10))
        {
            return false;
        }
        // UDP connect asks the OS for the source address without sending a datagram.
        fn source(bind: &str, dest: &str) -> Option<IpAddr> {
            let socket = std::net::UdpSocket::bind(bind).ok()?;
            socket.connect(dest).ok()?;
            Some(socket.local_addr().ok()?.ip())
        }
        let path = [
            source("0.0.0.0:0", "192.0.2.1:443"),
            source("[::]:0", "[2001:db8::1]:443"),
        ];
        guard
            .replace((Instant::now(), path))
            .is_some_and(|(_, old)| old != path)
    }

    pub(in crate::engine) fn path_changed() -> bool {
        if cfg!(test) {
            return false;
        }
        if ensure_os_monitor() {
            PATH_CHANGED.swap(false, Ordering::AcqRel)
        } else {
            fallback_route_changed()
        }
    }

    pub(in crate::engine) fn link_changed() -> bool {
        if cfg!(test) {
            return false;
        }
        if ensure_os_monitor() {
            LINK_CHANGED.swap(false, Ordering::AcqRel)
        } else {
            false
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
use non_macos::mark_changed;
#[cfg(not(target_os = "macos"))]
pub(super) use non_macos::{link_changed, path_changed};

#[cfg(any(target_os = "linux", test))]
fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "lo",
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "podman",
        "kube",
        "vmenet",
        "vmnet",
        "vboxnet",
        "bridge",
        "dummy",
        "sit",
        "ip6tnl",
        "gre",
        "mihomo",
        "concord",
        "clash",
        "meta",
        "sing-box",
        "wintun",
        "awdl",
        "llw",
    ];
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn is_ignored_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        path::{Path, PathBuf},
    };

    fn push_nlmsg(out: &mut Vec<u8>, msg_type: u16, payload: &[u8]) {
        let len = (16 + payload.len()) as u32;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes()); // flags
        out.extend_from_slice(&0u32.to_ne_bytes()); // seq
        out.extend_from_slice(&0u32.to_ne_bytes()); // pid
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn push_rta(out: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&rta_type.to_ne_bytes());
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn link_payload(index: u32, flags: u32, name: Option<&str>) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        p[8..12].copy_from_slice(&flags.to_ne_bytes());
        if let Some(name) = name {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            push_rta(&mut p, 3 /* IFLA_IFNAME */, &bytes);
        }
        p
    }

    fn addr_payload(family: u8, flags: u32, scope: u8, index: u32, ip_bytes: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 8];
        p[0] = family;
        p[2] = flags as u8;
        p[3] = scope;
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        push_rta(&mut p, 8 /* IFA_FLAGS */, &flags.to_ne_bytes());
        push_rta(&mut p, 2 /* IFA_LOCAL */, ip_bytes);
        p
    }

    fn route_payload(
        family: u8,
        dst_len: u8,
        table: u8,
        rtm_type: u8,
        oif: Option<u32>,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[0] = family;
        p[1] = dst_len;
        p[4] = table;
        p[7] = rtm_type;
        if let Some(oif) = oif {
            push_rta(&mut p, 4 /* RTA_OIF */, &oif.to_ne_bytes());
        }
        p
    }

    #[test]
    fn filters_virtual_interfaces_and_non_global_ips() {
        for name in [
            "lo",
            "utun4",
            "tun0",
            "Concord",
            "Mihomo",
            "docker0",
            "veth1a2b",
            "tailscale0",
            "wg0",
            "br-1234",
        ] {
            assert!(is_virtual_interface_name(name), "{name}");
        }
        for name in ["eth0", "enp3s0", "wlan0", "wlp2s0", "en0", "ppp0"] {
            assert!(!is_virtual_interface_name(name), "{name}");
        }
        assert!(is_ignored_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_ignored_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1))));
        assert!(is_ignored_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_ignored_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(!is_ignored_ip(IpAddr::V6(
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        )));
    }

    #[test]
    fn linux_netlink_filters_tun_churn_and_catches_physical_changes() {
        let mut tracker = linux::NetlinkTracker::default();
        tracker.seed(2, "wlan0".into(), 0x41 /* IFF_UP | IFF_RUNNING */);
        let names = |idx: u32| match idx {
            1 => Some("lo".into()),
            2 => Some("wlan0".into()),
            9 => Some("concord-tun".into()),
            _ => None,
        };

        // No-op stats update on already-up wlan0 does not trigger.
        let mut pkt = Vec::new();
        push_nlmsg(&mut pkt, 16, &link_payload(2, 0x41, Some("wlan0")));
        assert!(!tracker.process_packet(&pkt, names));

        // Virtual TUN link up/down and TUN default route never trigger.
        let mut pkt = Vec::new();
        push_nlmsg(&mut pkt, 16, &link_payload(9, 0x41, Some("concord-tun")));
        push_nlmsg(&mut pkt, 17, &link_payload(9, 0x41, Some("concord-tun")));
        push_nlmsg(&mut pkt, 24, &route_payload(2, 0, 254, 1, Some(9)));
        assert!(!tracker.process_packet(&pkt, names));

        // Link-local and temporary IPv6 privacy addresses never trigger.
        let mut pkt = Vec::new();
        push_nlmsg(
            &mut pkt,
            20,
            &addr_payload(
                10,
                0x01, /* TEMPORARY */
                0,
                2,
                &"2001:db8::9".parse::<Ipv6Addr>().unwrap().octets(),
            ),
        );
        push_nlmsg(
            &mut pkt,
            20,
            &addr_payload(
                10,
                0,
                253, /* RT_SCOPE_LINK */
                2,
                &"fe80::1".parse::<Ipv6Addr>().unwrap().octets(),
            ),
        );
        assert!(!tracker.process_packet(&pkt, names));

        // Non-default /24 route does not trigger; main-table default route on wlan0 does.
        let mut pkt = Vec::new();
        push_nlmsg(&mut pkt, 24, &route_payload(2, 24, 254, 1, Some(2)));
        assert!(!tracker.process_packet(&pkt, names));
        pkt.clear();
        push_nlmsg(&mut pkt, 24, &route_payload(2, 0, 254, 1, Some(2)));
        assert!(tracker.process_packet(&pkt, names));

        // Physical link down -> up triggers both transitions.
        pkt.clear();
        push_nlmsg(&mut pkt, 16, &link_payload(2, 0x1, Some("wlan0")));
        assert!(tracker.process_packet(&pkt, names));
        pkt.clear();
        push_nlmsg(&mut pkt, 16, &link_payload(2, 0x41, Some("wlan0")));
        assert!(tracker.process_packet(&pkt, names));

        // Global IPv4 address assignment on wlan0 triggers.
        pkt.clear();
        push_nlmsg(&mut pkt, 20, &addr_payload(2, 0, 0, 2, &[192, 168, 50, 12]));
        assert!(tracker.process_packet(&pkt, names));
    }

    #[test]
    fn linux_inotify_and_suspend_helpers_handle_symlinks_and_jumps() {
        let mut buf = Vec::new();
        // Unrelated file in /etc
        buf.extend_from_slice(&1i32.to_ne_bytes());
        buf.extend_from_slice(&0x80u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&8u32.to_ne_bytes());
        buf.extend_from_slice(b"hosts\0\0\0");
        assert!(!linux::inotify_matches(&buf, &[(1, "resolv.conf")]));

        // Atomic move into resolv.conf
        buf.extend_from_slice(&1i32.to_ne_bytes());
        buf.extend_from_slice(&0x80u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&12u32.to_ne_bytes());
        buf.extend_from_slice(b"resolv.conf\0");
        assert!(linux::inotify_matches(&buf, &[(1, "resolv.conf")]));

        assert_eq!(
            linux::resolve_resolv_watch_target(Path::new(
                "../run/systemd/resolve/stub-resolv.conf"
            )),
            Some((
                PathBuf::from("/run/systemd/resolve"),
                "stub-resolv.conf".to_owned()
            ))
        );
        assert_eq!(
            linux::resolve_resolv_watch_target(Path::new("/etc/resolv.conf")),
            None
        );

        let (gap1, jumped1) = linux::suspend_jump_detected(None, 100_000_000_000, 100_000_000_000);
        assert!(!jumped1);
        let (gap2, jumped2) =
            linux::suspend_jump_detected(Some(gap1), 105_000_000_000, 105_000_000_000);
        assert!(!jumped2);
        let (_, jumped3) =
            linux::suspend_jump_detected(Some(gap2), 165_000_000_000, 105_000_000_000);
        assert!(jumped3);
    }

    #[test]
    fn windows_filters_ignore_wintun_loopback_and_privacy_churn() {
        let luid = |if_type: u64| (if_type << 48) | (1 << 24);
        let wifi = luid(71); // IF_TYPE_IEEE80211
        let ethernet = luid(6); // IF_TYPE_ETHERNET_CSMACD
        let wintun = luid(53); // IF_TYPE_PROP_VIRTUAL
        let loopback = luid(24); // IF_TYPE_SOFTWARE_LOOPBACK
        let tunnel = luid(131); // IF_TYPE_TUNNEL

        assert_eq!(windows::luid_if_type(wifi), 71);
        assert!(!windows::is_ignored_if_type(71));
        assert!(windows::is_ignored_if_type(53));
        assert!(windows::is_ignored_if_type(24));
        assert!(windows::is_ignored_if_type(131));

        let lan_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let ll_v4 = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2));
        let global_v6 = IpAddr::V6("2001:db8::2".parse().unwrap());

        assert!(windows::should_signal_unicast(wifi, lan_v4, 1, 1, 4));
        assert!(!windows::should_signal_unicast(wifi, lan_v4, 3, 1, 4)); // initial
        assert!(!windows::should_signal_unicast(wifi, lan_v4, 1, 1, 1)); // tentative
        assert!(windows::should_signal_unicast(wifi, lan_v4, 2, 1, 0)); // delete
        assert!(!windows::should_signal_unicast(wifi, ll_v4, 1, 1, 4)); // link-local
        assert!(!windows::should_signal_unicast(wintun, lan_v4, 1, 1, 4)); // Wintun
        assert!(!windows::should_signal_unicast(loopback, lan_v4, 1, 1, 4));
        assert!(!windows::should_signal_unicast(wifi, global_v6, 1, 5, 4)); // random IPv6
        assert!(windows::should_signal_unicast(wifi, global_v6, 1, 2, 4));

        assert!(windows::should_signal_route(ethernet, 0, false, 1));
        assert!(!windows::should_signal_route(ethernet, 24, false, 1)); // non-default
        assert!(!windows::should_signal_route(wintun, 0, false, 1)); // Wintun default route
        assert!(!windows::should_signal_route(tunnel, 0, false, 1));
        assert!(!windows::should_signal_route(ethernet, 0, true, 1)); // loopback flag

        assert!(windows::should_signal_interface(wifi, 1));
        assert!(windows::should_signal_interface(wifi, 2));
        assert!(!windows::should_signal_interface(wifi, 0)); // param noise
        assert!(!windows::should_signal_interface(wintun, 1));

        assert!(windows::should_signal_power(18)); // PBT_APMRESUMEAUTOMATIC
        assert!(windows::should_signal_power(7)); // PBT_APMRESUMESUSPEND
        assert!(!windows::should_signal_power(4)); // PBT_APMSUSPEND
    }
}
