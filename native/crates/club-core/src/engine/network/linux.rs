//! Linux physical network, DNS, and suspend/resume monitor.
//!
//! Uses a single background OS thread polling:
//! 1. `NETLINK_ROUTE` for non-virtual link up/down transitions, global IPv4/IPv6
//!    address updates, and main-table default route changes (ignoring loopback,
//!    TUN/container interfaces, link-local addresses, and temporary IPv6 privacy
//!    address rotations).
//! 2. `inotify` on `/etc` (and, when `/etc/resolv.conf` is a symlink such as
//!    systemd-resolved's stub file, its target's parent directory) with content
//!    deduplication so atomic renames are caught without spurious refreshes.
//! 3. `CLOCK_BOOTTIME - CLOCK_MONOTONIC` jump detection to notice wake-from-sleep
//!    even when the machine re-associates with the same IP.

use super::{is_ignored_ip, is_virtual_interface_name};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;

const AF_INET_LINUX: u8 = 2;
const AF_INET6_LINUX: u8 = 10;

const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;

const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;

const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;

const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const SUSPEND_JUMP_NS: i64 = 5_000_000_000;

#[derive(Default)]
pub(super) struct NetlinkTracker {
    if_names: HashMap<u32, String>,
    link_up: HashMap<u32, bool>,
}

impl NetlinkTracker {
    pub(super) fn seed(&mut self, index: u32, name: String, flags: u32) {
        if index == 0 || (flags & IFF_LOOPBACK) != 0 || is_virtual_interface_name(&name) {
            return;
        }
        let up = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
        self.if_names.insert(index, name);
        self.link_up.insert(index, up);
    }

    pub(super) fn process_packet(
        &mut self,
        buf: &[u8],
        resolve_name: impl Fn(u32) -> Option<String>,
    ) -> bool {
        let mut changed = false;
        let mut offset = 0usize;
        while offset + 16 <= buf.len() {
            let nlmsg_len =
                u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
            let nlmsg_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
            if nlmsg_len < 16 || offset + nlmsg_len > buf.len() {
                break;
            }
            let payload = &buf[offset + 16..offset + nlmsg_len];
            let hit = match nlmsg_type {
                RTM_NEWLINK => self.handle_link(payload, false, &resolve_name),
                RTM_DELLINK => self.handle_link(payload, true, &resolve_name),
                RTM_NEWADDR | RTM_DELADDR => self.handle_addr(payload, &resolve_name),
                RTM_NEWROUTE | RTM_DELROUTE => self.handle_route(payload, &resolve_name),
                _ => false,
            };
            changed |= hit;
            let step = (nlmsg_len + 3) & !3;
            if step == 0 {
                break;
            }
            offset = offset.saturating_add(step);
        }
        changed
    }

    fn resolve_interface(
        &mut self,
        index: u32,
        resolve_name: &impl Fn(u32) -> Option<String>,
    ) -> Option<String> {
        if let Some(name) = self.if_names.get(&index) {
            return Some(name.clone());
        }
        let name = resolve_name(index)?;
        self.if_names.insert(index, name.clone());
        Some(name)
    }

    fn handle_link(
        &mut self,
        payload: &[u8],
        deleted: bool,
        resolve_name: &impl Fn(u32) -> Option<String>,
    ) -> bool {
        // struct ifinfomsg: family(1), pad(1), type(2), index(4), flags(4), change(4)
        if payload.len() < 16 {
            return false;
        }
        let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
        let flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
        let mut attr_name = None;
        for (rta_type, data) in rtattrs(&payload[16..]) {
            if rta_type == IFLA_IFNAME {
                attr_name = c_str_bytes(data);
                break;
            }
        }
        if let Some(name) = &attr_name {
            self.if_names.insert(index, name.clone());
        }
        let name = attr_name.or_else(|| self.resolve_interface(index, resolve_name));
        let ignored =
            (flags & IFF_LOOPBACK) != 0 || name.as_deref().is_some_and(is_virtual_interface_name);
        if deleted {
            self.link_up.remove(&index);
            self.if_names.remove(&index);
            return !ignored;
        }
        if ignored {
            return false;
        }
        let is_up = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
        let prev = self.link_up.insert(index, is_up);
        match prev {
            Some(old) => old != is_up,
            None => !is_up,
        }
    }

    fn handle_addr(
        &mut self,
        payload: &[u8],
        resolve_name: &impl Fn(u32) -> Option<String>,
    ) -> bool {
        // struct ifaddrmsg: family(1), prefixlen(1), flags(1), scope(1), index(4)
        if payload.len() < 8 {
            return false;
        }
        let family = payload[0];
        if family != AF_INET_LINUX && family != AF_INET6_LINUX {
            return false;
        }
        let scope = payload[3];
        if scope == RT_SCOPE_HOST || scope == RT_SCOPE_LINK {
            return false;
        }
        let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
        let mut flags = u32::from(payload[2]);
        let mut addr_local: Option<IpAddr> = None;
        let mut addr_fallback: Option<IpAddr> = None;
        for (rta_type, data) in rtattrs(&payload[8..]) {
            match rta_type {
                IFA_FLAGS if data.len() >= 4 => {
                    flags = u32::from_ne_bytes(data[..4].try_into().unwrap());
                }
                IFA_LOCAL => addr_local = parse_ip(family, data),
                IFA_ADDRESS => addr_fallback = parse_ip(family, data),
                _ => {}
            }
        }
        if family == AF_INET6_LINUX
            && (flags & (IFA_F_TEMPORARY | IFA_F_DEPRECATED | IFA_F_TENTATIVE)) != 0
        {
            return false;
        }
        let ip = addr_local.or(addr_fallback);
        if ip.is_some_and(is_ignored_ip) {
            return false;
        }
        let name = self.resolve_interface(index, resolve_name);
        !name.as_deref().is_some_and(is_virtual_interface_name)
    }

    fn handle_route(
        &mut self,
        payload: &[u8],
        resolve_name: &impl Fn(u32) -> Option<String>,
    ) -> bool {
        // struct rtmsg: family(1), dst_len(1), src_len(1), tos(1), table(1), protocol(1),
        //               scope(1), type(1), flags(4)
        if payload.len() < 12 {
            return false;
        }
        let family = payload[0];
        let dst_len = payload[1];
        let mut table = u32::from(payload[4]);
        let rtm_type = payload[7];
        if (family != AF_INET_LINUX && family != AF_INET6_LINUX)
            || dst_len != 0
            || rtm_type != RTN_UNICAST
        {
            return false;
        }
        let mut oif: Option<u32> = None;
        for (rta_type, data) in rtattrs(&payload[12..]) {
            if rta_type == RTA_TABLE && data.len() >= 4 {
                table = u32::from_ne_bytes(data[..4].try_into().unwrap());
            } else if rta_type == RTA_OIF && data.len() >= 4 {
                oif = Some(u32::from_ne_bytes(data[..4].try_into().unwrap()));
            }
        }
        if table != RT_TABLE_MAIN {
            return false;
        }
        if let Some(index) = oif
            && self
                .resolve_interface(index, resolve_name)
                .as_deref()
                .is_some_and(is_virtual_interface_name)
        {
            return false;
        }
        true
    }
}

fn rtattrs(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let rta_len = u16::from_ne_bytes(buf[0..2].try_into().unwrap()) as usize;
        let rta_type = u16::from_ne_bytes(buf[2..4].try_into().unwrap());
        if rta_len < 4 || rta_len > buf.len() {
            buf = &[];
            return None;
        }
        let data = &buf[4..rta_len];
        let step = (rta_len + 3) & !3;
        buf = if step <= buf.len() { &buf[step..] } else { &[] };
        Some((rta_type, data))
    })
}

fn c_str_bytes(data: &[u8]) -> Option<String> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end])
        .ok()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_ip(family: u8, data: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET_LINUX if data.len() >= 4 => {
            let octets: [u8; 4] = data[..4].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6_LINUX if data.len() >= 16 => {
            let octets: [u8; 16] = data[..16].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

pub(super) fn inotify_matches(buf: &[u8], targets: &[(i32, &str)]) -> bool {
    let mut offset = 0usize;
    while offset + 16 <= buf.len() {
        let wd = i32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
        let mask = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
        let len = u32::from_ne_bytes(buf[offset + 12..offset + 16].try_into().unwrap()) as usize;
        if (mask & IN_Q_OVERFLOW) != 0 {
            return true;
        }
        let next = offset.saturating_add(16).saturating_add(len);
        if next > buf.len() {
            break;
        }
        if let Some(name) = c_str_bytes(&buf[offset + 16..next])
            && targets
                .iter()
                .any(|&(w, expected)| w == wd && name == expected)
        {
            return true;
        }
        offset = next;
    }
    false
}

pub(super) fn suspend_jump_detected(
    prev_gap_ns: Option<i64>,
    boottime_ns: i64,
    monotonic_ns: i64,
) -> (i64, bool) {
    let gap = boottime_ns.saturating_sub(monotonic_ns);
    let jumped = prev_gap_ns.is_some_and(|prev| gap.saturating_sub(prev) >= SUSPEND_JUMP_NS);
    (gap, jumped)
}

pub(super) fn resolve_resolv_watch_target(link_target: &Path) -> Option<(PathBuf, String)> {
    let resolved = if link_target.is_absolute() {
        link_target.to_path_buf()
    } else {
        Path::new("/etc").join(link_target)
    };
    let mut normalized = PathBuf::new();
    for component in resolved.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    let dir = normalized.parent()?.to_path_buf();
    let file = normalized.file_name()?.to_str()?.to_owned();
    if dir == Path::new("/etc") && file == "resolv.conf" {
        return None;
    }
    Some((dir, file))
}

#[cfg(target_os = "linux")]
mod runtime {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        io::Read,
        sync::OnceLock,
    };

    const RESOLV_PATH: &str = "/etc/resolv.conf";
    const MAX_RESOLV_BYTES: u64 = 64 * 1024;
    const POLL_TIMEOUT_MS: libc::c_int = 5_000;

    static MONITOR_ACTIVE: OnceLock<bool> = OnceLock::new();

    pub(in super::super) fn ensure_monitor() -> bool {
        if cfg!(test) {
            return false;
        }
        *MONITOR_ACTIVE.get_or_init(|| {
            let nl_fd = open_netlink();
            if nl_fd < 0 {
                return false;
            }
            let inotify_fd = open_inotify();
            let started = std::thread::Builder::new()
                .name("club-net-watch".into())
                .spawn(move || monitor_loop(nl_fd, inotify_fd))
                .is_ok();
            if !started {
                // SAFETY: valid owned file descriptors.
                unsafe {
                    libc::close(nl_fd);
                    if inotify_fd >= 0 {
                        libc::close(inotify_fd);
                    }
                }
            }
            started
        })
    }

    fn open_netlink() -> libc::c_int {
        // SAFETY: creates a Netlink routing socket with CLOEXEC.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return -1;
        }
        // SAFETY: zero-initializing a C POD sockaddr_nl.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32;
        // SAFETY: valid socket fd and properly sized sockaddr_nl.
        let rc = unsafe {
            libc::bind(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            // SAFETY: valid owned fd.
            unsafe { libc::close(fd) };
            return -1;
        }
        fd
    }

    fn open_inotify() -> libc::c_int {
        // SAFETY: initializes an inotify instance with CLOEXEC.
        unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }
    }

    fn add_dir_watch(inotify_fd: libc::c_int, dir: &Path) -> Option<i32> {
        if inotify_fd < 0 {
            return None;
        }
        let path = CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_ATTRIB;
        // SAFETY: valid inotify fd and NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(inotify_fd, path.as_ptr(), mask) };
        (wd >= 0).then_some(wd)
    }

    fn if_name(index: u32) -> Option<String> {
        if index == 0 {
            return None;
        }
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        // SAFETY: `buf` has at least IFNAMSIZ bytes as required by POSIX if_indextoname.
        let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `if_indextoname` writes a NUL-terminated string into `buf`.
        unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .ok()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn seed_interfaces(tracker: &mut NetlinkTracker) {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: writes a newly allocated linked list pointer on success.
        if unsafe { libc::getifaddrs(&mut list) } != 0 || list.is_null() {
            return;
        }
        let mut cur = list;
        while !cur.is_null() {
            // SAFETY: `cur` walks a valid list returned by getifaddrs.
            let entry = unsafe { &*cur };
            if !entry.ifa_name.is_null() {
                // SAFETY: `ifa_name` is a NUL-terminated interface name.
                let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
                if let Ok(name) = unsafe { CStr::from_ptr(entry.ifa_name) }.to_str() {
                    tracker.seed(index, name.to_owned(), entry.ifa_flags);
                }
            }
            cur = entry.ifa_next;
        }
        // SAFETY: frees the list allocated by getifaddrs.
        unsafe { libc::freeifaddrs(list) };
    }

    fn read_resolv_conf() -> Option<Vec<u8>> {
        let mut file = std::fs::File::open(RESOLV_PATH).ok()?;
        let mut bytes = Vec::new();
        let _ = file.by_ref().take(MAX_RESOLV_BYTES).read_to_end(&mut bytes);
        Some(bytes)
    }

    // `tv_sec` / `tv_nsec` are `i64` on 64-bit Linux and `i32` on 32-bit targets.
    #[allow(clippy::useless_conversion)]
    fn clock_ns(clock: libc::clockid_t) -> Option<i64> {
        // SAFETY: zero-initialized timespec populated by clock_gettime.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
            return None;
        }
        Some(
            i64::from(ts.tv_sec)
                .saturating_mul(1_000_000_000)
                .saturating_add(i64::from(ts.tv_nsec)),
        )
    }

    fn watch_symlink_target(inotify_fd: libc::c_int) -> Option<(i32, PathBuf, String)> {
        let target = std::fs::read_link(RESOLV_PATH).ok()?;
        let (dir, file) = resolve_resolv_watch_target(&target)?;
        let wd = add_dir_watch(inotify_fd, &dir)?;
        Some((wd, dir, file))
    }

    fn monitor_loop(nl_fd: libc::c_int, inotify_fd: libc::c_int) {
        let mut tracker = NetlinkTracker::default();
        seed_interfaces(&mut tracker);

        let etc_wd = add_dir_watch(inotify_fd, Path::new("/etc"));
        let mut target_watch = watch_symlink_target(inotify_fd);
        let mut last_resolv = read_resolv_conf();
        let mut prev_gap_ns = clock_ns(libc::CLOCK_BOOTTIME)
            .zip(clock_ns(libc::CLOCK_MONOTONIC))
            .map(|(boot, mono)| boot.saturating_sub(mono));

        let mut nl_buf = vec![0u8; 16 * 1024];
        let mut ino_buf = vec![0u8; 4 * 1024];

        loop {
            let mut fds = [
                libc::pollfd {
                    fd: nl_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: inotify_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds: libc::nfds_t = if inotify_fd >= 0 { 2 } else { 1 };
            // SAFETY: `fds` contains `nfds` valid pollfd entries.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, POLL_TIMEOUT_MS) };

            if let (Some(boot), Some(mono)) = (
                clock_ns(libc::CLOCK_BOOTTIME),
                clock_ns(libc::CLOCK_MONOTONIC),
            ) {
                let (gap, jumped) = suspend_jump_detected(prev_gap_ns, boot, mono);
                prev_gap_ns = Some(gap);
                if jumped {
                    super::super::mark_changed();
                }
            }

            if ready <= 0 {
                continue;
            }

            if (fds[0].revents & libc::POLLIN) != 0 {
                // SAFETY: reads into `nl_buf` from a valid Netlink socket.
                let n = unsafe { libc::recv(nl_fd, nl_buf.as_mut_ptr().cast(), nl_buf.len(), 0) };
                if n > 0 && tracker.process_packet(&nl_buf[..n as usize], if_name) {
                    super::super::mark_changed();
                }
            }

            if nfds == 2 && (fds[1].revents & libc::POLLIN) != 0 {
                // SAFETY: reads into `ino_buf` from a valid inotify fd.
                let n =
                    unsafe { libc::read(inotify_fd, ino_buf.as_mut_ptr().cast(), ino_buf.len()) };
                if n > 0 {
                    let mut targets: Vec<(i32, &str)> = Vec::new();
                    if let Some(wd) = etc_wd {
                        targets.push((wd, "resolv.conf"));
                    }
                    if let Some((wd, _, file)) = &target_watch {
                        targets.push((*wd, file.as_str()));
                    }
                    if inotify_matches(&ino_buf[..n as usize], &targets) {
                        let next_resolv = read_resolv_conf();
                        if next_resolv != last_resolv {
                            last_resolv = next_resolv;
                            super::super::mark_changed();
                        }
                        if target_watch.is_none()
                            || std::fs::read_link(RESOLV_PATH)
                                .ok()
                                .and_then(|p| resolve_resolv_watch_target(&p))
                                .is_some_and(|(dir, file)| {
                                    target_watch
                                        .as_ref()
                                        .is_none_or(|(_, d, f)| d != &dir || f != &file)
                                })
                        {
                            if let Some((old_wd, _, _)) = target_watch.take() {
                                // SAFETY: removes an existing watch descriptor from `inotify_fd`.
                                unsafe { libc::inotify_rm_watch(inotify_fd, old_wd) };
                            }
                            target_watch = watch_symlink_target(inotify_fd);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use runtime::ensure_monitor;
