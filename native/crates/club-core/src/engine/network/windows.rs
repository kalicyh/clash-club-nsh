//! Windows physical network and wake-from-sleep monitor.
//!
//! Uses IP Helper change notifications (`NotifyUnicastIpAddressChange`,
//! `NotifyRouteChange2`, `NotifyIpInterfaceChange`) and
//! `PowerRegisterSuspendResumeNotification`. Filtering extracts `IfType`
//! directly from `InterfaceLuid.Value` (`O(1)`, no blocking IP Helper calls
//! inside callbacks) so Wintun / loopback / virtual / tunnel churn and
//! temporary IPv6 privacy address rotations never cause false refreshes.

use super::is_ignored_ip;
use std::net::IpAddr;

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_VIRTUALIPADDRESS: u32 = 112;
const IF_TYPE_TUNNEL: u32 = 131;

const MIB_ADD_INSTANCE: i32 = 1;
const MIB_DELETE_INSTANCE: i32 = 2;
const MIB_INITIAL_NOTIFICATION: i32 = 3;

const IP_DAD_STATE_PREFERRED: i32 = 4;
const IP_SUFFIX_ORIGIN_RANDOM: i32 = 5;

const PBT_APMRESUMECRITICAL: u32 = 6;
const PBT_APMRESUMESUSPEND: u32 = 7;
const PBT_APMRESUMEAUTOMATIC: u32 = 18;

/// Extracts the 16-bit `IfType` from a Windows `NET_LUID_LH.Value` bitfield.
pub(super) fn luid_if_type(luid_value: u64) -> u32 {
    ((luid_value >> 48) & 0xffff) as u32
}

pub(super) fn is_ignored_if_type(if_type: u32) -> bool {
    matches!(
        if_type,
        0 | IF_TYPE_SOFTWARE_LOOPBACK
            | IF_TYPE_PROP_VIRTUAL
            | IF_TYPE_VIRTUALIPADDRESS
            | IF_TYPE_TUNNEL
    )
}

pub(super) fn should_signal_unicast(
    luid_value: u64,
    ip: IpAddr,
    notification_type: i32,
    suffix_origin: i32,
    dad_state: i32,
) -> bool {
    if notification_type == MIB_INITIAL_NOTIFICATION
        || is_ignored_if_type(luid_if_type(luid_value))
        || is_ignored_ip(ip)
    {
        return false;
    }
    if ip.is_ipv6() && suffix_origin == IP_SUFFIX_ORIGIN_RANDOM {
        return false;
    }
    notification_type == MIB_DELETE_INSTANCE || dad_state == IP_DAD_STATE_PREFERRED
}

pub(super) fn should_signal_route(
    luid_value: u64,
    prefix_len: u8,
    loopback: bool,
    notification_type: i32,
) -> bool {
    notification_type != MIB_INITIAL_NOTIFICATION
        && !loopback
        && prefix_len == 0
        && !is_ignored_if_type(luid_if_type(luid_value))
}

pub(super) fn should_signal_interface(luid_value: u64, notification_type: i32) -> bool {
    matches!(notification_type, MIB_ADD_INSTANCE | MIB_DELETE_INSTANCE)
        && !is_ignored_if_type(luid_if_type(luid_value))
}

pub(super) fn should_signal_power(event_type: u32) -> bool {
    matches!(
        event_type,
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND | PBT_APMRESUMECRITICAL
    )
}

#[cfg(target_os = "windows")]
mod runtime {
    use super::*;
    use std::{
        ffi::c_void,
        net::{Ipv4Addr, Ipv6Addr},
        ptr::{null, null_mut},
        sync::OnceLock,
    };
    use windows_sys::Win32::{
        Foundation::{HANDLE, NO_ERROR},
        NetworkManagement::IpHelper::{
            MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
            MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
            NotifyUnicastIpAddressChange,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET},
        System::Power::{
            DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
        },
        UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK,
    };

    static MONITOR_ACTIVE: OnceLock<bool> = OnceLock::new();

    unsafe fn sockaddr_inet_to_ip(addr: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: `si_family` is the active tag of the WinSock `SOCKADDR_INET` union.
        let family = unsafe { addr.si_family };
        if family == AF_INET {
            // SAFETY: `family == AF_INET` selects `Ipv4` and its network-order `S_addr`.
            let raw = unsafe { addr.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        } else if family == AF_INET6 {
            // SAFETY: `family == AF_INET6` selects `Ipv6` and its 16-byte address.
            let bytes = unsafe { addr.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    unsafe extern "system" fn unicast_cb(
        _context: *const c_void,
        row: *const MIB_UNICASTIPADDRESS_ROW,
        notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if row.is_null() {
            return;
        }
        // SAFETY: Windows passes a valid `MIB_UNICASTIPADDRESS_ROW` for the callback duration.
        let row = unsafe { &*row };
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(ip) = (unsafe { sockaddr_inet_to_ip(&row.Address) }) else {
            return;
        };
        if should_signal_unicast(luid, ip, notification_type, row.SuffixOrigin, row.DadState) {
            super::super::mark_changed();
        }
    }

    unsafe extern "system" fn route_cb(
        _context: *const c_void,
        row: *const MIB_IPFORWARD_ROW2,
        notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if row.is_null() {
            return;
        }
        // SAFETY: Windows passes a valid `MIB_IPFORWARD_ROW2` for the callback duration.
        let row = unsafe { &*row };
        let luid = unsafe { row.InterfaceLuid.Value };
        if should_signal_route(
            luid,
            row.DestinationPrefix.PrefixLength,
            row.Loopback,
            notification_type,
        ) {
            super::super::mark_changed();
        }
    }

    unsafe extern "system" fn interface_cb(
        _context: *const c_void,
        row: *const MIB_IPINTERFACE_ROW,
        notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if row.is_null() {
            return;
        }
        // SAFETY: Windows passes a valid `MIB_IPINTERFACE_ROW` for the callback duration.
        let row = unsafe { &*row };
        let luid = unsafe { row.InterfaceLuid.Value };
        if should_signal_interface(luid, notification_type) {
            super::super::mark_changed();
        }
    }

    unsafe extern "system" fn power_cb(
        _context: *const c_void,
        event_type: u32,
        _setting: *const c_void,
    ) -> u32 {
        if should_signal_power(event_type) {
            super::super::mark_changed();
        }
        NO_ERROR
    }

    pub(in super::super) fn ensure_monitor() -> bool {
        if cfg!(test) {
            return false;
        }
        *MONITOR_ACTIVE.get_or_init(|| {
            let mut h_addr: HANDLE = null_mut();
            let mut h_route: HANDLE = null_mut();
            let mut h_iface: HANDLE = null_mut();
            // SAFETY: process-lifetime notification callbacks take no borrowed context.
            let ok_addr = unsafe {
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(unicast_cb),
                    null(),
                    false,
                    &mut h_addr,
                ) == NO_ERROR
            };
            let ok_route = unsafe {
                NotifyRouteChange2(AF_UNSPEC, Some(route_cb), null(), false, &mut h_route)
                    == NO_ERROR
            };
            let ok_iface = unsafe {
                NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_cb), null(), false, &mut h_iface)
                    == NO_ERROR
            };

            let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(power_cb),
                Context: null_mut(),
            }));
            let mut h_power: *mut c_void = null_mut();
            // SAFETY: `params` is leaked for process lifetime, matching the registration lifetime.
            let _ = unsafe {
                PowerRegisterSuspendResumeNotification(
                    DEVICE_NOTIFY_CALLBACK,
                    std::ptr::from_mut(params).cast(),
                    &mut h_power,
                )
            };

            ok_addr || ok_route || ok_iface
        })
    }
}

#[cfg(target_os = "windows")]
pub(super) use runtime::ensure_monitor;
