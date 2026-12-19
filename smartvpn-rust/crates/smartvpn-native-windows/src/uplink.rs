//! OS callbacks only signal the runtime. Never do I/O on an IP Helper thread.
use smartvpn_engine::router::Router;
use std::{ffi::c_void, ptr, sync::Arc, time::Duration};
use tokio::{runtime::Runtime, sync::Notify};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyRouteChange2, NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};

static CHANGED: Notify = Notify::const_new();

unsafe extern "system" fn address(
    _: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGED.notify_one();
}
unsafe extern "system" fn route(
    _: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    // Ignore SmartVPN's own per-peer /32 bypass routes.
    if !row.is_null() && unsafe { (*row).DestinationPrefix.PrefixLength } == 0 {
        CHANGED.notify_one();
    }
}

struct Watch(usize);
impl Drop for Watch {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CancelMibChangeNotify2(self.0 as _);
            }
        }
    }
}

// Only keep transport type, never adapter names, SSIDs or addresses.
fn uplink_type() -> &'static str {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    unsafe {
        let mut table = ptr::null_mut();
        if GetIpForwardTable2(0, &mut table) != 0 || table.is_null() {
            return "unknown";
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let result = rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0)
            .filter_map(|r| {
                let ty = match (r.InterfaceLuid.Value >> 48) as u32 {
                    IF_TYPE_IEEE80211 => "wifi",
                    IF_TYPE_ETHERNET_CSMACD => "ethernet",
                    IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => "cellular",
                    _ => return None,
                };
                let mut iface = MIB_IPINTERFACE_ROW::default();
                iface.Family = r.DestinationPrefix.Prefix.si_family;
                iface.InterfaceLuid = r.InterfaceLuid;
                let metric = if GetIpInterfaceEntry(&mut iface) == 0 {
                    iface.Metric
                } else {
                    0
                };
                Some((r.Metric.saturating_add(metric), ty))
            })
            .min()
            .map(|(_, s)| s)
            .unwrap_or("unknown");
        FreeMibTable(table.cast());
        result
    }
}
pub(super) fn watch(rt: &Runtime, router: &Arc<Router>) {
    router.uplink_changed(uplink_type());
    let mut a = ptr::null_mut();
    let mut b = ptr::null_mut();
    let status = unsafe {
        (
            NotifyUnicastIpAddressChange(0, Some(address), ptr::null(), false, &mut a),
            NotifyRouteChange2(0, Some(route), ptr::null(), false, &mut b),
        )
    };
    if status != (0, 0) {
        eprintln!("Network notifications unavailable: {status:?}");
    }
    let guards = (Watch(a as usize), Watch(b as usize));
    let router = Arc::downgrade(router);
    rt.spawn(async move {
        let _guards = guards;
        loop {
            CHANGED.notified().await;
            loop {
                tokio::select! {
                    _ = CHANGED.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_millis(750)) => break,
                }
            }
            let Some(router) = router.upgrade() else {
                break;
            };
            router.uplink_changed(uplink_type());
        }
    });
}
