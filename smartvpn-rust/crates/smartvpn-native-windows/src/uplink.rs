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

pub(super) fn watch(rt: &Runtime, router: &Arc<Router>) {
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
            router.network_changed();
        }
    });
}
