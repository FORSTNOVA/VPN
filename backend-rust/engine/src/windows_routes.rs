use std::{cmp::Reverse, io, net::Ipv4Addr, ptr, slice};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetBestInterface, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceTable,
        MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::AF_INET,
};

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

struct MibTable<T>(*mut T);
impl<T> Drop for MibTable<T> {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

// Another SmartVPN process can own the Wintun adapter while this process probes
// or dials a node. Exclude that adapter only when Windows would actually use it.
pub(crate) fn underlay_if_tunneled(peer: Ipv4Addr) -> io::Result<u32> {
    let mut best = 0;
    status(unsafe { GetBestInterface(u32::from_ne_bytes(peer.octets()), &mut best) })?;
    let mut adapter = MIB_IF_ROW2 {
        InterfaceIndex: best,
        ..Default::default()
    };
    status(unsafe { GetIfEntry2(&mut adapter) })?;
    let alias = adapter.Alias.iter().copied().take_while(|c| *c != 0);
    if !alias.eq("SmartVPN".encode_utf16()) {
        return Ok(0);
    }

    let mut raw = ptr::null_mut();
    status(unsafe { GetIpForwardTable2(AF_INET, &mut raw) })?;
    let routes = MibTable(raw);
    let mut raw = ptr::null_mut();
    status(unsafe { GetIpInterfaceTable(AF_INET, &mut raw) })?;
    let interfaces = MibTable(raw);
    let routes = unsafe {
        slice::from_raw_parts((*routes.0).Table.as_ptr(), (*routes.0).NumEntries as usize)
    };
    let interfaces = unsafe {
        slice::from_raw_parts(
            (*interfaces.0).Table.as_ptr(),
            (*interfaces.0).NumEntries as usize,
        )
    };
    select_underlay_route(peer, best, routes, interfaces).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            format!("no route to {peer} outside SmartVPN"),
        )
    })
}

fn select_underlay_route(
    peer: Ipv4Addr,
    tun_index: u32,
    routes: &[MIB_IPFORWARD_ROW2],
    interfaces: &[MIB_IPINTERFACE_ROW],
) -> Option<u32> {
    routes
        .iter()
        .filter_map(|row| {
            let bits = row.DestinationPrefix.PrefixLength;
            let prefix = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
            if row.InterfaceIndex == tun_index
                || row.ValidLifetime == 0
                || (u32::from(peer) ^ u32::from_be(prefix)).leading_zeros() < u32::from(bits)
            {
                return None;
            }
            // A route's interface may disappear between the two table reads.
            let iface = interfaces
                .iter()
                .find(|iface| unsafe { iface.InterfaceLuid.Value == row.InterfaceLuid.Value })?;
            (iface.Connected && !(bits == 0 && iface.DisableDefaultRoutes)).then_some((
                Reverse(bits),
                u64::from(row.Metric) + u64::from(iface.Metric),
                row.InterfaceIndex,
            ))
        })
        .min()
        .map(|(_, _, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUN: u32 = 3;
    const WIFI: u32 = 7;
    const ETHERNET: u32 = 12;
    const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 42);

    fn route(index: u32, prefix: Ipv4Addr, bits: u8, metric: u32) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            ValidLifetime: u32::MAX,
            Metric: metric,
            ..Default::default()
        };
        row.InterfaceLuid.Value = index.into();
        row.DestinationPrefix.PrefixLength = bits;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
            u32::from_ne_bytes(prefix.octets());
        row
    }

    fn iface(index: u32, metric: u32) -> MIB_IPINTERFACE_ROW {
        let mut row = MIB_IPINTERFACE_ROW {
            InterfaceIndex: index,
            Metric: metric,
            Connected: true,
            ..Default::default()
        };
        row.InterfaceLuid.Value = index.into();
        row
    }

    #[test]
    fn excludes_tun_and_nonmatching_prefixes() {
        let routes = [
            route(TUN, PEER, 32, 0),
            route(WIFI, Ipv4Addr::new(203, 0, 113, 128), 25, 0),
            route(ETHERNET, Ipv4Addr::UNSPECIFIED, 0, 50),
        ];
        let interfaces = [iface(TUN, 0), iface(WIFI, 0), iface(ETHERNET, 10)];
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &interfaces),
            Some(ETHERNET)
        );
    }

    #[test]
    fn ranks_by_prefix_then_total_metric_then_index() {
        let default = route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0);
        let network = Ipv4Addr::new(203, 0, 113, 0);
        let ethernet = route(ETHERNET, network, 24, 40);
        let interfaces = [iface(WIFI, 50), iface(ETHERNET, 20)];
        let select =
            |routes: &[MIB_IPFORWARD_ROW2]| select_underlay_route(PEER, TUN, routes, &interfaces);
        assert_eq!(select(&[default, ethernet]), Some(ETHERNET));
        assert_eq!(
            select(&[route(WIFI, network, 24, 20), ethernet]),
            Some(ETHERNET)
        );
        assert_eq!(
            select(&[ethernet, route(WIFI, network, 24, 10)]),
            Some(WIFI)
        );
    }

    #[test]
    fn follows_uplink_after_disconnect_or_removal() {
        let routes = [
            route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0),
            route(ETHERNET, Ipv4Addr::UNSPECIFIED, 0, 0),
        ];
        let mut wifi = iface(WIFI, 5);
        let ethernet = iface(ETHERNET, 10);
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &[wifi]),
            Some(WIFI)
        );
        wifi.Connected = false;
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &[wifi, ethernet]),
            Some(ETHERNET)
        );
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &[ethernet]),
            Some(ETHERNET)
        );
    }

    #[test]
    fn ignores_expired_routes_and_disabled_defaults() {
        let mut expired = route(ETHERNET, PEER, 32, 0);
        expired.ValidLifetime = 0;
        let mut wifi = iface(WIFI, 5);
        wifi.DisableDefaultRoutes = true;
        let interfaces = [wifi, iface(ETHERNET, 10)];
        let default = route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0);
        assert_eq!(
            select_underlay_route(PEER, TUN, &[expired, default], &interfaces),
            None
        );
        assert_eq!(
            select_underlay_route(PEER, TUN, &[route(WIFI, PEER, 32, 0)], &interfaces),
            Some(WIFI)
        );
    }
}
