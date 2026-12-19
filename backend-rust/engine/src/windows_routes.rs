use std::{cmp::Reverse, collections::VecDeque, io, net::Ipv4Addr, ptr, slice, sync::Mutex};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetBestInterface, GetIfEntry2,
        GetIpForwardTable2, GetIpInterfaceTable, InitializeIpForwardEntry, MIB_IF_ROW2,
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::{AF_INET, MIB_IPPROTO_NETMGMT},
};

const MAX_BYPASS_ROUTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnderlayRoute {
    pub interface_index: u32,
    pub interface_luid: u64,
    pub next_hop: Ipv4Addr,
    pub forwarding_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostRoute {
    peer: Ipv4Addr,
    route: UnderlayRoute,
    tun_index: u32,
}

impl HostRoute {
    fn matches_row(self, row: &MIB_IPFORWARD_ROW2) -> bool {
        unsafe {
            row.InterfaceLuid.Value == self.route.interface_luid
                && row.DestinationPrefix.PrefixLength == 32
                && row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr
                    == u32::from(self.peer).to_be()
                && row.NextHop.Ipv4.sin_addr.S_un.S_addr == u32::from(self.route.next_hop).to_be()
        }
    }
}

// FIFO. Only a successful create grants ownership. Hold the lock across each
// lookup and kernel update so an eviction or disconnect cannot race a dial.
#[derive(Default)]
struct HostBypassTable(VecDeque<HostRoute>);
static HOST_ROUTES: Mutex<HostBypassTable> = Mutex::new(HostBypassTable(VecDeque::new()));

impl HostBypassTable {
    fn position(&self, peer: Ipv4Addr) -> Option<usize> {
        self.0.iter().position(|entry| entry.peer == peer)
    }

    fn remove(
        &mut self,
        index: usize,
        delete: impl FnOnce(HostRoute) -> io::Result<()>,
    ) -> io::Result<()> {
        delete(self.0[index])?;
        self.0.remove(index);
        Ok(())
    }

    fn install(
        &mut self,
        entry: HostRoute,
        create: impl FnOnce(HostRoute) -> io::Result<bool>,
        delete: impl FnOnce(HostRoute) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(index) = self.position(entry.peer) {
            if self.0[index].route == entry.route {
                return Ok(());
            }
            self.remove(index, delete)?;
        } else if self.0.len() == MAX_BYPASS_ROUTES {
            self.remove(0, delete)?;
        }
        if create(entry)? {
            self.0.push_back(entry);
        }
        Ok(())
    }

    fn drain_all(&mut self) -> VecDeque<HostRoute> {
        std::mem::take(&mut self.0)
    }

    fn probe_address(&self) -> Ipv4Addr {
        // More documentation addresses than owned routes, even if a caller
        // explicitly dialed the usual TEST-NET-2 probe.
        [[198, 51, 100], [192, 0, 2], [203, 0, 113]]
            .into_iter()
            .flat_map(|[a, b, c]| (1..=254).map(move |d| Ipv4Addr::new(a, b, c, d)))
            .find(|&ip| self.position(ip).is_none())
            .expect("the documentation networks contain more hosts than MAX_BYPASS_ROUTES")
    }
}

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
fn best_adapter(peer: Ipv4Addr) -> io::Result<MIB_IF_ROW2> {
    let mut best = 0;
    status(unsafe { GetBestInterface(u32::from_ne_bytes(peer.octets()), &mut best) })?;
    let mut adapter = MIB_IF_ROW2 {
        InterfaceIndex: best,
        ..Default::default()
    };
    status(unsafe { GetIfEntry2(&mut adapter) })?;
    Ok(adapter)
}

fn is_tun(adapter: &MIB_IF_ROW2) -> bool {
    adapter
        .Alias
        .iter()
        .copied()
        .take_while(|c| *c != 0)
        .eq("SmartVPN".encode_utf16())
}

pub(crate) fn tun_captures_default_ipv4() -> io::Result<bool> {
    let table = HOST_ROUTES.lock().unwrap();
    Ok(is_tun(&best_adapter(table.probe_address())?))
}

fn lookup_underlay(
    peer: Ipv4Addr,
    tun_index: u32,
    owned: Option<HostRoute>,
) -> io::Result<Option<UnderlayRoute>> {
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
    // Compare the underlying routes without our /32 masking a gateway or uplink change.
    let candidates = routes
        .iter()
        .filter(|row| !owned.is_some_and(|entry| entry.matches_row(row)));
    Ok(select_underlay_route(
        peer, tun_index, candidates, interfaces,
    ))
}

fn select_underlay_route<'a>(
    peer: Ipv4Addr,
    tun_index: u32,
    routes: impl IntoIterator<Item = &'a MIB_IPFORWARD_ROW2>,
    interfaces: &[MIB_IPINTERFACE_ROW],
) -> Option<UnderlayRoute> {
    routes
        .into_iter()
        .filter_map(|row| {
            let bits = row.DestinationPrefix.PrefixLength;
            let prefix = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
            let next_hop =
                Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
            if row.InterfaceIndex == tun_index
                || row.ValidLifetime == 0
                || (bits == 0 && next_hop.is_unspecified())
                || (u32::from(peer) ^ u32::from_be(prefix)).leading_zeros() < u32::from(bits)
            {
                return None;
            }
            // A route's interface may disappear between the two table reads.
            let iface = interfaces
                .iter()
                .find(|iface| unsafe { iface.InterfaceLuid.Value == row.InterfaceLuid.Value })?;
            (iface.Connected && !(bits == 0 && iface.DisableDefaultRoutes)).then_some((
                (
                    Reverse(bits),
                    u64::from(row.Metric) + u64::from(iface.Metric),
                    row.InterfaceIndex,
                ),
                UnderlayRoute {
                    interface_index: row.InterfaceIndex,
                    interface_luid: unsafe { row.InterfaceLuid.Value },
                    next_hop,
                    forwarding_enabled: iface.ForwardingEnabled,
                },
            ))
        })
        .min_by_key(|(key, _)| *key)
        .map(|(_, route)| route)
}

fn build_host_forward_row(peer: Ipv4Addr, route: UnderlayRoute) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid.Value = route.interface_luid;
    row.InterfaceIndex = route.interface_index;
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from(peer).to_be();
    row.DestinationPrefix.PrefixLength = 32;
    row.SitePrefixLength = 32;
    row.NextHop.si_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from(route.next_hop).to_be();
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

fn create_host_route(entry: HostRoute) -> io::Result<bool> {
    let row = build_host_forward_row(entry.peer, entry.route);
    match unsafe { CreateIpForwardEntry2(&row) } {
        NO_ERROR => Ok(true),
        ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn delete_host_route(entry: HostRoute) -> io::Result<()> {
    let row = build_host_forward_row(entry.peer, entry.route);
    match unsafe { DeleteIpForwardEntry2(&row) } {
        ERROR_NOT_FOUND => Ok(()),
        code => status(code),
    }
}

pub(crate) fn prepare_egress_for(peer: Ipv4Addr) -> io::Result<u32> {
    let mut table = HOST_ROUTES.lock().unwrap();
    if let Some(index) = table.position(peer) {
        let entry = table.0[index];
        if lookup_underlay(peer, entry.tun_index, Some(entry))? == Some(entry.route)
            && unsafe { best_adapter(peer)?.InterfaceLuid.Value } == entry.route.interface_luid
        {
            return Ok(0);
        }
        table.remove(index, delete_host_route)?;
    }
    let best = best_adapter(peer)?;
    if !is_tun(&best) {
        return Ok(0);
    }
    let route = lookup_underlay(peer, best.InterfaceIndex, None)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            format!("no route to {peer} outside SmartVPN"),
        )
    })?;
    if route.forwarding_enabled {
        table.install(
            HostRoute {
                peer,
                route,
                tun_index: best.InterfaceIndex,
            },
            create_host_route,
            delete_host_route,
        )?;
    }
    Ok(route.interface_index)
}

pub(crate) fn clear_host_bypass_routes() {
    let mut table = HOST_ROUTES.lock().unwrap();
    for entry in table.drain_all() {
        if let Err(err) = delete_host_route(entry) {
            eprintln!(
                "failed to delete bypass route {}/32 via {} (interface {}): {err}",
                entry.peer, entry.route.next_hop, entry.route.interface_index
            );
            table.0.push_back(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUN: u32 = 3;
    const WIFI: u32 = 7;
    const ETHERNET: u32 = 12;
    const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 42);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 254);

    fn uplink(index: u32, next_hop: Ipv4Addr, forwarding_enabled: bool) -> UnderlayRoute {
        UnderlayRoute {
            interface_index: index,
            interface_luid: (1 << 40) + u64::from(index),
            next_hop,
            forwarding_enabled,
        }
    }

    fn route(index: u32, prefix: Ipv4Addr, bits: u8, metric: u32) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            ValidLifetime: u32::MAX,
            Metric: metric,
            ..Default::default()
        };
        row.InterfaceLuid.Value = uplink(index, GATEWAY, false).interface_luid;
        row.DestinationPrefix.PrefixLength = bits;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
            u32::from_ne_bytes(prefix.octets());
        if bits == 0 {
            row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from(GATEWAY).to_be();
        }
        row
    }

    fn iface(index: u32, metric: u32) -> MIB_IPINTERFACE_ROW {
        let mut row = MIB_IPINTERFACE_ROW {
            InterfaceIndex: index,
            Metric: metric,
            Connected: true,
            ..Default::default()
        };
        row.InterfaceLuid.Value = uplink(index, GATEWAY, false).interface_luid;
        row
    }

    #[test]
    fn excludes_tun_and_nonmatching_prefixes() {
        let routes = [
            route(TUN, PEER, 32, 0),
            route(WIFI, Ipv4Addr::new(203, 0, 113, 128), 25, 0),
            route(ETHERNET, Ipv4Addr::UNSPECIFIED, 0, 50),
        ];
        let mut ethernet = iface(ETHERNET, 10);
        ethernet.ForwardingEnabled = true;
        let interfaces = [iface(TUN, 0), iface(WIFI, 0), ethernet];
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &interfaces),
            Some(uplink(ETHERNET, GATEWAY, true))
        );
    }

    #[test]
    fn ranks_by_prefix_then_total_metric_then_index() {
        let default = route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0);
        let network = Ipv4Addr::new(203, 0, 113, 0);
        let ethernet = route(ETHERNET, network, 24, 40);
        let interfaces = [iface(WIFI, 50), iface(ETHERNET, 20)];
        let select = |routes: &[MIB_IPFORWARD_ROW2]| {
            select_underlay_route(PEER, TUN, routes, &interfaces).map(|route| route.interface_index)
        };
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
            Some(uplink(WIFI, GATEWAY, false))
        );
        wifi.Connected = false;
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &[wifi, ethernet]),
            Some(uplink(ETHERNET, GATEWAY, false))
        );
        assert_eq!(
            select_underlay_route(PEER, TUN, &routes, &[ethernet]),
            Some(uplink(ETHERNET, GATEWAY, false))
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
            Some(uplink(WIFI, Ipv4Addr::UNSPECIFIED, false))
        );
    }

    #[test]
    fn ignores_unspecified_default_but_keeps_on_link_network() {
        let mut default = route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0);
        default.NextHop.Ipv4.sin_addr.S_un.S_addr = 0;
        let interfaces = [iface(WIFI, 0)];
        assert_eq!(
            select_underlay_route(PEER, TUN, &[default], &interfaces),
            None
        );
        let network = route(WIFI, Ipv4Addr::new(203, 0, 113, 0), 24, 0);
        assert_eq!(
            select_underlay_route(PEER, TUN, &[default, network], &interfaces),
            Some(uplink(WIFI, Ipv4Addr::UNSPECIFIED, false))
        );
    }

    #[test]
    fn host_row_identifies_the_exact_gateway_and_destination() {
        let route = uplink(WIFI, GATEWAY, true);
        let row = build_host_forward_row(PEER, route);
        assert_eq!(row.InterfaceIndex, WIFI);
        assert_eq!(row.DestinationPrefix.PrefixLength, 32);
        assert_eq!(row.SitePrefixLength, 32);
        assert_eq!(row.Metric, 0);
        assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
        unsafe {
            assert_eq!(row.InterfaceLuid.Value, route.interface_luid);
            assert_eq!(row.DestinationPrefix.Prefix.si_family, AF_INET);
            assert_eq!(row.NextHop.si_family, AF_INET);
            assert_eq!(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
                PEER.octets()
            );
            assert_eq!(
                row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                GATEWAY.octets()
            );
        }
    }

    #[test]
    fn owned_host_route_does_not_mask_gateway_or_forwarding_changes() {
        let owned = HostRoute {
            peer: PEER,
            route: uplink(WIFI, GATEWAY, true),
            tun_index: TUN,
        };
        let host = build_host_forward_row(PEER, owned.route);
        let mut default = route(WIFI, Ipv4Addr::UNSPECIFIED, 0, 0);
        let mut wifi = iface(WIFI, 0);
        wifi.ForwardingEnabled = true;
        let backing = |default, wifi| {
            let routes = [host, default];
            select_underlay_route(
                PEER,
                TUN,
                routes.iter().filter(|row| !owned.matches_row(row)),
                &[wifi],
            )
        };
        assert_eq!(backing(default, wifi), Some(owned.route));
        let new_gateway = Ipv4Addr::new(192, 168, 1, 1);
        default.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from(new_gateway).to_be();
        assert_eq!(
            backing(default, wifi),
            Some(uplink(WIFI, new_gateway, true))
        );
        wifi.ForwardingEnabled = false;
        assert_eq!(
            backing(default, wifi),
            Some(uplink(WIFI, new_gateway, false))
        );
        wifi.Connected = false;
        assert_eq!(backing(default, wifi), None);
    }

    #[test]
    fn bypass_install_is_idempotent_and_replaces_changed_gateways_or_interfaces() {
        let mut table = HostBypassTable::default();
        let mut entry = HostRoute {
            peer: PEER,
            route: uplink(WIFI, GATEWAY, true),
            tun_index: TUN,
        };
        table
            .install(entry, |_| Ok(true), |_| panic!("unexpected deletion"))
            .unwrap();
        table
            .install(
                entry,
                |_| panic!("duplicate creation"),
                |_| panic!("duplicate deletion"),
            )
            .unwrap();
        for route in [
            uplink(WIFI, Ipv4Addr::new(192, 168, 1, 1), true),
            uplink(ETHERNET, GATEWAY, true),
        ] {
            let replacement = HostRoute { route, ..entry };
            let mut deleted = None;
            table
                .install(
                    replacement,
                    |_| Ok(true),
                    |old| {
                        deleted = Some(old);
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(deleted, Some(entry));
            entry = replacement;
        }
        assert_eq!(table.drain_all(), [entry]);
        assert!(table.drain_all().is_empty());
    }

    #[test]
    fn bypass_evicts_the_oldest_owned_route_at_capacity() {
        let mut table = HostBypassTable::default();
        let entry = |n| HostRoute {
            peer: Ipv4Addr::from(n as u32),
            route: uplink(WIFI, GATEWAY, true),
            tun_index: TUN,
        };
        for n in 0..MAX_BYPASS_ROUTES {
            table
                .install(entry(n), |_| Ok(true), |_| panic!("early eviction"))
                .unwrap();
        }
        table
            .install(
                entry(MAX_BYPASS_ROUTES),
                |_| Ok(true),
                |old| {
                    assert_eq!(old, entry(0));
                    Ok(())
                },
            )
            .unwrap();
        let remaining = table.drain_all();
        assert_eq!(remaining.len(), MAX_BYPASS_ROUTES);
        assert!(remaining.into_iter().eq((1..=MAX_BYPASS_ROUTES).map(entry)));
    }

    #[test]
    fn existing_routes_and_failed_creates_never_grant_ownership() {
        let entry = HostRoute {
            peer: PEER,
            route: uplink(WIFI, GATEWAY, true),
            tun_index: TUN,
        };
        let mut table = HostBypassTable::default();
        table
            .install(entry, |_| Ok(false), |_| panic!("unexpected deletion"))
            .unwrap();
        assert!(table.drain_all().is_empty());
        table
            .install(entry, |_| Ok(true), |_| panic!("unexpected deletion"))
            .unwrap();
        let replacement = HostRoute {
            route: uplink(ETHERNET, GATEWAY, true),
            ..entry
        };
        let err = || io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(table
            .install(replacement, |_| panic!("delete failed"), |_| Err(err()))
            .is_err());
        assert_eq!(table.0, [entry]);
        assert!(table
            .install(replacement, |_| Err(err()), |_| Ok(()))
            .is_err());
        assert!(table.drain_all().is_empty());
    }

    #[test]
    fn capture_probe_avoids_owned_host_routes_including_bootstrap_dns() {
        let mut table = HostBypassTable::default();
        let probe = Ipv4Addr::new(198, 51, 100, 1);
        for peer in [Ipv4Addr::new(223, 5, 5, 5), probe] {
            assert_eq!(table.probe_address(), probe);
            table
                .install(
                    HostRoute {
                        peer,
                        route: uplink(WIFI, GATEWAY, true),
                        tun_index: TUN,
                    },
                    |_| Ok(true),
                    |_| panic!("unexpected deletion"),
                )
                .unwrap();
        }
        assert_ne!(table.probe_address(), probe);
    }
}
