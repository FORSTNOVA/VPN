use std::{io, net::Ipv4Addr, ptr, slice};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetBestInterface, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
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

struct Routes(*mut MIB_IPFORWARD_TABLE2);
impl Drop for Routes {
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
    let table = Routes(raw);
    let rows =
        unsafe { slice::from_raw_parts((*table.0).Table.as_ptr(), (*table.0).NumEntries as usize) };
    let mut selected = None;
    for row in rows {
        if row.InterfaceIndex == best || row.ValidLifetime == 0 {
            continue;
        }
        let bits = row.DestinationPrefix.PrefixLength;
        let prefix = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        if (u32::from(peer) ^ u32::from_be(prefix)).leading_zeros() < u32::from(bits) {
            continue;
        }
        let mut iface = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceLuid: row.InterfaceLuid,
            ..Default::default()
        };
        status(unsafe { GetIpInterfaceEntry(&mut iface) })?;
        if iface.Connected && !(bits == 0 && iface.DisableDefaultRoutes) {
            let rank = (
                std::cmp::Reverse(bits),
                u64::from(row.Metric) + u64::from(iface.Metric),
                row.InterfaceIndex,
            );
            selected = Some(selected.map_or(rank, |old| std::cmp::min(rank, old)));
        }
    }
    selected.map(|(_, _, index)| index).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            format!("no route to {peer} outside SmartVPN"),
        )
    })
}
