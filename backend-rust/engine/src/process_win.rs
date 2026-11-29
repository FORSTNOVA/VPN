use crate::router::ProcessResolver;
use std::{
    ffi::OsString,
    io,
    mem::size_of,
    net::SocketAddr,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    },
};

pub struct WindowsProcessResolver;

fn owner(src: SocketAddr, udp: bool) -> io::Result<Option<u32>> {
    let family = if src.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut words: Vec<u32> = Vec::new();
    let mut bytes = 0;
    loop {
        let buffer = if words.is_empty() {
            std::ptr::null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        let status = unsafe {
            if udp {
                GetExtendedUdpTable(buffer, &mut bytes, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
            } else {
                GetExtendedTcpTable(
                    buffer,
                    &mut bytes,
                    0,
                    family.into(),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        };
        match status {
            NO_ERROR => break,
            ERROR_INSUFFICIENT_BUFFER => words.resize((bytes as usize).div_ceil(4), 0),
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    // Both Windows table layouts start with a DWORD count followed by DWORD-aligned rows.
    let count = words[0] as usize;
    macro_rules! rows {
        ($row:ty) => {{
            let data = &words[1..];
            if count > std::mem::size_of_val(data) / size_of::<$row>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated Windows socket table",
                ));
            }
            unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<$row>(), count) }
        }};
    }
    if udp {
        let endpoints: Vec<_> = match src {
            SocketAddr::V4(a) => rows!(MIB_UDPROW_OWNER_PID)
                .iter()
                .filter(|r| u16::from_be(r.dwLocalPort as u16) == a.port())
                .map(|r| {
                    (
                        std::net::Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
                        r.dwOwningPid,
                    )
                })
                .collect(),
            SocketAddr::V6(a) => rows!(MIB_UDP6ROW_OWNER_PID)
                .iter()
                .filter(|r| {
                    u16::from_be(r.dwLocalPort as u16) == a.port()
                        && (r.dwLocalScopeId == 0 || r.dwLocalScopeId == a.scope_id())
                })
                .map(|r| {
                    (
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(r.ucLocalAddr)),
                        r.dwOwningPid,
                    )
                })
                .collect(),
        };
        let exact = endpoints.iter().any(|(ip, _)| *ip == src.ip());
        let mut owners = endpoints
            .into_iter()
            .filter(|(ip, _)| {
                if exact {
                    *ip == src.ip()
                } else {
                    ip.is_unspecified()
                }
            })
            .map(|(_, pid)| pid);
        let first = owners.next();
        if owners.any(|pid| Some(pid) != first) {
            return Err(io::Error::other(format!(
                "ambiguous UDP socket owner for {src}"
            )));
        }
        return Ok(first);
    }
    Ok(match src {
        SocketAddr::V4(a) => rows!(MIB_TCPROW_OWNER_PID)
            .iter()
            .find(|r| {
                r.dwLocalAddr.to_ne_bytes() == a.ip().octets()
                    && u16::from_be(r.dwLocalPort as u16) == a.port()
            })
            .map(|r| r.dwOwningPid),
        SocketAddr::V6(a) => rows!(MIB_TCP6ROW_OWNER_PID)
            .iter()
            .find(|r| {
                r.ucLocalAddr == a.ip().octets()
                    && r.dwLocalScopeId == a.scope_id()
                    && u16::from_be(r.dwLocalPort as u16) == a.port()
            })
            .map(|r| r.dwOwningPid),
    })
}

fn process_path(src: SocketAddr, udp: bool) -> io::Result<Option<PathBuf>> {
    let Some(pid) = owner(src, udp)? else {
        return Ok(None);
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle.as_raw_handle(), 0, path.as_mut_ptr(), &mut len) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let path = OsString::from_wide(&path[..len as usize]);
    Ok(Some(path.into()))
}
impl ProcessResolver for WindowsProcessResolver {
    fn resolve(&self, src: SocketAddr, dst: SocketAddr, is_udp: bool) -> Option<String> {
        match self.try_resolve(src, dst, is_udp) {
            Ok(name) => name,
            Err(err) => {
                eprintln!("process lookup for {src}: {err}");
                None
            }
        }
    }
    fn try_resolve(
        &self,
        src: SocketAddr,
        _: SocketAddr,
        is_udp: bool,
    ) -> io::Result<Option<String>> {
        Ok(self.try_resolve_path(src, is_udp)?.and_then(|path| {
            std::path::Path::new(&path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        }))
    }
    fn try_resolve_path(&self, src: SocketAddr, is_udp: bool) -> io::Result<Option<String>> {
        process_path(src, is_udp)
            .map(|path| path.map(|p| p.to_string_lossy().into_owned()))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("Windows socket owner for {src}: {error}"),
                )
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    #[test]
    fn matches_path_of_wildcard_udp_sender() {
        let local = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        local.connect("127.0.0.1:9").unwrap();
        let src = local.local_addr().unwrap();
        let path = WindowsProcessResolver
            .try_resolve_path(src, true)
            .unwrap()
            .unwrap();
        let executable = std::env::current_exe().unwrap();
        assert_eq!(std::path::Path::new(&path), executable);
        let rule = format!("PROCESS-PATH,{},DIRECT", executable.display());
        let rules = crate::rule::RuleSet::from_lines(&[&rule, "MATCH,REJECT"]).unwrap();
        assert_eq!(
            rules.evaluate(&crate::rule::RuleContext {
                process_name: Some(&path),
                ..Default::default()
            }),
            Some(&crate::rule::RuleAction::Direct)
        );
    }
    #[test]
    fn owns_loopback_client() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).unwrap();
            let dst = listener.local_addr().unwrap();
            let client = TcpStream::connect(dst).unwrap();
            let (_peer, src) = listener.accept().unwrap();
            assert_eq!(client.local_addr().unwrap(), src);
            assert_eq!(
                WindowsProcessResolver.resolve(src, dst, false).unwrap(),
                std::env::current_exe()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
            );
        }
    }
}
