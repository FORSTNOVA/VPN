use crate::router::ProcessResolver;
mod names;
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::OsString,
    fmt, io,
    mem::size_of,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, FILETIME, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_SYN_SENT, MIB_UDP6ROW_OWNER_PID,
        MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    },
};

pub struct WindowsProcessResolver;

#[derive(Debug)]
struct LookupFailure {
    stage: &'static str,
    code: i32,
}

impl fmt::Display for LookupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed (status {:#010x})", self.stage, self.code)
    }
}
impl std::error::Error for LookupFailure {}

fn lookup_error(stage: &'static str, status: u32) -> io::Error {
    let code = status as i32;
    io::Error::new(
        io::Error::from_raw_os_error(code).kind(),
        LookupFailure { stage, code },
    )
}

/// Keep the stage and raw Win32 code or NTSTATUS without logging process paths.
pub(crate) fn lookup_failure(error: &io::Error) -> Option<(&'static str, i32)> {
    let failure = error.get_ref()?.downcast_ref::<LookupFailure>()?;
    Some((failure.stage, failure.code))
}

#[derive(Debug)]
pub(crate) enum OwnerChange {
    Ambiguous,
    Missing,
    Reused,
}

impl fmt::Display for OwnerChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ambiguous => "ambiguous Windows socket owner",
            Self::Missing => "socket owner missing from Windows process list",
            Self::Reused => "process image changed during socket lookup",
        })
    }
}

impl std::error::Error for OwnerChange {}

fn owner(src: SocketAddr, dst: SocketAddr, udp: bool) -> io::Result<Option<u32>> {
    thread_local! {
        static TABLE: RefCell<Vec<u32>> = RefCell::new(vec![0; 8192]);
    }
    TABLE.with_borrow_mut(|words| socket_owner(src, dst, udp, words))
}

fn unique_owner(mut pids: impl Iterator<Item = u32>) -> io::Result<Option<u32>> {
    let first = pids.next();
    if pids.any(|pid| Some(pid) != first) {
        return Err(io::Error::other(OwnerChange::Ambiguous));
    }
    Ok(first)
}

// An exact bind outranks wildcard binds, even if those conflict. Inspect the
// original table directly instead of allocating a vector for every UDP flow.
fn udp_owner(
    src: std::net::IpAddr,
    endpoints: impl Iterator<Item = (std::net::IpAddr, u32)>,
) -> io::Result<Option<u32>> {
    let mut exact = None;
    let mut wildcard = None;
    let mut wildcard_conflict = false;
    for (ip, pid) in endpoints {
        if ip == src {
            if exact.replace(pid).is_some_and(|previous| previous != pid) {
                return Err(io::Error::other(OwnerChange::Ambiguous));
            }
        } else if ip.is_unspecified() {
            wildcard_conflict |= wildcard
                .replace(pid)
                .is_some_and(|previous| previous != pid);
        }
    }
    match exact {
        Some(pid) => Ok(Some(pid)),
        None if wildcard_conflict => Err(io::Error::other(OwnerChange::Ambiguous)),
        None => Ok(wildcard),
    }
}

// Include half-closed connections, but never attribute a stale TIME_WAIT row
// or a listener sharing the client's port to the current flow.
fn live_tcp(state: u32, pid: u32) -> bool {
    pid != 0
        && matches!(
            state as i32,
            MIB_TCP_STATE_SYN_SENT..=MIB_TCP_STATE_CLOSE_WAIT
        )
}

fn tcp4_owner(
    rows: &[MIB_TCPROW_OWNER_PID],
    src: SocketAddrV4,
    dst: SocketAddrV4,
) -> io::Result<Option<u32>> {
    unique_owner(
        rows.iter()
            .filter(|r| {
                u16::from_be(r.dwLocalPort as u16) == src.port()
                    && u16::from_be(r.dwRemotePort as u16) == dst.port()
                    && r.dwLocalAddr.to_ne_bytes() == src.ip().octets()
                    && r.dwRemoteAddr.to_ne_bytes() == dst.ip().octets()
                    && live_tcp(r.dwState, r.dwOwningPid)
            })
            .map(|r| r.dwOwningPid),
    )
}

fn tcp6_owner(
    rows: &[MIB_TCP6ROW_OWNER_PID],
    src: SocketAddrV6,
    dst: SocketAddrV6,
) -> io::Result<Option<u32>> {
    unique_owner(
        rows.iter()
            .filter(|r| {
                u16::from_be(r.dwLocalPort as u16) == src.port()
                    && u16::from_be(r.dwRemotePort as u16) == dst.port()
                    && r.ucLocalAddr == src.ip().octets()
                    && r.ucRemoteAddr == dst.ip().octets()
                    && u32::from_be(r.dwLocalScopeId) == src.scope_id()
                    && u32::from_be(r.dwRemoteScopeId) == dst.scope_id()
                    && live_tcp(r.dwState, r.dwOwningPid)
            })
            .map(|r| r.dwOwningPid),
    )
}

fn socket_owner(
    src: SocketAddr,
    dst: SocketAddr,
    udp: bool,
    words: &mut Vec<u32>,
) -> io::Result<Option<u32>> {
    let family = if src.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut bytes = std::mem::size_of_val(words.as_slice()) as u32;
    loop {
        let buffer = words.as_mut_ptr().cast();
        let status = unsafe {
            if udp {
                GetExtendedUdpTable(buffer, &mut bytes, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
            } else {
                GetExtendedTcpTable(
                    buffer,
                    &mut bytes,
                    0,
                    family.into(),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            }
        };
        match status {
            NO_ERROR => break,
            ERROR_INSUFFICIENT_BUFFER => words.resize((bytes as usize).div_ceil(4), 0),
            code => {
                return Err(lookup_error(
                    if udp {
                        "GetExtendedUdpTable"
                    } else {
                        "GetExtendedTcpTable"
                    },
                    code,
                ))
            }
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
        return match src {
            SocketAddr::V4(a) => udp_owner(
                src.ip(),
                rows!(MIB_UDPROW_OWNER_PID)
                    .iter()
                    .filter(|row| u16::from_be(row.dwLocalPort as u16) == a.port())
                    .map(|row| {
                        (
                            std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).into(),
                            row.dwOwningPid,
                        )
                    }),
            ),
            SocketAddr::V6(a) => udp_owner(
                src.ip(),
                rows!(MIB_UDP6ROW_OWNER_PID)
                    .iter()
                    .filter(|row| {
                        u16::from_be(row.dwLocalPort as u16) == a.port()
                            && (row.dwLocalScopeId == 0
                                || u32::from_be(row.dwLocalScopeId) == a.scope_id())
                    })
                    .map(|row| {
                        (
                            std::net::Ipv6Addr::from(row.ucLocalAddr).into(),
                            row.dwOwningPid,
                        )
                    }),
            ),
        };
    }
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => tcp4_owner(rows!(MIB_TCPROW_OWNER_PID), s, d),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => tcp6_owner(rows!(MIB_TCP6ROW_OWNER_PID), s, d),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP endpoint address families differ",
        )),
    }
}

fn image_path(handle: &OwnedHandle, path: &mut [u16]) -> Result<PathBuf, u32> {
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle.as_raw_handle(), 0, path.as_mut_ptr(), &mut len) }
        == 0
    {
        return Err(unsafe { GetLastError() });
    }
    Ok(OsString::from_wide(&path[..len as usize]).into())
}

fn process_path(pid: u32) -> io::Result<PathBuf> {
    const TTL: Duration = Duration::from_secs(5);
    const LIMIT: usize = 512;
    static PATHS: LazyLock<Mutex<HashMap<u32, (u64, PathBuf, Instant)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let lock_paths = || {
        PATHS
            .lock()
            .map_err(|_| io::Error::other("process path cache poisoned"))
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(lookup_error("OpenProcess", unsafe { GetLastError() }));
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(lookup_error("GetProcessTimes", unsafe { GetLastError() }));
    }
    let creation_time =
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if let Some((stamp, path, at)) = lock_paths()?.get(&pid) {
        if *stamp == creation_time && at.elapsed() < TTL {
            return Ok(path.clone());
        }
    }

    let path = match image_path(&handle, &mut [0; 1024]) {
        Err(ERROR_INSUFFICIENT_BUFFER) => image_path(&handle, &mut vec![0; 32768]),
        result => result,
    }
    .map_err(|code| lookup_error("QueryFullProcessImageNameW", code))?;
    let mut paths = lock_paths()?;
    if paths.len() == LIMIT {
        paths.retain(|_, (_, _, at)| at.elapsed() < TTL);
        if paths.len() == LIMIT && !paths.contains_key(&pid) {
            paths.clear();
        }
    }
    paths.insert(pid, (creation_time, path.clone(), Instant::now()));
    Ok(path)
}

fn verified_path(path: PathBuf, expected: &str) -> io::Result<String> {
    if !path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(expected))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            OwnerChange::Reused,
        ));
    }
    path.into_os_string()
        .into_string()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid process image path"))
}
impl ProcessResolver for WindowsProcessResolver {
    fn try_resolve(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        is_udp: bool,
    ) -> io::Result<Option<String>> {
        self.try_resolve_for_rules(src, dst, is_udp, &|_| false)
    }
    fn try_resolve_for_rules(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        is_udp: bool,
        requires_path: &dyn Fn(&str) -> bool,
    ) -> io::Result<Option<String>> {
        let Some(pid) = owner(src, dst, is_udp)? else {
            return Ok(None);
        };
        let name = names::process_name(pid)?;
        if requires_path(&name) {
            verified_path(process_path(pid)?, &name).map(Some)
        } else {
            Ok(Some(name))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_TIME_WAIT,
    };

    #[test]
    fn udp_prefers_exact_owner_without_hiding_same_rank_conflicts() {
        let local = std::net::IpAddr::from([127, 0, 0, 1]);
        let any = std::net::IpAddr::from([0, 0, 0, 0]);
        let owner = |rows: &[(std::net::IpAddr, u32)]| udp_owner(local, rows.iter().copied());
        assert_eq!(owner(&[(any, 22), (any, 22)]).unwrap(), Some(22));
        assert!(owner(&[(any, 22), (any, 23)]).is_err());
        assert_eq!(
            owner(&[(any, 22), (any, 23), (local, 11)]).unwrap(),
            Some(11)
        );
        let conflict = owner(&[(local, 11), (local, 12), (any, 22)]).unwrap_err();
        let health = crate::tun::TunnelHealth::default();
        for error in [&conflict, &lookup_error("OpenProcess", 5)] {
            health.remote_error(error);
            health.remote_error(error);
        }
        let events = health.report()["events"].as_array().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["code"], "owner_conflict");
        assert_eq!(events[0]["code"], "owner_denied");
        assert_eq!(events[0]["os"], 5);
        assert!(!events[0].to_string().contains("OpenProcess"));
    }

    #[test]
    fn tcp4_requires_a_live_flow_with_both_endpoints() {
        let src: SocketAddrV4 = "127.0.0.1:42424".parse().unwrap();
        let dst: SocketAddrV4 = "198.18.0.12:443".parse().unwrap();
        let row = MIB_TCPROW_OWNER_PID {
            dwLocalAddr: u32::from_ne_bytes(src.ip().octets()),
            dwLocalPort: src.port().to_be().into(),
            dwRemoteAddr: u32::from_ne_bytes(dst.ip().octets()),
            dwRemotePort: dst.port().to_be().into(),
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwOwningPid: 11,
        };
        let mut rows = vec![
            MIB_TCPROW_OWNER_PID {
                dwState: MIB_TCP_STATE_TIME_WAIT as u32,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwState: MIB_TCP_STATE_LISTEN as u32,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwOwningPid: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemoteAddr: row.dwRemoteAddr ^ 1,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemotePort: 80u16.to_be().into(),
                ..row
            },
        ];
        assert_eq!(tcp4_owner(&rows, src, dst).unwrap(), None);
        rows.push(MIB_TCPROW_OWNER_PID {
            dwOwningPid: 42,
            ..row
        });
        assert_eq!(tcp4_owner(&rows, src, dst).unwrap(), Some(42));
        rows.push(row);
        assert!(tcp4_owner(&rows, src, dst).is_err());
    }

    #[test]
    fn tcp6_matches_both_scope_ids_in_network_byte_order() {
        let src: SocketAddrV6 = "[fe80::1%3]:12345".parse().unwrap();
        let dst: SocketAddrV6 = "[fe80::2%3]:443".parse().unwrap();
        let row = MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: src.ip().octets(),
            dwLocalScopeId: src.scope_id().to_be(),
            dwLocalPort: src.port().to_be().into(),
            ucRemoteAddr: dst.ip().octets(),
            dwRemoteScopeId: dst.scope_id().to_be(),
            dwRemotePort: dst.port().to_be().into(),
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwOwningPid: 81,
        };
        let other = MIB_TCP6ROW_OWNER_PID {
            dwRemoteScopeId: 8u32.to_be(),
            ..row
        };
        assert_eq!(tcp6_owner(&[other], src, dst).unwrap(), None);
        assert_eq!(tcp6_owner(&[other, row], src, dst).unwrap(), Some(81));
    }

    #[test]
    fn reports_stage_and_original_win32_code_without_process_details() {
        let error = lookup_error("OpenProcess", 5);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(lookup_failure(&error), Some(("OpenProcess", 5)));
        assert_eq!(lookup_failure(&io::Error::from_raw_os_error(5)), None);
    }

    #[test]
    fn path_rules_require_the_same_image_as_the_snapshot() {
        let path = PathBuf::from(r"C:\apps\browser.exe");
        assert!(verified_path(path.clone(), "editor.exe").is_err());
        assert_eq!(
            verified_path(path.clone(), "BROWSER.EXE").unwrap(),
            path.to_str().unwrap()
        );
    }
    #[test]
    fn matches_path_of_wildcard_udp_sender() {
        let local = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        local.connect("127.0.0.1:9").unwrap();
        let src = local.local_addr().unwrap();
        let path = WindowsProcessResolver
            .try_resolve_for_rules(src, local.peer_addr().unwrap(), true, &|_| true)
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
                WindowsProcessResolver
                    .try_resolve(src, dst, false)
                    .unwrap()
                    .unwrap(),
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
