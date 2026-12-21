//! Process names for Windows socket owners without opening the process.
//! Cache the OS API choice and scratch storage, never names indexed by PID.
use super::{lookup_error, LookupFailure};
use std::{
    cell::RefCell,
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::OnceLock,
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            GetLastError, RtlNtStatusToDosError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE,
            NO_ERROR, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Registry::{
                RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
                RRF_SUBKEY_WOW6464KEY,
            },
        },
    },
};

type Query = unsafe extern "system" fn(i32, *mut c_void, u32, *mut u32) -> i32;
enum NameSource {
    Basic(Query),
    ToolHelp,
}

pub(super) fn process_name(pid: u32) -> io::Result<String> {
    static SOURCE: OnceLock<NameSource> = OnceLock::new();
    let source = match SOURCE.get() {
        Some(s) => s,
        None => {
            let source = select_source()?;
            SOURCE.get_or_init(|| source)
        }
    };
    match source {
        NameSource::Basic(query) => basic_name(*query, pid),
        NameSource::ToolHelp => toolhelp_name(pid),
    }
}

// Windows SDK winternl.h, SystemBasicProcessInformation (Windows 11 26100.4770).
fn supports_basic(build: u32, revision: u32) -> bool {
    (build, revision) >= (26100, 4770)
}

fn select_source() -> io::Result<NameSource> {
    let key = w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    let mut build = [0u16; 16];
    let mut bytes = size_of::<[u16; 16]>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            w!("CurrentBuildNumber"),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            ptr::null_mut(),
            build.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != NO_ERROR {
        return Err(lookup_error("RegGetValueW_CurrentBuildNumber", status));
    }
    let build: u32 = String::from_utf16(&build)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .trim_end_matches('\0')
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut revision = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            w!("UBR"),
            RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
            ptr::null_mut(),
            ptr::addr_of_mut!(revision).cast(),
            &mut bytes,
        )
    };
    if status != NO_ERROR {
        return Err(lookup_error("RegGetValueW_UBR", status));
    }
    if !supports_basic(build, revision) {
        return Ok(NameSource::ToolHelp);
    }
    // Microsoft specifies run-time linkage for NtQuerySystemInformation.
    // ntdll is loaded for the lifetime of the current process.
    let module = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    if module.is_null() {
        return Err(lookup_error("GetModuleHandleW_ntdll", unsafe {
            GetLastError()
        }));
    }
    let query = unsafe { GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast()) }
        .ok_or_else(|| {
            lookup_error("GetProcAddress_NtQuerySystemInformation", unsafe {
                GetLastError()
            })
        })?;
    Ok(NameSource::Basic(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(query)
    }))
}

fn basic_name(query: Query, pid: u32) -> io::Result<String> {
    const SYSTEM_BASIC_PROCESS_INFORMATION: i32 = 252;
    thread_local! {
        static BUFFER: RefCell<Vec<u64>> = RefCell::new(vec![0; 8192]);
    }
    BUFFER.with_borrow_mut(|buf| {
        loop {
            let capacity = u32::try_from(std::mem::size_of_val(buf.as_slice()))
                .map_err(|_| invalid_table())?;
            let mut written = 0;
            let status = unsafe {
                query(
                    SYSTEM_BASIC_PROCESS_INFORMATION,
                    buf.as_mut_ptr().cast(),
                    capacity,
                    &mut written,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH && written > capacity {
                buf.resize((written as usize).div_ceil(size_of::<u64>()), 0);
                continue;
            }
            if status != 0 {
                let os = unsafe { RtlNtStatusToDosError(status) };
                return Err(io::Error::new(
                    io::Error::from_raw_os_error(os as i32).kind(),
                    LookupFailure {
                        stage: "NtQuerySystemInformation",
                        code: status,
                    },
                ));
            }
            if written > capacity {
                return Err(invalid_table());
            }
            // The buffer is initialized and the returned byte count fits in it.
            let data =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), written as usize) };
            return find_name(data, pid);
        }
    })
}

#[repr(C)]
struct BasicProcess {
    next: u32,
    pid: usize,
    parent: usize,
    sequence: u64,
    name: UNICODE_STRING,
}

fn invalid_table() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Windows basic process information",
    )
}

fn find_name(mut table: &[u8], pid: u32) -> io::Result<String> {
    const HEADER: usize = size_of::<BasicProcess>();
    loop {
        if table.len() < HEADER {
            return Err(invalid_table());
        }
        // All header fields accept arbitrary bit patterns. Validate the offsets
        // before accessing the name, never dereference a pointer from the table.
        let row = unsafe { table.as_ptr().cast::<BasicProcess>().read_unaligned() };
        let end = if row.next == 0 {
            table.len()
        } else {
            row.next as usize
        };
        if !(HEADER..=table.len()).contains(&end) {
            return Err(invalid_table());
        }
        if row.pid == pid as usize {
            let offset = (row.name.Buffer as usize)
                .checked_sub(table.as_ptr() as usize)
                .ok_or_else(invalid_table)?;
            let len = row.name.Length as usize;
            if !(HEADER..=end).contains(&offset)
                || !offset.is_multiple_of(2)
                || len == 0
                || !len.is_multiple_of(2)
                || row.name.Length > row.name.MaximumLength
                || len > end - offset
            {
                return Err(invalid_table());
            }
            let units = table[offset..offset + len]
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]));
            return char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
        if row.next == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                super::OwnerChange::Missing,
            ));
        }
        table = &table[end..];
    }
}

fn toolhelp_name(pid: u32) -> io::Result<String> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(lookup_error("CreateToolhelp32Snapshot", unsafe {
            GetLastError()
        }));
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut row = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut row) } == 0 {
        return Err(lookup_error("Process32FirstW", unsafe { GetLastError() }));
    }
    while row.th32ProcessID != pid {
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut row) } == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_FILES {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    LookupFailure {
                        stage: "Process32NextW",
                        code: code as i32,
                    },
                ));
            }
            return Err(lookup_error("Process32NextW", code));
        }
    }
    let len = row
        .szExeFile
        .iter()
        .position(|&c| c == 0)
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid process snapshot name")
        })?;
    String::from_utf16(&row.szExeFile[..len])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_api_depends_on_windows_revision() {
        assert!(!supports_basic(22631, 6000));
        assert!(!supports_basic(26100, 4769));
        assert!(supports_basic(26100, 4770));
        assert!(supports_basic(26200, 1));
    }

    #[test]
    fn supported_and_toolhelp_lookups_identify_current_process() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let expected = exe.file_name().unwrap().to_str().unwrap();
        assert_eq!(process_name(pid).unwrap(), expected);
        assert_eq!(toolhelp_name(pid).unwrap(), expected);
    }

    #[test]
    fn missing_toolhelp_owner_keeps_original_code() {
        let error = toolhelp_name(u32::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            super::super::lookup_failure(&error),
            Some(("Process32NextW", ERROR_NO_MORE_FILES as i32))
        );
    }

    #[test]
    fn failed_native_query_propagates_original_status() {
        use windows_sys::Win32::Foundation::STATUS_ACCESS_DENIED;
        unsafe extern "system" fn denied(_: i32, _: *mut c_void, _: u32, _: *mut u32) -> i32 {
            STATUS_ACCESS_DENIED
        }
        let error = basic_name(denied, std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            super::super::lookup_failure(&error),
            Some(("NtQuerySystemInformation", STATUS_ACCESS_DENIED))
        );
    }

    #[test]
    fn malformed_native_rows_are_not_missing_processes() {
        let mut bytes = [0u8; size_of::<BasicProcess>()];
        assert_eq!(
            find_name(&bytes[..1], 2).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            find_name(&bytes, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            find_name(&bytes, 1).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        bytes[0] = 1;
        assert_eq!(
            find_name(&bytes, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
