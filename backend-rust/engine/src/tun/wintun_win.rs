use super::TunDevice;
use crate::dialer::BoxFuture;
use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, ptr, slice};
use tokio::sync::Notify;
use windows_sys::Win32::System::Threading::{
    CloseThreadpoolWait, CreateThreadpoolWait, SetThreadpoolWait, WaitForThreadpoolWaitCallbacks,
    PTP_CALLBACK_INSTANCE, PTP_WAIT,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HMODULE},
    System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    },
};

type Handle = *mut c_void;
type Create =
    unsafe extern "system" fn(*const u16, *const u16, *const windows_sys::core::GUID) -> Handle;
type Open = unsafe extern "system" fn(*const u16) -> Handle;
type Start = unsafe extern "system" fn(Handle, u32) -> Handle;
type Close = unsafe extern "system" fn(Handle);
type Receive = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type Allocate = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type Packet = unsafe extern "system" fn(Handle, *mut u8);
struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}
struct Api {
    create: Create,
    open: Open,
    start: Start,
    close: Close,
    end: Close,
    recv: Receive,
    read_event: unsafe extern "system" fn(Handle) -> Handle,
    release: Packet,
    allocate: Allocate,
    send: Packet,
    _library: Library,
}
impl Api {
    fn load() -> io::Result<Self> {
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}: {}", path.display(), io::Error::last_os_error()),
            ));
        }
        let library = Library(module);
        macro_rules! symbol {
            ($name:literal,$ty:ty) => {{
                let raw = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(|| {
                        io::Error::other(format!("{}: {}", $name, io::Error::last_os_error()))
                    })?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(raw) }
            }};
        }
        Ok(Self {
            create: symbol!("WintunCreateAdapter", Create),
            open: symbol!("WintunOpenAdapter", Open),
            start: symbol!("WintunStartSession", Start),
            end: symbol!("WintunEndSession", Close),
            close: symbol!("WintunCloseAdapter", Close),
            recv: symbol!("WintunReceivePacket", Receive),
            read_event: symbol!(
                "WintunGetReadWaitEvent",
                unsafe extern "system" fn(Handle) -> Handle
            ),
            release: symbol!("WintunReleaseReceivePacket", Packet),
            allocate: symbol!("WintunAllocateSendPacket", Allocate),
            send: symbol!("WintunSendPacket", Packet),
            _library: library,
        })
    }
}
pub struct WintunDevice {
    api: Api,
    adapter: Handle,
    session: Handle,
    read_wait: PTP_WAIT,
    wait_armed: bool,
    readable: Box<Notify>,
}
unsafe extern "system" fn wake_receiver(
    _: PTP_CALLBACK_INSTANCE,
    context: *mut c_void,
    _: PTP_WAIT,
    _: u32,
) {
    // The boxed Notify outlives all callbacks, including during cancellation.
    unsafe { &*context.cast::<Notify>() }.notify_one();
}
// Wintun packet APIs are thread-safe. The session and module outlive every borrowed packet.
unsafe impl Send for WintunDevice {}
unsafe impl Sync for WintunDevice {}
impl WintunDevice {
    pub fn open(name: &str) -> io::Result<Self> {
        Self::start(name, false)
    }
    pub fn create(name: &str) -> io::Result<Self> {
        Self::start(name, true)
    }
    fn start(name: &str, create: bool) -> io::Result<Self> {
        if name.is_empty() || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid adapter name",
            ));
        }
        let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        let api = Api::load()?;
        let tunnel_type: Vec<_> = "SmartVPN".encode_utf16().chain(Some(0)).collect();
        let adapter = unsafe {
            if create {
                (api.create)(name.as_ptr(), tunnel_type.as_ptr(), ptr::null())
            } else {
                (api.open)(name.as_ptr())
            }
        };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let session = unsafe { (api.start)(adapter, 0x400000) };
        if session.is_null() {
            let err = io::Error::last_os_error();
            unsafe { (api.close)(adapter) };
            return Err(err);
        }
        let mut readable = Box::new(Notify::new());
        let read_wait = unsafe {
            CreateThreadpoolWait(
                Some(wake_receiver),
                ptr::from_mut(&mut *readable).cast(),
                ptr::null(),
            )
        };
        if read_wait == 0 {
            let err = io::Error::last_os_error();
            unsafe {
                (api.end)(session);
                (api.close)(adapter);
            }
            return Err(err);
        }
        Ok(Self {
            api,
            adapter,
            session,
            read_wait,
            wait_armed: false,
            readable,
        })
    }
    fn receive(&self) -> io::Result<Vec<u8>> {
        let mut size = 0;
        let p = unsafe { (self.api.recv)(self.session, &mut size) };
        if p.is_null() {
            return Err(io::Error::last_os_error());
        }
        let packet = unsafe { slice::from_raw_parts(p, size as usize).to_vec() };
        unsafe { (self.api.release)(self.session, p) };
        Ok(packet)
    }
}
impl Drop for WintunDevice {
    fn drop(&mut self) {
        unsafe {
            SetThreadpoolWait(self.read_wait, ptr::null_mut(), ptr::null());
            WaitForThreadpoolWaitCallbacks(self.read_wait, 1);
            CloseThreadpoolWait(self.read_wait);
            if !self.session.is_null() {
                (self.api.end)(self.session);
            }
            (self.api.close)(self.adapter)
        }
    }
}
impl TunDevice for WintunDevice {
    fn restart_io(&mut self) -> io::Result<()> {
        // No pump is borrowing the device. Retire callbacks before the wait
        // event and its session, keeping the adapter (routes and DNS) alive.
        unsafe {
            SetThreadpoolWait(self.read_wait, ptr::null_mut(), ptr::null());
            WaitForThreadpoolWaitCallbacks(self.read_wait, 1);
            self.wait_armed = false;
            if !self.session.is_null() {
                (self.api.end)(self.session);
            }
            self.session = (self.api.start)(self.adapter, 0x400000);
            if self.session.is_null() {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn recv_packet(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
        Box::pin(async {
            loop {
                match self.receive() {
                    Err(e) if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) => {
                        wait_readable(&mut self.wait_armed, &self.readable, || unsafe {
                            let event = (self.api.read_event)(self.session);
                            SetThreadpoolWait(self.read_wait, event, ptr::null());
                        })
                        .await;
                    }
                    result => return result,
                }
            }
        })
    }
    fn send_packet<'a>(&'a self, pkt: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            if pkt.len() > 65535 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "oversized Wintun packet",
                ));
            }
            let p = unsafe { (self.api.allocate)(self.session, pkt.len() as u32) };
            if p.is_null() {
                return send_allocation_error(io::Error::last_os_error());
            }
            unsafe {
                ptr::copy_nonoverlapping(pkt.as_ptr(), p, pkt.len());
                (self.api.send)(self.session, p)
            };
            Ok(())
        })
    }
}

fn wait_readable<'a>(
    armed: &'a mut bool,
    readable: &'a Notify,
    arm: impl FnOnce(),
) -> impl std::future::Future<Output = ()> + 'a {
    // Only recv_packet owns this flag. Keep the one-shot wait armed across select! cancellation.
    if !*armed {
        arm();
        *armed = true;
    }
    // notify_one retains a permit even if the sole receiver is between polls.
    async move {
        readable.notified().await;
        *armed = false;
    }
}

fn send_allocation_error(err: io::Error) -> io::Result<()> {
    if err.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
        Ok(()) // The send ring is full. Drop just this datagram.
    } else {
        Err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::poll;
    use std::cell::Cell;
    use windows_sys::Win32::Foundation::ERROR_HANDLE_EOF;

    #[test]
    fn only_send_ring_overflow_drops_the_packet() {
        send_allocation_error(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32)).unwrap();
        let err = send_allocation_error(io::Error::from_raw_os_error(ERROR_HANDLE_EOF as i32))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(ERROR_HANDLE_EOF as i32));
    }

    #[tokio::test]
    async fn cancelled_receiver_preserves_one_shot_wait_and_notification() {
        let readable = Notify::new();
        let mut armed = false;
        let arms = Cell::new(0);
        let arm = || arms.set(arms.get() + 1);
        for _ in 0..8 {
            assert!(poll!(Box::pin(wait_readable(&mut armed, &readable, arm))).is_pending());
        }
        {
            let mut wait = Box::pin(wait_readable(&mut armed, &readable, arm));
            assert!(poll!(&mut wait).is_pending());
            readable.notify_one();
            // select! takes another branch after the callback wakes this waiter.
        }
        assert!(poll!(Box::pin(wait_readable(&mut armed, &readable, arm))).is_ready());
        assert_eq!(arms.get(), 1);
        assert!(poll!(Box::pin(wait_readable(&mut armed, &readable, arm))).is_pending());
        assert_eq!(arms.get(), 2);
    }
}
