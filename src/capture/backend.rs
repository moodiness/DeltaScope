//! Optional capture providers. Bind only the installed system DLLs, never redistribute them,
//! never enable promiscuous mode or control a machine-wide pktmon.exe session.
use super::*;
use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::{LibraryLoader::*, SystemInformation::GetSystemDirectoryW};

type H = *mut c_void;
struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
impl Library {
    fn load(relative: &str) -> Result<Self, String> {
        let mut path = [0u16; 1024];
        let n = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), 1024) };
        if n == 0 || n >= 1024 {
            return Err("System directory unavailable".into());
        }
        let full = win::wide(&format!("{}\\{}", win::from_wide(&path), relative));
        let module = unsafe { LoadLibraryExW(full.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(format!("{relative} unavailable (Windows error {})", win::last_error()));
        }
        Ok(Self(module))
    }
    unsafe fn symbol<T: Copy>(&self, name: &'static [u8]) -> Result<T, String> {
        let ptr = GetProcAddress(self.0, name.as_ptr()).ok_or_else(|| format!("Missing API {}", String::from_utf8_lossy(name)))?;
        Ok(std::mem::transmute_copy(&ptr))
    }
}
macro_rules! api {
    ($lib:expr,$fn:ident,$ty:ty) => {
        unsafe { $lib.symbol::<$ty>(concat!(stringify!($fn), "\0").as_bytes())? }
    };
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub engine: String,
    pub name: String,
    pub key: String,
}
fn hr(v: i32, op: &str) -> Result<(), String> {
    if v < 0 {
        Err(format!("Pktmon {op} failed (0x{:08X}). Check administrator rights and Windows version.", v as u32))
    } else {
        Ok(())
    }
}
struct Pkt {
    _lib: Library,
    handle: H,
    session: H,
    stream: H,
    active: unsafe extern "system" fn(H, u8) -> i32,
    close: unsafe extern "system" fn(H),
    end: unsafe extern "system" fn(H),
    release: unsafe extern "system" fn(H),
}
impl Drop for Pkt {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.active)(self.session, 0);
            }
            if !self.stream.is_null() {
                (self.close)(self.stream);
            }
            if !self.session.is_null() {
                (self.end)(self.session);
            }
            (self.release)(self.handle);
        }
    }
}
#[repr(C)]
struct Stream {
    ctx: H,
    event: extern "system" fn(H, H, u32),
    data: unsafe extern "system" fn(H, *const Descriptor),
    multiplier: u16,
    truncate: u16,
}
#[repr(C)]
struct Descriptor {
    data: *const u8,
    len: u32,
    metadata: u32,
    packet: u32,
    size: u32,
    missed_write: u32,
    missed_read: u32,
}
#[repr(C)]
#[derive(Copy, Clone)]
struct Metadata {
    group: u64,
    number: u16,
    appearance: u16,
    direction: u16,
    kind: u16,
    component: u16,
    edge: u16,
    reserved: u16,
    drop_reason: u32,
    drop_location: u32,
    processor: u16,
    utc: u64,
}
extern "system" fn status(ctx: H, _: H, kind: u32) {
    if kind == 2 && !ctx.is_null() {
        unsafe { &*(ctx as *const Sink) }.failed.store(true, Relaxed);
    }
}
unsafe extern "system" fn data(ctx: H, desc: *const Descriptor) {
    if ctx.is_null() || desc.is_null() {
        return;
    }
    let s = &*(ctx as *const Sink);
    let d = &*desc;
    s.loss.fetch_add(d.missed_write as u64 + d.missed_read as u64, Relaxed);
    if d.data.is_null() || d.len > 1_048_576 || d.size == 0 {
        return;
    }
    let data = std::slice::from_raw_parts(d.data, d.len as usize);
    let Some(m) = data.get(d.metadata as usize..).filter(|v| v.len() >= size_of::<Metadata>()) else {
        s.unknown.fetch_add(1, Relaxed);
        return;
    };
    let meta = std::ptr::read_unaligned(m.as_ptr().cast::<Metadata>());
    let link = match meta.kind {
        1 => 1,
        3 => 101,
        _ => {
            s.unknown.fetch_add(1, Relaxed);
            return;
        }
    };
    let Some(packet) = data.get(d.packet as usize..) else { return };
    let n = packet.len().min(d.size as usize);
    s.offer(meta.utc, link, d.size, &packet[..n]);
}
impl Pkt {
    fn new() -> Result<Self, String> {
        let lib = Library::load("PktMonApi.dll")?;
        let init = api!(lib, PacketMonitorInitialize, unsafe extern "system" fn(u32, H, *mut H) -> i32);
        let release = api!(lib, PacketMonitorUninitialize, unsafe extern "system" fn(H));
        let active = api!(lib, PacketMonitorSetSessionActive, unsafe extern "system" fn(H, u8) -> i32);
        let close = api!(lib, PacketMonitorCloseRealtimeStream, unsafe extern "system" fn(H));
        let end = api!(lib, PacketMonitorCloseSessionHandle, unsafe extern "system" fn(H));
        let mut handle = null_mut();
        hr(unsafe { init(0x10000, null_mut(), &mut handle) }, "initialize")?;
        Ok(Self { _lib: lib, handle, session: null_mut(), stream: null_mut(), active, close, end, release })
    }
    fn sources(&self, mut visit: impl FnMut(Interface, H) -> Result<(), String>) -> Result<(), String> {
        let enumerate = api!(self._lib, PacketMonitorEnumDataSources, unsafe extern "system" fn(H, u32, u8, usize, *mut usize, H) -> i32);
        let mut size = 0;
        unsafe {
            enumerate(self.handle, 0, 0, 0, &mut size, null_mut());
        }
        if !(8..=16_777_216).contains(&size) {
            return Err("Pktmon reported no capture sources".into());
        }
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        hr(unsafe { enumerate(self.handle, 0, 0, size, &mut size, buf.as_mut_ptr().cast()) }, "enumerate")?;
        let count = buf[0] as u32 as usize;
        let entries = buf.get(1..=count).ok_or("Malformed Pktmon source list")?;
        let base = buf.as_ptr() as usize;
        let end = base + std::mem::size_of_val(buf.as_slice());
        for (index, &ptr) in entries.iter().enumerate() {
            // The specification is opaque except for its documented Kind and WCHAR Name prefix.
            if ptr < base || ptr.saturating_add(6) > end || ptr % 2 != 0 {
                continue;
            }
            let name = unsafe { std::slice::from_raw_parts((ptr + 4) as *const u16, ((end - ptr - 4) / 2).min(128)) };
            let text = win::from_wide(name);
            let name = if text.is_empty() { format!("Component {}", index + 1) } else { text };
            visit(Interface { engine: "Pktmon".into(), key: format!("{index}:{name}"), name }, ptr as H)?;
        }
        Ok(())
    }
    fn start(&mut self, iface: &Interface, sink: &Sink) -> Result<(), String> {
        let create = api!(self._lib, PacketMonitorCreateLiveSession, unsafe extern "system" fn(H, *const u16, *mut H) -> i32);
        let stream = api!(self._lib, PacketMonitorCreateRealtimeStream, unsafe extern "system" fn(H, *const Stream, *mut H) -> i32);
        let add = api!(self._lib, PacketMonitorAddSingleDataSourceToSession, unsafe extern "system" fn(H, H) -> i32);
        let attach = api!(self._lib, PacketMonitorAttachOutputToSession, unsafe extern "system" fn(H, H) -> i32);
        let name = win::wide(&format!("DeltaScope-{}-{}", std::process::id(), win::filetime_now()));
        hr(unsafe { create(self.handle, name.as_ptr(), &mut self.session) }, "create session")?;
        let mut found = false;
        self.sources(|i, spec| {
            if &i == iface {
                hr(unsafe { add(self.session, spec) }, "select source")?;
                found = true;
            }
            Ok(())
        })?;
        if !found {
            return Err("Interface changed • refresh the list".into());
        }
        let opt = Stream { ctx: (sink as *const Sink).cast_mut().cast(), event: status, data, multiplier: 10, truncate: 9000 };
        hr(unsafe { stream(self.handle, &opt, &mut self.stream) }, "open stream")?;
        hr(unsafe { attach(self.session, self.stream) }, "attach stream")?;
        hr(unsafe { (self.active)(self.session, 1) }, "activate")
    }
}
#[repr(C)]
struct Device {
    next: *const Self,
    name: *const c_char,
    description: *const c_char,
}
#[repr(C)]
struct Header {
    secs: i32,
    usecs: i32,
    cap: u32,
    len: u32,
}
struct Npcap {
    _lib: Library,
    handle: H,
    close: unsafe extern "C" fn(H),
}
impl Drop for Npcap {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.close)(self.handle) }
        }
    }
}
impl Npcap {
    fn new() -> Result<Self, String> {
        let lib = Library::load(r"Npcap\wpcap.dll")?;
        let close = api!(lib, pcap_close, unsafe extern "C" fn(H));
        Ok(Self { _lib: lib, handle: null_mut(), close })
    }
    fn sources(&self, out: &mut Vec<Interface>) -> Result<(), String> {
        let list = api!(self._lib, pcap_findalldevs, unsafe extern "C" fn(*mut *const Device, *mut c_char) -> i32);
        let free = api!(self._lib, pcap_freealldevs, unsafe extern "C" fn(*const Device));
        let mut err = [0; 256];
        let mut first = null();
        unsafe {
            if list(&mut first, err.as_mut_ptr()) != 0 {
                return Err(CStr::from_ptr(err.as_ptr()).to_string_lossy().into());
            }
            let mut item = first;
            while let Some(dev) = item.as_ref() {
                let key = CStr::from_ptr(dev.name).to_string_lossy().into_owned();
                let name =
                    if dev.description.is_null() { key.clone() } else { CStr::from_ptr(dev.description).to_string_lossy().into_owned() };
                out.push(Interface { engine: "Npcap".into(), name, key });
                item = dev.next;
            }
            if !first.is_null() {
                free(first);
            }
        }
        Ok(())
    }
    fn run(&mut self, iface: &Interface, s: &Sink) -> Result<(), String> {
        let open = api!(self._lib, pcap_open_live, unsafe extern "C" fn(*const c_char, i32, i32, i32, *mut c_char) -> H);
        let next = api!(self._lib, pcap_next_ex, unsafe extern "C" fn(H, *mut *const Header, *mut *const u8) -> i32);
        let link = api!(self._lib, pcap_datalink, unsafe extern "C" fn(H) -> i32);
        let async_mode = api!(self._lib, pcap_setnonblock, unsafe extern "C" fn(H, i32, *mut c_char) -> i32);
        let stats = api!(self._lib, pcap_stats, unsafe extern "C" fn(H, *mut u32) -> i32);
        let name = CString::new(iface.key.as_bytes()).map_err(|e| e.to_string())?;
        let mut err = [0; 256];
        let mut last = Instant::now();
        unsafe {
            self.handle = open(name.as_ptr(), 262144, 0, 20, err.as_mut_ptr());
            if self.handle.is_null() || async_mode(self.handle, 1, err.as_mut_ptr()) != 0 {
                return Err(CStr::from_ptr(err.as_ptr()).to_string_lossy().into());
            }
            let link = match link(self.handle) {
                12 => 101,
                0 => 0,
                1 => 1,
                108 => 108,
                v => return Err(format!("Unsupported link type {v}")),
            };
            let update_loss = || {
                let mut counts = [0u32; 16];
                if stats(self.handle, counts.as_mut_ptr()) == 0 {
                    s.backend_drops.store(counts[1] as u64 + counts[2] as u64, Relaxed);
                }
            };
            while !s.stop.load(Relaxed) {
                if last.elapsed() >= Duration::from_secs(1) {
                    update_loss();
                    last = Instant::now();
                }
                let mut h = null();
                let mut bytes = null();
                match next(self.handle, &mut h, &mut bytes) {
                    0 => std::thread::sleep(Duration::from_millis(3)),
                    1 if !h.is_null() && !bytes.is_null() => {
                        let h = &*h;
                        if h.cap > 262144 || h.secs < 0 || !(0..1000000).contains(&h.usecs) {
                            continue;
                        }
                        let utc = UNIX_EPOCH_FT + h.secs as u64 * 10_000_000 + h.usecs as u64 * 10;
                        s.offer(utc, link, h.len, std::slice::from_raw_parts(bytes, h.cap as usize));
                    }
                    _ => {
                        update_loss();
                        return Err("Npcap stream stopped".into());
                    }
                }
            }
            update_loss();
        }
        Ok(())
    }
}
pub fn interfaces() -> (Vec<Interface>, Vec<String>) {
    let mut list = vec![];
    let mut issues = vec![];
    if let Err(e) = Pkt::new().and_then(|p| {
        p.sources(|iface, _| {
            list.push(iface);
            Ok(())
        })
    }) {
        issues.push(e)
    }
    if let Err(e) = Npcap::new().and_then(|n| n.sources(&mut list)) {
        issues.push(e)
    }
    (list, issues)
}
pub(super) fn run(iface: &Interface, sink: &Sink) -> Result<(), String> {
    match iface.engine.as_str() {
        "Pktmon" => {
            let mut pkt = Pkt::new()?;
            pkt.start(iface, sink)?;
            while !sink.stop.load(Relaxed) {
                if sink.failed.load(Relaxed) {
                    return Err("Pktmon reported a fatal stream error".into());
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Ok(())
        }
        "Npcap" => Npcap::new()?.run(iface, sink),
        _ => Err("Unknown packet source".into()),
    }
}
