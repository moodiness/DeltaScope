//! NVML is optional. Only load the Windows driver copy, never a DLL next to
//! DeltaScope or a program found on PATH. No driver installation or GPU changes.
use super::{failed, guid_shape, hardware, item, SysItem, NVIDIA_UUID, PART};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

const PROVIDER: &str = "NVML";
type Device = *mut c_void;

// nvmlPciInfo_t for nvmlDeviceGetPciInfo_v3, as defined in NVIDIA's nvml.h.
#[repr(C)]
#[derive(Default)]
struct PciInfo {
    legacy: [u8; 16],
    domain: u32,
    bus: u32,
    device: u32,
    device_id: u32,
    subsystem_id: u32,
    bus_id: [u8; 32],
}

fn uuid(bytes: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(&bytes[..bytes.iter().position(|&b| b == 0)?]).ok()?;
    let id = value.strip_prefix("GPU-")?;
    (id.len() == 36 && guid_shape(id) && hardware::clean(id).is_some()).then_some(value)
}

struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

struct Session(unsafe extern "C" fn() -> i32);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { (self.0)() };
    }
}

// One reference to the library spans initialization, all handles and shutdown.
// The v2 index is only an enumeration handle. Prefer the PCI slot for comparisons.
unsafe fn read(lib: &Library, out: &mut Vec<SysItem>) -> Option<()> {
    macro_rules! function {
        ($name:literal, $($arg:ty),*) => {{
            let address = GetProcAddress(lib.0, concat!($name, "\0").as_ptr())?;
            std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "C" fn($($arg),*) -> i32>(address)
        }};
    }
    let init = function!("nvmlInit_v2",);
    let shutdown = function!("nvmlShutdown",);
    let get_count = function!("nvmlDeviceGetCount_v2", *mut u32);
    let get_device = function!("nvmlDeviceGetHandleByIndex_v2", u32, *mut Device);
    let get_uuid = function!("nvmlDeviceGetUUID", Device, *mut u8, u32);
    let get_pci = GetProcAddress(lib.0, c"nvmlDeviceGetPciInfo_v3".as_ptr().cast())
        .map(|f| std::mem::transmute::<_, unsafe extern "C" fn(Device, *mut PciInfo) -> i32>(f));
    if init() != 0 {
        return None;
    }
    let _session = Session(shutdown);
    let mut count = 0;
    if get_count(&mut count) != 0 || count > 256 {
        return None;
    }
    let mut complete = true;
    for index in 0..count {
        let mut device = std::ptr::null_mut();
        let mut bytes = [0u8; 96]; // NVML_DEVICE_UUID_V2_BUFFER_SIZE
        if get_device(index, &mut device) != 0 || device.is_null() || get_uuid(device, bytes.as_mut_ptr(), bytes.len() as u32) != 0 {
            complete = false;
            continue;
        }
        let Some(id) = uuid(&bytes) else {
            complete = false;
            continue;
        };
        let mut pci = PciInfo::default();
        let context = if get_pci.is_some_and(|get| get(device, &mut pci) == 0) {
            format!("PCI {:08X}:{:02X}:{:02X}", pci.domain, pci.bus, pci.device)
        } else {
            format!("NVIDIA adapter {index}")
        };
        let mut it = item(
            "Hardware",
            NVIDIA_UUID,
            &context,
            id,
            "NVML.nvmlDeviceGetUUID",
            PART,
            "GPU UUID reported by the NVIDIA driver, also listed by nvidia-smi -L. The Windows device instance ID describes its connection.",
        );
        it.set("Evidence", "NVIDIA driver");
        out.push(it);
    }
    complete.then_some(())
}

pub(super) fn collect(out: &mut Vec<SysItem>) {
    let lib = unsafe { LoadLibraryExW(windows_sys::core::w!("nvml.dll"), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if lib.is_null() {
        // A PC without NVIDIA hardware normally has no NVML library.
        if !out.iter().any(|it| {
            it.get("Identifier") == Some("GPU device instance ID")
                && it.get("Value").is_some_and(|v| v.to_ascii_uppercase().starts_with(r"PCI\VEN_10DE&"))
        }) {
            return;
        }
    } else if unsafe { read(&Library(lib), out) }.is_some() {
        return;
    }
    let mut gap = failed("Hardware", PROVIDER);
    gap.set("Evidence", "NVIDIA GPU UUID unavailable");
    out.push(gap);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_driver_uuid_is_accepted() {
        let id = "GPU-12345678-9abc-def0-1234-56789abcdef0";
        assert_eq!(uuid(format!("{id}\0ignored").as_bytes()), Some(id));
        assert_eq!(uuid(id.as_bytes()), None);
        for invalid in ["GPU-00000000-0000-0000-0000-000000000000", "GPU-short", "GPU-12345678-9abc-def0-1234-56789abcdefg", &id[4..]] {
            assert_eq!(uuid(format!("{invalid}\0").as_bytes()), None);
        }
    }
}
