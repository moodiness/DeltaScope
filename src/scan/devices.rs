//! The devices connected to the PC, now or before: USB keys and disks, phones, cameras, keyboards
//! and mice, headsets, monitors, printers... Windows shows a device as several parts (a USB key
//! is a USB device, a disk, a volume...) that it groups in a "container": one item per container,
//! with when the device was first installed, last connected and last removed. The parts of the PC
//! itself (its own container) are left out: their drivers are in Drivers.
//!
//! Windows keeps a device after it is unplugged, until it is uninstalled. Read without
//! administrator rights.

use std::collections::BTreeMap;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
    SetupDiGetDevicePropertyW, SetupDiOpenDevRegKey, DICS_FLAG_GLOBAL, DIGCF_ALLCLASSES, DIREG_DEV, HDEVINFO, SP_DEVINFO_DATA,
};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegQueryValueExW, KEY_READ};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_BusReportedDeviceDesc, DEVPKEY_Device_Class, DEVPKEY_Device_ContainerId, DEVPKEY_Device_DeviceDesc,
    DEVPKEY_Device_FirstInstallDate, DEVPKEY_Device_FriendlyName, DEVPKEY_Device_HardwareIds, DEVPKEY_Device_CompatibleIds, DEVPKEY_Device_IsPresent, DEVPKEY_Device_LastArrivalDate,
    DEVPKEY_Device_LastRemovalDate, DEVPKEY_Device_Manufacturer, DEVPKEY_Device_Service,
};
use windows_sys::Win32::Foundation::{DEVPROPKEY, INVALID_HANDLE_VALUE};

use crate::model::{SysItem, UNREADABLE};
use crate::text;

/// The container of the PC itself.
const LOCAL_MACHINE: &str = "{00000000-0000-0000-FFFF-FFFFFFFFFFFF}";
/// Device parts read at most.
const MAX_PARTS: u32 = 50_000;

/// Properties of a device item.
pub const KIND: &str = "Kind";
pub const FIRST_INSTALLED: &str = "First installed";
pub const LAST_CONNECTED: &str = "Last connected";
pub const LAST_REMOVED: &str = "Last removed";
pub const CONNECTED: &str = "Connected now";

/// The identifying properties of one Plug and Play device node.
pub(super) struct Identifiers {
    pub name: String,
    pub instance: String,
    pub container: String,
    pub usb_serial: String,
    pub hardware: String,
    pub compatible: String,
    pub properties: Vec<IdProperty>,
}

/// Internal devices share the PC's own container. Include those here as well.
pub(super) fn identifiers() -> Option<Vec<Identifiers>> {
    let parts = unsafe { read_parts(true) }?;
    Some(parts.into_iter().filter(|p| !p.instance.is_empty()).map(|p| Identifiers {
        usb_serial: serial(&p.instance).unwrap_or_default(),
        name: if p.reported.is_empty() { p.name } else { p.reported },
        instance: p.instance,
        container: p.container,
        hardware: p.hardware,
        compatible: p.compatible,
        properties: p.properties,
    }).collect())
}

/// One part of a device (a device node).
#[derive(Clone, Debug, Default)]
struct Part {
    instance: String,
    container: String,
    class: String,
    /// Friendly name, or description
    name: String,
    /// The name the device gives itself
    reported: String,
    manufacturer: String,
    service: String,
    hardware: String,
    compatible: String,
    properties: Vec<IdProperty>,
    first: u64,
    arrived: u64,
    removed: u64,
    present: bool,
}

/// Every device connected now or before, keyed "name {container}".
pub fn devices() -> Vec<SysItem> {
    match unsafe { read_parts(false) } {
        Some(parts) => items(parts),
        None => {
            let mut it = SysItem::new("devices", UNREADABLE);
            it.set("Reason", "Windows did not list its devices");
            vec![it]
        }
    }
}

struct DevInfo(HDEVINFO);

impl Drop for DevInfo {
    fn drop(&mut self) {
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

unsafe fn read_parts(all: bool) -> Option<Vec<Part>> {
    // Every class, present or not
    let set = SetupDiGetClassDevsW(null(), null(), null_mut(), DIGCF_ALLCLASSES);
    if set == INVALID_HANDLE_VALUE as HDEVINFO {
        return None;
    }
    let set = DevInfo(set);
    let mut parts = Vec::new();
    for index in 0..MAX_PARTS {
        let mut data: SP_DEVINFO_DATA = std::mem::zeroed();
        data.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
        if SetupDiEnumDeviceInfo(set.0, index, &mut data) == 0 {
            break;
        }
        let prop = |key: &DEVPROPKEY| property(set.0, &data, key);
        let container = prop(&DEVPKEY_Device_ContainerId).map(|v| guid(&v)).unwrap_or_default();
        if !all && (container.is_empty() || container == LOCAL_MACHINE) {
            continue;
        }
        let text = |key: &DEVPROPKEY| prop(key).map(|v| string(&v)).unwrap_or_default();
        if all {
            // Avoid asking every device for its timeline a second time.
            let instance = instance_id(set.0, &data);
            let mut properties = identifying_properties(&prop);
            if instance.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("DISPLAY\\")) {
                if let Some(edid) = monitor_edid(set.0, &data) {
                    if let Some(number) = edid_serial(&edid) {
                        properties.push(IdProperty { label: "EDID numeric serial", source: "EDID bytes 12–15", value: number.to_string(),
                            purpose: "Numeric display serial. A monitor can also supply a separate text serial." });
                    }
                }
            }
            parts.push(Part {
                instance,
                properties,
                container,
                name: Some(text(&DEVPKEY_Device_FriendlyName)).filter(|n| !n.is_empty()).unwrap_or_else(|| text(&DEVPKEY_Device_DeviceDesc)),
                reported: text(&DEVPKEY_Device_BusReportedDeviceDesc),
                hardware: prop(&DEVPKEY_Device_HardwareIds).map(|v| crate::win::utf16_multi(&v).join(" | ")).unwrap_or_default(),
                compatible: prop(&DEVPKEY_Device_CompatibleIds).map(|v| crate::win::utf16_multi(&v).join(" | ")).unwrap_or_default(),
                ..Default::default()
            });
            continue;
        }
        let time = |key: &DEVPROPKEY| prop(key).map(|v| filetime(&v)).unwrap_or(0);
        let name = Some(text(&DEVPKEY_Device_FriendlyName)).filter(|n| !n.is_empty()).unwrap_or_else(|| text(&DEVPKEY_Device_DeviceDesc));
        let class = text(&DEVPKEY_Device_Class);
        // A monitor names itself in its EDID; Windows calls most of them "Generic PnP Monitor"
        let reported = if class.eq_ignore_ascii_case("Monitor") {
            monitor_name(set.0, &data).unwrap_or_default()
        } else {
            text(&DEVPKEY_Device_BusReportedDeviceDesc)
        };
        parts.push(Part {
            instance: instance_id(set.0, &data),
            container,
            class,
            name,
            reported,
            manufacturer: text(&DEVPKEY_Device_Manufacturer),
            service: text(&DEVPKEY_Device_Service),
            hardware: String::new(),
            compatible: String::new(),
            properties: Vec::new(),
            first: time(&DEVPKEY_Device_FirstInstallDate),
            arrived: time(&DEVPKEY_Device_LastArrivalDate),
            removed: time(&DEVPKEY_Device_LastRemovalDate),
            present: prop(&DEVPKEY_Device_IsPresent).is_some_and(|v| v.first().is_some_and(|b| *b != 0)),
        });
    }
    Some(parts)
}

unsafe fn property(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<Vec<u8>> {
    let (mut ty, mut size) = (0u32, 0u32);
    SetupDiGetDevicePropertyW(set, data, key, &mut ty, null_mut(), 0, &mut size, 0);
    if size == 0 || size > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    (SetupDiGetDevicePropertyW(set, data, key, &mut ty, buf.as_mut_ptr(), size, null_mut(), 0) != 0).then_some(buf)
}

/// The model name a monitor gives in its EDID, which Windows keeps in the registry key of the
/// device.
unsafe fn monitor_name(set: HDEVINFO, data: &SP_DEVINFO_DATA) -> Option<String> {
    edid_name(&monitor_edid(set, data)?)
}

unsafe fn monitor_edid(set: HDEVINFO, data: &SP_DEVINFO_DATA) -> Option<Vec<u8>> {
    let key = SetupDiOpenDevRegKey(set, data, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
    if key == INVALID_HANDLE_VALUE || key.is_null() {
        return None;
    }
    let mut buf = vec![0u8; 1024];
    let mut size = buf.len() as u32;
    let name: Vec<u16> = "EDID\0".encode_utf16().collect();
    let rc = RegQueryValueExW(key, name.as_ptr(), null(), null_mut(), buf.as_mut_ptr(), &mut size);
    RegCloseKey(key);
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    Some(buf)
}

fn edid_serial(edid: &[u8]) -> Option<u32> {
    let base = edid.get(..128)?;
    if !base.starts_with(&[0,255,255,255,255,255,255,0]) || base.iter().fold(0u8, |a,b| a.wrapping_add(*b)) != 0 {
        return None;
    }
    let serial = u32::from_le_bytes(base[12..16].try_into().ok()?);
    (!matches!(serial, 0 | u32::MAX)).then_some(serial)
}

#[derive(Clone, Debug)]
pub(super) struct IdProperty {
    pub label: &'static str,
    pub source: &'static str,
    pub value: String,
    pub purpose: &'static str,
}

fn identifying_properties(read: &impl Fn(&DEVPROPKEY) -> Option<Vec<u8>>) -> Vec<IdProperty> {
    use windows_sys::Win32::Devices::Properties::*;
    let mut ids = Vec::new();
    let mut add = |key: &DEVPROPKEY, source, label, purpose, decode: fn(&[u8]) -> String| {
        if let Some(raw) = read(key) {
            let value = decode(&raw);
            if !value.is_empty() && value != "{00000000-0000-0000-0000-000000000000}" {
                ids.push(IdProperty {label, source, value, purpose});
            }
        }
    };
    add(&DEVPKEY_Device_ClassGuid, "DEVPKEY_Device_ClassGuid", "Device class GUID",
        "Setup class shared by devices that install in the same way.", guid);
    add(&DEVPKEY_Device_BusTypeGuid, "DEVPKEY_Device_BusTypeGuid", "Bus type GUID",
        "Identifies a bus type, not an individual device.", guid);
    add(&DEVPKEY_Device_Parent, "DEVPKEY_Device_Parent", "Parent instance ID",
        "Instance of the parent device in the Windows device tree.", string);
    add(&DEVPKEY_Device_LocationPaths, "DEVPKEY_Device_LocationPaths", "Device location paths",
        "Positions on the hardware bus. Connecting to another port can change this list.", |v| crate::win::utf16_multi(v).join(" | "));
    add(&DEVPKEY_Device_MatchingDeviceId, "DEVPKEY_Device_MatchingDeviceId", "Driver match ID",
        "Hardware or compatible ID Windows used to select the installed driver.", string);
    add(&DEVPKEY_Device_Driver, "DEVPKEY_Device_Driver", "Device driver key",
        "Registry key associated with this device's driver in this installation.", string);
    ids
}

/// The monitor name descriptor (tag 0xFC) of an EDID base block.
fn edid_name(edid: &[u8]) -> Option<String> {
    [54usize, 72, 90, 108].iter().find_map(|&at| {
        let d = edid.get(at..at + 18)?;
        if d[0] != 0 || d[1] != 0 || d[3] != 0xFC {
            return None;
        }
        let text: String = d[5..].iter().take_while(|b| **b != 0x0A && **b != 0).map(|b| *b as char).collect();
        Some(text.trim().to_string()).filter(|t| !t.is_empty())
    })
}

unsafe fn instance_id(set: HDEVINFO, data: &SP_DEVINFO_DATA) -> String {
    let mut buf = [0u16; 1024];
    let mut needed = 0u32;
    if SetupDiGetDeviceInstanceIdW(set, data, buf.as_mut_ptr(), buf.len() as u32, &mut needed) == 0 {
        return String::new();
    }
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn string(v: &[u8]) -> String {
    let w: Vec<u16> = v.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|c| *c != 0).collect();
    String::from_utf16_lossy(&w).trim().to_string()
}

fn filetime(v: &[u8]) -> u64 {
    v.get(..8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or_default()))
}

pub(super) fn guid(v: &[u8]) -> String {
    let Some(b) = v.get(..16) else { return String::new() };
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// What a part tells of the device, and how well it names the device (lower is better).
fn kind_of(p: &Part) -> (Option<&'static str>, u8) {
    if p.service.to_ascii_lowercase().starts_with("usbhub") {
        return (Some("USB hub"), 4);
    }
    match p.class.to_ascii_lowercase().as_str() {
        "diskdrive" | "cdrom" => (Some("storage"), 0),
        "wpd" => (Some("portable device"), 1),
        "volume" => (Some("storage"), 6),
        "bluetooth" => (Some("Bluetooth"), 1),
        "monitor" => (Some("monitor"), 1),
        "printer" | "printqueue" => (Some("printer"), 1),
        "image" | "camera" => (Some("camera"), 2),
        "audioendpoint" | "media" => (Some("audio"), 2),
        "keyboard" => (Some("keyboard"), 3),
        "mouse" => (Some("mouse"), 3),
        "net" => (Some("network adapter"), 2),
        "smartcardreader" | "smartcard" => (Some("smart card"), 2),
        "biometric" => (Some("fingerprint reader"), 2),
        "ports" | "modem" => (Some("serial port"), 3),
        "hidclass" => (Some("input device"), 5),
        _ => (None, 4),
    }
}

/// Names Windows gives many devices, which say little of this one.
fn generic(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.is_empty()
        || n.starts_with("usb ")
        || n.starts_with("hid")
        || n.starts_with("generic ")
        || n.starts_with("microsoft bluetooth")
        || n.starts_with("bluetooth le generic")
        || n.contains("composite device")
        || n.contains("mass storage")
        || n.contains("input device")
        || n.contains("hands-free")
        || n.contains("generic attribute")
        || n.contains("device information service")
        || (n.len() == 3 && n.ends_with(":\\"))
}

/// The serial number of a USB device, from the instance ID of its USB or USB storage part, when
/// the device gives one (Windows makes up IDs with "&" for the others).
fn serial(instance: &str) -> Option<String> {
    let upper = instance.to_ascii_uppercase();
    let last = instance.rsplit('\\').next()?;
    let s = if upper.starts_with("USBSTOR\\") {
        last.strip_suffix("&0").unwrap_or(last)
    } else if upper.starts_with("USB\\VID_") && !last.contains('&') {
        last
    } else {
        return None;
    };
    (s.len() >= 4 && !s.contains('&')).then(|| s.to_string())
}

/// "VID_0781&PID_5581" from "USB\VID_0781&PID_5581\..."
fn usb_id(instance: &str) -> Option<String> {
    let rest = instance.get(4..).filter(|_| instance.to_ascii_uppercase().starts_with("USB\\VID_"))?;
    let id = rest.split('\\').next()?;
    let id: String = id.split('&').take(2).collect::<Vec<_>>().join("&");
    (id.len() == 17).then(|| id.to_ascii_uppercase())
}

fn items(parts: Vec<Part>) -> Vec<SysItem> {
    let mut by_container: BTreeMap<String, Vec<Part>> = BTreeMap::new();
    for p in parts {
        by_container.entry(p.container.clone()).or_default().push(p);
    }
    by_container.into_iter().map(|(container, parts)| item(&container, parts)).collect()
}

fn item(container: &str, mut parts: Vec<Part>) -> SysItem {
    // The part that names the device best: by class, then a name of its own, then a stable order
    parts.sort_by(|a, b| {
        let rank = |p: &Part| (kind_of(p).1, generic(&p.name) && generic(&p.reported), p.instance.to_ascii_uppercase());
        rank(a).cmp(&rank(b))
    });
    let name = parts
        .iter()
        .flat_map(|p| [&p.reported, &p.name])
        .find(|n| !generic(n))
        .or_else(|| parts.iter().map(|p| &p.name).find(|n| !n.is_empty()))
        .cloned()
        .unwrap_or_else(|| "Unknown device".into());
    let mut kinds: Vec<&str> = parts.iter().filter_map(|p| kind_of(p).0).collect();
    kinds.sort_unstable();
    kinds.dedup();
    // A USB key's volume is shown as a portable device too: it is storage
    if kinds.contains(&"storage") {
        kinds.retain(|k| *k != "portable device");
    }
    if kinds.contains(&"keyboard") || kinds.contains(&"mouse") {
        kinds.retain(|k| *k != "input device");
    }
    let mut it = SysItem::new("devices", format!("{} {}", name, container));
    it.set("Name", name.as_str());
    it.set(KIND, kinds.join(", "));
    let max = |f: fn(&Part) -> u64| parts.iter().map(f).max().unwrap_or(0);
    let first = parts.iter().map(|p| p.first).filter(|t| *t != 0).min().unwrap_or(0);
    for (k, t) in [(FIRST_INSTALLED, first), (LAST_CONNECTED, max(|p| p.arrived)), (LAST_REMOVED, max(|p| p.removed))] {
        if t != 0 {
            it.set(k, text::filetime(t));
        }
    }
    it.set(CONNECTED, if parts.iter().any(|p| p.present) { "yes" } else { "no" });
    let manufacturer = parts.iter().map(|p| p.manufacturer.as_str()).find(|m| {
        let m = m.to_ascii_lowercase();
        !m.is_empty() && !m.starts_with('(') && !m.starts_with("microsoft") && !m.starts_with("compatible") && !m.starts_with("generic")
    });
    it.set("Manufacturer", manufacturer.unwrap_or(""));
    if let Some(id) = parts.iter().find_map(|p| usb_id(&p.instance)) {
        it.set("USB ID", id);
    }
    if let Some(s) = parts.iter().find_map(|p| serial(&p.instance)) {
        it.set("Serial number", s);
    }
    let mut drivers: Vec<&str> = parts.iter().map(|p| p.service.as_str()).filter(|s| !s.is_empty()).collect();
    drivers.sort_unstable_by_key(|s| s.to_ascii_lowercase());
    drivers.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    it.set("Drivers", drivers.join(", "));
    it
}

/// Why a device deserves a look: a storage device that is a keyboard too can type commands on
/// the PC as soon as it is plugged in (a "BadUSB" key).
pub fn reason(it: &SysItem) -> Option<&'static str> {
    let kind = it.get(KIND).unwrap_or("");
    (kind.contains("storage") && kind.contains("keyboard"))
        .then_some("One device that is both storage and a keyboard: a USB key can pretend to be a keyboard to type commands (BadUSB)")
}

#[cfg(test)]
mod tests {
    #[test]
    fn edid_serial_requires_a_valid_base_block() {
        let mut block = [0u8; 128];
        block[..8].copy_from_slice(&[0, 255, 255, 255, 255, 255, 255, 0]);
        block[12..16].copy_from_slice(&42u32.to_le_bytes());
        assert_eq!(edid_serial(&block[..15]), None);
        assert_eq!(edid_serial(&block), None);
        block[127] = 0u8.wrapping_sub(block.iter().fold(0u8, |a, b| a.wrapping_add(*b)));
        assert_eq!(edid_serial(&block), Some(42));
    }

    use super::*;

    fn part(instance: &str, class: &str, name: &str) -> Part {
        Part { instance: instance.into(), container: "{C}".into(), class: class.into(), name: name.into(), ..Default::default() }
    }

    #[test]
    fn one_item_per_device() {
        let mut key = vec![
            part(r"USB\VID_0781&PID_5581\4C530001231122", "USB", "USB Mass Storage Device"),
            part(r"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\4C530001231122&0", "DiskDrive", "SanDisk Ultra USB Device"),
            part(r"SWD\WPDBUSENUM\_??_USBSTOR#DISK", "WPD", "E:\\"),
            part(r"STORAGE\VOLUME\_??_USBSTOR#DISK", "Volume", "Volume"),
        ];
        key[0].first = 133_000_000_000_000_000;
        key[1].first = 133_000_000_100_000_000;
        key[1].arrived = 133_100_000_000_000_000;
        key[2].present = true;
        let it = item("{C}", key);
        assert_eq!(it.key, "SanDisk Ultra USB Device {C}");
        assert_eq!(it.get(KIND), Some("storage"));
        assert_eq!(it.get("USB ID"), Some("VID_0781&PID_5581"));
        assert_eq!(it.get("Serial number"), Some("4C530001231122"));
        assert_eq!(it.get(CONNECTED), Some("yes"));
        assert_eq!(it.get(FIRST_INSTALLED), Some(text::filetime(133_000_000_000_000_000).as_str()));
        assert!(it.get(LAST_CONNECTED).is_some() && it.get(LAST_REMOVED).is_none());
        assert_eq!(reason(&it), None);

        // A key that types: storage and keyboard in one device
        let bad = item(
            "{C}",
            vec![
                part(r"USB\VID_1234&PID_0001\5&1A2B&0&1", "USB", "USB Composite Device"),
                part(r"HID\VID_1234&PID_0001&MI_00\7&2&0", "Keyboard", "HID Keyboard Device"),
                part(r"USBSTOR\DISK&VEN_X&PROD_Y\5&1A2B&0", "DiskDrive", "X Y USB Device"),
            ],
        );
        assert_eq!(bad.get(KIND), Some("keyboard, storage"));
        assert!(bad.get("Serial number").is_none(), "made-up IDs are not serial numbers");
        assert!(reason(&bad).is_some());

        // A Bluetooth headset named by itself, not by its services
        let headset = item(
            "{H}",
            vec![
                part(r"BTHLEDEVICE\{00001800-0000-1000-8000-00805F9B34FB}_X\8&1", "Bluetooth", "Bluetooth LE Generic Attribute Service"),
                part(r"BTHENUM\DEV_AABBCCDDEEFF\7&1", "Bluetooth", "WH-1000XM4"),
                part(r"SWD\MMDEVAPI\{0.0.0.00000000}.{1}", "AudioEndpoint", "Headphones (WH-1000XM4)"),
            ],
        );
        assert_eq!(headset.get("Name"), Some("WH-1000XM4"));
        assert_eq!(headset.get(KIND), Some("Bluetooth, audio"));
    }

    #[test]
    fn monitor_names_from_edid() {
        let mut edid = vec![0u8; 128];
        edid[72..90].copy_from_slice(&[0, 0, 0, 0xFC, 0, b'L', b'G', b' ', b'U', b'L', b'T', b'R', b'A', b'G', b'E', b'A', b'R', 0x0A]);
        assert_eq!(edid_name(&edid).as_deref(), Some("LG ULTRAGEAR"));
        assert_eq!(edid_name(&edid[..80]), None);
        assert_eq!(edid_name(&[0u8; 128]), None);
    }

    #[test]
    #[ignore]
    fn devices_of_this_pc() {
        let t = std::time::Instant::now();
        let all = devices();
        println!("{} devices in {:.2?}", all.len(), t.elapsed());
        for it in &all {
            let name = it.get("Name").unwrap_or("");
            println!(
                "  [{}] name of {} chars, generic: {} | connected {} | first {} | drivers {}",
                it.get(KIND).unwrap_or("?"),
                name.chars().count(),
                generic(name),
                it.get(CONNECTED).unwrap_or("?"),
                it.get(FIRST_INSTALLED).is_some(),
                it.get("Drivers").unwrap_or("")
            );
        }
    }
}
