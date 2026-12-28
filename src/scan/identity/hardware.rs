//! Firmware and storage come from the local WMI providers. For interfaces use
//! the IP Helper table, which distinguishes the current and permanent addresses.

use super::{failed, item, short_key, ScanProgress, SysItem, BOARD_SKU, DEVICE, INSTALL, MISSING, PART, UNREADABLE, VOLUME};
use crate::scan::{devices, system, traces};
use crate::win::{self, RegKey};
use std::collections::HashMap;
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK};

struct Query {
    class: &'static str,
    scope: &'static str,
    /// The slot or address, independent of the value being compared.
    slots: &'static [&'static str],
    /// (property, label, retention, what this represents)
    fields: &'static [(&'static str, &'static str, &'static str, &'static str)],
}

const CIM: &[Query] = &[
    Query {
        class: "SoftwareLicensingService",
        scope: "Windows",
        slots: &[],
        fields: &[(
            "ClientMachineID",
            "Activation client machine ID",
            INSTALL,
            "Client machine ID (CMID) reported by the licensing service for volume activation.",
        )],
    },
    Query {
        class: "Win32_ComputerSystemProduct",
        scope: "Hardware",
        slots: &[],
        fields: &[
            ("UUID", "SMBIOS UUID", PART, "System UUID from SMBIOS type 1."),
            ("IdentifyingNumber", "System serial number", PART, "Product number or serial assigned by the manufacturer."),
            ("SKUNumber", "System SKU", PART, "Product variant. This can be shared by many units."),
        ],
    },
    Query {
        class: "Win32_BIOS",
        scope: "Hardware",
        slots: &[],
        fields: &[("SerialNumber", "BIOS serial number", PART, "Serial reported by firmware, sometimes the system serial.")],
    },
    Query {
        class: "Win32_BaseBoard",
        scope: "Hardware",
        slots: &["Tag"],
        fields: &[
            ("SerialNumber", "Motherboard serial number", PART, "Serial of the baseboard."),
            ("Product", "Motherboard product", PART, "Board model. This can be shared by many units."),
            ("SKU", BOARD_SKU, PART, "Manufacturer's stock code for the baseboard. Several boards can share it. The system SKU is separate."),
        ],
    },
    Query {
        class: "Win32_SystemEnclosure",
        scope: "Hardware",
        slots: &["Tag"],
        fields: &[
            ("SerialNumber", "Chassis serial number", PART, "Serial assigned to the enclosure."),
            ("SMBIOSAssetTag", "Chassis asset tag", PART, "Inventory tag programmed by the manufacturer or owner."),
        ],
    },
    Query {
        class: "Win32_Processor",
        scope: "Hardware",
        slots: &["DeviceID"],
        fields: &[
            ("ProcessorId", "Processor ID", PART, "Processor signature and features. Often shared by many CPUs."),
            ("SerialNumber", "Processor serial number", PART, "Serial reported by the processor firmware, if provided."),
            ("UniqueId", "Processor unique ID", PART, "Hardware-supplied processor identifier, if implemented."),
        ],
    },
    Query {
        class: "Win32_PhysicalMemory",
        scope: "Hardware",
        slots: &["DeviceLocator", "BankLabel"],
        fields: &[
            ("SerialNumber", "RAM serial number", PART, "Memory module serial from SMBIOS."),
            ("PartNumber", "RAM part number", PART, "Memory module model, often shared."),
        ],
    },
    Query {
        class: "Win32_SoundDevice",
        scope: "Devices",
        slots: &["DeviceID"],
        fields: &[],
    },
    Query {
        class: "Win32_VideoController",
        scope: "Hardware",
        slots: &["DeviceID"],
        fields: &[("PNPDeviceID", "GPU device instance ID", DEVICE, "Graphics adapter on this bus. This can include the model and slot.")],
    },
    Query {
        class: "Win32_ComputerSystem",
        scope: "Windows",
        slots: &[],
        fields: &[
            ("Domain", "Domain or workgroup", super::NAME, "Domain or workgroup the computer belongs to."),
            ("DNSHostName", "Computer DNS name", super::NAME, "Host name registered with the system."),
        ],
    },
    Query {
        class: "Win32_DiskDrive",
        scope: "Storage",
        slots: &["Index"],
        fields: &[
            ("SerialNumber", "Disk serial number", PART, "Device serial reported by the storage driver. Disk numbers can change."),
            ("PNPDeviceID", "Disk device instance ID", DEVICE, "Disk or controller identifier in the Windows device tree."),
            ("Signature", "MBR disk signature", VOLUME, "Disk signature on an MBR disk."),
        ],
    },
    Query {
        class: "Win32_Volume",
        scope: "Storage",
        slots: &["DriveLetter"],
        fields: &[
            ("DeviceID", "Volume GUID path", INSTALL, "Windows mount manager path. Can change even without formatting."),
            ("SerialNumber", "Volume serial number", VOLUME, "File system serial assigned when the volume is formatted."),
        ],
    },
    Query {
        class: "Win32_CDROMDrive",
        scope: "Storage",
        slots: &["Drive"],
        fields: &[("SerialNumber", "Optical drive serial number", PART, "Device serial reported by the optical drive.")],
    },
];
const STORAGE: &[Query] = &[
    Query {
        class: "MSFT_Disk",
        scope: "Storage",
        slots: &["Number"],
        fields: &[
            ("Guid", "GPT disk GUID", VOLUME, "Disk identifier in the GUID partition table."),
            ("UniqueId", "Storage unique ID", PART, "Disk identifier supplied by the storage stack. May be virtual."),
        ],
    },
    Query {
        class: "MSFT_Partition",
        scope: "Storage",
        slots: &["DiskNumber", "PartitionNumber"],
        fields: &[
            ("Guid", "GPT partition GUID", VOLUME, "Individual GPT partition, distinct from its partition type."),
            ("GptType", super::PARTITION_TYPE, VOLUME, "Identifies the partition's role. Partitions of the same type share this GUID."),
        ],
    },
    Query {
        class: "MSFT_PhysicalDisk",
        scope: "Storage",
        slots: &["DeviceId"],
        fields: &[
            ("SerialNumber", "Physical disk serial number", PART, "Serial as seen by the storage provider, including disks in pools."),
            ("UniqueId", "Physical disk unique ID", PART, "Identifier as seen by the physical disk provider."),
        ],
    },
];

// Optional extensions to the existing WMI projections. An older provider that
// rejects a column must not take its original identifiers away with it.
const EXTRA: &[(&str, &str, &str)] = &[
    ("Win32_Processor", "Name", "CPU model"),
    ("Win32_Processor", "Architecture", "CPU architecture code"),
    ("Win32_Processor", "Manufacturer", "CPU manufacturer"),
    ("Win32_Processor", "MaxClockSpeed", "CPU rated clock (MHz)"),
    ("Win32_Processor", "NumberOfCores", "CPU cores"),
    ("Win32_Processor", "NumberOfLogicalProcessors", "Logical processors"),
    ("Win32_Processor", "Revision", "CPU revision"),
    ("Win32_PhysicalMemory", "Capacity", "RAM module capacity (bytes)"),
    ("Win32_PhysicalMemory", "ConfiguredClockSpeed", "RAM configured clock (MHz)"),
    ("Win32_PhysicalMemory", "Manufacturer", "RAM manufacturer"),
    ("Win32_ComputerSystem", "TotalPhysicalMemory", "Physical memory (bytes)"),
    ("Win32_ComputerSystem", "Model", "Computer model"),
    ("Win32_ComputerSystem", "Manufacturer", "Computer manufacturer"),
    ("Win32_ComputerSystem", "PartOfDomain", "Joined to domain"),
    ("Win32_ComputerSystem", "NumberOfProcessors", "Physical processors"),
    ("Win32_ComputerSystem", "HypervisorPresent", "Hypervisor present"),
    ("Win32_SoundDevice", "Name", "Audio device model"),
    ("Win32_SoundDevice", "Manufacturer", "Audio device manufacturer"),
    ("Win32_VideoController", "Name", "GPU model"),
    ("Win32_VideoController", "AdapterCompatibility", "GPU vendor"),
    ("Win32_VideoController", "DriverVersion", "GPU driver version"),
    ("Win32_BaseBoard", "Manufacturer", "Motherboard manufacturer"),
    ("Win32_BIOS", "Manufacturer", "BIOS vendor"),
    ("Win32_BIOS", "Name", "BIOS name"),
    ("Win32_BIOS", "ReleaseDate", "BIOS release date"),
    ("Win32_BIOS", "SMBIOSBIOSVersion", "BIOS version"),
    ("Win32_DiskDrive", "Model", "Disk model"),
    ("Win32_DiskDrive", "FirmwareRevision", "Disk firmware revision"),
    ("Win32_DiskDrive", "Size", "Disk capacity (bytes)"),
];

pub(super) fn new_field(label: &str) -> bool {
    label.eq_ignore_ascii_case("Monitor model") || EXTRA.iter().any(|entry| entry.2.eq_ignore_ascii_case(label))
}

pub(super) fn clean(value: &str) -> Option<&str> {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    let hex = lower.trim_matches(['{', '}']).replace('-', "");
    if matches!(
        lower.as_str(),
        "" | "none"
            | "unknown"
            | "default string"
            | "not applicable"
            | "n/a"
            | "system serial number"
            | "to be filled by o.e.m."
            | "to be filled by oem"
            | "not specified"
            | "no asset tag"
    ) || hex.bytes().all(|b| b == b'0')
        || (hex.len() >= 8 && hex.bytes().all(|b| b == b'f'))
    {
        None
    } else {
        Some(v)
    }
}

fn wmi(out: &mut Vec<SysItem>, p: &ScanProgress, ns: &str, queries: &[Query]) {
    // All objects and the connection are dropped before the COM guard.
    system::with_com(|| unsafe {
        let connection = system::wmi_connect(ns).ok();
        for q in queries {
            if p.cancelled() {
                break;
            }
            let mut props = q.slots.to_vec();
            props.extend(q.fields.iter().map(|f| f.0));
            let extra = EXTRA.iter().filter(|e| e.0 == q.class);
            let Some(rows) = connection.as_ref().and_then(|c| {
                let columns = props.join(",");
                props.extend(extra.clone().map(|e| e.1));
                if props.len() > q.slots.len() + q.fields.len() {
                    if let Ok(rows) = traces::wmi_objects(c, &format!("SELECT {} FROM {}", props.join(","), q.class)) {
                        return Some(rows);
                    }
                }
                // Older storage providers lack AdapterSerialNumber. Their standard disk
                // identifiers must remain available when the extra projection fails.
                if q.class == "MSFT_Disk" {
                    if let Ok(rows) = traces::wmi_objects(c, &format!("SELECT {columns},AdapterSerialNumber FROM MSFT_Disk")) {
                        return Some(rows);
                    }
                }
                traces::wmi_objects(c, &format!("SELECT {columns} FROM {}", q.class)).ok()
            }) else {
                out.push(failed(q.scope, q.class));
                continue;
            };
            let mut seen = HashMap::new();
            for row in rows {
                let read = |s: &str| system::wmi_str(&row, s).unwrap_or_default();
                let mut context = q.slots.iter().map(|s| read(s)).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(" / ");
                if q.class == "Win32_Volume" && context.is_empty() {
                    context = format!("Unmounted {}", short_key(&read("DeviceID")));
                } else if matches!(q.class, "Win32_DiskDrive" | "MSFT_Disk") {
                    context = format!("Disk {context}");
                } else if q.class == "MSFT_Partition" {
                    context = format!("Disk / partition {context}");
                }
                let count = seen.entry(context.to_lowercase()).or_insert(0);
                *count += 1;
                if *count > 1 {
                    context.push_str(&format!(" #{count}"));
                }
                if q.class == "MSFT_Disk" {
                    if let Some(serial) = clean(&read("AdapterSerialNumber")) {
                        out.push(item(
                            q.scope,
                            super::DISK_ADAPTER,
                            &context,
                            serial,
                            "MSFT_Disk.AdapterSerialNumber",
                            PART,
                            "Storage adapter serial reported for this disk. Multiple disks can share one adapter.",
                        ));
                    }
                }
                for &(_, prop, label) in extra.clone() {
                    let value = read(prop);
                    let value = if value.trim().is_empty() { UNREADABLE } else { value.trim() };
                    out.push(item(
                        q.scope,
                        label,
                        &context,
                        value,
                        &format!("{}.{prop}", q.class),
                        "Can change with hardware, updates or settings.",
                        "A configuration detail. Similar machines can share this value.",
                    ));
                }
                for &(prop, label, retention, why) in q.fields {
                    let v = read(prop);
                    let Some(v) = clean(&v) else {
                        // A missing firmware serial is common. Do not equate empty or
                        // OEM placeholder values across machines.
                        if prop == "UUID" || prop == "SerialNumber" || label == BOARD_SKU {
                            let status = if label == BOARD_SKU && v.trim().is_empty() { MISSING } else { UNREADABLE };
                            out.push(item(q.scope, label, &context, status, &format!("{}.{prop}", q.class), retention, why));
                        }
                        continue;
                    };
                    let value = if prop == "Signature" || (q.class == "Win32_Volume" && prop == "SerialNumber") {
                        v.parse::<u32>().map(|n| format!("{n:08X}")).unwrap_or_else(|_| v.to_string())
                    } else {
                        v.to_string()
                    };
                    out.push(item(q.scope, label, &context, &value, &format!("{}.{prop}", q.class), retention, why));
                }
            }
        }
    });
}

/// Monitor descriptors are arrays of 16-bit character codes, zero padded.
fn monitors(out: &mut Vec<SysItem>) {
    system::with_com(|| unsafe {
        let Some(rows) = system::wmi_connect(r"ROOT\wmi").ok().and_then(|c| {
            let fields = "InstanceName, SerialNumberID, ProductCodeID, ManufacturerName";
            traces::wmi_objects(&c, &format!("SELECT {fields}, UserFriendlyName FROM WmiMonitorID"))
                .or_else(|_| traces::wmi_objects(&c, &format!("SELECT {fields} FROM WmiMonitorID")))
                .ok()
        }) else {
            out.push(failed("Hardware", "WmiMonitorID"));
            return;
        };
        for row in rows {
            let Some(name) = system::wmi_str(&row, "InstanceName") else { continue };
            for (field, label, why) in [
                ("SerialNumberID", "Monitor serial number", "Serial from the monitor's EDID."),
                (
                    "ProductCodeID",
                    "Monitor product code",
                    "Display product model from EDID. Can be shared.",
                ),
                ("UserFriendlyName", "Monitor model", "Friendly model name from the monitor EDID."),
                (
                    "ManufacturerName",
                    super::MONITOR_VENDOR,
                    "Manufacturer code from EDID. Many displays share the same code.",
                ),
            ] {
                let Some(v) = system::wmi_text(&row, field) else {
                    continue;
                };
                let bytes: Vec<u16> = v.split(" | ").filter_map(|s| s.parse().ok()).take_while(|&n| n != 0).collect();
                let text = String::from_utf16_lossy(&bytes);
                if let Some(serial) = clean(&text) {
                    out.push(item("Hardware", label, &name, serial, &format!("WmiMonitorID.{field}"), PART, why));
                }
            }
        }
    });
}

fn interfaces(out: &mut Vec<SysItem>) {
    let mut table = std::ptr::null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            out.push(failed("Network", "GetIfTable2"));
            return;
        }
        // The API allocates NumEntries consecutive rows starting at Table[0].
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            if row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut context = win::from_wide(&row.Alias);
            if context.is_empty() {
                context = win::from_wide(&row.Description);
            }
            let guid = system::guid_text(&row.InterfaceGuid);
            if context.is_empty() {
                context = short_key(&guid);
            }
            out.push(item(
                "Network",
                "Interface GUID",
                &context,
                &guid,
                "GetIfTable2.InterfaceGuid",
                INSTALL,
                "Windows network interface, including virtual adapters.",
            ));
            let luid = row.InterfaceLuid.Value;
            if luid != 0 {
                out.push(item(
                    "Network",
                    super::INTERFACE_LUID,
                    &context,
                    &format!("0x{luid:016X}"),
                    "GetIfTable2.InterfaceLuid",
                    DEVICE,
                    "Locally unique network interface identifier. It is meaningful only on this computer.",
                ));
            }
            if row.InterfaceIndex != 0 {
                out.push(item(
                    "Network",
                    super::INTERFACE_INDEX,
                    &context,
                    &row.InterfaceIndex.to_string(),
                    "GetIfTable2.InterfaceIndex",
                    "Temporary network configuration. Windows can reuse an index after an adapter is disabled or removed.",
                    "Interface index assigned by Windows. It can change even on the same PC.",
                ));
            }
            let n = row.PhysicalAddressLength as usize;
            for (addr, label, source, persistence, why) in [
                (
                    &row.PhysicalAddress,
                    "MAC address",
                    "GetIfTable2.PhysicalAddress",
                    "Can change with address randomization, driver settings or hardware.",
                    "Current link-layer address used by the adapter.",
                ),
                (
                    &row.PermanentPhysicalAddress,
                    "Permanent MAC address",
                    "GetIfTable2.PermanentPhysicalAddress",
                    PART,
                    "Permanent address reported by the driver. This can also be a virtual interface.",
                ),
            ] {
                let Some(addr) = addr.get(..n).filter(|a| a.iter().any(|b| *b != 0)) else { continue };
                let mac = addr.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
                out.push(item("Network", label, &context, &mac, source, persistence, why));
            }
            let network = system::guid_text(&row.NetworkGuid);
            if clean(&network).is_some() {
                out.push(item(
                    "Network",
                    "Connected network GUID",
                    &context,
                    &network,
                    "GetIfTable2.NetworkGuid",
                    INSTALL,
                    "Network currently associated with this interface.",
                ));
            }
        }
        FreeMibTable(table.cast());
    }
    let root = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles";
    if let Some(k) = RegKey::open_path(root) {
        for sub in k.subkeys().into_iter().filter(|s| super::guid_shape(s)) {
            let name = k.open_sub(&sub).and_then(|s| s.string("ProfileName")).unwrap_or_default();
            let context = format!("{} [{}]", name, short_key(&sub));
            out.push(item(
                "Network",
                "Network profile GUID",
                &context,
                &sub,
                root,
                INSTALL,
                "Windows profile for a network seen on this PC.",
            ));
        }
    }
}

fn peripherals(out: &mut Vec<SysItem>) {
    let Some(parts) = devices::identifiers() else {
        out.push(failed("Devices", "SetupAPI"));
        return;
    };
    for devices::Identifiers { name, instance, container, usb_serial: serial, hardware, compatible, properties } in parts {
        let context = format!("{} [{}]", name, short_key(&instance));
        out.push(item(
            "Devices",
            "Device instance ID",
            &context,
            &instance,
            "SetupAPI / Device instance ID",
            DEVICE,
            "Plug and Play instance, including devices no longer present.",
        ));
        for (value, label, source) in [
            (hardware, "Hardware IDs", "SetupAPI / DEVPKEY_Device_HardwareIds"),
            (compatible, "Compatible IDs", "SetupAPI / DEVPKEY_Device_CompatibleIds"),
        ] {
            if !value.is_empty() {
                out.push(item(
                    "Devices",
                    label,
                    &context,
                    &value,
                    source,
                    DEVICE,
                    "Plug and Play driver matching IDs. Devices of the same model can share these.",
                ));
            }
        }
        for prop in properties {
            let numeric_serial = prop.label == "EDID numeric serial";
            let mut it = item(
                "Devices",
                prop.label,
                &context,
                &prop.value,
                &format!("SetupAPI / {}", prop.source),
                if numeric_serial { PART } else { DEVICE },
                prop.purpose,
            );
            it.set("Evidence", if numeric_serial { "Firmware" } else { "Device property" });
            out.push(super::extended(it));
        }
        if !container.is_empty() {
            out.push(item(
                "Devices",
                "Container ID",
                &context,
                &container,
                "SetupAPI / DEVPKEY_Device_ContainerId",
                DEVICE,
                "Groups the parts of a device. Internal parts can share the PC's container.",
            ));
        }
        if !serial.is_empty() {
            out.push(item(
                "Devices",
                "USB serial number",
                &context,
                &serial,
                "SetupAPI / USB instance",
                PART,
                "Serial reported by USB or USB storage.",
            ));
        }
        let upper = instance.to_ascii_uppercase();
        if upper.starts_with(r"BTHENUM\DEV_") || upper.starts_with(r"BTHLE\DEV_") {
            if let Some(id) = upper.split("DEV_").nth(1).and_then(|s| s.get(..12)).filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit())) {
                let addr = (0..6).map(|i| &id[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":");
                out.push(item(
                    "Devices",
                    "Bluetooth address",
                    &context,
                    &addr,
                    "SetupAPI / Bluetooth instance",
                    DEVICE,
                    "Address encoded in the Bluetooth peripheral instance.",
                ));
            }
        }
    }
}

pub(super) fn collect(out: &mut Vec<SysItem>, p: &ScanProgress) {
    wmi(out, p, r"ROOT\CIMV2", CIM);
    if p.cancelled() {
        return;
    }
    wmi(out, p, r"ROOT\Microsoft\Windows\Storage", STORAGE);
    if p.cancelled() {
        return;
    }
    super::firmware::collect(out);
    monitors(out);
    interfaces(out);
    peripherals(out);
    if !p.cancelled() {
        super::nvidia::collect(out);
    }
    if !p.cancelled() {
        super::tpm::collect(out, p);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn firmware_placeholders_are_not_identifiers() {
        for s in ["00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "To Be Filled By O.E.M.", "  "] {
            assert!(super::clean(s).is_none());
        }
        assert_eq!(super::clean("  AB501  "), Some("AB501"));
    }
}
