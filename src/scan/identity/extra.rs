//! Public, local Windows interfaces. No network traffic or Bluetooth discovery.
use super::{extended, failed, guid_shape, item, short_key, RegKey, ScanProgress, SysItem, DEVICE, INSTALL, PART};
use crate::{scan::protection, win};
use std::mem::size_of;
use windows_sys::Win32::Devices::Bluetooth::*;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NOT_FOUND, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpNetTable2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, MIB_IPNET_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{NlnsPermanent, NlnsProbe, AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS};
use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsFullyQualified, ComputerNamePhysicalNetBIOS, GetComputerNameExW};

fn name(kind: i32) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    (unsafe { GetComputerNameExW(kind, buf.as_mut_ptr(), &mut len) } != 0 && len > 0).then(|| win::from_wide(&buf))
}

pub(super) fn computer_name() -> Option<String> {
    name(ComputerNamePhysicalNetBIOS)
}

fn bluetooth(out: &mut Vec<SysItem>) {
    // Enumerate the local radios only. No inquiry for nearby devices.
    let params = BLUETOOTH_FIND_RADIO_PARAMS { dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32 };
    let mut radio = std::ptr::null_mut();
    unsafe {
        let find = BluetoothFindFirstRadio(&params, &mut radio);
        if find.is_null() {
            if GetLastError() != ERROR_NO_MORE_ITEMS {
                out.push(extended(failed("Network", "BluetoothGetRadioInfo")))
            }
            return;
        }
        let mut index = 0;
        loop {
            index += 1;
            let mut info = BLUETOOTH_RADIO_INFO::default();
            info.dwSize = size_of::<BLUETOOTH_RADIO_INFO>() as u32;
            let rc = BluetoothGetRadioInfo(radio, &mut info);
            CloseHandle(radio);
            let bytes = info.address.Anonymous.rgBytes;
            if rc == 0 && bytes.iter().any(|b| *b != 0) {
                let mac = bytes.iter().rev().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
                out.push(extended(item(
                    "Network",
                    "Local Bluetooth address",
                    &format!("Radio {index}"),
                    &mac,
                    "BluetoothGetRadioInfo.address",
                    PART,
                    "Address of this PC's local Bluetooth radio. This does not scan for nearby devices.",
                )));
            } else {
                out.push(extended(failed("Network", "BluetoothGetRadioInfo")))
            }
            if BluetoothFindNextRadio(find, &mut radio) == 0 {
                if GetLastError() != ERROR_NO_MORE_ITEMS {
                    out.push(extended(failed("Network", "BluetoothGetRadioInfo")))
                }
                break;
            }
        }
        BluetoothFindRadioClose(find);
    }
}

// The system owns each sockaddr in the GetAdaptersAddresses buffer during the callback.
unsafe fn address(s: &SOCKET_ADDRESS) -> Option<std::net::IpAddr> {
    let p = s.lpSockaddr;
    let size = usize::try_from(s.iSockaddrLength).ok()?;
    if p.is_null() || size < size_of::<u16>() {
        return None;
    }
    match p.cast::<u16>().read_unaligned() {
        AF_INET if size >= size_of::<SOCKADDR_IN>() => Some((*p.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes().into()),
        AF_INET6 if size >= size_of::<SOCKADDR_IN6>() => Some((*p.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte.into()),
        _ => None,
    }
}

fn addresses(out: &mut Vec<SysItem>) {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    let success = protection::visit_adapters(flags, |a| unsafe {
        let mut context = win::from_wide_ptr(a.FriendlyName);
        if context.is_empty() {
            context = win::from_wide_ptr(a.Description);
        }
        if context.is_empty() {
            context = format!("Interface {}", a.Ipv6IfIndex);
        }
        let mut add = |label: &str, val: &str, field: &str, life: &str, why: &str| {
            out.push(extended(item("Network", label, &context, val, &format!("GetAdaptersAddresses.{field}"), life, why)));
        };
        let mut ips = std::collections::BTreeSet::new();
        let mut ptr = a.FirstUnicastAddress;
        while let Some(node) = ptr.as_ref() {
            if let Some(ip) = address(&node.Address).filter(|ip| !ip.is_loopback() && !ip.is_unspecified()) {
                ips.insert(ip);
            }
            ptr = node.Next;
        }
        for (v4, label) in [(true, "Local IPv4 addresses"), (false, "Local IPv6 addresses")] {
            let value = ips.iter().filter(|ip| ip.is_ipv4() == v4).map(ToString::to_string).collect::<Vec<_>>().join(" | ");
            if !value.is_empty() {
                add(
                    label,
                    &value,
                    "FirstUnicastAddress",
                    "Network configuration. Addresses can change during normal use.",
                    "Addresses assigned to this adapter, including temporary addresses. No external IP service was contacted.",
                );
            }
        }
        let mut gateways = std::collections::BTreeSet::new();
        let mut gateway = a.FirstGatewayAddress;
        while let Some(node) = gateway.as_ref() {
            if let Some(ip) = address(&node.Address).filter(|ip| !ip.is_unspecified() && !ip.is_loopback()) {
                gateways.insert(ip);
            }
            gateway = node.Next;
        }
        if !gateways.is_empty() {
            let value = gateways.iter().map(ToString::to_string).collect::<Vec<_>>().join(" | ");
            add(
                super::GATEWAY,
                &value,
                "FirstGatewayAddress",
                "Network configuration. Gateways can change when switching networks or VPNs.",
                "IPv4 and IPv6 default gateways configured for this adapter. They describe the network.",
            );
        }
        if let Some(duid) = a.Dhcpv6ClientDuid.get(..a.Dhcpv6ClientDuidLength as usize).filter(|d| d.iter().any(|b| *b != 0)) {
            add(
                "Adapter DHCPv6 DUID",
                &crate::programs::hex(duid),
                "Dhcpv6ClientDuid",
                INSTALL,
                "DHCPv6 client identifier reported for this interface.",
            );
        }
        if a.Dhcpv6Iaid != 0 {
            add(
                "DHCPv6 IAID",
                &format!("{:08X}", a.Dhcpv6Iaid),
                "Dhcpv6Iaid",
                INSTALL,
                "Identity association ID used by DHCPv6 on this interface.",
            );
        }
    });
    if !success {
        out.push(extended(failed("Network", "GetAdaptersAddresses")));
    }
}

// Read the IPv4 cache only. Never resolve an address or refresh a stale neighbor.
fn arp_entry(row: &MIB_IPNET_ROW2) -> Option<SysItem> {
    if !(NlnsProbe..=NlnsPermanent).contains(&row.State) || unsafe { row.Address.si_family } != AF_INET {
        return None;
    }
    let ip = std::net::Ipv4Addr::from(unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
    let mac = row.PhysicalAddress.get(..row.PhysicalAddressLength as usize)?;
    if ip.is_unspecified() || ip.is_loopback() || mac.len() != 6 || mac.iter().all(|&b| b == 0) {
        return None;
    }
    let value = mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    let mut it = item(
        "Network",
        super::ARP_ENTRY,
        &format!("Interface {} / {ip}", row.InterfaceIndex),
        &value,
        "GetIpNetTable2 / AF_INET",
        "Local network cache. Entries expire or change when the network changes.",
        "Cached IPv4 to MAC mapping on this interface. May refer to a neighbor, multicast or broadcast address.",
    );
    it.set("Evidence", if row.State == NlnsPermanent { "Static ARP" } else { "Dynamic ARP" });
    Some(it)
}

fn arp_cache(out: &mut Vec<SysItem>) {
    let mut table = std::ptr::null_mut();
    unsafe {
        let rc = GetIpNetTable2(AF_INET, &mut table);
        if rc == ERROR_NOT_FOUND {
            return; // Windows uses this status for an empty table.
        }
        if rc != 0 || table.is_null() {
            out.push(failed("Network", "GetIpNetTable2"));
            return;
        }
        // The API owns NumEntries aligned, contiguous rows after the header.
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast::<MIB_IPNET_ROW2>(), count);
        const LIMIT: usize = 16_384;
        out.extend(rows.iter().take(LIMIT).filter_map(arp_entry));
        if count > LIMIT {
            let mut gap = failed("Network", "GetIpNetTable2");
            gap.set("Evidence", "ARP cache size limit");
            out.push(gap);
        }
        FreeMibTable(table.cast());
    }
}

fn audio(out: &mut Vec<SysItem>) {
    for (direction, label) in [("Capture", "Audio input endpoint GUID"), ("Render", "Audio output endpoint GUID")] {
        let root = format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\{direction}");
        let Some(k) = RegKey::open_path(&root) else { continue };
        for id in k.subkeys().into_iter().filter(|id| guid_shape(id)) {
            let mut it = item(
                "Devices",
                label,
                &format!("{direction} {}", short_key(&id)),
                &id,
                &format!(r"{root}\{id}"),
                DEVICE,
                "Endpoint registered by the Windows audio service. Disconnected endpoints can stay registered.",
            );
            it.set("Provider", "Audio endpoints");
            out.push(extended(it));
        }
    }
}

pub(super) fn collect(out: &mut Vec<SysItem>, p: &ScanProgress) {
    if let Some(v) = name(ComputerNamePhysicalDnsFullyQualified) {
        out.push(extended(item(
            "Windows",
            "Fully qualified computer name",
            "",
            &v,
            "GetComputerNameExW / ComputerNamePhysicalDnsFullyQualified",
            super::NAME,
            "Physical host name including its primary DNS suffix when configured.",
        )));
    }
    addresses(out);
    if p.cancelled() {
        return;
    }
    arp_cache(out);
    bluetooth(out);
    audio(out);
    if !p.cancelled() {
        licenses(out);
    }
}

/// The IDs identify products and applications and may be the same for many PCs.
/// Only request these GUIDs and the public display name, never a license key.
fn licenses(out: &mut Vec<SysItem>) {
    use crate::scan::{system, traces};
    system::with_com(|| unsafe {
        let query = "SELECT ID,ApplicationID,Name FROM SoftwareLicensingProduct WHERE LicenseStatus = 1";
        let Some(rows) = system::wmi_connect(r"ROOT\CIMV2").ok().and_then(|c| traces::wmi_objects(&c, query).ok()) else {
            out.push(extended(failed("Microsoft", "SoftwareLicensingProduct")));
            return;
        };
        for row in rows {
            let Some(name) = system::wmi_str(&row, "Name") else {
                continue;
            };
            for (field, label) in [("ID", "Licensed product ID"), ("ApplicationID", "Licensing application ID")] {
                if let Some(value) = system::wmi_str(&row, field).filter(|s| guid_shape(s)) {
                    out.push(extended(item(
                        "Microsoft",
                        label,
                        &name,
                        &value,
                        &format!("SoftwareLicensingProduct.{field}"),
                        "Product edition. Other computers with the same product can share this ID.",
                        "GUID of a licensed product or its application. This is separate from the product key.",
                    )));
                }
            }
        }
    });
}

pub(super) fn containers(out: &mut Vec<SysItem>) {
    let root = r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
    let Some(k) = RegKey::open_path(root) else { return };
    for sid in k.subkeys().into_iter().filter(|s| s.starts_with("S-1-15-2-") && s[9..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) {
        let name = k.open_sub(&sid).and_then(|k| k.string("Moniker")).filter(|s| !s.is_empty()).unwrap_or_else(|| short_key(&sid));
        let mut it = item(
            "Applications",
            "AppContainer SID",
            &name,
            &sid,
            &format!(r"{root}\{sid}"),
            "Package identity. The same application can have this SID on many PCs.",
            "Windows uses this SID to isolate applications. It identifies an app container and can be shared across users and installations.",
        );
        it.set("Evidence", "Windows mapping");
        it.set("Provider", "AppContainer");
        out.push(extended(it));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{NlnsIncomplete, NlnsStale};

    fn entry() -> MIB_IPNET_ROW2 {
        let mut row = MIB_IPNET_ROW2::default();
        row.InterfaceIndex = 3;
        let mut addr = SOCKADDR_IN::default();
        addr.sin_family = AF_INET;
        addr.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        row.Address.Ipv4 = addr;
        row.PhysicalAddress[..6].copy_from_slice(&[0x02, 0, 0x11, 0x23, 0xab, 0xff]);
        row.PhysicalAddressLength = 6;
        row.State = NlnsStale;
        row
    }

    #[test]
    fn arp_keys_follow_interface_and_ip_not_mac_or_reachability() {
        let mut row = entry();
        let a = arp_entry(&row).unwrap();
        assert_eq!(a.get("Context"), Some("Interface 3 / 192.0.2.1"));
        assert_eq!(a.get("Value"), Some("02:00:11:23:AB:FF"));
        assert_eq!(a.get("Evidence"), Some("Dynamic ARP"));
        row.PhysicalAddress[1] = 4;
        row.State = NlnsPermanent;
        let b = arp_entry(&row).unwrap();
        assert_eq!(a.key, b.key);
        assert_ne!(a.get("Value"), b.get("Value"));
        assert_eq!(b.get("Evidence"), Some("Static ARP"));
        row.InterfaceIndex += 1;
        assert_ne!(a.key, arp_entry(&row).unwrap().key);
    }

    #[test]
    fn arp_skips_unresolved_or_invalid_addresses() {
        let mut row = entry();
        row.State = NlnsIncomplete;
        assert!(arp_entry(&row).is_none());
        row = entry();
        row.PhysicalAddressLength = 33;
        assert!(arp_entry(&row).is_none());
        row = entry();
        row.PhysicalAddress = [0; 32];
        assert!(arp_entry(&row).is_none());
        row = entry();
        row.Address.si_family = AF_INET6;
        assert!(arp_entry(&row).is_none());
    }
}
