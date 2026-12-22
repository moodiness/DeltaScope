//! Windows exposes the SMBIOS table even on machines where a WMI provider
//! returns only a subset. Extract documented fields (DMTF DSP0134), never the
//! raw table, vendor records, firmware variables or activation data.

use super::{extended, failed, hardware::clean, item, SysItem, PART};
use windows_sys::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};

pub(super) fn collect(out: &mut Vec<SysItem>) {
    let n = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if (8..=4 * 1024 * 1024).contains(&n) {
        let mut data = vec![0u8; n as usize];
        if unsafe { GetSystemFirmwareTable(RSMB, 0, data.as_mut_ptr(), n) } == n && parse(out, &data).is_some() {
            return;
        }
    }
    out.push(extended(failed("Hardware", "SMBIOS")));
}

fn string<'a>(record: &[u8], strings: &'a [u8], offset: usize) -> Option<&'a str> {
    let index = record.get(offset)?.checked_sub(1)? as usize;
    let raw = strings.split(|b| *b == 0).nth(index)?;
    if raw.len() > 256 || raw.iter().any(u8::is_ascii_control) {
        return None;
    }
    let s = clean(std::str::from_utf8(raw).ok()?)?;
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "asset tag"
            | "base board asset tag"
            | "chassis serial number"
            | "no asset information"
            | "no asset tag"
            | "not available"
            | "not provided"
            | "unknown error"
            | "o.e.m."
            | "oem"
            | "system sku"
            | "system family"
            | "no dimm"
            | "no module installed"
    ) {
        return None;
    }
    Some(s)
}

fn parse(out: &mut Vec<SysItem>, bytes: &[u8]) -> Option<()> {
    let size = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
    let mut table = bytes.get(8..)?.get(..size)?;
    if table.is_empty() {
        return None;
    }
    let mut count = 0;
    while !table.is_empty() {
        let kind = table[0];
        let len = *table.get(1)? as usize;
        if len < 4 || count >= 4096 {
            return None;
        }
        count += 1;
        let record = table.get(..len)?;
        if kind == 127 {
            break;
        }
        let tail = &table[len..];
        let end = tail.windows(2).position(|p| p == [0, 0])?;
        let strings = &tail[..end];
        table = &tail[end + 2..];
        if kind == 17 && record.get(12..14) == Some(&[0, 0]) {
            continue;
        } // unoccupied memory socket
        let fields: &[(usize, &str)] = match kind {
            1 => &[(7, "System serial number"), (25, "System SKU"), (26, "System family")],
            2 => &[(7, "Motherboard serial number"), (8, "Motherboard asset tag")],
            3 => &[(7, "Chassis serial number"), (8, "Chassis asset tag")],
            4 => &[(32, "Processor serial number"), (33, "Processor asset tag"), (34, "Processor part number")],
            17 => &[(24, "RAM serial number"), (25, "RAM asset tag"), (26, "RAM part number")],
            22 => &[(7, "Battery serial number"), (8, "Battery device name")],
            _ => continue,
        };
        let slot = match kind {
            4 => string(record, strings, 4),
            17 => string(record, strings, 16),
            22 => string(record, strings, 4),
            _ => None,
        };
        let handle = u16::from_le_bytes([record[2], record[3]]);
        let context = slot.map(str::to_owned).unwrap_or_else(|| format!("SMBIOS {kind} / {handle:04X}"));
        let mut add = |label: &str, offset: usize, value: &str| {
            // Prefer a value already reported by WMI. Only compare within the
            // hardware inventory, not every Plug and Play device on this PC.
            if out
                .iter()
                .any(|it| it.get("Identifier") == Some(label) && it.get("Value") == Some(value) && it.get("Provider") != Some("SMBIOS"))
            {
                return;
            }
            let mut it = item(
                "Hardware",
                label,
                &context,
                value,
                &format!("SMBIOS type {kind}, offset 0x{offset:02X}"),
                PART,
                "Reported by the system firmware. Product references can be shared by many units.",
            );
            it.set("Provider", "SMBIOS");
            it.set("Evidence", "Firmware");
            out.push(extended(it));
        };
        for &(offset, label) in fields {
            if let Some(value) = string(record, strings, offset) {
                add(label, offset, value);
            }
        }
        // SMBIOS 2.6 and later define the byte order for a type 1 UUID.
        if kind == 1 && (bytes[1], bytes[2]) >= (2, 6) {
            if let Some(raw) = record.get(8..24) {
                let guid = crate::scan::devices::guid(raw);
                if let Some(value) = clean(guid.trim_matches(['{', '}'])) {
                    add("SMBIOS UUID", 8, value);
                }
            }
        }
        if kind == 22 && len >= 18 && record[7] == 0 {
            let sn = u16::from_le_bytes([record[16], record[17]]);
            if !matches!(sn, 0 | 0xffff) {
                add("Battery SBDS serial number", 16, &format!("{sn:04X}"));
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn firmware_strings_are_indexed_and_bounded() {
        let mut bytes = vec![0u8; 8 + 27];
        bytes[8] = 17;
        bytes[9] = 27;
        bytes[8 + 12] = 1;
        bytes[8 + 16] = 1;
        bytes[8 + 24] = 2;
        bytes[8 + 25] = 3;
        bytes[8 + 26] = 42;
        bytes.extend_from_slice(b"DIMM 1\0AB-1234\0Default string\0\0");
        let length = (bytes.len() - 8) as u32;
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        let mut out = Vec::new();
        assert!(parse(&mut out, &bytes).is_some());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("Value"), Some("AB-1234"));
        for k in 8..bytes.len() {
            let mut truncated = bytes[..k].to_vec();
            truncated[4..8].copy_from_slice(&((k - 8) as u32).to_le_bytes());
            assert!(parse(&mut vec![], &truncated).is_none());
        }
    }
}
