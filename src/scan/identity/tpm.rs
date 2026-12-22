//! Public endorsement information only. Use Windows' own EK hash and certificate
//! selection, never a hash of a different TPM key or of the certificate itself.
use super::{item, ScanProgress, SysItem, EK_HASH, EK_ISSUER, EK_SERIAL, EK_SOURCE, EK_THUMBPRINT, MISSING, PART, UNREADABLE};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::TBS_E_TPM_NOT_FOUND;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::System::TpmBaseServices::{Tbsi_GetDeviceInfo, TPM_DEVICE_INFO};

// Keep the fixed response smaller than the pipe buffer. The issuer is the only
// free text. No script input, certificate data or key material is passed as an argument.
const QUERY: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module ($PSHOME + '\Modules\TrustedPlatformModule\TrustedPlatformModule.psd1')
$ek = TrustedPlatformModule\Get-TpmEndorsementKeyInfo -Hash Sha256
if ($null -eq $ek) { exit 1 }
$source = ''
$cert = $null
if ($ek.ManufacturerCertificates.Count -gt 0) {
    $source = 'Manufacturer'
    $cert = $ek.ManufacturerCertificates[0]
} elseif ($ek.AdditionalCertificates.Count -gt 0) {
    $source = 'Additional'
    $cert = $ek.AdditionalCertificates[0]
}
$issuer = ([string]$cert.Issuer) -replace '[\x00-\x1f\x7f]', ' '
$line = @('EK1', [string]$ek.PublicKeyHash, $source, $issuer, [string]$cert.SerialNumber, [string]$cert.Thumbprint) -join [char]9
$bytes = [Text.Encoding]::UTF8.GetBytes($line)
if ($bytes.Length -gt 3072) { exit 2 }
[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
"#;

fn query(script: &str, p: &ScanProgress) -> Option<String> {
    let mut buffer = [0u16; 512];
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n == 0 || n >= buffer.len() {
        return None;
    }
    let dir = std::path::PathBuf::from(String::from_utf16(&buffer[..n]).ok()?).join(r"WindowsPowerShell\v1.0");
    let mut child = Command::new(dir.join("powershell.exe"))
        .current_dir(&dir)
        .env("PSModulePath", dir.join("Modules"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if !p.cancelled() && start.elapsed() < Duration::from_secs(8) => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut text = String::new();
    child.stdout.take()?.take(3073).read_to_string(&mut text).ok()?;
    (text.len() <= 3072).then_some(text)
}

const FIELDS: [(&str, &str, &str); 5] = [
    (EK_HASH, "PublicKeyHash", "SHA-256 of the TPM endorsement public key as reported by Windows."),
    (
        EK_SOURCE,
        "Certificate",
        "First manufacturer certificate, or the first additional certificate if none was provided by the manufacturer.",
    ),
    (EK_ISSUER, "Issuer", "Issuer of the selected public TPM endorsement certificate."),
    (EK_SERIAL, "SerialNumber", "Serial assigned by the issuer to this endorsement certificate."),
    (EK_THUMBPRINT, "Thumbprint", "Windows certificate thumbprint (SHA-1) of the selected endorsement certificate."),
];

fn parse(text: &str) -> Option<[&str; 5]> {
    let mut parts = text.split('\t');
    if parts.next()? != "EK1" {
        return None;
    }
    let mut fields = [parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?];
    if parts.next().is_some() || !matches!(fields[1], "" | "Manufacturer" | "Additional") {
        return None;
    }
    if fields[1].is_empty() && fields[2..].iter().any(|s| !s.is_empty()) {
        return None;
    }
    for (i, v) in fields.iter_mut().enumerate() {
        *v = v.trim();
        if v.is_empty() {
            *v = MISSING;
        } else if v.chars().any(char::is_control)
            || (matches!(i, 0 | 3 | 4) && !v.bytes().all(|b| b.is_ascii_hexdigit()))
            || (i == 0 && v.len() != 64)
            || (i == 3 && v.len() > 128)
            || (i == 4 && v.len() != 40)
        {
            *v = UNREADABLE;
        }
    }
    Some(fields)
}

fn records(out: &mut Vec<SysItem>, status: u32, response: Option<&str>) {
    let absent = status == TBS_E_TPM_NOT_FOUND as u32;
    let values = if absent { [MISSING; 5] } else { response.and_then(parse).unwrap_or([UNREADABLE; 5]) };
    for ((label, field, purpose), value) in FIELDS.into_iter().zip(values) {
        let source = if absent { "Tbsi_GetDeviceInfo".into() } else { format!("Get-TpmEndorsementKeyInfo / {field}") };
        let mut it = item("Hardware", label, "", value, &source, PART, purpose);
        it.set(
            "Evidence",
            if absent {
                "TPM not detected"
            } else if value == UNREADABLE {
                "TPM information unavailable"
            } else {
                "Windows TPM"
            },
        );
        out.push(it);
    }
}

pub(super) fn collect(out: &mut Vec<SysItem>, p: &ScanProgress) {
    let mut device = TPM_DEVICE_INFO::default();
    let rc = unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, std::ptr::from_mut(&mut device).cast()) };
    // On machines without a TPM, do not start PowerShell on each scan.
    let response = if rc == 0 { query(QUERY, p) } else { None };
    records(out, rc, response.as_deref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_chip_no_certificate_and_denied_access_are_distinct() {
        let mut out = vec![];
        records(&mut out, TBS_E_TPM_NOT_FOUND as u32, None);
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|it| it.get("Value") == Some(MISSING) && it.get("Evidence") == Some("TPM not detected")));
        out.clear();
        records(&mut out, 0, None);
        assert!(out.iter().all(crate::identity::unavailable));
        let hash = "ab".repeat(32);
        let response = format!("EK1\t{hash}\t\t\t\t");
        let fields = parse(&response).unwrap();
        assert_eq!(fields, [hash.as_str(), MISSING, MISSING, MISSING, MISSING]);
    }

    #[test]
    fn malformed_fields_are_isolated() {
        assert!(parse("EK1\t\tUnknown\t\t\t").is_none());
        assert!(parse("EK1\t\t\tIssuer\t\t").is_none());
        assert!(parse("EK1\t\t\t\t\t\textra").is_none());
        let fields = parse("EK1\tno hash\tAdditional\tIssuer\t12AB\tbad").unwrap();
        assert_eq!(fields, [UNREADABLE, "Additional", "Issuer", "12AB", UNREADABLE]);
    }

    #[test]
    #[ignore = "Runs the system PowerShell TPM module with synthetic public metadata"]
    fn system_module_and_certificate_selection() {
        let fake = r#"
$cert = [pscustomobject]@{ Issuer='CN=Émetteur'; SerialNumber='0123'; Thumbprint=('AB' * 20) }
$ek = [pscustomobject]@{ PublicKeyHash=('cd' * 32); ManufacturerCertificates=@($cert); AdditionalCertificates=@($cert) }
"#;
        for (replacement, expected) in [
            (fake.to_owned(), "Manufacturer"),
            (fake.replace("ManufacturerCertificates=@($cert)", "ManufacturerCertificates=@()"), "Additional"),
        ] {
            let script = QUERY.replace(r"$ek = TrustedPlatformModule\Get-TpmEndorsementKeyInfo -Hash Sha256", &replacement);
            let response = query(&script, &ScanProgress::new()).unwrap();
            let fields = parse(&response).unwrap();
            assert_eq!(fields[0], "cd".repeat(32));
            assert_eq!(&fields[1..4], &[expected, "CN=Émetteur", "0123"]);
            assert_eq!(fields[4], "AB".repeat(20));
        }
    }
}
