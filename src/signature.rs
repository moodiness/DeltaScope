//! Digital signature checks (embedded Authenticode signatures and Windows catalogs, no network access)
//! and facts about executables: publisher, version, SHA-256, where they were downloaded from.

use std::ffi::c_void;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, VS_FIXEDFILEINFO,
};

use crate::win::{from_wide, wide, Handle};

const GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};
const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const CERT_E_EXPIRED: u32 = 0x800B_0101;
const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
const CERT_E_CHAINING: u32 = 0x800B_010A;
const CERT_E_REVOKED: u32 = 0x800B_010C;

#[derive(Clone, Debug, Default)]
pub struct SigInfo {
    pub valid: bool,
    pub signed: bool,
    /// Signed through a Windows catalog rather than an embedded signature.
    pub catalog: bool,
    /// Signed, but the certificate does not lead to a root this PC trusts (self-signed
    /// certificate, or a root Windows has not downloaded yet: nothing is fetched online).
    pub untrusted: bool,
    pub signer: String,
    /// "Signed by Microsoft Windows", "Not signed", "INVALID signature (...)", "File not found"
    pub text: String,
}

fn path_w(path: &str) -> Vec<u16> {
    if path.len() >= 250 {
        crate::win::long_path(path)
    } else {
        wide(path)
    }
}

unsafe fn signer_name(state: HANDLE) -> String {
    if state.is_null() {
        return String::new();
    }
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return String::new();
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
    if sgnr.is_null() {
        return String::new();
    }
    let cert = WTHelperGetProvCertFromChain(sgnr, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 256];
    let n = CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), buf.as_mut_ptr(), buf.len() as u32);
    if n > 1 {
        from_wide(&buf[..n as usize])
    } else {
        String::new()
    }
}

/// Runs WinVerifyTrust (no revocation check, no network) and returns (status, signer name).
unsafe fn verify(file: *mut WINTRUST_FILE_INFO, catalog: *mut WINTRUST_CATALOG_INFO) -> (u32, String) {
    let mut wd: WINTRUST_DATA = zeroed();
    wd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    if !file.is_null() {
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.Anonymous.pFile = file;
    } else {
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.Anonymous.pCatalog = catalog;
    }
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    let mut guid = GENERIC_VERIFY_V2;
    let rc = WinVerifyTrust(null_mut(), &mut guid, &mut wd as *mut _ as *mut c_void) as u32;
    let signer = signer_name(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(null_mut(), &mut guid, &mut wd as *mut _ as *mut c_void);
    (rc, signer)
}

unsafe fn verify_embedded(wpath: &[u16]) -> (u32, String) {
    let mut fi: WINTRUST_FILE_INFO = zeroed();
    fi.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    fi.pcwszFilePath = wpath.as_ptr();
    verify(&mut fi, null_mut())
}

/// Looks the file's hash up in the Windows catalogs (how most Windows files are signed).
unsafe fn verify_catalog(wpath: &[u16]) -> Option<(u32, String)> {
    let h = CreateFileW(
        wpath.as_ptr(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        null(),
        OPEN_EXISTING,
        0,
        null_mut(),
    );
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let file = Handle(h);
    let sha256 = wide("SHA256");
    for alg in [sha256.as_ptr(), null()] {
        let mut admin: isize = 0;
        if CryptCATAdminAcquireContext2(&mut admin, null(), alg, null(), 0) == 0 {
            continue;
        }
        let mut size = 0u32;
        CryptCATAdminCalcHashFromFileHandle2(admin, file.0, &mut size, null_mut(), 0);
        if size == 0 || size > 256 {
            CryptCATAdminReleaseContext(admin, 0);
            continue;
        }
        let mut hash = vec![0u8; size as usize];
        if CryptCATAdminCalcHashFromFileHandle2(admin, file.0, &mut size, hash.as_mut_ptr(), 0) == 0 {
            CryptCATAdminReleaseContext(admin, 0);
            continue;
        }
        let mut prev: isize = 0;
        let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, &mut prev);
        if cat == 0 {
            CryptCATAdminReleaseContext(admin, 0);
            continue;
        }
        let mut info: CATALOG_INFO = zeroed();
        info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let mut result = None;
        if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
            let tag: String = hash.iter().map(|b| format!("{:02X}", b)).collect();
            let wtag = wide(&tag);
            let mut ci: WINTRUST_CATALOG_INFO = zeroed();
            ci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            ci.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
            ci.pcwszMemberTag = wtag.as_ptr();
            ci.pcwszMemberFilePath = wpath.as_ptr();
            ci.hMemberFile = file.0;
            ci.pbCalculatedFileHash = hash.as_mut_ptr();
            ci.cbCalculatedFileHash = size;
            ci.hCatAdmin = admin;
            result = Some(verify(null_mut(), &mut ci));
        }
        CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        CryptCATAdminReleaseContext(admin, 0);
        if result.is_some() {
            return result;
        }
    }
    None
}

/// A signature that did not verify.
fn failed(rc: u32, signer: String, catalog: bool) -> SigInfo {
    let who = if signer.is_empty() { "an unknown publisher".to_string() } else { signer.clone() };
    let src = if catalog { " (Windows catalog)" } else { "" };
    let untrusted = rc == CERT_E_UNTRUSTEDROOT || rc == CERT_E_CHAINING;
    let text = match rc {
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => {
            format!("Signed by {}{}, but with a certificate this PC does not trust (code 0x{:08X})", who, src, rc)
        }
        TRUST_E_BAD_DIGEST => format!("INVALID signature: the file was modified after it was signed by {}{}", who, src),
        CERT_E_REVOKED => format!("INVALID signature: the certificate of {} was revoked{}", who, src),
        CERT_E_EXPIRED => format!("INVALID signature: the certificate of {} has expired{}", who, src),
        _ => format!("INVALID signature ({}{}, code 0x{:08X})", who, src, rc),
    };
    SigInfo { valid: false, signed: true, catalog, untrusted, text, signer }
}

/// Checks the signature of a file: embedded first, then the Windows catalogs. Windows trusts a
/// file when either one verifies, so an embedded signature that fails is not the last word.
pub fn check(path: &str) -> SigInfo {
    if !std::path::Path::new(path).is_file() {
        return SigInfo { text: "File not found".into(), ..Default::default() };
    }
    let wpath = path_w(path);
    unsafe {
        let (rc, signer) = verify_embedded(&wpath);
        if rc == 0 {
            let who = if signer.is_empty() { "a trusted publisher".to_string() } else { signer.clone() };
            return SigInfo { valid: true, signed: true, text: format!("Signed by {}", who), signer, ..Default::default() };
        }
        let embedded_failed = rc != TRUST_E_NOSIGNATURE && rc != TRUST_E_SUBJECT_FORM_UNKNOWN && rc != TRUST_E_PROVIDER_UNKNOWN;
        match verify_catalog(&wpath) {
            Some((0, csigner)) => {
                let who = if csigner.is_empty() { "a trusted publisher".to_string() } else { csigner.clone() };
                return SigInfo {
                    valid: true,
                    signed: true,
                    catalog: true,
                    text: format!("Signed by {} (Windows catalog)", who),
                    signer: csigner,
                    ..Default::default()
                };
            }
            _ if embedded_failed => return failed(rc, signer, false),
            Some((crc, csigner)) => return failed(crc, csigner, true),
            None => {}
        }
    }
    SigInfo { text: "Not signed".into(), ..Default::default() }
}

pub fn version_facts(path: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let w = path_w(path);
    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(w.as_ptr(), &mut handle);
        if size == 0 || size > (16 << 20) {
            return out;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, data.as_mut_ptr() as *mut c_void) == 0 {
            return out;
        }
        let block = data.as_ptr() as *const c_void;
        // Language and code page of the string table
        let mut langs: Vec<String> = Vec::new();
        let mut p: *mut c_void = null_mut();
        let mut len = 0u32;
        if VerQueryValueW(block, wide("\\VarFileInfo\\Translation").as_ptr(), &mut p, &mut len) != 0 && len >= 4 {
            let t = p as *const u16;
            langs.push(format!("{:04x}{:04x}", *t, *t.add(1)));
        }
        langs.push("040904b0".into());
        langs.push("040904e4".into());
        langs.push("000004b0".into());
        let names = [
            ("CompanyName", "Company"),
            ("ProductName", "Product"),
            ("FileDescription", "Description"),
            ("FileVersion", "Version"),
            ("OriginalFilename", "Original file name"),
        ];
        for lang in &langs {
            for (key, label) in names {
                if out.iter().any(|(l, _): &(String, String)| l == label) {
                    continue;
                }
                let q = wide(&format!("\\StringFileInfo\\{}\\{}", lang, key));
                let mut v: *mut c_void = null_mut();
                let mut vl = 0u32;
                if VerQueryValueW(block, q.as_ptr(), &mut v, &mut vl) != 0 && vl > 0 && !v.is_null() {
                    let s = from_wide(std::slice::from_raw_parts(v as *const u16, vl as usize));
                    let s = s.trim().to_string();
                    if !s.is_empty() {
                        out.push((label.to_string(), s));
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        if !out.iter().any(|(l, _)| l == "Version") {
            let mut v: *mut c_void = null_mut();
            let mut vl = 0u32;
            if VerQueryValueW(block, wide("\\").as_ptr(), &mut v, &mut vl) != 0 && vl as usize >= size_of::<VS_FIXEDFILEINFO>() {
                let fi = &*(v as *const VS_FIXEDFILEINFO);
                out.push((
                    "Version".into(),
                    format!(
                        "{}.{}.{}.{}",
                        fi.dwFileVersionMS >> 16,
                        fi.dwFileVersionMS & 0xffff,
                        fi.dwFileVersionLS >> 16,
                        fi.dwFileVersionLS & 0xffff
                    ),
                ));
            }
        }
    }
    out
}

/// SHA-256 of the file (files up to 1 GB).
pub fn sha256(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > (1 << 30) {
        return None;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

/// Where Windows recorded the file was downloaded from (Mark of the Web, "Zone.Identifier" stream).
pub fn download_origin(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("{}:Zone.Identifier", path)).ok()?;
    let mut zone = None;
    let mut host = None;
    let mut referrer = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("ZoneId=") {
            zone = v.trim().parse::<u32>().ok();
        } else if let Some(v) = line.strip_prefix("HostUrl=") {
            host = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("ReferrerUrl=") {
            referrer = Some(v.trim().to_string());
        }
    }
    let zone_name = match zone {
        Some(0) => "this computer",
        Some(1) => "local network",
        Some(2) => "trusted sites",
        Some(3) => "Internet",
        Some(4) => "restricted sites",
        _ => "unknown zone",
    };
    let mut s = match host {
        Some(h) if !h.is_empty() && h != "about:internet" => format!("{} ({})", h, zone_name),
        _ => format!("{} zone", zone_name),
    };
    if let Some(r) = referrer {
        if !r.is_empty() {
            s.push_str(&format!(", from page {}", r));
        }
    }
    Some(s)
}
