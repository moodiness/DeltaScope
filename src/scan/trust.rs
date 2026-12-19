//! Trust providers: the DLLs Windows calls to decide whether a file is signed. Subject interface
//! packages (SIPs) read and check the signature of each kind of file (programs, scripts,
//! installers...); trust providers (WinVerifyTrust) decide whether the signer is trusted.
//! Registering another DLL in their place makes unsigned files look signed, to Windows and to
//! every program that asks it, DeltaScope's own signature checks included (MITRE ATT&CK
//! T1553.003).
//!
//! Read from HKLM\SOFTWARE\Microsoft\Cryptography: `OID\EncodingType 0\CryptSIPDll*\{GUID}`
//! (values Dll and FuncName) and `Providers\Trust\<step>\{GUID}` (values $DLL and $Function), in
//! the 64-bit view and the 32-bit one (WOW6432Node), which 32-bit programs use. Readable without
//! administrator rights. One item per registration, keyed by its registry path.

use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

use crate::model::{Change, ChangeKind, SysItem};
use crate::win::{self, RegKey};

/// Where the SIP functions are registered (one subkey per function, named CryptSIPDll...).
const SIP_KEY: &str = r"SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0";
/// Where the trust providers are registered (one subkey per step of WinVerifyTrust).
const TRUST_KEY: &str = r"SOFTWARE\Microsoft\Cryptography\Providers\Trust";
/// The steps of WinVerifyTrust that a trust provider implements.
const TRUST_STEPS: &[&str] =
    &["FinalPolicy", "Initialization", "Message", "Signature", "Certificate", "CertCheck", "DiagnosticPolicy", "Cleanup"];
/// Registrations read at most per view (Windows has about 150).
const MAX_REGISTRATIONS: usize = 5_000;

/// The DLL a registration names, its path completed and expanded.
pub const DLL: &str = "DLL";
pub const FUNCTION: &str = "Function";
/// What the registration does: "Signature of files (verify)", "Trust provider (final policy)"...
pub const ROLE: &str = "Role";
/// The kind of file or check its GUID stands for, when it is a well-known one.
pub const FOR: &str = "For";

/// Well-known GUIDs of SIPs and trust providers, with what they handle.
const KNOWN: &[(&str, &str)] = &[
    ("{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", "Programs, DLLs and drivers (PE files)"),
    ("{C689AABA-8E78-11D0-8C47-00C04FC295EE}", "Cabinet files"),
    ("{DE351A42-8E59-11D0-8C47-00C04FC295EE}", "Files signed through a catalog"),
    ("{DE351A43-8E59-11D0-8C47-00C04FC295EE}", "Catalog files"),
    ("{000C10F1-0000-0000-C000-000000000046}", "Windows Installer packages"),
    ("{603BCC1F-4B59-4E08-B724-D2C6297EF351}", "PowerShell scripts"),
    ("{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB}", "Windows Script Host scripts (VBScript, JScript)"),
    ("{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}", "Authenticode signatures (WinVerifyTrust)"),
    ("{F750E6C3-38EE-11D1-85E5-00C04FC295EE}", "Drivers"),
    ("{573E31F8-AABA-11D0-8CCB-00C04FC295EE}", "HTTPS servers"),
];

/// Every SIP function and trust provider registered, in both registry views.
pub fn items() -> Vec<SysItem> {
    let mut out = Vec::new();
    for wow in [false, true] {
        let open = |sub: &str| if wow { RegKey::open_32(HKEY_LOCAL_MACHINE, sub) } else { RegKey::open(HKEY_LOCAL_MACHINE, sub) };
        let shown = |sub: &str| registry_path(sub, wow);
        let start = out.len();
        if let Some(sips) = open(SIP_KEY) {
            for func in sips.subkeys().into_iter().filter(|s| s.len() > 11 && s[..11].eq_ignore_ascii_case("CryptSIPDll")) {
                let Some(fk) = sips.open_sub(&func) else { continue };
                for guid in fk.subkeys() {
                    let Some(k) = fk.open_sub(&guid) else { continue };
                    let path = shown(&format!(r"{}\{}\{}", SIP_KEY, func, guid));
                    out.push(item(path, &guid, sip_role(&func), k.string("Dll"), k.string("FuncName"), wow));
                }
            }
        }
        if let Some(trust) = open(TRUST_KEY) {
            for step in trust.subkeys() {
                let Some(role) = TRUST_STEPS.iter().find(|s| s.eq_ignore_ascii_case(&step)).map(|s| trust_role(s)) else { continue };
                let Some(sk) = trust.open_sub(&step) else { continue };
                for guid in sk.subkeys() {
                    let Some(k) = sk.open_sub(&guid) else { continue };
                    let path = shown(&format!(r"{}\{}\{}", TRUST_KEY, step, guid));
                    out.push(item(path, &guid, role.clone(), k.string("$DLL"), k.string("$Function"), wow));
                }
            }
        }
        out.truncate(start + MAX_REGISTRATIONS);
    }
    out
}

/// "HKLM\SOFTWARE\..." or, for the 32-bit view, "HKLM\SOFTWARE\WOW6432Node\...".
fn registry_path(sub: &str, wow: bool) -> String {
    match (wow, sub.split_once('\\')) {
        (true, Some((software, rest))) => format!(r"HKLM\{}\WOW6432Node\{}", software, rest),
        _ => format!(r"HKLM\{}", sub),
    }
}

/// What a SIP function does, from the name of its key ("CryptSIPDllVerifyIndirectData").
fn sip_role(func: &str) -> String {
    let name = &func[11..];
    let what = match name.to_ascii_lowercase().as_str() {
        "verifyindirectdata" => "verifies the signature".to_string(),
        "getsigneddatamsg" => "reads the signature".to_string(),
        "putsigneddatamsg" => "writes the signature".to_string(),
        "removesigneddatamsg" => "removes the signature".to_string(),
        "createindirectdata" => "computes the hash that is signed".to_string(),
        "ismyfiletype" | "ismyfiletype2" => "recognizes the files it handles".to_string(),
        "getcaps" => "tells what it can do".to_string(),
        _ => name.to_string(),
    };
    format!("Signature of files ({})", what)
}

/// What a step of WinVerifyTrust does ("FinalPolicy" gives "Trust provider (final policy: decides
/// whether the file is trusted)").
fn trust_role(step: &str) -> String {
    let what = match step {
        "FinalPolicy" => "final policy: decides whether the file is trusted",
        "Initialization" => "initialization",
        "Message" => "reads the signature",
        "Signature" => "checks the signature",
        "Certificate" => "checks the certificates",
        "CertCheck" => "checks each certificate",
        "DiagnosticPolicy" => "diagnostics",
        _ => "clean-up",
    };
    format!("Trust provider ({})", what)
}

fn item(path: String, guid: &str, role: String, dll: Option<String>, func: Option<String>, wow: bool) -> SysItem {
    let mut it = SysItem::new("trust", path);
    it.set(ROLE, role);
    if let Some(name) = KNOWN.iter().find(|k| k.0.eq_ignore_ascii_case(guid)).map(|k| k.1) {
        it.set(FOR, name);
    }
    if let Some(d) = dll {
        it.set(DLL, dll_path(&d, win::windows_dir(), wow));
    }
    if let Some(f) = func {
        it.set(FUNCTION, f);
    }
    it
}

/// The file Windows loads for a registered DLL: variables expanded, a bare name looked for in the
/// system folder, and for 32-bit programs System32 redirected to SysWOW64 as Windows does.
fn dll_path(raw: &str, windir: &str, wow: bool) -> String {
    let d = win::expand_env(raw.trim().trim_matches('"'));
    let system = if wow { "SysWOW64" } else { "System32" };
    if d.is_empty() || d.contains('\\') || d.contains('/') {
        if wow {
            let prefix = format!(r"{}\System32\", windir);
            if d.len() > prefix.len() && d[..prefix.len()].eq_ignore_ascii_case(&prefix) {
                return format!(r"{}\SysWOW64\{}", windir, &d[prefix.len()..]);
            }
        }
        return d;
    }
    format!(r"{}\{}\{}", windir, system, d)
}

/// The DLL is in one of Windows' own folders, where only Windows and administrators write:
/// System32, SysWOW64, or those of the .NET Framework (Microsoft.NET\Framework*\v*), which
/// registers its own trust providers. Paths of another PC are recognized by their
/// "<drive>:\Windows\" part.
pub fn in_system_folder(dll: &str) -> bool {
    let d = dll.to_ascii_lowercase();
    let windir = win::windows_dir().to_ascii_lowercase();
    let rest = d.strip_prefix(&windir).or_else(|| (d.len() > 2 && d.as_bytes()[1] == b':').then(|| &d[2..]).and_then(|r| r.strip_prefix(r"\windows")));
    let Some(rest) = rest else { return false };
    let inside = rest.strip_prefix(r"\system32\").or_else(|| rest.strip_prefix(r"\syswow64\"));
    // Directly in the folder, or below it but not in a place any program can write to
    if inside.is_some_and(|r| !r.is_empty() && !r.starts_with(r"tasks\") && !r.starts_with(r"spool\")) {
        return true;
    }
    // \Microsoft.NET\Framework64\v4.0.30319\mscorsecimpl.dll
    let parts: Vec<&str> = rest.trim_start_matches('\\').split('\\').collect();
    parts.len() == 4 && parts[0] == "microsoft.net" && parts[1].starts_with("framework") && parts[2].starts_with('v')
}

const OUTSIDE: &str = "The DLL that Windows calls to check signatures is outside Windows' own folders (another DLL there can make unsigned files look signed)";

/// Why a registration that is simply present deserves a look (security check).
pub fn audit_reason(it: &SysItem) -> Option<&'static str> {
    let dll = it.get(DLL)?;
    (!in_system_folder(dll)).then_some(OUTSIDE)
}

/// Why a change deserves a look: any change to an existing registration, or a new one whose DLL
/// is outside the system folders. Whether the DLL is signed by Microsoft is checked with the
/// signatures (compare::check_signatures).
pub fn change_reason(c: &Change) -> Option<&'static str> {
    match c.kind {
        ChangeKind::Modified if !c.props.is_empty() => {
            Some("A DLL that Windows calls to check signatures was replaced (this can make unsigned files look signed, to Windows and to DeltaScope)")
        }
        ChangeKind::Added => c.new_item.as_ref().and_then(audit_reason),
        _ => None,
    }
}

/// The signer is Microsoft ("Microsoft Windows", "Microsoft Corporation"...).
pub fn signed_by_microsoft(signer: &str) -> bool {
    signer.starts_with("Microsoft ")
}

/// What to do by hand to undo a change.
pub fn undo_note(c: &Change) -> Option<String> {
    (c.kind != ChangeKind::Deleted).then(|| {
        format!(
            "Trust providers: {} was {}: the registry part of the undo puts the registration back; otherwise remove or correct the key by hand",
            c.path,
            if c.kind == ChangeKind::Added { "added" } else { "modified" }
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PropDiff;
    use std::time::Instant;

    fn registration(path: &str, dll: &str) -> SysItem {
        let mut it = SysItem::new("trust", path);
        it.set(ROLE, "Signature of files (verifies the signature)");
        it.set(DLL, dll);
        it.set(FUNCTION, "CryptSIPVerifyIndirectData");
        it
    }

    #[test]
    fn dll_paths() {
        let w = r"C:\Windows";
        assert_eq!(dll_path("WINTRUST.DLL", w, false), r"C:\Windows\System32\WINTRUST.DLL");
        assert_eq!(dll_path("WINTRUST.DLL", w, true), r"C:\Windows\SysWOW64\WINTRUST.DLL");
        assert_eq!(dll_path(r"C:\Windows\System32\pwrshsip.dll", w, true), r"C:\Windows\SysWOW64\pwrshsip.dll");
        assert_eq!(dll_path(r"C:\Windows\System32\pwrshsip.dll", w, false), r"C:\Windows\System32\pwrshsip.dll");
        assert_eq!(dll_path(r#""C:\Tools\sip.dll""#, w, true), r"C:\Tools\sip.dll");
        assert_eq!(registry_path(SIP_KEY, true), r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\OID\EncodingType 0");
        assert_eq!(registry_path(TRUST_KEY, false), r"HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust");
        assert_eq!(sip_role("CryptSIPDllVerifyIndirectData"), "Signature of files (verifies the signature)");
        assert_eq!(trust_role("FinalPolicy"), "Trust provider (final policy: decides whether the file is trusted)");
    }

    #[test]
    fn system_folders() {
        let windir = win::windows_dir();
        assert!(in_system_folder(&format!(r"{}\System32\wintrust.dll", windir)));
        assert!(in_system_folder(r"D:\WINDOWS\SysWOW64\WINTRUST.DLL"));
        assert!(!in_system_folder(r"C:\Windows\System32\Tasks\evil.dll"));
        assert!(in_system_folder(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsecimpl.dll"));
        assert!(in_system_folder(r"C:\Windows\Microsoft.NET\FrameworkArm64\v4.0.30319\mscorsecimpl.dll"));
        assert!(!in_system_folder(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\x.dll"));
        assert!(!in_system_folder(r"C:\Windows\Temp\sip.dll"));
        assert!(!in_system_folder(r"C:\Program Files\Microsoft Office\root\VFS\msosip.dll"));
        assert!(!in_system_folder(r"C:\Users\Bob\AppData\Local\Temp\x.dll"));
        assert!(signed_by_microsoft("Microsoft Windows") && signed_by_microsoft("Microsoft Corporation"));
        assert!(!signed_by_microsoft("Contoso Ltd") && !signed_by_microsoft("MicrosoftX"));
    }

    #[test]
    fn points_of_interest() {
        let key = r"HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}";
        let windows = registration(key, &format!(r"{}\System32\WINTRUST.DLL", win::windows_dir()));
        let elsewhere = registration(key, r"C:\Users\Bob\AppData\Local\sip.dll");
        let present = |it: &SysItem| crate::compare::sys_change(it, ChangeKind::Added);
        // Present: only a DLL outside the system folders
        assert!(crate::rules::audit_reason(&present(&windows)).is_none());
        assert!(crate::rules::audit_reason(&present(&elsewhere)).is_some());
        // Compared: a new one outside the system folders, and any change to an existing one
        let mut added = vec![present(&windows), present(&elsewhere)];
        crate::compare::classify(&mut added);
        assert!(!added[0].sensitive && added[1].sensitive);
        let mut replaced = Change::new("trust", ChangeKind::Modified, key);
        replaced.props.push(PropDiff { name: FUNCTION.into(), before: "CryptSIPVerifyIndirectData".into(), after: "DllVerify".into() });
        replaced.new_item = Some(windows.clone());
        let mut deleted = Change::new("trust", ChangeKind::Deleted, key);
        deleted.old_item = Some(windows.clone());
        let mut v = vec![replaced, deleted];
        crate::compare::classify(&mut v);
        assert!(v[0].sensitive && !v[1].sensitive);
        // The DLL is the program whose signature is checked
        assert_eq!(crate::compare::item_program(&present(&elsewhere)).as_deref(), Some(r"C:\Users\Bob\AppData\Local\sip.dll"));
    }

    /// The registrations of this PC: Windows' own SIP for programs is there, in System32.
    #[test]
    fn trust_providers_of_this_pc() {
        let t = Instant::now();
        let items = items();
        let outside = items.iter().filter(|i| audit_reason(i).is_some()).count();
        let wow = items.iter().filter(|i| i.key.contains("WOW6432Node")).count();
        println!("{} registrations ({} in the 32-bit view, {} outside the system folders) in {:.2?}", items.len(), wow, outside, t.elapsed());
        let pe = items
            .iter()
            .find(|i| i.key.ends_with(r"CryptSIPDllVerifyIndirectData\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}") && !i.key.contains("WOW6432Node"))
            .expect("the SIP of programs");
        assert!(pe.get(DLL).is_some_and(in_system_folder), "{:?}", pe.get(DLL));
        assert!(items.iter().any(|i| i.key.contains(r"\Providers\Trust\FinalPolicy\")));
        assert!(wow > 0);
    }
}
