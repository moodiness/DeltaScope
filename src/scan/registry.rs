//! Registry scanner: reads every key and value below the chosen roots, using all CPU cores, and
//! each key's owner and access list (its security descriptor), numbered once per descriptor.

use std::collections::HashMap;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Mutex, OnceLock};

use rayon::prelude::*;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME};
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegGetKeySecurity, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY,
};

use crate::model::{is_under, path_cmp, RegKeyRecord, RegValue, ScanProgress, SecurityTable, REGISTRY_SECURITY};
use crate::snapshot::Enc;
use crate::win::{self, wide};

/// Hives never read: SAM and SECURITY hold password hashes and secrets (never copied into a
/// snapshot); COMPONENTS is the store of Windows updates, loaded only while they install.
const NEVER_READ: &[&str] = &["SAM", "SECURITY", "COMPONENTS"];
const MAX_DEPTH: u32 = 512;
/// Keys up to this depth below a root are spread over the thread pool.
const PARALLEL_DEPTH: u32 = 3;
/// The registry serializes much of its work internally: measured on a 32-thread PC, 4 threads
/// are fastest (9.0 s with 1 thread, 6.3 s with 4, 8 s with 32).
const THREADS: usize = 4;

fn pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(THREADS)
            .thread_name(|i| format!("registry-{}", i))
            .build()
            .expect("registry thread pool")
    })
}

windows_targets::link!("ntdll.dll" "system" fn NtQueryKey(keyhandle : HKEY, keyinformationclass : i32, keyinformation : *mut core::ffi::c_void, length : u32, resultlength : *mut u32) -> i32);

/// Kernel name of an open key ("\REGISTRY\USER\.DEFAULT"), in upper case. Two paths with the same
/// name lead to the same key: HKU\S-1-5-18 is a link to HKU\.DEFAULT, HKCU is HKU\<SID>.
fn kernel_name(h: HKEY) -> Option<String> {
    const KEY_NAME_INFORMATION: i32 = 3;
    let mut buf = vec![0u8; 1024];
    loop {
        let mut len = 0u32;
        let st = unsafe { NtQueryKey(h, KEY_NAME_INFORMATION, buf.as_mut_ptr().cast(), buf.len() as u32, &mut len) };
        if st >= 0 {
            let n = (u32::from_le_bytes(buf.get(..4)?.try_into().ok()?) as usize).min(buf.len() - 4);
            let units: Vec<u16> = buf[4..4 + n].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            return Some(String::from_utf16_lossy(&units).to_uppercase());
        }
        if len as usize <= buf.len() || len > (1 << 20) {
            return None;
        }
        buf.resize(len as usize, 0);
    }
}

/// Kernel names of the current user's keys, read through HKCU (its classes through the
/// Software\Classes link).
fn current_user_keys() -> Vec<String> {
    ["", r"Software\Classes"].iter().filter_map(|sub| open(HKEY_CURRENT_USER, sub).and_then(|k| kernel_name(k.0))).collect()
}

/// The subkeys of a hive root that can be opened, each key once (see `kernel_name`), as roots
/// ("HKLM\SOFTWARE"...).
fn hive_roots(hive: HKEY, label: &str, seen: &mut Vec<String>) -> Vec<String> {
    let Some(k) = open(hive, "") else { return Vec::new() };
    let (_, names) = read_key(k.0, label, &mut Bufs::new(), None);
    let mut out = Vec::new();
    for name in names {
        if label == "HKLM" && NEVER_READ.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let Some(key) = open(k.0, &name) else { continue };
        if let Some(kn) = kernel_name(key.0) {
            if seen.iter().any(|s| kn == *s || kn.strip_prefix(s.as_str()).is_some_and(|r| r.starts_with('\\'))) {
                continue;
            }
            seen.push(kn);
        }
        out.push(format!(r"{}\{}", label, name));
    }
    out
}

/// What snapshots and the live monitor read by default: the whole registry, each key once.
/// HKCU (its classes included), every hive of HKLM but those of NEVER_READ (BCD00000000, the boot
/// configuration, opens for administrators only), and the profiles loaded in HKU besides the
/// current user's: .DEFAULT (the system account), the service accounts (administrators only) and
/// the other users signed in, with their classes. HKCR and HKCC are views of keys read there.
pub fn default_roots() -> Vec<String> {
    let mut seen = current_user_keys();
    let mut roots = vec!["HKCU".to_string()];
    roots.extend(hive_roots(HKEY_LOCAL_MACHINE, "HKLM", &mut seen));
    roots.extend(hive_roots(HKEY_USERS, "HKU", &mut seen));
    roots
}

/// Links that would make us scan the same keys twice.
fn skip(path: &str, depth: u32) -> bool {
    if depth > 5 {
        return false;
    }
    let l = path.to_ascii_lowercase();
    l == r"hklm\system\currentcontrolset"
        || (l.starts_with(r"hklm\system\controlset00") && l.ends_with(r"\control\hardware profiles\current"))
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn open(parent: HKEY, sub: &str) -> Option<Key> {
    let w = wide(sub);
    let mut h: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(parent, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
    if rc == ERROR_SUCCESS {
        Some(Key(h))
    } else {
        None
    }
}

/// Reusable buffers of one thread.
struct Bufs {
    name: Vec<u16>,
    data: Vec<u8>,
    sub: Vec<u16>,
    /// A key's security descriptor, and the last one numbered with its number: a key usually
    /// has the descriptor of the key read before it, its parent or a sibling.
    sd: Vec<u8>,
    last: (u32, Vec<u8>),
}

impl Bufs {
    fn new() -> Bufs {
        Bufs { name: vec![0; 260], data: vec![0; 4096], sub: vec![0; 260], sd: vec![0; 1024], last: (0, Vec::new()) }
    }
}

/// The security descriptors (owner and access list) of the keys a scan read, numbered from 1 in
/// the order they were first seen. The registry keeps each descriptor once for all the keys that
/// share it, so there are few of them.
#[derive(Default)]
pub struct KeySecurity {
    numbers: Mutex<HashMap<Vec<u8>, u32>>,
}

impl KeySecurity {
    /// The number of the descriptor of an open key; 0 when it cannot be read.
    fn number(&self, h: HKEY, b: &mut Bufs) -> u32 {
        loop {
            let mut len = b.sd.len() as u32;
            let rc = unsafe {
                RegGetKeySecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, b.sd.as_mut_ptr().cast(), &mut len)
            };
            if rc == ERROR_INSUFFICIENT_BUFFER && len as usize > b.sd.len() && len < (1 << 20) {
                b.sd.resize(len as usize, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return 0;
            }
            let n = (unsafe { GetSecurityDescriptorLength(b.sd.as_mut_ptr().cast()) } as usize).min(b.sd.len());
            let sd = &b.sd[..n];
            if b.last.0 != 0 && b.last.1 == sd {
                return b.last.0;
            }
            let id = {
                let mut m = self.numbers.lock().unwrap_or_else(|e| e.into_inner());
                let next = m.len() as u32 + 1;
                *m.entry(sd.to_vec()).or_insert(next)
            };
            b.last = (id, sd.to_vec());
            return id;
        }
    }

    /// The descriptors in SDDL, with the names of the accounts they give by SID.
    pub fn table(self) -> SecurityTable {
        let numbers = self.numbers.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut entries: Vec<(u32, String)> = numbers
            .into_iter()
            .filter_map(|(mut sd, id)| unsafe { crate::perms::sddl_of(sd.as_mut_ptr().cast()) }.map(|s| (id, s)))
            .collect();
        entries.sort_unstable_by_key(|e| e.0);
        let names = crate::perms::account_names(entries.iter().map(|e| e.1.as_str()));
        SecurityTable { scope: REGISTRY_SECURITY.to_string(), entries, names }
    }
}

/// Reads one key: its record (values sorted by name, security descriptor numbered in `sec`) and
/// its subkey names (sorted).
fn read_key(h: HKEY, path: &str, b: &mut Bufs, sec: Option<&KeySecurity>) -> (RegKeyRecord, Vec<String>) {
    let mut rec = RegKeyRecord { path: path.to_string(), ..Default::default() };
    let (mut nsub, mut maxsub, mut nval, mut maxname, mut maxval) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut ft: FILETIME = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        RegQueryInfoKeyW(
            h,
            null_mut(),
            null_mut(),
            null(),
            &mut nsub,
            &mut maxsub,
            null_mut(),
            &mut nval,
            &mut maxname,
            &mut maxval,
            null_mut(),
            &mut ft,
        )
    };
    if rc != ERROR_SUCCESS {
        rec.denied = true;
        return (rec, Vec::new());
    }
    rec.mtime = crate::win::ft_to_u64(&ft);
    if let Some(s) = sec {
        rec.sec = s.number(h, b);
    }
    if nval > 0 {
        if b.name.len() < maxname as usize + 2 {
            b.name.resize(maxname as usize + 2, 0);
        }
        if b.data.len() < maxval as usize + 2 {
            b.data.resize(maxval as usize + 2, 0);
        }
        rec.values.reserve(nval as usize);
        let mut i = 0u32;
        loop {
            let mut nl = b.name.len() as u32;
            let mut dl = b.data.len() as u32;
            let mut t = 0u32;
            let rc = unsafe {
                RegEnumValueW(h, i, b.name.as_mut_ptr(), &mut nl, null(), &mut t, b.data.as_mut_ptr(), &mut dl)
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                // The value changed while we were reading: grow the buffer that was too small and retry.
                if dl as usize > b.data.len() {
                    b.data.resize(dl as usize + 1024, 0);
                } else if b.name.len() < 16386 {
                    b.name.resize(16386, 0);
                } else {
                    break;
                }
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            let name = String::from_utf16_lossy(&b.name[..nl as usize]);
            rec.values.push(RegValue::from_data(name, t, &b.data[..dl as usize]));
            i += 1;
        }
        rec.values.sort_by(|x, y| path_cmp(&x.name, &y.name));
    }
    let mut names = Vec::new();
    if nsub > 0 {
        if b.sub.len() < maxsub as usize + 2 {
            b.sub.resize(maxsub as usize + 2, 0);
        }
        names.reserve(nsub as usize);
        let mut i = 0u32;
        loop {
            let mut nl = b.sub.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(h, i, b.sub.as_mut_ptr(), &mut nl, null(), null_mut(), null_mut(), null_mut())
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                if b.sub.len() < 1024 {
                    b.sub.resize(1024, 0);
                    continue;
                }
                break;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            names.push(String::from_utf16_lossy(&b.sub[..nl as usize]));
            i += 1;
        }
        names.sort_by(|x, y| path_cmp(x, y));
    }
    (rec, names)
}

fn note(p: &ScanProgress, rec: &RegKeyRecord) {
    let n = p.keys.fetch_add(1, AtomicOrdering::Relaxed);
    p.values.fetch_add(rec.values.len() as u64, AtomicOrdering::Relaxed);
    if n & 255 == 0 {
        p.set_key(&rec.path);
    }
}

fn denied(path: String) -> RegKeyRecord {
    RegKeyRecord { path, denied: true, ..Default::default() }
}

/// Depth-first walk on the current thread.
fn walk(
    p: &ScanProgress,
    h: HKEY,
    path: &str,
    depth: u32,
    b: &mut Bufs,
    sec: Option<&KeySecurity>,
    sink: &mut dyn FnMut(&RegKeyRecord),
) {
    if p.cancelled() {
        return;
    }
    let (rec, names) = read_key(h, path, b, sec);
    note(p, &rec);
    sink(&rec);
    if depth >= MAX_DEPTH {
        return;
    }
    for name in names {
        let child = format!("{}\\{}", path, name);
        if skip(&child, depth + 1) {
            continue;
        }
        match open(h, &name) {
            Some(k) => walk(p, k.0, &child, depth + 1, b, sec, sink),
            None => sink(&denied(child)),
        }
    }
}

/// Like `walk`, but the first levels are processed in parallel. Returns encoded blobs in depth-first order.
fn walk_parallel(p: &ScanProgress, h: HKEY, path: &str, depth: u32, sec: Option<&KeySecurity>) -> Vec<Vec<u8>> {
    let mut enc = Enc::new();
    let mut b = Bufs::new();
    if depth >= PARALLEL_DEPTH {
        walk(p, h, path, depth, &mut b, sec, &mut |r| enc.key(r));
        return vec![enc.take()];
    }
    if p.cancelled() {
        return Vec::new();
    }
    let (rec, names) = read_key(h, path, &mut b, sec);
    note(p, &rec);
    enc.key(&rec);
    let mut out = vec![enc.take()];
    // As an integer for the threads: the key stays open until they are done
    let parent = h as usize;
    let children: Vec<Vec<Vec<u8>>> = names
        .par_iter()
        .map(|name| {
            let child = format!("{}\\{}", path, name);
            if skip(&child, depth + 1) {
                return Vec::new();
            }
            match open(parent as HKEY, name) {
                Some(k) => walk_parallel(p, k.0, &child, depth + 1, sec),
                None => {
                    let mut e = Enc::new();
                    e.key(&denied(child));
                    vec![e.take()]
                }
            }
        })
        .collect();
    for c in children {
        out.extend(c);
    }
    out
}

/// Sorted roots without duplicates or roots nested in other roots.
pub fn normalize_roots(roots: &[String]) -> Vec<String> {
    let mut v: Vec<String> = roots.iter().map(|r| r.trim().trim_end_matches('\\').to_string()).filter(|r| !r.is_empty()).collect();
    v.sort_by(|a, b| path_cmp(a, b));
    let mut out: Vec<String> = Vec::new();
    for r in v {
        if out.iter().any(|o| is_under(&r, o)) {
            continue;
        }
        out.push(r);
    }
    out
}

/// Scans the roots (e.g. "HKCU", "HKLM\SOFTWARE") and passes encoded record blobs to `sink`
/// in depth-first order. Returns warnings, and the security descriptors the keys refer to.
pub fn scan(roots: &[String], p: &ScanProgress, sink: &mut dyn FnMut(&[u8])) -> (Vec<String>, SecurityTable) {
    let sec = KeySecurity::default();
    let warnings = scan_with(roots, p, Some(&sec), sink);
    (warnings, sec.table())
}

/// `scan`, reading the keys' security descriptors into `sec` when there is one.
fn scan_with(roots: &[String], p: &ScanProgress, sec: Option<&KeySecurity>, sink: &mut dyn FnMut(&[u8])) -> Vec<String> {
    let mut warnings = Vec::new();
    let timing = std::env::var_os("DELTASCOPE_REG_TIMING").is_some();
    for root in normalize_roots(roots) {
        if p.cancelled() {
            break;
        }
        let _timer = timing.then(|| Timer::new(&root, p));
        let Some((hive, sub)) = win::split_reg_path(&root) else {
            warnings.push(format!("Unknown registry root: {}", root));
            continue;
        };
        match open(hive, sub) {
            None => {
                let mut e = Enc::new();
                e.key(&denied(root.clone()));
                sink(&e.take());
            }
            Some(k) => {
                let h = k.0 as usize;
                let blobs = pool().install(|| walk_parallel(p, h as HKEY, &root, 0, sec));
                for blob in blobs {
                    sink(&blob);
                }
            }
        }
    }
    warnings
}

/// Prints how long a root took, when DELTASCOPE_REG_TIMING is set.
struct Timer<'a> {
    what: String,
    p: &'a ScanProgress,
    keys: u64,
    values: u64,
    started: std::time::Instant,
}

impl<'a> Timer<'a> {
    fn new(what: &str, p: &'a ScanProgress) -> Timer<'a> {
        Timer {
            what: what.to_string(),
            p,
            keys: p.keys.load(AtomicOrdering::Relaxed),
            values: p.values.load(AtomicOrdering::Relaxed),
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        eprintln!(
            "registry timing: {}: {} keys, {} values, {:.2} s",
            self.what,
            self.p.keys.load(AtomicOrdering::Relaxed) - self.keys,
            self.p.values.load(AtomicOrdering::Relaxed) - self.values,
            self.started.elapsed().as_secs_f64()
        );
    }
}

/// Reads one subtree into memory (used by the live monitor). Records are in depth-first order.
pub fn read_subtree(root: &str, p: &ScanProgress) -> Vec<RegKeyRecord> {
    let mut out = Vec::new();
    let Some((hive, sub)) = win::split_reg_path(root) else {
        return out;
    };
    match open(hive, sub) {
        None => out.push(denied(root.to_string())),
        Some(k) => {
            let mut b = Bufs::new();
            let depth = root.matches('\\').count() as u32;
            walk(p, k.0, root, depth, &mut b, None, &mut |r| out.push(r.clone()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run as administrator: the boot configuration is one of the default roots, it is read
    /// whole, and the rules recognize its boot options.
    #[test]
    #[ignore]
    fn admin_boot_configuration() {
        let roots = default_roots();
        let shown: Vec<&str> = roots.iter().map(|r| if r.contains("S-1-5-21-") { r"HKU\<a user>" } else { r.as_str() }).collect();
        println!("default roots: {}", shown.join(", "));
        assert!(roots.iter().any(|r| r == r"HKLM\BCD00000000"), "the boot configuration is not read");
        let recs = read_subtree(r"HKLM\BCD00000000", &ScanProgress::new());
        let values: usize = recs.iter().map(|r| r.values.len()).sum();
        let denied = recs.iter().filter(|r| r.denied).count();
        println!(r"HKLM\BCD00000000: {} keys, {} values, {} keys denied", recs.len(), values, denied);
        let mut found: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for r in &recs {
            if let Some(reason) = crate::rules::registry_sensitivity(&r.path, None) {
                *found.entry(reason).or_default() += 1;
            }
        }
        for (reason, n) in &found {
            println!("  {} x {}", n, reason);
        }
        assert!(recs.len() > 10 && denied == 0);
    }

    /// What reading the keys' security descriptors costs: HKLM\SOFTWARE read without, then with
    /// them, twice (the first pass also brings the hive into memory).
    #[test]
    #[ignore]
    fn security_cost() {
        let roots = vec![r"HKLM\SOFTWARE".to_string()];
        for pass in 0..4 {
            let with = pass % 2 == 1;
            let p = ScanProgress::new();
            let sec = KeySecurity::default();
            let t = std::time::Instant::now();
            let mut bytes = 0usize;
            scan_with(&roots, &p, with.then_some(&sec), &mut |b| bytes += b.len());
            let scan = t.elapsed();
            let t = std::time::Instant::now();
            let table = sec.table();
            println!(
                "registry timing: HKLM\\SOFTWARE {} descriptors: {} keys, {:.2} s, {} KB encoded, {} descriptors, {} names, {:.2} s to convert",
                if with { "with" } else { "without" },
                p.keys.load(AtomicOrdering::Relaxed),
                scan.as_secs_f64(),
                bytes / 1024,
                table.entries.len(),
                table.names.len(),
                t.elapsed().as_secs_f64()
            );
        }
    }
}
