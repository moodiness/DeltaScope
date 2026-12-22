//! Compares two snapshots. Folders and registry keys are merged as sorted streams (constant memory);
//! system items are small and compared in memory. Then changes are classified (noise, points of
//! interest) and new executables get their digital signature checked, in parallel.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Instant;

use rayon::prelude::*;

use crate::model::{
    is_under, name_eq, path_cmp, path_combine, path_file_name, path_parent, Change, ChangeKind, CompareResult, DirRecord, FileEntry,
    JournalWrite, JournalWrites, PropDiff, RegKeyRecord, RegValue, ScanProgress, SecurityTable, SnapshotHeader, SysItem,
    EFI_LABEL, HIDDEN_FROM_ADMINS, REGISTRY_SECURITY, SEP, UNREADABLE, VISIBLE_UNELEVATED,
};
use crate::contents::Listed;
use crate::perms::{self, Kind};
use crate::programs::{Recorded, Source};
use crate::rules;
use crate::signature::{self, SigInfo};
use crate::snapshot::SnapshotReader;
use crate::text;

use self::Version::{Dev, Release};

/// Executables whose signature is checked, at most.
const MAX_SIGNATURE_CHECKS: usize = 3000;
/// Executables that also get version information, SHA-256 and download origin, at most.
const MAX_FACTS: usize = 1500;
/// SHA-256 is skipped for files larger than this.
const MAX_HASH_SIZE: u64 = 256 << 20;
/// Attribute changes that matter: read-only, hidden, system, reparse point.
pub const ATTR_MASK: u32 = 0x1 | 0x2 | 0x4 | 0x400;
const GROUP_CHILDREN: usize = 500;
const GROUP_EXECUTABLES: usize = 300;
/// Values kept per deleted key group (so they can be restored) and per added group.
const DELETED_VALUES_CAP: usize = 20_000;
const ADDED_VALUES_CAP: usize = 3_000;

pub const CANCELLED: &str = "Cancelled";

fn tick(p: &ScanProgress, n: &mut u64) -> Result<(), String> {
    *n += 1;
    if *n & 1023 == 0 {
        p.compared.store(*n, AtomicOrdering::Relaxed);
        if p.cancelled() {
            return Err(CANCELLED.into());
        }
    }
    Ok(())
}

/// Roots covered by both lists (a root of one list that lies inside a root of the other).
pub fn common_roots(a: &[String], b: &[String]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for x in a {
        if b.iter().any(|y| is_under(x, y)) {
            v.push(x.clone());
        }
    }
    for y in b {
        if a.iter().any(|x| is_under(y, x)) {
            v.push(y.clone());
        }
    }
    v.sort_by(|x, y| path_cmp(x, y));
    let mut out: Vec<String> = Vec::new();
    for r in v {
        if !out.iter().any(|o| is_under(&r, o)) {
            out.push(r);
        }
    }
    out
}

/// Registry roots of either snapshot that the other did not read at all.
fn one_side_roots(a: &[String], b: &[String], common: &[String]) -> Vec<String> {
    let mut out: Vec<String> = a
        .iter()
        .chain(b)
        .filter(|r| !common.iter().any(|c| is_under(r, c) || is_under(c, r)))
        .cloned()
        .collect();
    out.sort_by(|x, y| path_cmp(x, y));
    out.dedup_by(|x, y| path_cmp(x, y) == std::cmp::Ordering::Equal);
    out
}

fn in_roots(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| is_under(path, r))
}

fn header_warnings(a: &SnapshotHeader, b: &SnapshotHeader, w: &mut Vec<String>) {
    if a.created > b.created {
        w.push("The \"before\" snapshot is newer than the \"after\" snapshot: additions and deletions are reversed.".into());
    }
    if !a.machine.eq_ignore_ascii_case(&b.machine) {
        w.push(format!("The two snapshots come from different PCs ({} and {}).", a.machine, b.machine));
    }
    if a.admin != b.admin {
        w.push("Only one of the two snapshots was taken as administrator: some differences may only come from access rights.".into());
    }
}

/// True when a snapshot was taken on this PC (by its name).
pub fn from_this_pc(h: &SnapshotHeader) -> bool {
    h.machine.is_empty() || h.machine.eq_ignore_ascii_case(&crate::win::computer_name())
}

/// Compares two snapshot files. When both were taken on this PC, the changes the background
/// watch saw between them name the programs that made them (watchlog.rs).
pub fn run(path_a: &str, path_b: &str, p: &ScanProgress, check_signatures: bool) -> Result<CompareResult, String> {
    let t = Instant::now();
    let mut res = run_without_log(path_a, path_b, p, check_signatures)?;
    crate::watchlog::attach(&mut res, p);
    res.elapsed_ms = t.elapsed().as_millis() as u64;
    Ok(res)
}

/// Compares two snapshot files, without the programs of the background watch's log: a recording
/// names the programs from its own trace first (record.rs).
pub fn run_without_log(path_a: &str, path_b: &str, p: &ScanProgress, check_signatures: bool) -> Result<CompareResult, String> {
    let t = Instant::now();
    let ra = SnapshotReader::open(path_a).map_err(|e| format!("{}: {}", path_a, e))?;
    let rb = SnapshotReader::open(path_b).map_err(|e| format!("{}: {}", path_b, e))?;
    let mut res = CompareResult { a: ra.header.clone(), b: rb.header.clone(), ..Default::default() };
    header_warnings(&res.a, &res.b, &mut res.warnings);
    let mut n = 0u64;
    let perms = Perms::new(ra.security().unwrap_or_default(), rb.security().unwrap_or_default());

    if res.a.has_files && res.b.has_files {
        let roots = common_roots(&res.a.file_roots, &res.b.file_roots);
        // The EFI system partition, read by one of the two snapshots only, is left out on its own
        let efi_once = [&res.a, &res.b].iter().any(|h| !h.efi_root.is_empty() && !in_roots(&h.efi_root, &roots));
        let others = |h: &SnapshotHeader| h.file_roots.iter().filter(|r| !name_eq(r, &h.efi_root)).count();
        if efi_once {
            res.warnings.push(format!(
                "Only one of the two snapshots read the {} (DeltaScope 1.5.0 or later, as administrator): its files are not compared.",
                EFI_LABEL
            ));
        }
        if roots.iter().filter(|r| ![&res.a, &res.b].iter().any(|h| name_eq(r, &h.efi_root))).count() < others(&res.a).max(others(&res.b)) {
            res.warnings.push(format!(
                "The scanned folders differ: only the folders present in both snapshots are compared ({}).",
                if roots.is_empty() { "none".to_string() } else { roots.iter().map(|r| res.a.root_label(r)).collect::<Vec<_>>().join(", ") }
            ));
        }
        let streams = res.a.file_method == res.b.file_method;
        if !streams {
            res.warnings.push(format!(
                "Files were read in two different ways ({} / {}): alternate data streams are not compared, and \
                 files kept open or with several names (hard links) can show other sizes and dates.",
                res.a.file_method, res.b.file_method
            ));
        }
        if perms.a.has_files() != perms.b.has_files() {
            res.warnings.push(
                "The permissions of files are recorded by DeltaScope 1.5.0 or later, as administrator, reading the NTFS master file table: only one of the two snapshots has them, so they are not compared."
                    .into(),
            );
        }
        p.set_phase("Comparing files…");
        let quiet = Quiet::new(&res.a, rb.journal_writes().unwrap_or_default(), &mut res.warnings);
        let mut ia = ra.dirs().map_err(|e| e.to_string())?;
        let mut ib = rb.dirs().map_err(|e| e.to_string())?;
        let start = res.changes.len();
        diff_files(
            &mut (&mut ia).filter(|d| in_roots(&d.path, &roots)),
            &mut (&mut ib).filter(|d| in_roots(&d.path, &roots)),
            FileDiff { same_method: streams, quiet: Some(&quiet), perms: Some(&perms) },
            &mut res.changes,
            p,
            &mut n,
        )?;
        for e in [ia.error.take(), ib.error.take()].into_iter().flatten() {
            res.warnings.push(format!("A snapshot file is damaged, the file comparison is incomplete: {}", e));
        }
        let efi: Vec<&str> = [&res.a.efi_root, &res.b.efi_root].into_iter().filter(|r| !r.is_empty()).map(|r| r.as_str()).collect();
        if !efi.is_empty() {
            for c in &mut res.changes[start..] {
                if efi.iter().any(|r| is_under(&c.path, r)) {
                    efi_change(c);
                }
            }
        }
    } else if res.a.has_files != res.b.has_files {
        res.warnings.push("Files were scanned in only one of the two snapshots: they are not compared.".into());
    }

    if res.a.has_registry && res.b.has_registry {
        let roots = common_roots(&res.a.reg_roots, &res.b.reg_roots);
        let only = one_side_roots(&res.a.reg_roots, &res.b.reg_roots, &roots);
        if !only.is_empty() {
            res.warnings.push(format!(
                "Not compared, read in only one of the two snapshots: {}. (Older versions of DeltaScope read less of the \
                 registry; Windows loads HKLM\\DRIVERS only when it needs it; a profile of HKU is there only while its \
                 user is signed in; HKLM\\BCD00000000 opens only for administrators.)",
                only.join(", ")
            ));
        }
        if perms.a.has_registry() != perms.b.has_registry() {
            res.warnings.push(
                "The permissions of registry keys are recorded since DeltaScope 1.5.0: only one of the two snapshots has them, so they are not compared."
                    .into(),
            );
        }
        p.set_phase("Comparing the registry…");
        let mut ia = ra.keys().map_err(|e| e.to_string())?;
        let mut ib = rb.keys().map_err(|e| e.to_string())?;
        diff_registry_with(
            &mut (&mut ia).filter(|k| in_roots(&k.path, &roots)),
            &mut (&mut ib).filter(|k| in_roots(&k.path, &roots)),
            Some(&perms),
            &mut res.changes,
            p,
            &mut n,
        )?;
        for e in [ia.error.take(), ib.error.take()].into_iter().flatten() {
            res.warnings.push(format!("A snapshot file is damaged, the registry comparison is incomplete: {}", e));
        }
    } else if res.a.has_registry != res.b.has_registry {
        res.warnings.push("The registry was scanned in only one of the two snapshots: it is not compared.".into());
    }

    if res.a.has_system && res.b.has_system {
        p.set_phase("Comparing system items…");
        let mut sa = ra.system().map_err(|e| e.to_string())?;
        let mut sb = rb.system().map_err(|e| e.to_string())?;
        // Detect the inventory by its mandatory row. Development builds may have
        // the same version as an older release without either identity category.
        if crate::identity::recorded(&sa) != crate::identity::recorded(&sb) {
            sa.retain(|i| !crate::identity::category(&i.category));
            sb.retain(|i| !crate::identity::category(&i.category));
            res.warnings.push("Only one snapshot recorded an identity inventory. Use Identity to compare the values available in both.".into());
        }
        // Every Windows PC has local accounts: none at all means an older version of DeltaScope
        // took the snapshot, without reading them.
        let has_accounts = |v: &[SysItem]| v.iter().any(|i| i.category == "accounts");
        if has_accounts(&sa) != has_accounts(&sb) {
            sa.retain(|i| i.category != "accounts");
            sb.retain(|i| i.category != "accounts");
            res.warnings.push(
                "Local accounts were read in only one of the two snapshots (an older version of DeltaScope took the other): they are not compared."
                    .into(),
            );
        }
        // Before what older versions did not record is left out: the marks of the snapshot taken as
        // administrator tell what the other one could not see
        if res.a.admin != res.b.admin {
            // Read before drop_unseen takes the marks away
            let dlls_marked = dlls_marked(if res.a.admin { &sa } else { &sb });
            let unseen = drop_unseen(&mut sa, &mut sb);
            if !unseen.is_empty() {
                res.warnings.push(format!(
                    "Windows shows some items only to administrators, and only one of the two snapshots was taken as administrator: they are not compared ({}).",
                    unseen.join(", ")
                ));
            }
            let dropped =
                if dlls_marked { 0 } else if res.a.admin { drop_admin_only_dlls(&mut sa, &sb) } else { drop_admin_only_dlls(&mut sb, &sa) };
            if dropped > 0 {
                res.warnings.push(format!(
                    "The snapshot taken as administrator does not tell which loaded DLLs a standard user can see (an older version of DeltaScope took it, or an account without User Account Control): the {} that only it lists are not compared.",
                    text::num(dropped as u64)
                ));
            }
        }
        let older = if recorded_as(&res.a).before(recorded_as(&res.b)) { &res.a } else { &res.b };
        let mut left_out = drop_unrecorded(recorded_as(older), &mut sa, &mut sb);
        left_out.extend(crate::scan::executed::drop_unrecorded(recorded_as(older), &mut sa, &mut sb).into_iter().map(String::from));
        left_out.extend(crate::scan::events::drop_unrecorded(recorded_as(older), &mut sa, &mut sb).map(String::from));
        left_out.extend(crate::scan::events::drop_read_back(recorded_as(older), &mut sa, &mut sb).map(String::from));
        if recorded_as(older).before(Dev("2.2.0")) && !older.admin && drop_unlisted(&mut sa, &mut sb) {
            left_out.push("services and drivers that Windows hides from standard users".to_string());
        }
        if !left_out.is_empty() {
            res.warnings.push(format!(
                "An older version of DeltaScope took one of the two snapshots: what it did not record is not compared ({}).",
                left_out.join(", ")
            ));
        }
        if res.a.admin != res.b.admin && drop_admin_only(&mut sa, &mut sb) {
            res.warnings.push(
                "User rights and the audit policy can only be read as administrator, and only one of the two snapshots was taken as administrator: they are not compared."
                    .into(),
            );
        }
        if drop_unread_category("hidden", &mut sa, &mut sb) {
            res.warnings.push(
                "Files hidden from Windows can only be looked for as administrator, and only one of the two snapshots could: they are not compared."
                    .into(),
            );
        }
        if drop_unread_category("srum", &mut sa, &mut sb) {
            res.warnings.push(
                "The network use by program can only be read as administrator, and only one of the two snapshots could: it is not compared."
                    .into(),
            );
        }
        if crate::scan::crashes::drop_unread(&mut sa, &mut sb) {
            res.warnings.push(
                "Some folders of crash reports could be read in only one of the two snapshots: the program crashes they hold are not compared."
                    .into(),
            );
        }
        if crate::scan::traces::drop_unread_shadows(&mut sa, &mut sb) {
            res.warnings.push(
                "Shadow copies can only be read as administrator, and only one of the two snapshots could read them: they are not compared."
                    .into(),
            );
        }
        let logs = crate::scan::events::drop_unread(&mut sa, &mut sb);
        if !logs.is_empty() {
            let many = logs.len() > 1;
            res.warnings.push(format!(
                "Only one of the two snapshots could read the {} event log{} (administrator rights are needed): {} events are not compared.",
                logs.join(" and "),
                if many { "s" } else { "" },
                if many { "their" } else { "its" }
            ));
        }
        let accounts = crate::scan::recent::drop_other_accounts(&mut sa, &mut sb);
        if !accounts.is_empty() {
            res.warnings.push(format!(
                "Only one of the two snapshots was taken as administrator, which reads every account: only the {} of the account the other one read are compared.",
                accounts.iter().map(|l| rules::in_sentence(l)).collect::<Vec<_>>().join(", ")
            ));
        }
        for (category, what) in [("filters", "File system filters"), ("memory", "Code in memory")] {
            if drop_unread_category(category, &mut sa, &mut sb) {
                res.warnings.push(format!(
                    "{} can only be read as administrator, and only one of the two snapshots could: they are not compared.",
                    what
                ));
            }
        }
        let distributions = crate::scan::wsl::drop_unread_files(&mut sa, &mut sb);
        if !distributions.is_empty() {
            res.warnings.push(format!(
                "Only one of the two snapshots read the files of the WSL distribution{} {} (option \"Read the files of WSL distributions\"): they are not compared.",
                if distributions.len() > 1 { "s" } else { "" },
                distributions.join(", ")
            ));
        }
        if crate::scan::credentials::drop_other_account(&res.a.user, &res.b.user, &mut sa, &mut sb) {
            res.warnings.push(
                "The two snapshots were taken by different accounts, and each one reads only the saved credentials of its own: they are not compared."
                    .into(),
            );
        }
        let traces = crate::scan::executed::drop_unread(&mut sa, &mut sb);
        if !traces.is_empty() {
            res.warnings.push(format!(
                "Only one of the two snapshots could read {} (administrator rights are needed): the programs run that only {} recorded are not compared.",
                traces.join(" and "),
                if traces.len() > 1 { "they" } else { "it" }
            ));
        }
        res.changes.extend(diff_system(&sa, &sb));
    } else if res.a.has_system != res.b.has_system {
        res.warnings.push("System items were scanned in only one of the two snapshots: they are not compared.".into());
    }

    p.set_phase("Classifying changes…");
    classify(&mut res.changes);
    crate::rules::apply_alerts(&mut res.changes);
    // The Recycle Bin, shadow copies and kept copies looked into are this PC's
    if from_this_pc(&res.a) {
        let own = res.a.shadows.clone();
        crate::recover::annotate(&mut res, &own, p);
    }
    // The programs as the newer snapshot recorded them, else as they are on this PC now
    let here = from_this_pc(&res.b);
    let recorded = if check_signatures { Recorded::new(rb.programs().map_err(|e| e.to_string())?) } else { Recorded::default() };
    let src = Source { recorded: Some(&recorded), disk: here };
    if check_signatures && src.any() {
        p.set_phase("Checking digital signatures…");
        self::check_signatures(&mut res.changes, p, &src)?;
        if !here {
            res.warnings.push(format!(
                "The snapshots come from another PC ({}): the digital signatures and hashes of the programs that its system items start were recorded in the snapshot and checked, those of other new files could not be.",
                res.b.machine
            ));
        }
    } else if check_signatures {
        res.warnings.push(format!(
            "The snapshots come from another PC ({}): its programs are not on this one, so their digital signatures and the list of known vulnerable drivers could not be checked.",
            res.b.machine
        ));
    }
    res.elapsed_ms = t.elapsed().as_millis() as u64;
    Ok(res)
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

/// Why a change in the EFI system partition deserves a look.
const EFI_REASON: &str = "Boot program added or changed in the EFI system partition: it runs before Windows starts, which is where bootkits hide. Windows updates also change bootmgfw.efi and the other boot files: their digital signature tells which";

/// A change in the EFI system partition: named so, and a point of interest for its boot programs
/// (.efi files, or a folder holding some).
fn efi_change(c: &mut Change) {
    c.info.push(("Volume".into(), EFI_LABEL.into()));
    let boot = |p: &str| crate::model::path_extension(p).eq_ignore_ascii_case(".efi");
    if c.kind != ChangeKind::Deleted && (boot(&c.path) || c.is_dir && c.executables.iter().any(|e| boot(e))) {
        c.add_reason(EFI_REASON);
    }
}

/// A point of interest the comparison itself found, that noise rules never hide: write access
/// opened to every user, a boot program of the EFI system partition.
fn never_noise(c: &Change) -> bool {
    c.sensitive && (c.reason.contains(EVERY_USER_REASON) || c.reason.contains(EFI_REASON))
}

/// How the reasons about write access opened to every user end.
const EVERY_USER_REASON: &str = "(a way to get administrator rights)";

/// What a comparison of files knows besides the two lists of folders.
#[derive(Clone, Copy, Default)]
pub struct FileDiff<'a> {
    /// The two snapshots read files the same way: their alternate data streams, and how far
    /// creation dates were set back, can be compared.
    pub same_method: bool,
    /// Finds the files that changed while their size and date stayed the same (None: not looked for).
    pub quiet: Option<&'a Quiet>,
    /// The owners and access lists both snapshots recorded (None: permissions are not compared).
    pub perms: Option<&'a Perms>,
}

/// The owners and access lists one snapshot recorded: by volume ("C:") or for the registry, then
/// by number; and the names of the accounts they give by SID (upper case).
#[derive(Default)]
struct Descriptors {
    tables: Vec<(String, HashMap<u32, String>)>,
    names: HashMap<String, String>,
}

impl Descriptors {
    fn new(tables: Vec<SecurityTable>) -> Descriptors {
        let mut d = Descriptors::default();
        for t in tables {
            d.names.extend(t.names.into_iter().map(|(sid, name)| (sid.to_ascii_uppercase(), name)));
            match d.tables.iter_mut().find(|(s, _)| s.eq_ignore_ascii_case(&t.scope)) {
                Some((_, m)) => m.extend(t.entries),
                None => d.tables.push((t.scope, t.entries.into_iter().collect())),
            }
        }
        d
    }

    fn get(&self, scope: &str, id: u32) -> Option<&str> {
        if id == 0 {
            return None;
        }
        self.tables.iter().find(|(s, _)| s.eq_ignore_ascii_case(scope))?.1.get(&id).map(|s| s.as_str())
    }

    fn has_files(&self) -> bool {
        self.tables.iter().any(|(s, _)| s != REGISTRY_SECURITY)
    }

    fn has_registry(&self) -> bool {
        self.tables.iter().any(|(s, _)| s == REGISTRY_SECURITY)
    }
}

/// The owners and access lists both snapshots recorded (since 1.5.0), to compare permissions.
#[derive(Default)]
pub struct Perms {
    a: Descriptors,
    b: Descriptors,
}

/// A change of permissions: the property, a summary of what changed, and the groups of every
/// user newly allowed to write (see `perms::newly_writable`).
pub struct PermChange {
    pub prop: PropDiff,
    pub summary: String,
    pub opened: Vec<&'static str>,
}

impl Perms {
    pub fn new(a: Vec<SecurityTable>, b: Vec<SecurityTable>) -> Perms {
        Perms { a: Descriptors::new(a), b: Descriptors::new(b) }
    }

    /// The change of permissions between descriptor `id_a` of `scope_a` in the first snapshot and
    /// `id_b` of `scope_b` in the second, when both are known and differ in what was set on the
    /// item itself (see `perms::differs`).
    pub fn diff(&self, scope_a: &str, id_a: u32, scope_b: &str, id_b: u32, kind: Kind) -> Option<PermChange> {
        let (a, b) = (self.a.get(scope_a, id_a)?, self.b.get(scope_b, id_b)?);
        if a == b || !perms::differs(a, b, kind) {
            return None;
        }
        Some(PermChange {
            prop: PropDiff {
                name: PERMISSIONS.into(),
                before: perms::readable(a, kind, &self.a.names),
                after: perms::readable(b, kind, &self.b.names),
            },
            summary: perms::change_summary(a, b, kind, &self.a.names, &self.b.names),
            opened: perms::newly_writable(a, b, kind),
        })
    }

    /// The change of permissions of a file or folder that stayed on its volume. NTFS gives each
    /// descriptor of a volume its own security ID for good: the same ID is the same descriptor.
    fn file(&self, path_a: &str, sec_a: u32, path_b: &str, sec_b: u32) -> Option<PermChange> {
        if sec_a == sec_b {
            return None;
        }
        let (va, vb) = (file_volume(path_a)?, file_volume(path_b)?);
        if !va.eq_ignore_ascii_case(vb) {
            return None;
        }
        self.diff(va, sec_a, vb, sec_b, Kind::File)
    }
}

/// The name of the property of a change of permissions.
pub const PERMISSIONS: &str = "Permissions";

/// The volume whose security IDs a file's are ("C:"): drive letters only.
fn file_volume(path: &str) -> Option<&str> {
    let v = path.get(..2)?;
    (v.as_bytes()[0].is_ascii_alphabetic() && v.as_bytes()[1] == b':').then_some(v)
}

/// Adds a change of permissions to a change of a file or folder: the property, the summary, and
/// the point of interest when every user may now change a program, script or driver, or write in
/// a folder of Windows or of an installed program.
fn add_permissions(c: &mut Change, pc: PermChange, summary: &mut Vec<String>) {
    summary.push(pc.summary);
    c.props.push(pc.prop);
    if let Some(r) = file_permissions_reason(&c.path, c.is_dir, &pc.opened) {
        c.add_reason(&r);
    }
}

/// Why write access newly granted to every user on a file or folder deserves a look.
fn file_permissions_reason(path: &str, is_dir: bool, opened: &[&str]) -> Option<String> {
    if opened.is_empty() {
        return None;
    }
    let who = opened.join(", ");
    if is_dir && perms::in_system_or_programs(path) {
        Some(format!(
            "{} can now add or change files in this folder of Windows or of an installed program: a program or DLL put there runs with the rights of whoever starts it {}",
            who, EVERY_USER_REASON
        ))
    } else if !is_dir && rules::is_executable(path) {
        Some(format!(
            "{} can now change this program or script, which then runs with the rights of whoever starts it {}",
            who, EVERY_USER_REASON
        ))
    } else {
        None
    }
}

/// Merges two sorted streams of folder records, then recognizes the folders and files that were
/// renamed or moved (see `Moves`).
pub fn diff_files(
    ia: &mut dyn Iterator<Item = DirRecord>,
    ib: &mut dyn Iterator<Item = DirRecord>,
    how: FileDiff,
    out: &mut Vec<Change>,
    p: &ScanProgress,
    n: &mut u64,
) -> Result<(), String> {
    let start = out.len();
    let mut moves = Moves::default();
    let (mut da, mut db) = (ia.next(), ib.next());
    // A folder unreadable in one of the snapshots: everything below it is ignored.
    let mut suppress: Option<String> = None;
    let suppressed = |s: &Option<String>, path: &str| s.as_deref().is_some_and(|s| is_under(path, s));
    loop {
        let c = match (&da, &db) {
            (None, None) => break,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => path_cmp(&a.path, &b.path),
        };
        tick(p, n)?;
        match c {
            std::cmp::Ordering::Equal => {
                let (a, b) = (da.take().unwrap(), db.take().unwrap());
                if !suppressed(&suppress, &a.path) {
                    if a.denied || b.denied {
                        suppress = Some(a.path.clone());
                    } else {
                        diff_dir_meta_with(&a, &b, how.perms, out);
                        diff_dir_files(&a, &b, how, out);
                    }
                }
                da = ia.next();
                db = ib.next();
            }
            std::cmp::Ordering::Less => {
                let a = da.take().unwrap();
                if !suppressed(&suppress, &a.path) {
                    moves.dir(&a, ChangeKind::Deleted, out);
                }
                da = ia.next();
            }
            std::cmp::Ordering::Greater => {
                let b = db.take().unwrap();
                if !suppressed(&suppress, &b.path) {
                    moves.dir(&b, ChangeKind::Added, out);
                }
                db = ib.next();
            }
        }
    }
    moves.resolve(out, start, how, p, n)
}

/// Attribute changes that matter for a folder: read-only, hidden, system.
pub const DIR_ATTR_MASK: u32 = 0x1 | 0x2 | 0x4;
/// Files and folders of added or deleted folders kept in memory, at most, to compare the contents
/// of a folder found again by its file ID.
const KEEP_ENTRIES: usize = 300_000;

/// A folder that exists on one side only, reported once with everything below it.
struct Group {
    /// Its change in the output.
    change: usize,
    attr: u32,
    ctime: u64,
    mtime: u64,
    id: u64,
    sec: u32,
    /// Order-independent hash of the contents (relative paths, sizes, dates).
    sig: u64,
    /// The folder records, kept when the folder has a file ID; None once too many were kept.
    records: Option<Vec<DirRecord>>,
    /// Files and folders in `records`.
    kept: usize,
}

/// Collects the folders that exist on one side only while two trees are merged. `resolve` then
/// tells the folders and files that were renamed or moved from those really added or deleted.
#[derive(Default)]
pub struct Moves {
    added: Vec<Group>,
    deleted: Vec<Group>,
    kept: usize,
}

impl Moves {
    /// A folder that exists on one side only: the start of a group, or a part of the current one.
    pub fn dir(&mut self, d: &DirRecord, kind: ChangeKind, out: &mut Vec<Change>) {
        let groups = if kind == ChangeKind::Added { &mut self.added } else { &mut self.deleted };
        let inside = groups.last().is_some_and(|g| {
            let root = &out[g.change].path;
            d.path.len() > root.len() && is_under(&d.path, root)
        });
        if inside {
            if let Some(g) = groups.last() {
                out[g.change].dir_count += 1;
            }
        } else {
            let mut c = Change::new("files", kind, d.path.clone());
            c.is_dir = true;
            out.push(c);
            groups.push(Group {
                change: out.len() - 1,
                attr: d.attr,
                ctime: d.ctime,
                mtime: d.mtime,
                id: d.id,
                sec: d.sec,
                sig: 0,
                records: (d.id != 0).then(Vec::new),
                kept: 0,
            });
        }
        let Some(g) = groups.last_mut() else { return };
        let c = &mut out[g.change];
        let rel = d.path.get(c.path.len()..).unwrap_or("");
        if !rel.is_empty() {
            g.sig = g.sig.wrapping_add(mix(fnv_parts(&[rel.as_bytes()]), (d.denied as u64) | ((d.reparse as u64) << 1)));
        }
        for f in &d.files {
            c.file_count += 1;
            c.total_size += f.size;
            let full = path_combine(&d.path, &f.name);
            if rules::is_signable(&full) && c.executables.len() < GROUP_EXECUTABLES {
                c.executables.push(full.clone());
            }
            if c.children.len() < GROUP_CHILDREN {
                c.children.push(full);
            }
            g.sig = g.sig.wrapping_add(mix(mix(fnv_parts(&[rel.as_bytes(), f.name.as_bytes()]), f.size), f.mtime));
        }
        if let Some(r) = &mut g.records {
            let cost = d.files.len() + 1;
            if self.kept + cost > KEEP_ENTRIES {
                self.kept -= g.kept;
                g.records = None;
            } else {
                self.kept += cost;
                g.kept += cost;
                r.push(d.clone());
            }
        }
    }

    /// Replaces each deleted + added pair that is one folder or file renamed or moved with a
    /// single change, followed by the changes inside a folder whose contents changed too. Only the
    /// changes from `start` on are considered.
    pub fn resolve(self, out: &mut Vec<Change>, start: usize, how: FileDiff, p: &ScanProgress, n: &mut u64) -> Result<(), String> {
        let Moves { mut added, mut deleted, .. } = self;
        // Index of a change -> what replaces it (nothing: it is removed)
        let mut replace: HashMap<usize, Vec<Change>> = HashMap::new();
        for (d, a) in pair_groups(&deleted, &added, out) {
            let changes = moved_folder(&mut deleted[d], &mut added[a], out, how, p, n)?;
            replace.insert(deleted[d].change, Vec::new());
            replace.insert(added[a].change, changes);
        }
        for (d, a) in pair_files(out, start, &replace) {
            let c = moved_file(&out[d], &out[a], how.perms);
            replace.insert(d, Vec::new());
            replace.insert(a, vec![c]);
        }
        if replace.is_empty() {
            return Ok(());
        }
        let tail = out.split_off(start);
        for (i, c) in tail.into_iter().enumerate() {
            match replace.remove(&(start + i)) {
                Some(v) => out.extend(v),
                None => out.push(c),
            }
        }
        Ok(())
    }
}

/// FNV-1a over several parts, each followed by a separator.
fn fnv_parts(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.iter().chain(&[0xFF]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

/// Mixes a value into a hash and spreads the bits (splitmix64), so that sums of hashes stay well
/// distributed.
fn mix(h: u64, v: u64) -> u64 {
    let mut z = h ^ v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Pairs of items whose key appears exactly once on each side, sorted.
fn unique_pairs<K: Hash + Eq>(
    left: impl Iterator<Item = (K, usize)>,
    right: impl Iterator<Item = (K, usize)>,
) -> Vec<(usize, usize)> {
    fn once<K: Hash + Eq>(items: impl Iterator<Item = (K, usize)>) -> HashMap<K, Option<usize>> {
        let mut m: HashMap<K, Option<usize>> = HashMap::new();
        for (k, i) in items {
            m.entry(k).and_modify(|v| *v = None).or_insert(Some(i));
        }
        m
    }
    let (l, r) = (once(left), once(right));
    let mut pairs: Vec<(usize, usize)> = l.iter().filter_map(|(k, i)| Some(((*i)?, (*r.get(k)?)?))).collect();
    pairs.sort_unstable();
    pairs
}

/// Pairs made so far, and the items they use on each side.
struct Used {
    del: Vec<bool>,
    add: Vec<bool>,
    pairs: Vec<(usize, usize)>,
}

impl Used {
    fn new(del: usize, add: usize) -> Used {
        Used { del: vec![false; del], add: vec![false; add], pairs: Vec::new() }
    }

    fn accept(&mut self, found: Vec<(usize, usize)>) {
        for (d, a) in found {
            if !self.del[d] && !self.add[a] {
                self.del[d] = true;
                self.add[a] = true;
                self.pairs.push((d, a));
            }
        }
    }
}

/// Deleted and added folders that are one folder renamed or moved: the same file ID; else the
/// same contents, when not empty; else, for empty folders whose ID is not known on both sides, the
/// same creation and last write times. A key must be unique on both sides.
fn pair_groups(deleted: &[Group], added: &[Group], out: &[Change]) -> Vec<(usize, usize)> {
    if deleted.is_empty() || added.is_empty() {
        return Vec::new();
    }
    let mut used = Used::new(deleted.len(), added.len());
    used.accept(unique_pairs(
        deleted.iter().enumerate().filter(|(_, g)| g.id != 0).map(|(i, g)| (g.id, i)),
        added.iter().enumerate().filter(|(_, g)| g.id != 0).map(|(i, g)| (g.id, i)),
    ));
    let size = |g: &Group| {
        let c = &out[g.change];
        (c.file_count, c.dir_count, c.total_size)
    };
    let filled = |g: &Group| {
        let (files, dirs, _) = size(g);
        files + dirs > 0
    };
    let found = unique_pairs(
        deleted.iter().enumerate().filter(|&(i, g)| !used.del[i] && filled(g)).map(|(i, g)| ((g.sig, size(g)), i)),
        added.iter().enumerate().filter(|&(i, g)| !used.add[i] && filled(g)).map(|(i, g)| ((g.sig, size(g)), i)),
    );
    used.accept(found);
    let empty = |g: &Group| !filled(g) && g.ctime != 0;
    let found = unique_pairs(
        deleted.iter().enumerate().filter(|&(i, g)| !used.del[i] && empty(g)).map(|(i, g)| ((g.ctime, g.mtime), i)),
        added.iter().enumerate().filter(|&(i, g)| !used.add[i] && empty(g)).map(|(i, g)| ((g.ctime, g.mtime), i)),
    );
    // Two known IDs that differ: two different folders
    used.accept(found.into_iter().filter(|&(d, a)| deleted[d].id == 0 || added[a].id == 0).collect());
    used.pairs
}

/// Deleted and added files that are one file renamed or moved: the same file ID; else the same
/// name, size and date (moved to another folder); else, when the ID is not known on both sides,
/// the same folder, size and date (renamed). A key must be unique on both sides.
fn pair_files(out: &[Change], start: usize, taken: &HashMap<usize, Vec<Change>>) -> Vec<(usize, usize)> {
    let mut dels: Vec<(usize, &FileEntry)> = Vec::new();
    let mut adds: Vec<(usize, &FileEntry)> = Vec::new();
    for (i, c) in out.iter().enumerate().skip(start) {
        if c.category != "files" || c.is_dir || taken.contains_key(&i) {
            continue;
        }
        match (c.kind, &c.old_file, &c.new_file) {
            (ChangeKind::Deleted, Some(f), _) => dels.push((i, f)),
            (ChangeKind::Added, _, Some(f)) => adds.push((i, f)),
            _ => {}
        }
    }
    if dels.is_empty() || adds.is_empty() {
        return Vec::new();
    }
    let mut used = Used::new(out.len(), out.len());
    used.accept(unique_pairs(
        dels.iter().filter(|(_, f)| f.id != 0).map(|&(i, f)| (f.id, i)),
        adds.iter().filter(|(_, f)| f.id != 0).map(|&(i, f)| (f.id, i)),
    ));
    // An unknown date proves nothing
    let found = unique_pairs(
        dels.iter().filter(|(i, f)| !used.del[*i] && f.mtime != 0).map(|&(i, f)| ((f.name.to_lowercase(), f.size, f.mtime), i)),
        adds.iter().filter(|(i, f)| !used.add[*i] && f.mtime != 0).map(|&(i, f)| ((f.name.to_lowercase(), f.size, f.mtime), i)),
    );
    used.accept(found);
    let folder = |i: usize| path_parent(&out[i].path).to_lowercase();
    let found = unique_pairs(
        dels.iter().filter(|(i, f)| !used.del[*i] && f.size > 0 && f.mtime != 0).map(|&(i, f)| ((folder(i), f.size, f.mtime), i)),
        adds.iter().filter(|(i, f)| !used.add[*i] && f.size > 0 && f.mtime != 0).map(|&(i, f)| ((folder(i), f.size, f.mtime), i)),
    );
    let id = |i: usize| out[i].old_file.as_ref().or(out[i].new_file.as_ref()).map_or(0, |f| f.id);
    // Two known IDs that differ: two different files
    used.accept(found.into_iter().filter(|&(d, a)| id(d) == 0 || id(a) == 0).collect());
    used.pairs
}

/// Adds the "Location" and "Name" properties of an item that moved; returns how its summary starts.
fn location_props(c: &mut Change, old: &str, new: &str) -> String {
    // Folder comparisons use paths relative to the compared folders: "\" is their top
    let shown = |p: &str| if p.is_empty() { "\\".to_string() } else { p.to_string() };
    let (old_dir, new_dir) = (path_parent(old), path_parent(new));
    let (old_name, new_name) = (path_file_name(old), path_file_name(new));
    let same_dir = path_cmp(old_dir, new_dir) == std::cmp::Ordering::Equal;
    if !same_dir {
        c.props.push(PropDiff { name: "Location".into(), before: shown(old_dir), after: shown(new_dir) });
    }
    if old_name != new_name {
        c.props.push(PropDiff { name: "Name".into(), before: old_name.into(), after: new_name.into() });
    }
    if same_dir {
        format!("Renamed from {}", old_name)
    } else if old_name == new_name {
        format!("Moved from {}", shown(old_dir))
    } else {
        format!("Moved from {}", old)
    }
}

/// A folder's own attributes, times, ID and security ID, as a `FileEntry`.
fn dir_entry(name: &str, attr: u32, ctime: u64, mtime: u64, id: u64, sec: u32) -> FileEntry {
    FileEntry { name: path_file_name(name).to_string(), attr, ctime, mtime, id, sec, ..Default::default() }
}

/// The change of a folder renamed or moved, followed by the changes inside it when its contents
/// changed too.
fn moved_folder(gd: &mut Group, ga: &mut Group, out: &[Change], how: FileDiff, p: &ScanProgress, n: &mut u64) -> Result<Vec<Change>, String> {
    let (old, new) = (&out[gd.change], &out[ga.change]);
    let mut c = Change::new("files", ChangeKind::Modified, new.path.clone());
    c.is_dir = true;
    c.old_path = old.path.clone();
    c.file_count = new.file_count;
    c.dir_count = new.dir_count;
    c.total_size = new.total_size;
    c.children = new.children.clone();
    let mut summary = vec![location_props(&mut c, &old.path, &new.path)];
    if gd.attr != 0 && ga.attr != 0 && (gd.attr ^ ga.attr) & DIR_ATTR_MASK != 0 {
        let (before, after) = (text::attr(gd.attr), text::attr(ga.attr));
        summary.push(format!("{} → {}", before, after));
        c.props.push(PropDiff { name: "Attributes".into(), before, after });
    }
    if let Some(pc) = how.perms.and_then(|x| x.file(&old.path, gd.sec, &new.path, ga.sec)) {
        add_permissions(&mut c, pc, &mut summary);
    }
    c.old_file = Some(dir_entry(&old.path, gd.attr, gd.ctime, gd.mtime, gd.id, gd.sec));
    c.new_file = Some(dir_entry(&new.path, ga.attr, ga.ctime, ga.mtime, ga.id, ga.sec));
    summary.push(if c.file_count + c.dir_count == 0 {
        "empty".to_string()
    } else {
        format!(
            "{}, {}, {}",
            text::plural(c.file_count, "file"),
            text::plural(c.dir_count, "subfolder"),
            text::size(c.total_size)
        )
    });
    let same = gd.sig == ga.sig
        && (old.file_count, old.dir_count, old.total_size) == (new.file_count, new.dir_count, new.total_size);
    let mut inner = Vec::new();
    if !same {
        match (gd.records.take(), ga.records.take()) {
            (Some(before), Some(mut after)) => {
                // The old contents, as if they had always been at the new place
                let mut before: Vec<DirRecord> = before
                    .into_iter()
                    .map(|mut d| {
                        d.path = format!("{}{}", new.path, d.path.get(old.path.len()..).unwrap_or(""));
                        d
                    })
                    .collect();
                // The folder's own attributes and permissions are in this change already
                for r in [before.first_mut(), after.first_mut()].into_iter().flatten() {
                    r.attr = 0;
                    r.sec = 0;
                }
                // Security IDs are those of a volume: compared when the folder stayed on its own
                let same_volume = file_volume(&old.path).zip(file_volume(&new.path)).is_some_and(|(x, y)| x.eq_ignore_ascii_case(y));
                let inner_how = FileDiff { quiet: None, perms: how.perms.filter(|_| same_volume), ..how };
                diff_files(&mut before.into_iter(), &mut after.into_iter(), inner_how, &mut inner, p, n)?;
                if !inner.is_empty() {
                    summary.push(format!("{} inside", text::plural(inner.len() as u64, "change")));
                }
            }
            _ => summary.push("contents changed too (too many files to compare)".into()),
        }
    }
    c.summary = summary.join("  ·  ");
    let mut v = Vec::with_capacity(1 + inner.len());
    v.push(c);
    v.extend(inner);
    Ok(v)
}

/// The change of a file renamed or moved, from its deleted and added changes.
fn moved_file(del: &Change, add: &Change, perms: Option<&Perms>) -> Change {
    let mut c = Change::new("files", ChangeKind::Modified, add.path.clone());
    c.old_path = del.path.clone();
    let mut summary = vec![location_props(&mut c, &del.path, &add.path)];
    if let (Some(a), Some(b)) = (&del.old_file, &add.new_file) {
        let first = c.props.len();
        if a.size != b.size {
            c.props.push(PropDiff { name: "Size".into(), before: text::size(a.size), after: text::size(b.size) });
        }
        if a.mtime != b.mtime {
            c.props.push(PropDiff { name: "Modified".into(), before: text::filetime(a.mtime), after: text::filetime(b.mtime) });
        }
        if (a.attr ^ b.attr) & ATTR_MASK != 0 {
            c.props.push(PropDiff { name: "Attributes".into(), before: text::attr(a.attr), after: text::attr(b.attr) });
        }
        summary.extend(c.props[first..].iter().map(|x| format!("{} → {}", x.before, x.after)));
        if let Some(pc) = perms.and_then(|x| x.file(&del.path, a.sec, &add.path, b.sec)) {
            add_permissions(&mut c, pc, &mut summary);
        }
    }
    c.summary = summary.join("  ·  ");
    c.old_file = del.old_file.clone();
    c.new_file = add.new_file.clone();
    c.info = add.info.clone();
    c
}

/// A folder present on both sides whose own attributes changed (read-only, hidden, system).
pub(crate) fn diff_dir_meta(a: &DirRecord, b: &DirRecord, out: &mut Vec<Change>) {
    diff_dir_meta_with(a, b, None, out)
}

/// `diff_dir_meta`, and the folder's own permissions when `perms` is given.
fn diff_dir_meta_with(a: &DirRecord, b: &DirRecord, perms: Option<&Perms>, out: &mut Vec<Change>) {
    let attr = a.attr != 0 && b.attr != 0 && (a.attr ^ b.attr) & DIR_ATTR_MASK != 0;
    let pc = perms.and_then(|x| x.file(&a.path, a.sec, &b.path, b.sec));
    if !attr && pc.is_none() {
        return;
    }
    let mut c = Change::new("files", ChangeKind::Modified, b.path.clone());
    c.is_dir = true;
    let mut summary = Vec::new();
    if attr {
        let (before, after) = (text::attr(a.attr), text::attr(b.attr));
        summary.push(format!("Folder attributes: {} → {}", before, after));
        c.props.push(PropDiff { name: "Attributes".into(), before, after });
    }
    if let Some(pc) = pc {
        add_permissions(&mut c, pc, &mut summary);
    }
    c.summary = summary.join("  ·  ");
    c.old_file = Some(dir_entry(&a.path, a.attr, a.ctime, a.mtime, a.id, a.sec));
    c.new_file = Some(dir_entry(&b.path, b.attr, b.ctime, b.mtime, b.id, b.sec));
    out.push(c);
}

fn streams_text(f: &FileEntry) -> String {
    if f.streams.is_empty() {
        return "none".into();
    }
    f.streams.iter().map(|(n, s)| format!("{} ({})", n, text::size(*s))).collect::<Vec<_>>().join(", ")
}

/// Why a file changed while its size and modification date stayed the same deserves a look.
const QUIET_REASON: &str = "Changed while keeping its size and modification date: a way to hide a change";

/// Finds the files that changed while their size and modification date stayed the same: replaced
/// by another file (another NTFS file ID), or written in place, as the change journal of their
/// volume tells.
#[derive(Default)]
pub struct Quiet {
    /// By volume ("C:"): the files written after the first snapshot read its files.
    writes: Vec<(String, HashMap<u64, JournalWrite>)>,
}

impl Quiet {
    /// From the first snapshot's journal positions and the second one's journal writes.
    pub fn new(a: &SnapshotHeader, b: Vec<JournalWrites>, warnings: &mut Vec<String>) -> Quiet {
        let mut q = Quiet::default();
        let mut older = false;
        for jw in b {
            let Some(ja) = a.journals.iter().find(|j| j.volume.eq_ignore_ascii_case(&jw.volume)) else { continue };
            if ja.end_usn == 0 {
                older = true;
                continue;
            }
            if ja.journal_id != jw.journal_id {
                warnings.push(format!(
                    "The NTFS change journal of {} was recreated between the two snapshots: files whose contents changed while their size and date stayed the same cannot be found there.",
                    jw.volume
                ));
                continue;
            }
            if jw.first_usn > ja.end_usn {
                warnings.push(format!(
                    "The NTFS change journal of {} keeps only the latest changes and no longer goes back to the first snapshot: some files whose contents changed while their size and date stayed the same may be missed.",
                    jw.volume
                ));
            }
            // Written after the first snapshot had read the files
            let after: HashMap<u64, JournalWrite> = jw.writes.into_iter().filter(|w| w.usn > ja.end_usn).map(|w| (w.id, w)).collect();
            q.writes.push((jw.volume, after));
        }
        if older {
            warnings.push(
                "The first snapshot was taken by a version of DeltaScope older than 2.3: files whose contents changed while their size and date stayed the same are not looked for."
                    .into(),
            );
        }
        q
    }

    /// The files written on the volume of this folder.
    fn volume(&self, dir: &str) -> Option<&HashMap<u64, JournalWrite>> {
        let v = dir.get(..2)?;
        self.writes.iter().find(|(vol, _)| vol.eq_ignore_ascii_case(v)).map(|(_, w)| w).filter(|w| !w.is_empty())
    }

    /// The change of a file whose size, date and attributes are the same in both snapshots, when
    /// it changed anyway.
    fn change(writes: Option<&HashMap<u64, JournalWrite>>, dir: &str, a: &FileEntry, b: &FileEntry) -> Option<Change> {
        let mut c = Change::new("files", ChangeKind::Modified, path_combine(dir, &b.name));
        if a.id != 0 && b.id != 0 && a.id != b.id {
            c.summary = "Replaced by another file with the same size and modification date".into();
            c.props.push(PropDiff { name: "NTFS file ID".into(), before: format!("{:#x}", a.id), after: format!("{:#x}", b.id) });
        } else {
            let w = writes?.get(&b.id).filter(|_| b.id != 0)?;
            c.summary = format!(
                "Contents written on {}, but its size and modification date read the same in both snapshots{}",
                text::filetime(w.time),
                if w.dates_set { " (the program set its dates afterwards)" } else { "" }
            );
            c.props.push(PropDiff { name: "Last written".into(), before: text::filetime(a.mtime), after: text::filetime(w.time) });
            c.info.push(("Found by".into(), "the NTFS change journal of the volume".into()));
        }
        if rules::is_executable(&c.path) {
            c.add_reason(QUIET_REASON);
        }
        c.old_file = Some(a.clone());
        c.new_file = Some(b.clone());
        Some(c)
    }
}

/// Compares the files of one folder present in both snapshots.
pub fn diff_dir_files(da: &DirRecord, db: &DirRecord, how: FileDiff, out: &mut Vec<Change>) {
    let (streams, quiet) = (how.same_method, how.quiet);
    let writes = quiet.and_then(|q| q.volume(&db.path));
    let (fa, fb) = (&da.files, &db.files);
    let (mut i, mut j) = (0, 0);
    while i < fa.len() || j < fb.len() {
        let c = if i >= fa.len() {
            std::cmp::Ordering::Greater
        } else if j >= fb.len() {
            std::cmp::Ordering::Less
        } else {
            path_cmp(&fa[i].name, &fb[j].name)
        };
        match c {
            std::cmp::Ordering::Equal => {
                let (a, b) = (&fa[i], &fb[j]);
                let attr = (a.attr ^ b.attr) & ATTR_MASK != 0;
                let st = streams && a.streams != b.streams;
                let set_back = crate::suspicious::set_back(a, b, streams);
                let pc = how.perms.and_then(|x| x.file(&da.path, a.sec, &db.path, b.sec));
                if a.size != b.size || a.mtime != b.mtime || attr || st || set_back.is_some() || pc.is_some() {
                    let mut ch = Change::new("files", ChangeKind::Modified, path_combine(&db.path, &b.name));
                    if a.size != b.size {
                        ch.props.push(PropDiff { name: "Size".into(), before: text::size(a.size), after: text::size(b.size) });
                    }
                    if a.mtime != b.mtime {
                        ch.props.push(PropDiff {
                            name: "Modified".into(),
                            before: text::filetime(a.mtime),
                            after: text::filetime(b.mtime),
                        });
                    }
                    if attr {
                        ch.props.push(PropDiff { name: "Attributes".into(), before: text::attr(a.attr), after: text::attr(b.attr) });
                    }
                    if st {
                        ch.props.push(PropDiff {
                            name: "Alternate data streams".into(),
                            before: streams_text(a),
                            after: streams_text(b),
                        });
                    }
                    // Its creation date moved back while it stayed in place
                    if let Some(by) = set_back {
                        if a.ctime != b.ctime {
                            ch.props.push(PropDiff { name: "Created".into(), before: text::filetime(a.ctime), after: text::filetime(b.ctime) });
                        }
                        if b.backdated != a.backdated && streams {
                            ch.props.push(PropDiff {
                                name: "Creation date set back by".into(),
                                before: crate::suspicious::span(a.backdated as u64),
                                after: crate::suspicious::span(b.backdated as u64),
                            });
                        }
                        if let Some(t) = crate::suspicious::named_time(b) {
                            ch.info.push(("Appeared in its folder".into(), text::filetime(t)));
                        }
                        if let Some(r) = crate::suspicious::forged_dates(&db.path, a, b, by) {
                            ch.add_reason(&r.text);
                        }
                    }
                    let mut summary: Vec<String> = ch.props.iter().map(|x| format!("{} → {}", x.before, x.after)).collect();
                    if let Some(pc) = pc {
                        add_permissions(&mut ch, pc, &mut summary);
                    }
                    ch.summary = summary.join("  ·  ");
                    ch.old_file = Some(a.clone());
                    ch.new_file = Some(b.clone());
                    out.push(ch);
                } else if quiet.is_some() {
                    out.extend(Quiet::change(writes, &db.path, a, b));
                }
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                let a = &fa[i];
                let mut ch = Change::new("files", ChangeKind::Deleted, path_combine(&da.path, &a.name));
                ch.summary = format!("{}  ·  {}", text::size(a.size), text::filetime(a.mtime));
                ch.old_file = Some(a.clone());
                out.push(ch);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                let b = &fb[j];
                let mut ch = Change::new("files", ChangeKind::Added, path_combine(&db.path, &b.name));
                ch.summary = format!("{}  ·  {}", text::size(b.size), text::filetime(b.mtime));
                if !b.streams.is_empty() {
                    ch.info.push(("Alternate data streams".into(), streams_text(b)));
                }
                // Its creation date set back, on its own among the older files of the folder
                if let Some(r) = crate::suspicious::backdated(&db.path, b, fb) {
                    ch.add_reason(&r.text);
                    if let Some(t) = crate::suspicious::named_time(b) {
                        ch.info.push(("Created (shown)".into(), text::filetime(b.ctime)));
                        ch.info.push(("Appeared in its folder".into(), text::filetime(t)));
                    }
                }
                ch.new_file = Some(b.clone());
                out.push(ch);
                j += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------

/// Merges two sorted streams of registry keys.
pub fn diff_registry(
    ia: &mut dyn Iterator<Item = RegKeyRecord>,
    ib: &mut dyn Iterator<Item = RegKeyRecord>,
    out: &mut Vec<Change>,
    p: &ScanProgress,
    n: &mut u64,
) -> Result<(), String> {
    diff_registry_with(ia, ib, None, out, p, n)
}

/// `diff_registry`, and the keys' permissions when `perms` is given.
fn diff_registry_with(
    ia: &mut dyn Iterator<Item = RegKeyRecord>,
    ib: &mut dyn Iterator<Item = RegKeyRecord>,
    perms: Option<&Perms>,
    out: &mut Vec<Change>,
    p: &ScanProgress,
    n: &mut u64,
) -> Result<(), String> {
    let (mut ka, mut kb) = (ia.next(), ib.next());
    let (mut grp_add, mut grp_del): (Option<usize>, Option<usize>) = (None, None);
    let (mut add_values, mut del_values) = (0usize, 0usize);
    let mut suppress: Option<String> = None;
    let suppressed = |s: &Option<String>, path: &str| s.as_deref().is_some_and(|s| is_under(path, s));
    loop {
        let c = match (&ka, &kb) {
            (None, None) => break,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => path_cmp(&a.path, &b.path),
        };
        tick(p, n)?;
        match c {
            std::cmp::Ordering::Equal => {
                let (a, b) = (ka.take().unwrap(), kb.take().unwrap());
                if !suppressed(&suppress, &a.path) {
                    if a.denied || b.denied {
                        suppress = Some(a.path.clone());
                    } else {
                        if let Some(pc) = perms.and_then(|x| x.diff(REGISTRY_SECURITY, a.sec, REGISTRY_SECURITY, b.sec, Kind::Key)) {
                            out.push(key_permissions(&b.path, pc));
                        }
                        diff_values(&a, &b, out);
                    }
                }
                ka = ia.next();
                kb = ib.next();
            }
            std::cmp::Ordering::Less => {
                let a = ka.take().unwrap();
                if !suppressed(&suppress, &a.path) {
                    key_group(a, ChangeKind::Deleted, &mut grp_del, out, &mut del_values, DELETED_VALUES_CAP);
                }
                ka = ia.next();
            }
            std::cmp::Ordering::Greater => {
                let b = kb.take().unwrap();
                if !suppressed(&suppress, &b.path) {
                    key_group(b, ChangeKind::Added, &mut grp_add, out, &mut add_values, ADDED_VALUES_CAP);
                }
                kb = ib.next();
            }
        }
    }
    Ok(())
}

/// The change of a key's permissions: a point of interest when every user may now change a key
/// that starts programs or sets security (the registry rules' sensitive keys).
fn key_permissions(key: &str, pc: PermChange) -> Change {
    let mut c = Change::new("registry", ChangeKind::Modified, key.to_string());
    c.key_path = key.to_string();
    c.summary = pc.summary;
    if !pc.opened.is_empty() && rules::registry_sensitivity(key, None).is_some() {
        c.add_reason(&format!(
            "{} can now change this registry key, which starts programs or sets security {}",
            pc.opened.join(", "),
            EVERY_USER_REASON
        ));
    }
    c.props.push(pc.prop);
    c
}

/// Groups an added or deleted key with its subkeys. Deleted subtrees keep their values so they can be restored.
fn key_group(k: RegKeyRecord, kind: ChangeKind, grp: &mut Option<usize>, out: &mut Vec<Change>, stored: &mut usize, cap: usize) {
    let idx = match *grp {
        Some(i) if is_under(&k.path, &out[i].path) && k.path.len() > out[i].path.len() => {
            out[i].dir_count += 1;
            if out[i].children.len() < GROUP_CHILDREN {
                out[i].children.push(k.path.clone());
            }
            i
        }
        _ => {
            let mut c = Change::new("registry", kind, k.path.clone());
            c.key_path = k.path.clone();
            c.is_dir = true;
            out.push(c);
            *stored = 0;
            *grp = Some(out.len() - 1);
            out.len() - 1
        }
    };
    let g = &mut out[idx];
    g.file_count += k.values.len() as u64;
    if *stored + k.values.len() <= cap {
        *stored += k.values.len();
        g.subtree.push(k);
    } else {
        g.subtree_truncated = true;
    }
}

/// Compares the values of one key present in both snapshots (values are sorted by name).
pub fn diff_values(ka: &RegKeyRecord, kb: &RegKeyRecord, out: &mut Vec<Change>) {
    let (va, vb) = (&ka.values, &kb.values);
    let (mut i, mut j) = (0, 0);
    while i < va.len() || j < vb.len() {
        let c = if i >= va.len() {
            std::cmp::Ordering::Greater
        } else if j >= vb.len() {
            std::cmp::Ordering::Less
        } else {
            path_cmp(&va[i].name, &vb[j].name)
        };
        match c {
            std::cmp::Ordering::Equal => {
                let (a, b) = (&va[i], &vb[j]);
                if a.vtype != b.vtype || a.len != b.len || a.hash != b.hash {
                    out.push(value_change(&kb.path, ChangeKind::Modified, Some(a), Some(b)));
                }
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                out.push(value_change(&ka.path, ChangeKind::Deleted, Some(&va[i]), None));
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(value_change(&kb.path, ChangeKind::Added, None, Some(&vb[j])));
                j += 1;
            }
        }
    }
}

pub fn value_change(key: &str, kind: ChangeKind, a: Option<&RegValue>, b: Option<&RegValue>) -> Change {
    let name = b.or(a).map(|v| v.name.clone()).unwrap_or_default();
    let mut ch = Change::new("registry", kind, format!("{}{}{}", key, SEP, text::value_name(&name)));
    ch.key_path = key.to_string();
    ch.value_name = Some(name);
    ch.summary = match (a, b) {
        (None, Some(b)) => text::reg_value_text(b, 200),
        (Some(a), None) => text::reg_value_text(a, 200),
        (Some(a), Some(b)) => format!("{}  →  {}", text::reg_value_text(a, 100), text::reg_value_text(b, 100)),
        (None, None) => String::new(),
    };
    ch.old_value = a.cloned();
    ch.new_value = b.cloned();
    ch
}

// ---------------------------------------------------------------------------------------------
// System items
// ---------------------------------------------------------------------------------------------

fn sys_id(it: &SysItem) -> String {
    format!("{}|{}", it.category, it.key.to_lowercase())
}

/// Compares two lists of system items, matched by category and key.
pub fn diff_system(sa: &[SysItem], sb: &[SysItem]) -> Vec<Change> {
    let gaps_a = crate::identity::Gaps::new(sa);
    let gaps_b = crate::identity::Gaps::new(sb);
    let mut da: HashMap<String, &SysItem> = HashMap::with_capacity(sa.len());
    for it in sa {
        da.insert(sys_id(it), it);
    }
    let mut out = Vec::new();
    for b in sb {
        match da.remove(&sys_id(b)) {
            Some(a) => {
                let ch = modified_item(a, b);
                if !ch.props.is_empty() {
                    out.push(ch);
                }
            }
            None if crate::identity::unavailable(b) || gaps_a.missing(b) || gaps_a.unrecorded(b) => {}
            None => out.push(sys_change(b, ChangeKind::Added)),
        }
    }
    for a in sa {
        if da.contains_key(&sys_id(a)) && !crate::identity::unavailable(a) && !gaps_b.missing(a) && !gaps_b.unrecorded(a) {
            out.push(sys_change(a, ChangeKind::Deleted));
        }
    }
    renamed_accounts(&mut out);
    out.sort_by(|x, y| {
        rules::index_of(&x.category).cmp(&rules::index_of(&y.category)).then_with(|| path_cmp(&x.path, &y.path))
    });
    out
}

/// What the warnings call the marks of what Windows hides from some accounts.
const HIDDEN_ITEMS: &str = "which items Windows hides from standard users";

/// What DeltaScope records since a given version, which an older snapshot lacks: (version,
/// category, properties (none: the whole category), what the warning calls it ("": the details of
/// the category, or the category)).
const RECORDED_SINCE: &[(Version, &str, &[&str], &str)] = &[
    (
        Dev("2.1.0"),
        "services",
        &[
            "Type",
            "Error control",
            "Group",
            "Depends on",
            "Description",
            "Delayed start",
            "Triggers",
            "Failure actions",
            "Failure program",
            "Required privileges",
            "SID type",
            "Protection",
            "Permissions",
            "Service DLL",
        ],
        "",
    ),
    (Dev("2.1.0"), "drivers", &["Type", "Error control", "Group", "Depends on"], ""),
    (Dev("2.1.0"), "policies", &[], ""),
    (Dev("2.1.0"), "secpolicy", &[], ""),
    (Dev("2.2.0"), "services", &[VISIBLE_UNELEVATED, HIDDEN_FROM_ADMINS], HIDDEN_ITEMS),
    (Dev("2.4.0"), "executed", &[], ""),
    (Dev("2.4.0"), "events", &[], ""),
    (Dev("2.5.0"), "bits", &[], ""),
    (Dev("2.5.0"), "devices", &[], ""),
    (Dev("2.5.0"), "hidden", &[], ""),
    (Dev("2.5.0"), "commands", &[], ""),
    (Dev("2.5.0"), "opened", &[], ""),
    (Dev("2.2.0"), "drivers", &[VISIBLE_UNELEVATED, HIDDEN_FROM_ADMINS], HIDDEN_ITEMS),
    (Dev("2.2.0"), "tasks", &[VISIBLE_UNELEVATED], HIDDEN_ITEMS),
    (Dev("2.2.0"), "secpolicy", &["User accounts"], ""),
    (Dev("2.3.0"), "eventlogs", &[], ""),
    (Dev("2.3.0"), "shadows", &[], ""),
    (Dev("2.3.0"), "extensions", &[], ""),
    (Dev("2.3.0"), "updates", &[], "Windows updates"),
    (Dev("2.3.0"), "protection", &[], ""),
    (Dev("2.3.0"), "network", &[], ""),
    (Release("1.5.0"), "wsl", &[], ""),
    (Release("1.5.0"), "credentials", &[], ""),
    (Release("1.5.0"), "filters", &[], ""),
    (Release("1.5.0"), "memory", &[], ""),
    (Release("1.5.0"), "trust", &[], ""),
    (Release("1.5.0"), "srum", &[], ""),
    (Release("1.5.0"), "shellbags", &[], ""),
    (Release("1.8.0"), "crashes", &[], ""),
];

/// A version of DeltaScope, in the order they came out: the development versions (2.0 to 2.5)
/// came before 1.0.0, where the numbers restarted.
#[derive(Clone, Copy, Debug)]
pub enum Version<'a> {
    Dev(&'a str),
    Release(&'a str),
}

impl Version<'_> {
    /// Whether this version came out before `other`.
    pub fn before(self, other: Version) -> bool {
        match (self, other) {
            (Dev(a), Dev(b)) | (Release(a), Release(b)) => version_lt(a, b),
            (Dev(_), Release(_)) => true,
            (Release(_), Dev(_)) => false,
        }
    }
}

/// The version of DeltaScope that took a snapshot.
pub fn recorded_as(h: &SnapshotHeader) -> Version<'_> {
    if h.pre_release { Dev(&h.app_version) } else { Release(&h.app_version) }
}

/// Whether the version of DeltaScope that took a snapshot recorded a category of system items at all.
pub fn recorded_by(h: &SnapshotHeader, category: &str) -> bool {
    let v = recorded_as(h);
    !RECORDED_SINCE.iter().any(|(since, cat, props, _)| *cat == category && props.is_empty() && v.before(*since))
}

/// "2.0.0" < "2.1.0" (numbers compared one by one).
fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| v.split('.').map(|x| x.trim().parse::<u32>().unwrap_or(0)).collect::<Vec<u32>>();
    parse(a) < parse(b)
}

/// Leaves out of both sides what the version of DeltaScope that took the older snapshot did not
/// record, so that it does not show as added. Returns what was left out, for the warning.
fn drop_unrecorded(older: Version, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Vec<String> {
    let mut left_out: Vec<String> = Vec::new();
    for (since, cat, props, label) in RECORDED_SINCE {
        if !older.before(*since) {
            continue;
        }
        let mut dropped = false;
        for v in [&mut *sa, &mut *sb] {
            if props.is_empty() {
                let n = v.len();
                v.retain(|i| i.category != *cat);
                dropped |= v.len() < n;
            } else {
                for it in v.iter_mut().filter(|i| i.category == *cat) {
                    let n = it.props.len();
                    it.props.retain(|k, _| !props.contains(&k.as_str()));
                    dropped |= it.props.len() < n;
                }
            }
        }
        let label = match (label.is_empty(), props.is_empty()) {
            (false, _) => label.to_string(),
            (true, true) => rules::in_sentence(rules::label(cat)),
            (true, false) => format!("details of {}", rules::in_sentence(rules::label(cat))),
        };
        if dropped && !left_out.contains(&label) {
            left_out.push(label);
        }
    }
    left_out.extend(crate::scan::autoruns::drop_new_locations(older, sa, sb).map(String::from));
    left_out
}

fn is_service(it: &SysItem) -> bool {
    it.category == "services" || it.category == "drivers"
}

/// A service or driver that Windows did not list to the account that scanned, read from the
/// registry: its state could not be read.
fn unlisted(it: &SysItem) -> bool {
    is_service(it) && it.get("State") == Some(UNREADABLE)
}

/// Without administrator rights, Windows hides some services, drivers and scheduled tasks, which
/// a scan run as administrator marks (VISIBLE_UNELEVATED). When only one side was taken as
/// administrator, the marked items that the other side lacks are left out, and so are the marks
/// and the display names that the side without administrator rights read from the registry
/// (Windows may give them in another language). Returns "scheduled tasks (69)"-like counts.
fn drop_unseen(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Vec<String> {
    let ids = |v: &[SysItem]| v.iter().map(sys_id).collect::<HashSet<String>>();
    let (ia, ib) = (ids(sa), ids(sb));
    let mut counts: Vec<(usize, String, usize)> = Vec::new();
    for (v, other) in [(&mut *sa, &ib), (&mut *sb, &ia)] {
        v.retain(|i| {
            let unseen = i.get(VISIBLE_UNELEVATED) == Some("no") && !other.contains(&sys_id(i));
            if unseen {
                match counts.iter_mut().find(|c| c.1 == i.category) {
                    Some(c) => c.2 += 1,
                    None => counts.push((rules::index_of(&i.category), i.category.clone(), 1)),
                }
            }
            !unseen
        });
    }
    let from_registry: HashSet<String> = sa.iter().chain(sb.iter()).filter(|i| unlisted(i)).map(sys_id).collect();
    for it in sa.iter_mut().chain(sb.iter_mut()) {
        it.props.remove(VISIBLE_UNELEVATED);
        it.props.remove(HIDDEN_FROM_ADMINS);
        if from_registry.contains(&sys_id(it)) {
            it.props.remove("Display name");
        }
    }
    counts.sort();
    counts.into_iter().map(|(_, cat, n)| format!("{} ({})", rules::in_sentence(rules::label(&cat)), n)).collect()
}

/// Whether a snapshot taken as administrator marked the loaded DLLs that a standard user cannot
/// see. One taken before DeltaScope did, or by an account that User Account Control does not
/// split, has no mark at all.
fn dlls_marked(items: &[SysItem]) -> bool {
    items.iter().any(|i| i.category == "modules" && i.get(VISIBLE_UNELEVATED).is_some())
}

/// Without those marks, the DLLs that only the snapshot taken as administrator lists cannot be
/// told from new ones: they are left out (when the other side lists DLLs too). Returns how many.
fn drop_admin_only_dlls(admin: &mut Vec<SysItem>, other: &[SysItem]) -> usize {
    let theirs: HashSet<String> = other.iter().filter(|i| i.category == "modules").map(sys_id).collect();
    if theirs.is_empty() {
        return 0;
    }
    let before = admin.len();
    admin.retain(|i| i.category != "modules" || theirs.contains(&sys_id(i)));
    before - admin.len()
}

/// Whether a property is compared from one reading of an item to the next. The mark of a DLL that
/// a standard user cannot see follows the processes that load it at the time: it only serves to
/// leave DLLs out when one of two snapshots was taken without administrator rights.
pub fn compared_prop(category: &str, name: &str) -> bool {
    if crate::identity::category(category) {
        return name == "Value";
    }
    !(category == "modules" && name == VISIBLE_UNELEVATED)
}

/// Since 2.2.0, the services and drivers that Windows does not list to the account that scans are
/// read from the registry. Run without administrator rights, an older version did not see those
/// that Windows hides from standard users: left out when only one side has them. True when
/// something was left out.
fn drop_unlisted(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    let ids = |v: &[SysItem]| v.iter().map(sys_id).collect::<HashSet<String>>();
    let (ia, ib) = (ids(sa), ids(sb));
    let before = sa.len() + sb.len();
    sa.retain(|i| !unlisted(i) || ib.contains(&sys_id(i)));
    sb.retain(|i| !unlisted(i) || ia.contains(&sys_id(i)));
    sa.len() + sb.len() < before
}

/// Without administrator rights, the user rights and the audit policy cannot be read: when only
/// one side has them, both sides leave them out. True when something was left out.
/// When only one of two snapshots could read a category (its "(could not be read)" item is on one
/// side only), the category is left out of both.
fn drop_unread_category(category: &str, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    let unread = |v: &[SysItem]| v.iter().any(|i| i.category == category && i.key == crate::model::UNREADABLE);
    if unread(sa) == unread(sb) {
        return false;
    }
    sa.retain(|i| i.category != category);
    sb.retain(|i| i.category != category);
    true
}

fn drop_admin_only(sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    let mut dropped = false;
    for prefix in ["User right: ", "Audit: "] {
        let mine = |i: &SysItem| i.category == "secpolicy" && i.key.starts_with(prefix);
        if sa.iter().any(mine) != sb.iter().any(mine) {
            sa.retain(|i| !mine(i));
            sb.retain(|i| !mine(i));
            dropped = true;
        }
    }
    dropped
}

/// What changed between two readings of the same item (no properties: nothing). A property that
/// could not be read on one side is not compared.
fn modified_item(a: &SysItem, b: &SysItem) -> Change {
    let mut ch = Change::new(&b.category, ChangeKind::Modified, b.key.clone());
    let names: Vec<&String> = {
        let mut v: Vec<&String> = a.props.keys().chain(b.props.keys()).collect();
        v.sort();
        v.dedup();
        v
    };
    for name in names {
        let (va, vb) = (a.props.get(name), b.props.get(name));
        if va.is_some_and(|v| v == UNREADABLE) || vb.is_some_and(|v| v == UNREADABLE) || !compared_prop(&b.category, name) {
            continue;
        }
        if va != vb {
            ch.props.push(PropDiff {
                name: name.clone(),
                before: va.cloned().unwrap_or_default(),
                after: vb.cloned().unwrap_or_default(),
            });
        }
    }
    ch.summary = props_summary(&ch.props);
    ch.noise = a.noise
        || b.noise
        || (!ch.props.is_empty() && ch.props.iter().all(|x| rules::is_volatile(&b.category, &x.name)));
    ch.old_item = Some(a.clone());
    ch.new_item = Some(b.clone());
    ch
}

fn props_summary(props: &[PropDiff]) -> String {
    props
        .iter()
        .map(|x| format!("{}: {} → {}", x.name, text::cut(&x.before, 60), text::cut(&x.after, 60)))
        .collect::<Vec<_>>()
        .join("  ·  ")
}

/// A local account or group keeps its SID when it is renamed: its deletion and its addition
/// become one change. The member lists of groups then show the account under its new name on
/// both sides, so that a rename alone is not taken for a member removed and another added.
fn renamed_accounts(out: &mut Vec<Change>) {
    let sid_of = |c: &Change| c.new_item.as_ref().or(c.old_item.as_ref()).and_then(|it| it.get("SID")).map(str::to_string);
    let name_of = |key: &str| key.split_once(": ").map_or(key, |x| x.1).to_string();
    let mut deleted: HashMap<String, usize> = HashMap::new();
    for (i, c) in out.iter().enumerate() {
        if c.category == "accounts" && c.kind == ChangeKind::Deleted {
            if let Some(s) = sid_of(c) {
                deleted.insert(s, i);
            }
        }
    }
    let mut gone: Vec<usize> = Vec::new();
    let mut renames: Vec<(String, String)> = Vec::new();
    for i in 0..out.len() {
        if deleted.is_empty() {
            break;
        }
        if out[i].category != "accounts" || out[i].kind != ChangeKind::Added {
            continue;
        }
        let Some(j) = sid_of(&out[i]).and_then(|s| deleted.remove(&s)) else { continue };
        let (Some(a), Some(b)) = (out[j].old_item.clone(), out[i].new_item.clone()) else { continue };
        let mut ch = modified_item(&a, &b);
        let old = name_of(&a.key);
        ch.noise = a.noise || b.noise;
        ch.summary = if ch.props.is_empty() { format!("Renamed from {}", old) } else { format!("Renamed from {}  ·  {}", old, ch.summary) };
        ch.old_path = a.key.clone();
        if a.key.starts_with("User: ") {
            renames.push((old, name_of(&b.key)));
        }
        out[i] = ch;
        gone.push(j);
    }
    if !renames.is_empty() {
        for (i, c) in out.iter_mut().enumerate() {
            if c.category != "accounts" || c.kind != ChangeKind::Modified || !c.path.starts_with("Group: ") {
                continue;
            }
            let Some(p) = c.props.iter_mut().find(|p| p.name == "Members") else { continue };
            let mut before: Vec<String> = crate::scan::accounts::members_of(&p.before)
                .into_iter()
                .map(|m| renames.iter().find(|r| r.0.eq_ignore_ascii_case(m)).map_or(m.to_string(), |r| r.1.clone()))
                .collect();
            if before.is_empty() {
                continue;
            }
            before.sort_by_key(|m| m.to_lowercase());
            p.before = before.join(", ");
            if p.before.to_lowercase() == p.after.to_lowercase() {
                c.props.retain(|p| p.name != "Members");
                if c.props.is_empty() {
                    gone.push(i);
                }
            }
            c.summary = props_summary(&c.props);
        }
    }
    gone.sort_unstable_by(|x, y| y.cmp(x));
    gone.dedup();
    for j in gone {
        out.remove(j);
    }
}

pub fn sys_change(it: &SysItem, kind: ChangeKind) -> Change {
    let mut ch = Change::new(&it.category, kind, it.key.clone());
    ch.noise = it.noise;
    for (k, v) in &it.props {
        ch.props.push(PropDiff {
            name: k.clone(),
            before: if kind == ChangeKind::Deleted { v.clone() } else { String::new() },
            after: if kind == ChangeKind::Added { v.clone() } else { String::new() },
        });
    }
    // The most telling properties first (the others come in name order, without the volatile ones)
    let first: &[&str] = match it.category.as_str() {
        "identity" | "appids" => &["Value", "Evidence", "Source"],
        "protection" => &["State"],
        "network" => &["Use a proxy server", "Proxy server", "Setup script", "Static DNS servers", "DNS servers", "Folder"],
        "updates" => &["Description", "Installed on", "State"],
        "startup" => &["Location", "File"],
        "accounts" => &["Members", "Enabled", "Privilege", "Full name", "Description"],
        "services" => &["Executable", "Start mode", "Account"],
        "drivers" => &["File", "Start mode", "Type"],
        "policies" => &["Value", "Policy"],
        "secpolicy" => &["Granted to", "Setting"],
        "eventlogs" => &["Enabled", "Last cleared", "Maximum size"],
        "shadows" => &["Volume", "Created", "Maximum size"],
        "extensions" => &["Name", "Source", "Enabled"],
        "executed" => &["Last run", "Runs", "Seen by", crate::scan::exec_traces::PCA_LAUNCHED, "Accounts"],
        "srum" => &[crate::scan::srum::SENT, crate::scan::srum::RECEIVED, crate::scan::srum::NETWORKS],
        "shellbags" => &[crate::scan::recent::LAST_OPENED, crate::scan::shellbags::DRIVE, crate::scan::shellbags::STILL_THERE],
        "crashes" => &[crate::scan::crashes::PROGRAM, crate::scan::crashes::EVENT, crate::scan::crashes::FAULT_MODULE],
        "bits" => &[crate::scan::bits::PROGRAM, crate::scan::bits::FILES, "Owner"],
        "devices" => &["Name", crate::scan::devices::KIND, crate::scan::devices::FIRST_INSTALLED],
        "commands" => &[crate::scan::recent::TYPED_IN, crate::scan::recent::ACCOUNT],
        "hidden" => &["Type", "Size", "Created"],
        "opened" => &[crate::scan::recent::LAST_OPENED, crate::scan::recent::OPENED_WITH, crate::scan::recent::SEEN_BY],
        "events" => &[
            crate::scan::events::READ_BACK_FROM,
            crate::scan::events::READ_BACK,
            "Program",
            "Command line",
            "Driver",
            "Target",
            "Threat",
            "Path",
            "Share",
            "Account",
            "Member",
            "Failed logons",
            "Accesses",
            "From",
            "Script",
            "Definition",
            "Changes",
            "After",
            "By",
        ],
        "trust" => &[crate::scan::trust::DLL, crate::scan::trust::FUNCTION, crate::scan::trust::FOR],
        "filters" => &[crate::scan::filters::ALTITUDE, crate::scan::filters::DRIVER, "Frame"],
        "credentials" => &[crate::scan::credentials::USER, crate::scan::credentials::TYPE, crate::scan::credentials::PERSISTENCE],
        "memory" => &[crate::scan::memory::DETAIL, crate::scan::memory::PROCESS_IDS, crate::scan::memory::SIZE],
        "wsl" => &["Version", "Folder", crate::scan::wsl::KIND, crate::scan::wsl::SIZE, crate::scan::wsl::MODIFIED, crate::scan::wsl::LINK],
        _ => &[],
    };
    ch.summary = first
        .iter()
        .filter_map(|k| it.props.get_key_value(*k))
        .chain(it.props.iter().filter(|(k, _)| !first.contains(&k.as_str()) && !rules::is_volatile(&it.category, k)))
        .take(3)
        .map(|(k, v)| format!("{}: {}", k, text::cut(v, 80)))
        .collect::<Vec<_>>()
        .join("  ·  ");
    if kind == ChangeKind::Added {
        ch.new_item = Some(it.clone());
    } else {
        ch.old_item = Some(it.clone());
    }
    ch
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

/// Marks noise and points of interest, and writes the summaries of grouped changes.
pub fn classify(changes: &mut [Change]) {
    let new_distributions = crate::scan::wsl::added_distributions(changes);
    changes.par_iter_mut().for_each(|c| match c.category.as_str() {
        "files" => {
            // Moved: noise only when it stayed in places that are noise
            c.noise = rules::is_file_noise(&c.path) && (c.old_path.is_empty() || rules::is_file_noise(&c.old_path)) && !never_noise(c);
            if c.kind != ChangeKind::Deleted {
                if let Some(r) = rules::file_sensitivity(&c.path, c.is_dir) {
                    c.add_reason(r);
                }
                crate::suspicious::flag_change(c);
            }
            // Renamed or moved folders and folder attributes have their own summary
            if c.is_dir && c.kind != ChangeKind::Modified {
                c.summary = text::group_summary(c);
            }
        }
        "registry" => {
            c.noise = rules::is_registry_noise(&c.key_path, c.value_name.as_deref()) && !never_noise(c);
            // A key's permissions: a point of interest only when every user may now change it (see `key_permissions`)
            let permissions = c.value_name.is_none() && !c.is_dir;
            if (c.kind != ChangeKind::Deleted || c.is_dir) && !permissions {
                if let Some(r) = rules::registry_sensitivity(&c.key_path, c.value_name.as_deref()) {
                    c.add_reason(r);
                }
            }
            if c.is_dir {
                c.summary = text::group_summary(c);
            }
        }
        // Security protections, network settings and Windows updates (deletions included)
        "events" => crate::scan::events::classify(c),
        "executed" => crate::scan::executed::classify(c),
        "srum" => crate::scan::srum::classify(c),
        "shellbags" => crate::scan::shellbags::classify(c),
        "crashes" => crate::scan::crashes::classify(c),
        "commands" | "opened" => crate::scan::recent::classify(c),
        "protection" | "network" | "updates" => {
            if let Some(r) = crate::scan::protection::change_reason(c) {
                c.add_reason(r);
            }
        }
        "trust" | "filters" | "credentials" | "memory" | "wsl" => {
            let r = match c.category.as_str() {
                "trust" => crate::scan::trust::change_reason(c),
                "filters" => crate::scan::filters::change_reason(c),
                "credentials" => crate::scan::credentials::change_reason(c),
                "memory" => crate::scan::memory::change_reason(c),
                _ => crate::scan::wsl::change_reason(c, &new_distributions),
            };
            if let Some(r) = r {
                c.add_reason(r);
            }
        }
        _ => {
            if let Some(r) = rules::system_sensitivity(c) {
                c.add_reason(r);
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------------------------

/// Program a system item runs or is (service, driver, task, autostart entry, process, DLL).
pub fn item_program(c: &Change) -> Option<String> {
    let it = c.new_item.as_ref()?;
    match c.category.as_str() {
        "services" | "drivers" | "startup" | "tasks" => crate::undo::extract_exe(it),
        "kernel" | "processes" | "modules" => {
            let p = it.get("Path").map(|s| s.to_string()).unwrap_or_else(|| it.key.clone());
            (p.len() > 3 && p.as_bytes().get(1) == Some(&b':')).then_some(p)
        }
        "trust" | "filters" => {
            let p = it.get(if c.category == "trust" { crate::scan::trust::DLL } else { crate::scan::filters::DRIVER })?;
            (p.len() > 3 && p.as_bytes().get(1) == Some(&b':')).then(|| p.to_string())
        }
        _ => None,
    }
}

enum Job {
    File(String),
    Group(Vec<String>),
    Program(String),
}

struct Checked {
    sig: SigInfo,
    facts: Vec<(String, String)>,
}

/// Facts are worth their cost for programs that are new, or flagged, and not in a noisy place.
fn wants_facts(c: &Change) -> bool {
    !c.noise && (c.kind == ChangeKind::Added || c.sensitive)
}

/// Checks the signature of new and modified executables (and of the programs that new services,
/// drivers, tasks and autostart entries start), in parallel. Adds points of interest.
pub fn check_signatures(changes: &mut [Change], p: &ScanProgress, src: &Source) -> Result<(), String> {
    check_signatures_with(changes, p, true, src)
}

/// Version information, SHA-256 (files up to MAX_HASH_SIZE) and download origin of a file.
pub(crate) fn file_facts(f: &str) -> Vec<(String, String)> {
    let mut v = signature::version_facts(f);
    let small = std::fs::metadata(f).map(|m| m.len() <= MAX_HASH_SIZE).unwrap_or(false);
    if small {
        if let Some(h) = signature::sha256(f) {
            v.push(("SHA-256".into(), h));
        }
    }
    if let Some(o) = signature::download_origin(f) {
        v.push(("Downloaded from".into(), o));
    }
    v
}

/// `with_facts`: also read the version, SHA-256 and origin of new or flagged programs.
fn check_signatures_with(changes: &mut [Change], p: &ScanProgress, with_facts: bool, src: &Source) -> Result<(), String> {
    // Known vulnerable and malicious drivers first: a match also gets the facts of flagged programs
    crate::loldrivers::flag_changes(changes, p, src)?;
    let mut jobs: Vec<(usize, Job)> = Vec::new();
    let mut budget = MAX_SIGNATURE_CHECKS;
    let mut facts_for: HashSet<String> = HashSet::new();
    for (i, c) in changes.iter().enumerate() {
        if budget == 0 {
            break;
        }
        if c.noise || c.kind == ChangeKind::Deleted {
            continue;
        }
        if c.category == "files" && !c.is_dir && rules::is_signable(&c.path) {
            budget -= 1;
            if with_facts && wants_facts(c) && facts_for.len() < MAX_FACTS {
                facts_for.insert(c.path.to_lowercase());
            }
            jobs.push((i, Job::File(c.path.clone())));
        } else if c.category == "files" && c.is_dir && !c.executables.is_empty() {
            let n = c.executables.len().min(budget);
            budget -= n;
            jobs.push((i, Job::Group(c.executables[..n].to_vec())));
        } else if let Some(exe) = item_program(c) {
            budget -= 1;
            if with_facts && c.kind == ChangeKind::Added && facts_for.len() < MAX_FACTS {
                facts_for.insert(exe.to_lowercase());
            }
            jobs.push((i, Job::Program(exe)));
        }
    }

    // Each distinct file is checked once.
    let mut paths: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (_, j) in &jobs {
        let list: Vec<&String> = match j {
            Job::File(f) | Job::Program(f) => vec![f],
            Job::Group(v) => v.iter().collect(),
        };
        for f in list {
            if seen.insert(f.to_lowercase()) {
                paths.push(f.clone());
            }
        }
    }
    let done = std::sync::atomic::AtomicU64::new(0);
    let results: HashMap<String, Checked> = paths
        .par_iter()
        .filter_map(|f| {
            if p.cancelled() {
                return None;
            }
            let key = f.to_lowercase();
            let sig = src.signature(f)?;
            let facts = if facts_for.contains(&key) && sig.text != crate::programs::NOT_FOUND { src.facts(f) } else { Vec::new() };
            let n = done.fetch_add(1, AtomicOrdering::Relaxed) + 1;
            p.signatures.store(n, AtomicOrdering::Relaxed);
            Some((key, Checked { sig, facts }))
        })
        .collect();
    if p.cancelled() {
        return Err(CANCELLED.into());
    }

    for (i, job) in jobs {
        let c = &mut changes[i];
        match job {
            Job::File(f) => {
                let Some(r) = results.get(&f.to_lowercase()) else { continue };
                c.signer = r.sig.text.clone();
                c.info.extend(r.facts.iter().cloned());
                if r.sig.signed && !r.sig.valid {
                    c.add_reason(if r.sig.untrusted { "Signed with a certificate this PC does not trust" } else { "Invalid digital signature" });
                } else if !r.sig.signed && c.sensitive && r.sig.text != "File not found" {
                    c.add_reason("Unsigned executable");
                }
            }
            Job::Group(list) => {
                let (mut unsigned, mut invalid, mut checked) = (0u64, 0u64, 0u64);
                let mut signers: HashMap<String, u64> = HashMap::new();
                for f in &list {
                    let Some(r) = results.get(&f.to_lowercase()) else { continue };
                    if r.sig.text == "File not found" {
                        continue;
                    }
                    checked += 1;
                    if !r.sig.signed {
                        unsigned += 1;
                    } else if !r.sig.valid {
                        invalid += 1;
                    } else {
                        let who = if r.sig.signer.is_empty() { "a trusted publisher".to_string() } else { r.sig.signer.clone() };
                        *signers.entry(who).or_default() += 1;
                    }
                }
                if checked == 0 {
                    continue;
                }
                let mut top: Vec<(String, u64)> = signers.into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let mut parts: Vec<String> = top.iter().take(3).map(|(s, n)| format!("{} ({})", s, n)).collect();
                if unsigned > 0 {
                    parts.push(format!("{} not signed", unsigned));
                }
                if invalid > 0 {
                    parts.push(format!("{} with an invalid signature", invalid));
                }
                c.signer = format!("{} checked: {}", text::plural(checked, "executable"), parts.join(", "));
                if invalid > 0 {
                    c.add_reason("Contains executables with an invalid signature");
                } else if unsigned > 0 && c.sensitive {
                    c.add_reason("Contains unsigned executables");
                }
            }
            Job::Program(exe) => {
                let Some(r) = results.get(&exe.to_lowercase()) else { continue };
                if r.sig.text == "File not found" {
                    if c.category == "filters" {
                        c.add_reason("The driver file of this file system filter no longer exists");
                    }
                    continue;
                }
                c.signer = format!("{}: {}", path_file_name(&exe), r.sig.text);
                if c.info("Program").is_none() && !matches!(c.category.as_str(), "processes" | "modules" | "kernel") {
                    c.info.push(("Program".into(), exe.clone()));
                }
                c.info.extend(r.facts.iter().cloned());
                let strict = matches!(c.category.as_str(), "services" | "drivers" | "kernel" | "startup" | "tasks" | "filters" | "trust");
                if r.sig.signed && !r.sig.valid {
                    c.add_reason(match (r.sig.untrusted, strict) {
                        (true, true) => "The program it starts is signed with a certificate this PC does not trust",
                        (true, false) => "Signed with a certificate this PC does not trust",
                        (false, true) => "The program it starts has an invalid signature",
                        (false, false) => "Invalid digital signature",
                    });
                } else if !r.sig.signed && (strict || c.sensitive) {
                    c.add_reason(match c.category.as_str() {
                        "kernel" => "Unsigned driver loaded into the kernel",
                        "processes" => "Unsigned program",
                        "modules" => "Unsigned DLL",
                        "filters" => "Unsigned driver of a file system filter",
                        "trust" => "The DLL that Windows calls to check signatures is not signed",
                        _ => "The program it starts is not signed",
                    });
                } else if c.category == "trust" && r.sig.valid && !crate::scan::trust::signed_by_microsoft(&r.sig.signer) {
                    c.add_reason("The DLL that Windows calls to check signatures is not signed by Microsoft");
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Security check
// ---------------------------------------------------------------------------------------------

/// Marks one item of a security check: a point of interest when it is suspicious in itself.
/// Programs and DLLs running from a folder anyone can write to are marked provisionally: they
/// stay flagged only if their signature is missing or invalid (see `audit`).
pub fn classify_audit(c: &mut Change, disk: &rules::Disk) {
    if matches!(c.category.as_str(), "executed" | "commands" | "opened") {
        let reasons = match c.category.as_str() {
            "executed" => c.new_item.as_ref().map(crate::scan::executed::reasons),
            _ => c.new_item.as_ref().map(crate::scan::recent::reasons),
        }
        .unwrap_or_default();
        for r in reasons {
            c.add_reason(&r);
        }
        return;
    }
    if let Some(r) = rules::audit_reason_on(c, disk) {
        c.add_reason(r);
    } else if matches!(c.category.as_str(), "processes" | "modules") && rules::in_user_writable(&c.path) {
        c.sensitive = true;
    }
}

/// Security check of the current state: every system item is listed as present, and the ones
/// that deserve a look (hijacks, unsigned programs started by Windows, unsigned drivers in the
/// kernel, disabled protections, antivirus exclusions...) are flagged as points of interest.
pub fn audit(items: &[SysItem], header: SnapshotHeader, p: &ScanProgress, check: bool) -> Result<CompareResult, String> {
    audit_on(items, header, p, check, &rules::Disk::NOW, None)
}

/// Security check of a saved snapshot, taken on this PC or another: `listed` tells which programs
/// existed then. `programs`: what the snapshot recorded of its programs (signatures, hashes,
/// versions), used instead of the files; without it, the programs of another PC cannot be checked.
pub fn audit_saved(
    items: &[SysItem],
    header: SnapshotHeader,
    listed: &Listed,
    programs: &Recorded,
    p: &ScanProgress,
    check: bool,
) -> Result<CompareResult, String> {
    let exists = |f: &str| listed.exists(f);
    let disk = rules::Disk { exists: &exists, here: from_this_pc(&header), programs: Some(programs) };
    let files = Some(listed.concerns.clone().unwrap_or_default());
    audit_on(items, header, p, check, &disk, files)
}

/// Security check of a snapshot file.
pub fn audit_file(path: &str, p: &ScanProgress, check: bool) -> Result<CompareResult, String> {
    let t = Instant::now();
    let r = SnapshotReader::open(path).map_err(|e| format!("{}: {}", path, e))?;
    if !r.header.has_system && !r.header.has_files {
        return Err(NO_SYSTEM_ITEMS.into());
    }
    p.set_phase("Reading the snapshot…");
    // A snapshot of files only: the files that deserve a look are still listed
    let items = if r.header.has_system { r.system().map_err(|e| format!("{}: {}", path, e))? } else { Vec::new() };
    p.sys_items.store(items.len() as u64, AtomicOrdering::Relaxed);
    let listed = Listed::read(&r, p)?;
    let programs = Recorded::new(r.programs().map_err(|e| format!("{}: {}", path, e))?);
    let mut res = audit_saved(&items, r.header.clone(), &listed, &programs, p, check)?;
    res.elapsed_ms = t.elapsed().as_millis() as u64;
    Ok(res)
}

pub const NO_SYSTEM_ITEMS: &str =
    "This snapshot was taken without the system items (services, drivers, scheduled tasks, programs…) and without files: there is nothing to check.";

/// `files`: the files of a snapshot that deserve a look (see suspicious::concerns).
fn audit_on(
    items: &[SysItem],
    header: SnapshotHeader,
    p: &ScanProgress,
    check: bool,
    disk: &rules::Disk,
    files: Option<Vec<Change>>,
) -> Result<CompareResult, String> {
    let t = Instant::now();
    p.set_phase("Looking for suspicious entries…");
    let own = std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut changes: Vec<Change> = items
        .iter()
        .filter(|it| it.category != "processes" || it.key.to_lowercase() != own)
        .map(|it| sys_change(it, ChangeKind::Added))
        .collect();
    changes.par_iter_mut().for_each(|c| classify_audit(c, disk));
    let flagged_files = files.as_ref().map(|f| f.len());
    changes.extend(files.unwrap_or_default());
    // The programs can be read only on the PC they are on, unless the snapshot recorded them
    let src = Source { recorded: disk.programs, disk: disk.here };
    let read = check && src.any();
    if read {
        p.set_phase("Checking digital signatures…");
        check_signatures_with(&mut changes, p, false, &src)?;
    }
    for c in changes.iter_mut().filter(|c| matches!(c.category.as_str(), "processes" | "modules")) {
        if c.reason.is_empty() {
            c.sensitive = false;
        } else if rules::in_user_writable(&c.path) {
            c.add_reason("Runs from a folder that is writable without administrator rights");
        }
    }
    if read {
        p.set_phase("Reading the details of the programs flagged…");
        flagged_facts(&mut changes, p, &src)?;
    }
    // A snapshot read from its file, rather than this PC now
    let saved = !header.file_path.is_empty();
    let mut warnings = Vec::new();
    if !header.has_system {
        warnings.push(
            "This snapshot was taken without the system items (services, drivers, scheduled tasks, programs…): only its files that deserve a look are listed."
                .into(),
        );
    } else if !header.admin {
        warnings.push(if saved {
            "Taken without administrator rights: some services, tasks and drivers could not be read completely.".into()
        } else {
            "Checked without administrator rights: some services, tasks and drivers could not be read completely.".into()
        });
    }
    if !header.has_system {
        // Only files: the notes below are about the programs and drivers of system items
    } else if !check {
        warnings.push("Digital signatures were not checked: unsigned programs are not flagged.".into());
        warnings.push(crate::loldrivers::check_note(false));
    } else if src.uses_records() {
        warnings.push(format!(
            "The digital signatures and hashes of the {} programs that these items start or load are the ones recorded when the snapshot was taken{}.",
            text::num(disk.programs.map_or(0, |r| r.len()) as u64),
            if disk.here { "" } else { " on that PC" }
        ));
        warnings.push(crate::loldrivers::check_note(true));
    } else if !disk.here {
        warnings.push(format!(
            "This snapshot comes from another PC ({}): its programs are not on this one, so their digital signatures and the list of known vulnerable drivers could not be checked. Unsigned programs are not flagged.",
            header.machine
        ));
    } else {
        if saved {
            warnings.push("Digital signatures were checked on the programs as they are now, which may have changed since the snapshot.".into());
        }
        warnings.push(crate::loldrivers::check_note(true));
    }
    if let Some(n) = flagged_files {
        warnings.extend(crate::suspicious::note(n, header.has_files));
    }
    Ok(CompareResult { a: SnapshotHeader::default(), b: header, changes, warnings, elapsed_ms: t.elapsed().as_millis() as u64, audit: true })
}

/// Version information, SHA-256 and download origin of the programs behind flagged items.
fn flagged_facts(changes: &mut [Change], p: &ScanProgress, src: &Source) -> Result<(), String> {
    let targets: Vec<(usize, String)> = changes
        .iter()
        .enumerate()
        .filter(|(_, c)| c.sensitive && !c.noise)
        .filter_map(|(i, c)| item_program(c).map(|f| (i, f)))
        .take(MAX_FACTS)
        .collect();
    let facts: Vec<Vec<(String, String)>> = targets
        .par_iter()
        .map(|(_, f)| if p.cancelled() { Vec::new() } else { src.facts(f) })
        .collect();
    if p.cancelled() {
        return Err(CANCELLED.into());
    }
    for ((i, _), v) in targets.into_iter().zip(facts) {
        changes[i].info.extend(v);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_of_a_snapshot_from_another_pc() {
        let task = |name: &str, program: &str| {
            let mut it = SysItem::new("tasks", name);
            it.set("Actions", program);
            it.set("Enabled", "yes");
            it
        };
        let items = [
            task(r"\Gone", r"C:\Users\Bob\AppData\Local\Upd\updater.exe /run"),
            task(r"\Here", r"C:\Users\Bob\AppData\Local\Tool\tool.exe"),
            task(r"\Elsewhere", r"D:\Apps\x.exe"),
        ];
        let header = SnapshotHeader {
            machine: "DELTASCOPE-TEST-OTHER-PC".into(),
            file_path: r"X:\friend.dsnap".into(),
            admin: true,
            has_system: true,
            has_files: true,
            file_roots: vec![r"C:\".into()],
            ..Default::default()
        };
        // The snapshot lists the tool, not the updater; it did not read drive D:
        let listed = Listed::for_tests(&[r"C:\"], &[r"C:\Users\Bob\AppData\Local\Tool\tool.exe"]);
        let r = audit_saved(&items, header, &listed, &Recorded::default(), &ScanProgress::new(), true).unwrap();
        let get = |k: &str| r.changes.iter().find(|c| c.path == k).unwrap();
        assert!(get(r"\Gone").sensitive);
        assert!(get(r"\Gone").reason.contains("no longer exists"), "{}", get(r"\Gone").reason);
        assert!(!get(r"\Here").sensitive);
        assert!(!get(r"\Elsewhere").sensitive);
        // Nothing read on this PC: no signature, a note says why
        assert!(r.changes.iter().all(|c| c.signer.is_empty()));
        assert!(r.warnings.iter().any(|w| w.contains("comes from another PC (DELTASCOPE-TEST-OTHER-PC)")), "{:?}", r.warnings);
        assert!(r.audit);
    }

    fn dir(path: &str, files: &[(&str, u64)]) -> DirRecord {
        DirRecord {
            path: path.into(),
            files: files.iter().map(|(n, s)| FileEntry { name: n.to_string(), size: *s, ..Default::default() }).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn files_merge() {
        let a = vec![dir(r"C:\T", &[("a.txt", 1), ("b.txt", 2)]), dir(r"C:\T\Old", &[("x", 1)]), dir(r"C:\T\Old\Sub", &[("y", 1)])];
        let b = vec![dir(r"C:\T", &[("a.txt", 5), ("c.txt", 2)]), dir(r"C:\T\New", &[("z.exe", 9)])];
        let mut out = Vec::new();
        let p = ScanProgress::new();
        let mut n = 0;
        diff_files(&mut a.into_iter(), &mut b.into_iter(), FileDiff { same_method: true, ..Default::default() }, &mut out, &p, &mut n).unwrap();
        let s: Vec<String> = out.iter().map(|c| format!("{:?} {} {}", c.kind, c.path, c.file_count)).collect();
        assert_eq!(
            s,
            vec![
                r"Modified C:\T\a.txt 0",
                r"Deleted C:\T\b.txt 0",
                r"Added C:\T\c.txt 0",
                r"Added C:\T\New 1",
                r"Deleted C:\T\Old 2",
            ]
        );
        assert_eq!(out[3].executables, vec![r"C:\T\New\z.exe".to_string()]);
        assert_eq!(out[4].dir_count, 1);
    }

    /// A folder record; a non-zero `id` also gives it attributes and dates (`id` itself).
    fn rec(path: &str, id: u64, files: &[(&str, u64, u64)]) -> DirRecord {
        DirRecord {
            path: path.into(),
            id,
            attr: if id != 0 { 0x10 } else { 0 },
            ctime: id,
            mtime: id,
            files: files
                .iter()
                .map(|&(n, s, i)| FileEntry { name: n.into(), size: s, mtime: 7, id: i, ..Default::default() })
                .collect(),
            ..Default::default()
        }
    }

    fn diff(a: Vec<DirRecord>, b: Vec<DirRecord>) -> Vec<String> {
        let mut out = Vec::new();
        let mut n = 0;
        diff_files(&mut a.into_iter(), &mut b.into_iter(), FileDiff { same_method: true, ..Default::default() }, &mut out, &ScanProgress::new(), &mut n)
            .unwrap();
        // Summaries of added and deleted items depend on the time zone (dates) or come later (groups)
        let summary = |c: &Change| if c.kind == ChangeKind::Modified { c.summary.clone() } else { String::new() };
        out.iter().map(|c| format!("{:?} {} <- {} | {}", c.kind, c.path, c.old_path, summary(c))).collect()
    }

    #[test]
    fn renamed_folders() {
        // "Old" renamed to "New", the empty "E1" moved into "Sub" as "E2": same IDs, same contents
        let a = vec![
            rec(r"C:\T", 1, &[]),
            rec(r"C:\T\E1", 5, &[]),
            rec(r"C:\T\Old", 2, &[("a.txt", 10, 3)]),
            rec(r"C:\T\Old\In", 4, &[]),
            rec(r"C:\T\Sub", 6, &[]),
        ];
        let b = vec![
            rec(r"C:\T", 1, &[]),
            rec(r"C:\T\New", 2, &[("a.txt", 10, 3)]),
            rec(r"C:\T\New\In", 4, &[]),
            rec(r"C:\T\Sub", 6, &[]),
            rec(r"C:\T\Sub\E2", 5, &[]),
        ];
        assert_eq!(
            diff(a, b),
            vec![
                r"Modified C:\T\New <- C:\T\Old | Renamed from Old  ·  1 file, 1 subfolder, 10 B",
                r"Modified C:\T\Sub\E2 <- C:\T\E1 | Moved from C:\T\E1  ·  empty",
            ]
        );
    }

    #[test]
    fn moved_folder_with_changes() {
        // "A" renamed to "B" (same ID); inside, x.txt grew and y.txt was renamed to z.txt
        let a = vec![rec(r"C:\T", 1, &[]), rec(r"C:\T\A", 2, &[("x.txt", 1, 3), ("y.txt", 2, 4)])];
        let b = vec![rec(r"C:\T", 1, &[]), rec(r"C:\T\B", 2, &[("x.txt", 5, 3), ("z.txt", 2, 4)])];
        assert_eq!(
            diff(a, b),
            vec![
                r"Modified C:\T\B <- C:\T\A | Renamed from A  ·  2 files, 0 subfolders, 7 B  ·  2 changes inside",
                r"Modified C:\T\B\x.txt <-  | 1 B → 5 B",
                r"Modified C:\T\B\z.txt <- C:\T\B\y.txt | Renamed from y.txt",
            ]
        );
    }

    #[test]
    fn folders_without_ids() {
        // No IDs: "P" became "Q" with the same contents. "D1" and "D2" have the same contents as
        // the added "C": which one it came from is unknown, so nothing is paired.
        let a = vec![
            rec(r"C:\T", 0, &[]),
            rec(r"C:\T\D1", 0, &[("f", 1, 0)]),
            rec(r"C:\T\D2", 0, &[("f", 1, 0)]),
            rec(r"C:\T\P", 0, &[("g", 3, 0)]),
            rec(r"C:\T\P\S", 0, &[]),
        ];
        let b = vec![
            rec(r"C:\T", 0, &[]),
            rec(r"C:\T\C", 0, &[("f", 1, 0)]),
            rec(r"C:\T\Q", 0, &[("g", 3, 0)]),
            rec(r"C:\T\Q\S", 0, &[]),
        ];
        assert_eq!(
            diff(a, b),
            vec![
                r"Added C:\T\C <-  | ",
                r"Deleted C:\T\D1 <-  | ",
                r"Deleted C:\T\D2 <-  | ",
                r"Modified C:\T\Q <- C:\T\P | Renamed from P  ·  1 file, 1 subfolder, 3 B",
            ]
        );
    }

    #[test]
    fn empty_folders_by_dates() {
        let empty = |path: &str, id: u64, ctime: u64| DirRecord { path: path.into(), id, ctime, mtime: 9, ..Default::default() };
        // No IDs: "E" became "F" (same creation and write times); "G" deleted, "H" added at another time.
        // "I" and "J" have known IDs that differ: two folders, even with the same times.
        let a = vec![empty(r"C:\T", 0, 1), empty(r"C:\T\E", 0, 50), empty(r"C:\T\G", 0, 70), empty(r"C:\T\I", 8, 90)];
        let b = vec![empty(r"C:\T", 0, 1), empty(r"C:\T\F", 0, 50), empty(r"C:\T\H", 0, 80), empty(r"C:\T\J", 9, 90)];
        assert_eq!(
            diff(a, b),
            vec![
                r"Modified C:\T\F <- C:\T\E | Renamed from E  ·  empty",
                r"Deleted C:\T\G <-  | ",
                r"Added C:\T\H <-  | ",
                r"Deleted C:\T\I <-  | ",
                r"Added C:\T\J <-  | ",
            ]
        );
    }

    #[test]
    fn renamed_files() {
        // IDs: a.txt renamed to b.txt; c.txt moved to S and grown. No IDs: d.log moved to S (same
        // name, size and date); e.txt renamed to f.txt in S (same size and date). g.txt and h.txt
        // have known IDs that differ: two files.
        let a = vec![
            rec(r"C:\T", 1, &[("a.txt", 10, 11), ("c.txt", 20, 12), ("d.log", 30, 0), ("g.txt", 50, 13)]),
            rec(r"C:\T\S", 2, &[("e.txt", 40, 0)]),
        ];
        let b = vec![
            rec(r"C:\T", 1, &[("b.txt", 10, 11), ("h.txt", 50, 14)]),
            rec(r"C:\T\S", 2, &[("c.txt", 25, 12), ("d.log", 30, 0), ("f.txt", 40, 0)]),
        ];
        assert_eq!(
            diff(a, b),
            vec![
                r"Modified C:\T\b.txt <- C:\T\a.txt | Renamed from a.txt",
                r"Deleted C:\T\g.txt <-  | ",
                r"Added C:\T\h.txt <-  | ",
                r"Modified C:\T\S\c.txt <- C:\T\c.txt | Moved from C:\T  ·  20 B → 25 B",
                r"Modified C:\T\S\d.log <- C:\T\d.log | Moved from C:\T",
                r"Modified C:\T\S\f.txt <- C:\T\S\e.txt | Renamed from e.txt",
            ]
        );
    }

    #[test]
    fn folder_attributes() {
        let mut hidden = rec(r"C:\T\H", 2, &[]);
        hidden.attr = 0x12;
        let a = vec![rec(r"C:\T", 1, &[]), rec(r"C:\T\H", 2, &[])];
        let b = vec![rec(r"C:\T", 1, &[]), hidden];
        assert_eq!(diff(a, b), vec![r"Modified C:\T\H <-  | Folder attributes: normal → hidden"]);
    }

    #[test]
    fn roots() {
        let r = common_roots(&[r"C:\".into()], &[r"C:\Users".into(), r"D:\".into()]);
        assert_eq!(r, vec![r"C:\Users".to_string()]);

        let old: Vec<String> = ["HKCU", r"HKLM\SOFTWARE", r"HKLM\SYSTEM"].map(String::from).to_vec();
        let new: Vec<String> =
            ["HKCU", r"HKLM\DRIVERS", r"HKLM\SOFTWARE", r"HKLM\SYSTEM", r"HKU\.DEFAULT"].map(String::from).to_vec();
        let common = common_roots(&old, &new);
        assert_eq!(common, old);
        assert_eq!(one_side_roots(&old, &new, &common), vec![r"HKLM\DRIVERS", r"HKU\.DEFAULT"]);
        assert!(one_side_roots(&new, &new, &new).is_empty());
        // A root partly read on the other side is compared on that part: not listed.
        let part: Vec<String> = vec![r"HKLM\SOFTWARE\Classes".into()];
        assert!(one_side_roots(&part, &new, &common_roots(&part, &new)).iter().all(|r| r != r"HKLM\SOFTWARE"));
    }

    #[test]
    fn system() {
        let mut a = SysItem::new("services", "Foo");
        a.set("State", "Running");
        a.set("Executable", "C:\\foo.exe");
        let mut b = a.clone();
        b.set("State", "Stopped");
        let c = SysItem::new("services", "Bar");
        let out = diff_system(&[a.clone()], &[b, c]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].path, "Bar");
        assert!(out[1].noise, "a state change alone is noise");
        let out = diff_system(&[a], &[]);
        assert_eq!(out[0].kind, ChangeKind::Deleted);
    }

    fn account(name: &str, rid: u32) -> SysItem {
        let mut it = SysItem::new("accounts", format!("User: {}", name));
        it.set("SID", format!("S-1-5-21-1-2-3-{}", rid));
        it.set("Enabled", "yes");
        it
    }

    fn admins(members: &str) -> SysItem {
        let mut it = SysItem::new("accounts", "Group: Administrators");
        it.set("SID", "S-1-5-32-544");
        it.set("Members", members);
        it
    }

    #[test]
    fn renamed_accounts() {
        let a = vec![admins("Administrator, bob"), account("bob", 1001)];
        // A rename alone: one change, and the group did not change.
        let mut out = diff_system(&a, &[admins("Administrator, robert"), account("robert", 1001)]);
        classify(&mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].kind, out[0].path.as_str(), out[0].old_path.as_str()), (ChangeKind::Modified, "User: robert", "User: bob"));
        assert_eq!(out[0].summary, "Renamed from bob");
        assert!(!out[0].sensitive);

        // A rename and a real new administrator: the group change keeps only the new member.
        let mut out = diff_system(&a, &[admins("Administrator, eve, robert"), account("eve", 1002), account("robert", 1001)]);
        classify(&mut out);
        let group = out.iter().find(|c| c.path == "Group: Administrators").unwrap();
        assert_eq!(group.props[0].before, "Administrator, robert");
        assert!(group.sensitive && group.reason.contains("group that controls the PC"));
        let eve = out.iter().find(|c| c.path == "User: eve").unwrap();
        assert!(eve.kind == ChangeKind::Added && eve.reason == "New local account");
        assert!(eve.summary.starts_with("Enabled: yes"));

        // Same name, another account (another SID): deleted and added, not renamed.
        let out = diff_system(&[account("bob", 1001)], &[account("bob2", 1003)]);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|c| c.old_path.is_empty()));
    }

    #[test]
    fn older_versions_and_unreadable_values() {
        assert!(version_lt("2.0.0", "2.1.0") && version_lt("2.0.9", "2.1") && !version_lt("2.1.0", "2.1.0"));
        assert!(!version_lt("10.0.0", "2.1.0"));
        let service = |dll: &str, perms: &str| {
            let mut it = SysItem::new("services", "Foo");
            it.set("Executable", "foo.exe");
            it.set("Service DLL", dll);
            it.set("Permissions", perms);
            it
        };
        // A value that could not be read on one side is no change
        let out = diff_system(&[service("a.dll", UNREADABLE)], &[service("a.dll", "D:(A;;CC;;;SY)")]);
        assert!(out.is_empty());
        let out = diff_system(&[service("a.dll", UNREADABLE)], &[service("b.dll", "D:(A;;CC;;;SY)")]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].props.len(), 1);
        assert_eq!(out[0].props[0].name, "Service DLL");

        // An older snapshot lacks the details of services and the new categories
        let mut old = vec![{
            let mut it = SysItem::new("services", "Foo");
            it.set("Executable", "foo.exe");
            it
        }];
        let mut new = vec![service("a.dll", "D:"), SysItem::new("secpolicy", "Password policy")];
        let left = drop_unrecorded(Dev("2.0.0"), &mut old, &mut new);
        assert!(left.contains(&"details of services".to_string()) && left.contains(&"security policy".to_string()));
        assert!(diff_system(&old, &new).is_empty());
        let mut new2 = vec![service("a.dll", "D:")];
        assert!(drop_unrecorded(Dev("2.1.0"), &mut old, &mut new2).is_empty());
        assert_eq!(new2[0].props.len(), 3);

        // User rights read on one side only (one snapshot taken as administrator)
        let right = || SysItem::new("secpolicy", "User right: Debug programs");
        let (mut a, mut b) = (vec![SysItem::new("secpolicy", "Password policy")], vec![right(), SysItem::new("secpolicy", "Password policy")]);
        assert!(drop_admin_only(&mut a, &mut b));
        assert_eq!((a.len(), b.len()), (1, 1));
        let (mut a, mut b) = (vec![right()], vec![right()]);
        assert!(!drop_admin_only(&mut a, &mut b));
    }

    /// The numbers restarted at 1.0.0 after the development versions 2.0 to 2.5: snapshots of 1.0.0
    /// and later record all that those did, and nothing is left out of their comparisons.
    #[test]
    fn numbers_restarted_at_1_0_0() {
        let dir = std::env::temp_dir().join(format!("deltascope-numbers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = SysItem::new("policies", r"Computer\Windows Components\Microsoft Defender Antivirus\Turn off");
        let a = system_snapshot(&dir, "before", true, &[]);
        let b = system_snapshot(&dir, "after", true, &[policy]);
        let r = run(&a, &b, &ScanProgress::new(), false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(r.changes.iter().any(|c| c.category == "policies"), "{:?}", r.warnings);
        assert!(!r.warnings.iter().any(|w| w.contains("older version")), "{:?}", r.warnings);

        // Release 1.0.0 records what the last development version did
        let release = |v: &str| SnapshotHeader { app_version: v.into(), ..Default::default() };
        assert!(RECORDED_SINCE.iter().filter(|e| matches!(e.0, Dev(_))).all(|(_, cat, _, _)| recorded_by(&release("1.0.0"), cat)));
        let dev = |v: &str| SnapshotHeader { app_version: v.into(), pre_release: true, ..Default::default() };
        assert!(!recorded_by(&dev("2.0.0"), "policies") && recorded_by(&dev("2.1.0"), "policies"));
        assert!(!recorded_by(&dev("2.4.0"), "bits") && recorded_by(&dev("2.5.0"), "bits"));
        // Releases come after every development version, and in their own order
        assert!(Dev("2.5.0").before(Release("1.0.0")) && !Release("1.0.0").before(Dev("2.5.0")));
        assert!(Release("1.4.0").before(Release("1.5.0")) && Release("1.9.0").before(Release("1.10.0")));
        assert!(!recorded_by(&release("1.4.0"), "srum") && recorded_by(&release("1.5.0"), "srum") && !recorded_by(&dev("2.5.0"), "srum"));
        assert!(!recorded_by(&release("1.7.0"), "crashes") && recorded_by(&release("1.8.0"), "crashes"));
    }

    /// Writes a snapshot of system items only, for the tests that compare whole snapshots.
    fn system_snapshot(dir: &std::path::Path, name: &str, admin: bool, items: &[SysItem]) -> String {
        use crate::snapshot::SectionWriter;
        let file = dir.join(format!("{}.dsnap", name)).to_string_lossy().to_string();
        let parts: Vec<String> =
            (0..5).map(|i| dir.join(format!("{}-part{}", name, i)).to_string_lossy().to_string()).collect();
        let mut w: Vec<SectionWriter> = parts.iter().map(|p| SectionWriter::create(p).unwrap()).collect();
        for it in items {
            w[2].sys(it).unwrap();
        }
        for x in w {
            x.finish().unwrap();
        }
        let h = SnapshotHeader { has_system: true, admin, app_version: env!("CARGO_PKG_VERSION").into(), ..Default::default() };
        crate::snapshot::commit(&file, &h, &parts).unwrap();
        file
    }

    #[test]
    fn dlls_seen_only_as_administrator() {
        let dir = std::env::temp_dir().join(format!("deltascope-dlls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dll = |key: &str, hidden: bool| {
            let mut it = SysItem::new("modules", key);
            it.set("Processes", "app.exe");
            if hidden {
                it.set(VISIBLE_UNELEVATED, "no");
            }
            it
        };
        let (kernel32, lsasrv, new) =
            (r"C:\Windows\System32\kernel32.dll", r"C:\Windows\System32\lsasrv.dll", r"C:\Users\Bob\AppData\Local\Temp\new.dll");
        let user = system_snapshot(&dir, "user", false, &[dll(kernel32, false)]);
        let admin = system_snapshot(&dir, "admin", true, &[dll(kernel32, false), dll(lsasrv, true), dll(new, false)]);
        let old_admin = system_snapshot(&dir, "old-admin", true, &[dll(kernel32, false), dll(lsasrv, false), dll(new, false)]);
        let p = ScanProgress::new();
        let dlls = |r: &CompareResult| {
            r.changes.iter().filter(|c| c.category == "modules").map(|c| format!("{:?} {}", c.kind, c.path)).collect::<Vec<_>>()
        };
        // Marked: the DLL of a service is left out, the new one is found, in both orders
        let r = run(&user, &admin, &p, false).unwrap();
        assert_eq!(dlls(&r), vec![format!("Added {}", new)]);
        assert!(r.warnings.iter().any(|w| w.contains("(loaded DLLs (1))")), "{:?}", r.warnings);
        let r = run(&admin, &user, &p, false).unwrap();
        assert_eq!(dlls(&r), vec![format!("Deleted {}", new)]);
        // Taken as administrator by an older version, without marks: the DLLs only it lists are
        // left out, and a note says so
        let r = run(&user, &old_admin, &p, false).unwrap();
        assert!(dlls(&r).is_empty(), "{:?}", dlls(&r));
        assert!(r.warnings.iter().any(|w| w.contains("the 2 that only it lists are not compared")), "{:?}", r.warnings);
        // Two snapshots taken as administrator: the marks change nothing
        let r = run(&old_admin, &admin, &p, false).unwrap();
        assert!(dlls(&r).is_empty(), "{:?}", dlls(&r));
        assert!(!r.warnings.iter().any(|w| w.contains("DLLs")), "{:?}", r.warnings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_from_standard_users() {
        let task = |key: &str, hidden: bool| {
            let mut it = SysItem::new("tasks", key);
            it.set("Enabled", "yes");
            if hidden {
                it.set(VISIBLE_UNELEVATED, "no");
            }
            it
        };
        let service = |key: &str, state: &str, display: &str| {
            let mut it = SysItem::new("services", key);
            it.set("State", state);
            it.set("Display name", display);
            it.set("Executable", "x.exe");
            it
        };
        // Taken without administrator rights, then as administrator: the hidden task is left out,
        // the hidden service (read from the registry on one side) is compared but for its name
        let mut user = vec![task(r"\Visible", false), service("Zt", UNREADABLE, "Helper (registry)")];
        let mut admin = vec![task(r"\Visible", true), task(r"\Hidden", true), service("ZT", "Running", "Helper")];
        assert_eq!(drop_unseen(&mut user, &mut admin), vec!["scheduled tasks (1)".to_string()]);
        assert!(diff_system(&user, &admin).is_empty());
        // In the other order, and a task that really appeared is still found
        let mut admin = vec![task(r"\Hidden", true)];
        let mut user = vec![task(r"\New", false)];
        assert_eq!(drop_unseen(&mut admin, &mut user).len(), 1);
        let out = diff_system(&admin, &user);
        assert_eq!((out.len(), out[0].kind), (1, ChangeKind::Added));
        // The marks of a scan as administrator are compared between two of them
        let out = diff_system(&[task(r"\T", false)], &[task(r"\T", true)]);
        assert_eq!(out[0].props[0].name, VISIBLE_UNELEVATED);

        // Loaded DLLs that only processes a standard user cannot read load (services, programs
        // run as administrator) are left out; a new one in a process of the user is still found
        let dll = |key: &str, hidden: bool| {
            let mut it = SysItem::new("modules", key);
            it.set("Processes", "app.exe");
            if hidden {
                it.set(VISIBLE_UNELEVATED, "no");
            }
            it
        };
        let mut user = vec![dll(r"C:\Windows\System32\kernel32.dll", false)];
        let mut admin = vec![
            dll(r"C:\Windows\System32\KERNEL32.DLL", false),
            dll(r"C:\Windows\System32\lsasrv.dll", true),
            dll(r"C:\Users\Bob\AppData\Local\Temp\new.dll", false),
        ];
        assert!(dlls_marked(&admin) && !dlls_marked(&user));
        assert_eq!(drop_unseen(&mut user, &mut admin), vec!["loaded DLLs (1)".to_string()]);
        let out = diff_system(&user, &admin);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].kind, out[0].path.as_str()), (ChangeKind::Added, r"C:\Users\Bob\AppData\Local\Temp\new.dll"));
        // Between two snapshots taken as administrator, the mark alone is no change: it follows the
        // processes that load the DLL at the time
        assert!(diff_system(&[dll("a.dll", false)], &[dll("a.dll", true)]).is_empty());
        assert!(!compared_prop("modules", VISIBLE_UNELEVATED) && compared_prop("tasks", VISIBLE_UNELEVATED));
        // Taken as administrator before the marks: the DLLs only it lists are left out, unless the
        // other side lists none
        let mut old_admin = vec![dll("a.dll", false), dll("b.dll", false), task(r"\T", false)];
        assert!(!dlls_marked(&old_admin));
        assert_eq!(drop_admin_only_dlls(&mut old_admin, &[dll("A.DLL", false)]), 1);
        assert_eq!(old_admin.len(), 2);
        assert_eq!(drop_admin_only_dlls(&mut old_admin, &[task(r"\T", false)]), 0);

        // An older version run without administrator rights did not see the hidden services
        let mut old = vec![task(r"\Visible", false)];
        let mut new = vec![task(r"\Visible", false), service("ZT", UNREADABLE, "Helper")];
        assert!(drop_unlisted(&mut old, &mut new));
        assert!(diff_system(&old, &new).is_empty());
        let mut new = vec![service("New", "Running", "New")];
        assert!(!drop_unlisted(&mut old, &mut new));
        // nor recorded the marks
        let (mut old, mut new) = (vec![task(r"\Hidden", false)], vec![task(r"\Hidden", true)]);
        assert_eq!(drop_unrecorded(Dev("2.1.0"), &mut old, &mut new), vec![HIDDEN_ITEMS.to_string()]);
        assert!(diff_system(&old, &new).is_empty());
        let (mut old, mut new) = (vec![task(r"\T", false)], vec![task(r"\T", false)]);
        assert!(drop_unrecorded(Dev("2.1.0"), &mut old, &mut new).is_empty());
        // nor the user accounts that hold a user right directly
        let right = |users: &str| {
            let mut it = SysItem::new("secpolicy", "User right: Replace a process level token");
            it.set("Granted to", "LOCAL SERVICE, NETWORK SERVICE");
            it.set("User accounts", users);
            it
        };
        let (mut old, mut new) = (vec![right("")], vec![right("Guest")]);
        assert_eq!(drop_unrecorded(Dev("2.1.0"), &mut old, &mut new), vec!["details of security policy".to_string()]);
        assert!(diff_system(&old, &new).is_empty());
        assert_eq!(diff_system(&[right("")], &[right("Guest")]).len(), 1);
    }

    /// The writes of the journal of a volume, as the second snapshot found them.
    fn writes(volume: &str, first_usn: i64, w: &[(u64, i64)]) -> JournalWrites {
        JournalWrites {
            volume: volume.into(),
            journal_id: 9,
            first_usn,
            writes: w.iter().map(|&(id, usn)| JournalWrite { id, usn, time: 133_000_000_000_000_000, dates_set: true }).collect(),
        }
    }

    #[test]
    fn quiet_changes() {
        let a = SnapshotHeader {
            journals: vec![crate::model::VolumeJournal { volume: "C:".into(), journal_id: 9, next_usn: 900, end_usn: 1000 }],
            ..Default::default()
        };
        let mut warnings = Vec::new();
        // File 5 written after the first snapshot, file 6 before it ended
        let q = Quiet::new(&a, vec![writes("C:", 500, &[(5, 1500), (6, 950)])], &mut warnings);
        assert!(warnings.is_empty());
        let before = vec![rec(r"C:\T", 0, &[("a.exe", 10, 5), ("b.txt", 10, 6), ("c.txt", 10, 7), ("d.dll", 10, 8)])];
        let after = vec![rec(r"C:\T", 0, &[("a.exe", 10, 5), ("b.txt", 10, 6), ("c.txt", 10, 77), ("d.dll", 11, 8)])];
        let mut out = Vec::new();
        let mut n = 0;
        let how = FileDiff { same_method: true, quiet: Some(&q), perms: None };
        diff_files(&mut before.into_iter(), &mut after.into_iter(), how, &mut out, &ScanProgress::new(), &mut n)
            .unwrap();
        let s: Vec<(String, bool)> = out.iter().map(|c| (c.path.clone(), c.sensitive)).collect();
        assert_eq!(
            s,
            vec![(r"C:\T\a.exe".to_string(), true), (r"C:\T\c.txt".to_string(), false), (r"C:\T\d.dll".to_string(), false)]
        );
        assert!(out[0].summary.starts_with("Contents written on "), "{}", out[0].summary);
        assert!(out[0].summary.ends_with("(the program set its dates afterwards)"));
        assert_eq!(out[0].reason, QUIET_REASON);
        assert_eq!(out[1].summary, "Replaced by another file with the same size and modification date");
        assert_eq!(out[1].props[0].after, "0x4d");

        // The journal no longer reaches the first snapshot, or was recreated, or the first
        // snapshot is too old to tell where it ended
        let mut warnings = Vec::new();
        let q = Quiet::new(&a, vec![writes("C:", 1200, &[(5, 1500)])], &mut warnings);
        assert_eq!((q.writes[0].1.len(), warnings.len()), (1, 1));
        let mut warnings = Vec::new();
        let q = Quiet::new(&a, vec![JournalWrites { journal_id: 10, ..writes("C:", 500, &[(5, 1500)]) }], &mut warnings);
        assert!(q.writes.is_empty() && warnings[0].contains("recreated"));
        let mut old = a.clone();
        old.journals[0].end_usn = 0;
        let mut warnings = Vec::new();
        let q = Quiet::new(&old, vec![writes("C:", 500, &[(5, 1500)])], &mut warnings);
        assert!(q.writes.is_empty() && warnings[0].contains("older than 2.3"));
    }

    /// Two real snapshots of a folder: a program changed in place with its date set back, and a
    /// file replaced by another one of the same size and date.
    #[test]
    fn quiet_changes_on_disk() {
        let dir = std::env::temp_dir().join(format!("deltascope-quiet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let root = dir.join("data").to_string_lossy().to_string();
        if crate::usn::position(root.chars().next().unwrap()).is_none() {
            println!("no change journal for {}", root);
            return;
        }
        let tool = dir.join("data").join("tool.exe");
        let notes = dir.join("data").join("notes.txt");
        let same = dir.join("data").join("same.txt");
        for f in [&tool, &notes, &same] {
            std::fs::write(f, vec![b'A'; 4096]).unwrap();
        }
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
        for f in [&tool, &notes, &same] {
            std::fs::OpenOptions::new().write(true).open(f).unwrap().set_modified(when).unwrap();
        }
        let snap = |name: &str| {
            let o = crate::scan::ScanOptions {
                name: name.into(),
                file_roots: vec![root.clone()],
                registry: false,
                system: false,
                prefer_mft: false,
                // Not in the scanned folder's parent, which a snapshot leaves out
                output_dir: dir.join("snaps").to_string_lossy().to_string(),
                output_file: Some(dir.join("snaps").join(format!("{}.dsnap", name)).to_string_lossy().to_string()),
                ..Default::default()
            };
            crate::scan::take_snapshot(&o, &ScanProgress::new()).unwrap()
        };
        let a = snap("a");
        {
            use std::io::{Seek, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(&tool).unwrap();
            f.seek(std::io::SeekFrom::Start(100)).unwrap();
            f.write_all(b"patched").unwrap();
            f.set_modified(when).unwrap();
        }
        std::fs::remove_file(&notes).unwrap();
        std::fs::write(&notes, vec![b'B'; 4096]).unwrap();
        std::fs::OpenOptions::new().write(true).open(&notes).unwrap().set_modified(when).unwrap();
        let b = snap("b");
        let res = run(&a, &b, &ScanProgress::new(), false).unwrap();
        let mut found: Vec<(String, String)> =
            res.changes.iter().map(|c| (path_file_name(&c.path).to_string(), c.summary.clone())).collect();
        found.sort();
        assert_eq!(found.len(), 2, "{:?} {:?}", found, res.warnings);
        assert_eq!(found[0].0, "notes.txt");
        assert_eq!(found[0].1, "Replaced by another file with the same size and modification date");
        assert_eq!(found[1].0, "tool.exe");
        assert!(found[1].1.ends_with("in both snapshots (the program set its dates afterwards)"), "{}", found[1].1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes a snapshot of folders, keys and security descriptors.
    fn file_snapshot(dir: &std::path::Path, name: &str, h: SnapshotHeader, dirs: &[DirRecord], keys: &[RegKeyRecord], tables: &[SecurityTable]) -> String {
        use crate::snapshot::SectionWriter;
        let file = dir.join(format!("{}.dsnap", name)).to_string_lossy().to_string();
        let parts: Vec<String> = (0..6).map(|i| dir.join(format!("{}-part{}", name, i)).to_string_lossy().to_string()).collect();
        let mut w: Vec<SectionWriter> = parts.iter().map(|p| SectionWriter::create(p).unwrap()).collect();
        for d in dirs {
            w[0].dir(d).unwrap();
        }
        for k in keys {
            w[1].key(k).unwrap();
        }
        for t in tables {
            w[5].security(t).unwrap();
        }
        for x in w {
            x.finish().unwrap();
        }
        let h = SnapshotHeader { app_version: env!("CARGO_PKG_VERSION").into(), file_method: "NTFS master file table".into(), ..h };
        crate::snapshot::commit(&file, &h, &parts).unwrap();
        file
    }

    fn sec_dir(path: &str, sec: u32, files: &[(&str, u32)]) -> DirRecord {
        DirRecord {
            path: path.into(),
            sec,
            files: files.iter().map(|&(n, s)| FileEntry { name: n.into(), size: 10, mtime: 5, ctime: 5, sec: s, ..Default::default() }).collect(),
            ..Default::default()
        }
    }

    fn table(scope: &str, entries: &[(u32, &str)]) -> SecurityTable {
        SecurityTable { scope: scope.into(), entries: entries.iter().map(|&(i, s)| (i, s.to_string())).collect(), names: Vec::new() }
    }

    #[test]
    fn permissions_of_files_and_keys() {
        let dir = std::env::temp_dir().join(format!("deltascope-perms-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        const FOLDER: &str = "O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)";
        const OPEN_FOLDER: &str = "O:BAD:AI(A;OICI;0x100116;;;BU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)";
        const FILE: &str = "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)";
        const OPEN_FILE: &str = "O:BAD:AI(A;;FA;;;BU)(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)";
        const INHERITED_ONLY: &str = "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1301bf;;;BU)";
        const BOB: &str = "O:S-1-5-21-1-2-3-1001D:AI(A;ID;FA;;;S-1-5-21-1-2-3-1001)";
        const BOB_TO_ADMINS: &str = "O:BAD:AI(A;ID;FA;;;S-1-5-21-1-2-3-1001)";
        const KEY: &str = "O:BAD:AI(A;CIID;KA;;;SY)(A;CIID;KA;;;BA)(A;CIID;KR;;;BU)";
        const OPEN_KEY: &str = "O:BAD:AI(A;CI;KW;;;AU)(A;CIID;KA;;;SY)(A;CIID;KA;;;BA)(A;CIID;KR;;;BU)";
        let run_key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        let h = SnapshotHeader {
            has_files: true,
            has_registry: true,
            file_roots: vec![r"C:\".into()],
            reg_roots: vec!["HKLM".into()],
            ..Default::default()
        };
        let before = [
            sec_dir(r"C:\", 0, &[]),
            sec_dir(r"C:\Program Files\App", 10, &[("app.exe", 11), ("data.bin", 11), ("readme.txt", 11)]),
            sec_dir(r"C:\Users\Bob", 20, &[("notes.txt", 21), ("tool.exe", 0)]),
        ];
        let after = [
            sec_dir(r"C:\", 0, &[]),
            sec_dir(r"C:\Program Files\App", 30, &[("app.exe", 31), ("data.bin", 11), ("readme.txt", 32)]),
            sec_dir(r"C:\Users\Bob", 20, &[("notes.txt", 33), ("tool.exe", 31)]),
        ];
        let keys = |run: u32, test: u32| {
            vec![
                RegKeyRecord { path: run_key.into(), sec: run, ..Default::default() },
                RegKeyRecord { path: r"HKLM\SOFTWARE\Test".into(), sec: test, ..Default::default() },
            ]
        };
        let a_tables = [table("C:", &[(10, FOLDER), (11, FILE), (20, FOLDER), (21, BOB)]), table(REGISTRY_SECURITY, &[(1, KEY), (2, FILE)])];
        let b_tables = [
            table("C:", &[(11, FILE), (20, FOLDER), (30, OPEN_FOLDER), (31, OPEN_FILE), (32, INHERITED_ONLY), (33, BOB_TO_ADMINS)]),
            // Other numbers for the same descriptors: only the descriptors count
            table(REGISTRY_SECURITY, &[(7, OPEN_KEY), (8, FILE)]),
        ];
        let a = file_snapshot(&dir, "a", h.clone(), &before, &keys(1, 2), &a_tables);
        let b = file_snapshot(&dir, "b", h.clone(), &after, &keys(7, 8), &b_tables);
        let r = run(&a, &b, &ScanProgress::new(), false).unwrap();
        let found: Vec<(&str, bool)> = r.changes.iter().map(|c| (c.path.as_str(), c.sensitive)).collect();
        assert_eq!(
            found,
            vec![(r"C:\Program Files\App", true), (r"C:\Program Files\App\app.exe", true), (r"C:\Users\Bob\notes.txt", false), (run_key, true)],
            "{:?}",
            r.changes.iter().map(|c| (&c.path, &c.summary, &c.reason)).collect::<Vec<_>>()
        );
        let get = |p: &str| r.changes.iter().find(|c| c.path == p).unwrap();
        let folder = get(r"C:\Program Files\App");
        assert!(folder.is_dir && folder.reason.starts_with("Users can now add or change files in this folder"), "{}", folder.reason);
        assert_eq!(folder.summary, "Granted to Users: write");
        assert_eq!(folder.props[0].name, PERMISSIONS);
        assert_eq!(folder.props[0].after, "Owner: Administrators · Write: Users · Full control: SYSTEM, Administrators · Read and run: Users");
        assert!(get(r"C:\Program Files\App\app.exe").reason.starts_with("Users can now change this program or script"));
        let notes = get(r"C:\Users\Bob\notes.txt");
        assert_eq!(notes.summary, "Owner: S-1-5-21-1-2-3-1001 → Administrators");
        let key = get(run_key);
        assert!(key.reason.starts_with("Authenticated Users can now change this registry key"), "{}", key.reason);
        assert_eq!((key.key_path.as_str(), key.value_name.is_none(), key.summary.as_str()), (run_key, true, "Granted to Authenticated Users: write"));
        assert!(crate::text::details(key, 10).contains("Permissions : Owner: Administrators · Full control: SYSTEM, Administrators · Read: Users  →  "));
        assert!(!r.warnings.iter().any(|w| w.contains("permissions")), "{:?}", r.warnings);

        // A snapshot without descriptors (an older version, a walk): nothing is compared, a note says why
        let old = file_snapshot(&dir, "old", h, &before, &keys(1, 2), &[]);
        let r = run(&old, &b, &ScanProgress::new(), false).unwrap();
        assert!(r.changes.is_empty(), "{:?}", r.changes.iter().map(|c| &c.path).collect::<Vec<_>>());
        assert!(r.warnings.iter().any(|w| w.contains("The permissions of files are recorded by DeltaScope 1.5.0")), "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.contains("The permissions of registry keys are recorded since DeltaScope 1.5.0")), "{:?}", r.warnings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn creation_dates_set_back() {
        const DAY: u64 = 86_400 * 10_000_000;
        let t = 133_000_000_000_000_000u64;
        let f = |name: &str, id: u64, ctime: u64, backdated: u32| FileEntry {
            name: name.into(),
            size: 10,
            mtime: t,
            ctime,
            id,
            backdated,
            ..Default::default()
        };
        let dir = |path: &str, files: Vec<FileEntry>| DirRecord { path: path.into(), files, ..Default::default() };
        let before = vec![
            dir(r"C:\Tools", vec![f("moved.exe", 1, t, 0), f("notes.txt", 2, t, 0), f("same.exe", 3, t, 0), f("stamped.dll", 4, t, 0)]),
            dir(r"C:\Windows\System32", vec![f("k.dll", 5, t, 0), f("stomped.sys", 6, t, 0)]),
        ];
        let after = vec![
            dir(
                r"C:\Tools",
                vec![f("moved.exe", 1, t - 400 * DAY, 0), f("notes.txt", 2, t - 3 * DAY, 0), f("same.exe", 3, t + DAY, 0), f("stamped.dll", 4, t, 30 * 86_400)],
            ),
            // Replaced by Windows Update with an older date; the same file with its date moved back
            dir(r"C:\Windows\System32", vec![f("k.dll", 50, t - 100 * DAY, 0), f("stomped.sys", 6, t - DAY, 0)]),
        ];
        let compare = |same_method: bool| {
            let mut out = Vec::new();
            let how = FileDiff { same_method, ..Default::default() };
            diff_files(&mut before.clone().into_iter(), &mut after.clone().into_iter(), how, &mut out, &ScanProgress::new(), &mut 0).unwrap();
            classify(&mut out);
            out
        };
        let out = compare(true);
        let found: Vec<(&str, bool)> = out.iter().map(|c| (path_file_name(&c.path), c.sensitive)).collect();
        assert_eq!(found, vec![("moved.exe", true), ("notes.txt", false), ("stamped.dll", true), ("k.dll", true), ("stomped.sys", true)]);
        let get = |out: &[Change], n: &str| out.iter().find(|c| path_file_name(&c.path) == n).unwrap().clone();
        let moved = get(&out, "moved.exe");
        assert_eq!(moved.props.len(), 1);
        assert_eq!((moved.props[0].name.as_str(), moved.props[0].before.clone()), ("Created", text::filetime(t)));
        assert!(moved.reason.starts_with("Its creation date was set back by 400 days between the two snapshots"), "{}", moved.reason);
        let stamped = get(&out, "stamped.dll");
        assert_eq!((stamped.props[0].name.as_str(), stamped.props[0].before.as_str(), stamped.props[0].after.as_str()), ("Creation date set back by", "none", "30 days"));
        assert!(stamped.reason.contains("30 days"), "{}", stamped.reason);
        assert!(stamped.info.iter().any(|(k, _)| k == "Appeared in its folder"));
        // Replaced in the Windows folder: the date shows, the reason only says where it is
        assert!(!get(&out, "k.dll").reason.contains(crate::suspicious::BACKDATED), "{}", get(&out, "k.dll").reason);
        assert!(get(&out, "stomped.sys").reason.contains(crate::suspicious::BACKDATED), "{}", get(&out, "stomped.sys").reason);
        // Read in two different ways: how far dates were set back is not compared
        let out = compare(false);
        assert!(!out.iter().any(|c| path_file_name(&c.path) == "stamped.dll"));
        assert!(get(&out, "moved.exe").sensitive);
    }

    #[test]
    fn efi_system_partition_on_one_side_or_both() {
        let dir = std::env::temp_dir().join(format!("deltascope-efi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let efi = r"\\?\Volume{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}\";
        let boot = format!(r"{}EFI\Boot", efi);
        let files = |list: &[(&str, u64)]| list.iter().map(|&(n, s)| FileEntry { name: n.into(), size: s, mtime: 7, ..Default::default() }).collect();
        let data = DirRecord { path: r"C:\Data".into(), files: files(&[("a.txt", 1)]), ..Default::default() };
        let without = SnapshotHeader { has_files: true, file_roots: vec![r"C:\Data".into()], ..Default::default() };
        let with = SnapshotHeader { file_roots: vec![efi.into(), r"C:\Data".into()], efi_root: efi.into(), ..without.clone() };
        let esp = |bootx64: u64, extra: bool| {
            let mut v = vec![
                DirRecord { path: efi.into(), ..Default::default() },
                DirRecord { path: format!(r"{}EFI", efi), ..Default::default() },
                DirRecord { path: boot.clone(), files: files(&[("bootx64.efi", bootx64), ("readme.txt", 1)]), ..Default::default() },
            ];
            if extra {
                v.push(DirRecord { path: format!(r"{}EFI\Evil", efi), files: files(&[("grub.efi", 9)]), ..Default::default() });
            }
            v.push(data.clone());
            v
        };
        let a = file_snapshot(&dir, "a", without, std::slice::from_ref(&data), &[], &[]);
        let b = file_snapshot(&dir, "b", with.clone(), &esp(100, false), &[], &[]);
        let c = file_snapshot(&dir, "c", with, &esp(200, true), &[], &[]);
        // Read by one snapshot only: not compared, and said so
        for (x, y) in [(&a, &b), (&b, &a)] {
            let r = run(x, y, &ScanProgress::new(), false).unwrap();
            assert!(r.changes.is_empty(), "{:?}", r.changes.iter().map(|c| &c.path).collect::<Vec<_>>());
            assert!(r.warnings.iter().any(|w| w.starts_with("Only one of the two snapshots read the EFI system partition")), "{:?}", r.warnings);
            assert!(!r.warnings.iter().any(|w| w.starts_with("The scanned folders differ")), "{:?}", r.warnings);
        }
        // Read by both: its boot programs are points of interest
        let r = run(&b, &c, &ScanProgress::new(), false).unwrap();
        let found: Vec<(String, ChangeKind, bool)> = r.changes.iter().map(|c| (c.path.clone(), c.kind, c.sensitive)).collect();
        assert_eq!(
            found,
            vec![(format!(r"{}\bootx64.efi", boot), ChangeKind::Modified, true), (format!(r"{}EFI\Evil", efi), ChangeKind::Added, true)]
        );
        for c in &r.changes {
            assert!(c.reason.contains("EFI system partition") && c.reason.contains("bootmgfw.efi"), "{}", c.reason);
            assert!(c.info.contains(&("Volume".to_string(), EFI_LABEL.to_string())));
        }
        assert_eq!(path_parent(&r.changes[1].path), format!(r"{}EFI", efi));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// As administrator, changes this PC: write access granted to Users on a folder of Program
    /// Files (icacls), modify access to Authenticated Users on a program in it, and write access to
    /// Users on a key of Image File Execution Options; snapshots before and after show each as a
    /// "Permissions" change and a point of interest.
    #[test]
    #[ignore]
    fn permissions_on_this_pc() {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        use windows_sys::Win32::System::Registry::{RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetKeySecurity, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_WOW64_64KEY};
        if !crate::win::is_admin() {
            println!("needs administrator rights");
            return;
        }
        let id = std::process::id();
        let folder = format!(r"{}\Program Files\DeltaScope-perms-{}", &crate::win::windows_dir()[..2], id);
        let tool = format!(r"{}\tool.exe", folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(&tool, b"MZ").unwrap();
        let sub = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\deltascope-perms-{}.exe", id);
        let key = format!(r"HKLM\{}", sub);
        let mut h: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, crate::win::wide(&sub).as_ptr(), 0, std::ptr::null(), 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, std::ptr::null(), &mut h, std::ptr::null_mut())
        };
        assert_eq!(rc, 0);
        let out = std::env::temp_dir().join(format!("deltascope-perms-live-{}", id));
        let snap = |name: &str| {
            let o = crate::scan::ScanOptions {
                name: name.into(),
                file_roots: vec![folder.clone()],
                reg_roots: vec![key.clone()],
                system: false,
                prefer_mft: true,
                output_dir: out.to_string_lossy().to_string(),
                output_file: Some(out.join(format!("{}.dsnap", name)).to_string_lossy().to_string()),
                ..Default::default()
            };
            let t = Instant::now();
            let f = crate::scan::take_snapshot(&o, &ScanProgress::new()).unwrap();
            let r = SnapshotReader::open(&f).unwrap();
            let tables = r.security().unwrap();
            println!(
                "snapshot {}: {} ms, {}, descriptors: {}",
                name,
                t.elapsed().as_millis(),
                r.header.file_method,
                tables.iter().map(|t| format!("{} {}", t.scope, t.entries.len())).collect::<Vec<_>>().join(", ")
            );
            f
        };
        let a = snap("before");
        let icacls = |path: &str, grant: &str| {
            let s = std::process::Command::new("icacls").arg(path).arg("/grant").arg(grant).output().unwrap();
            assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stdout));
        };
        icacls(&folder, "*S-1-5-32-545:(OI)(CI)W");
        icacls(&tool, "*S-1-5-11:M");
        unsafe {
            let mut sd = std::ptr::null_mut();
            let sddl = crate::win::wide("D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;CI;KW;;;BU)");
            assert!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut()) != 0);
            assert_eq!(RegSetKeySecurity(h, DACL_SECURITY_INFORMATION, sd), 0);
            windows_sys::Win32::Foundation::LocalFree(sd);
            RegCloseKey(h);
        }
        let b = snap("after");
        let res = run(&a, &b, &ScanProgress::new(), false);
        let _ = std::fs::remove_dir_all(&folder);
        unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, crate::win::wide(&sub).as_ptr()) };
        let _ = std::fs::remove_dir_all(&out);
        let res = res.unwrap();
        for c in &res.changes {
            println!("{:?} {} | {} | {}", c.kind, if c.category == "files" { path_file_name(&c.path) } else { "(test key)" }, c.summary, c.reason);
        }
        let get = |p: &str| res.changes.iter().find(|c| name_eq(&c.path, p)).unwrap_or_else(|| panic!("no change of {}", p));
        for p in [&folder, &tool, &key] {
            let c = get(p);
            assert!(c.props.iter().any(|x| x.name == PERMISSIONS), "{}", c.summary);
            assert!(c.sensitive, "{}", c.summary);
        }
        assert_eq!(get(&folder).summary, "Granted to Users: write");
        assert!(get(&tool).summary.contains("Granted to Authenticated Users: modify"), "{}", get(&tool).summary);
        assert!(get(&key).reason.starts_with("Users can now change this registry key"), "{}", get(&key).reason);
    }
}
