//! The same identity inventory for the window and console, the system scanner,
//! snapshot comparisons and the live monitor. A partial source is not a deletion.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};

use crate::model::{Change, ScanProgress, SysItem, UNREADABLE};
use crate::scan::identity as scan;
use crate::snapshot::{Dec, Enc, SnapshotReader};
use crate::win;

pub fn category(s: &str) -> bool {
    matches!(s, "identity" | "appids")
}
pub const HIDDEN: &str = "[hidden]";
const MAGIC: &[u8] = b"DSID\x01";
const MAX_BASELINE: u64 = 64 << 20;
const MAX_ROWS: usize = 250_000;

pub fn recorded(items: &[SysItem]) -> bool {
    items.iter().any(|i| i.category == "identity" && i.key == "Windows > Device name")
}

/// Provider failures should only affect comparisons of that provider.
#[derive(Default)]
pub struct Gaps<'a> {
    catalog_revision: Option<u32>,
    providers: HashSet<&'a str>,
    prefixes: Vec<&'a str>,
}
impl<'a> Gaps<'a> {
    pub fn new(items: &'a [SysItem]) -> Self {
        let mut gaps = Self::default();
        for it in items.iter().filter(|it| category(&it.category)) {
            if it.category == "identity" && it.key == "Windows > Device name" {
                gaps.catalog_revision = Some(it.get("Inventory revision").and_then(|v| v.parse().ok()).unwrap_or(1));
            }
            if let Some(provider) = it.get("Incomplete") {
                if let Some(sub) = it.get("Unreadable path") {
                    gaps.prefixes.push(sub);
                } else {
                    gaps.providers.insert(provider);
                }
            }
        }
        gaps
    }

    /// History knows the requested key but may have no copy of the value or source.
    pub fn missing_key(&self, category: &str, key: &str) -> bool {
        if self.providers.contains(category) || self.catalog_revision == Some(1) {
            return true;
        }
        let introduced = key.split(crate::model::SEP).nth(1).and_then(scan::introduced);
        if self.catalog_revision.zip(introduced).is_some_and(|(current, first)| current < first) {
            return true;
        }
        if category == "appids" {
            let slot = key.splitn(3, crate::model::SEP).nth(2).unwrap_or("");
            if ["HKCU", "HKLM"].iter().any(|root| crate::model::is_under(slot, root)) {
                return self.providers.contains("Application registry") || self.prefixes.iter().any(|p| crate::model::is_under(slot, p));
            }
            if key.starts_with("Applications > AppContainer SID > ") {
                return self.providers.contains("AppContainer");
            }
            if ["APPDATA", "LOCALAPPDATA", "LocalLow", "ProgramData"].iter().any(|root| crate::model::is_under(slot, root)) {
                return self.providers.contains("Application configuration")
                    || self.prefixes.iter().any(|path| {
                        let sub = slot.split(" / ").next().unwrap_or(slot);
                        let Some((_, rel)) = sub.split_once('\\') else {
                            return false;
                        };
                        path.to_lowercase().ends_with(&format!(r"\{}", rel.to_lowercase()))
                    });
            }
            return self.providers.contains("Application settings");
        }
        self.providers.iter().any(|s| !s.starts_with("Application ") && *s != "appids")
    }

    pub fn unrecorded(&self, it: &SysItem) -> bool {
        category(&it.category)
            && self
                .catalog_revision
                .is_some_and(|revision| it.get("Introduced").and_then(|n| n.parse::<u32>().ok()).is_some_and(|first| first > revision))
    }

    pub fn missing(&self, it: &SysItem) -> bool {
        if !category(&it.category) {
            return false;
        }
        let source = it.get("Source").unwrap_or("");
        let path = source.split_once(" / ").map_or(source, |(path, _)| path);
        let provider = it.get("Provider").unwrap_or_else(|| source.split(['.', ' ']).next().unwrap_or(""));
        self.providers.contains(it.category.as_str())
            || self.providers.contains(provider)
            || self.prefixes.iter().any(|p| crate::model::is_under(path, p))
    }
}

pub fn unavailable(it: &SysItem) -> bool {
    category(&it.category) && (it.get("Value").is_none_or(|v| v == UNREADABLE) || it.get("Incomplete").is_some())
}

pub fn present(it: &SysItem) -> bool {
    !unavailable(it) && it.get("Value") != Some(scan::MISSING)
}

/// Totals for the selected inventory, regardless of UI filters. Count a
/// repeated value only once without keeping any copy of it in the summary.
#[derive(Default)]
pub struct Coverage {
    pub fields: usize,
    pub present: usize,
    pub distinct: usize,
    pub candidates: usize,
    pub missing: usize,
    pub unavailable: usize,
    pub problems: BTreeMap<String, usize>,
}
impl Coverage {
    pub fn from_items(items: &[SysItem]) -> Self {
        let mut totals = Self::default();
        let mut fields = HashSet::new();
        let mut values = HashSet::new();
        for it in items.iter().filter(|i| category(&i.category)) {
            if present(it) {
                totals.present += 1;
                fields.insert((it.get("Scope"), it.get("Identifier")));
                values.insert(it.get("Value"));
                totals.candidates += usize::from(it.get("Evidence") == Some("Candidate"));
            } else if unavailable(it) {
                totals.unavailable += 1;
                let reason = it.get("Evidence").filter(|_| it.get("Incomplete").is_some()).unwrap_or("Unavailable value or source");
                *totals.problems.entry(reason.to_string()).or_default() += 1;
            } else {
                totals.missing += 1;
            }
        }
        totals.fields = fields.len();
        totals.distinct = values.len();
        totals
    }
    pub fn summary(&self) -> String {
        format!(
            "{} fields with data, {} populated rows, {} distinct values, {} candidates, {} not present, {} unavailable.",
            self.fields, self.present, self.distinct, self.candidates, self.missing, self.unavailable
        )
    }
}

pub struct Inventory {
    pub items: Vec<SysItem>,
    pub time: u64,
    pub machine: String,
    pub path: String,
    pub partial: bool,
}

impl Inventory {
    pub fn load(path: &str, p: &ScanProgress) -> Result<Self, String> {
        if path.is_empty() || path.eq_ignore_ascii_case("now") {
            let time = win::filetime_now();
            let items = crate::scan::system::scan_categories(&["identity", "appids"], p);
            if p.cancelled() {
                return Err(crate::scan::CANCELLED.into());
            }
            if !recorded(&items) {
                return Err("The system identity scan could not finish.".into());
            }
            return Ok(Self { items, time, machine: win::computer_name(), path: String::new(), partial: false });
        }
        p.set_phase("Reading identifiers…");
        if path.to_ascii_lowercase().ends_with(".dsid") {
            return Self::baseline(path).map_err(|e| format!("Cannot read this identity file: {e}"));
        }
        let r = SnapshotReader::open(path).map_err(|e| e.to_string())?;
        let mut items = if r.header.has_system { r.system().map_err(|e| e.to_string())? } else { Vec::new() };
        let partial = !recorded(&items);
        if partial {
            items = scan::legacy(&r.header, &items);
            if r.header.has_registry {
                let mut keys = r.keys().map_err(|e| e.to_string())?;
                scan::legacy_registry(&mut items, keys.by_ref(), p)?;
                if let Some(e) = keys.error {
                    return Err(e.to_string());
                }
            }
        } else {
            items.retain(|i| category(&i.category));
        }
        Ok(Self { items, time: r.header.created, machine: r.header.machine, path: path.into(), partial })
    }

    /// A compact private file to take off this drive before reinstalling. The
    /// existing snapshot record codec keeps unrelated history and secrets out.
    /// Use a separate extension so normal comparisons can't mistake a partial
    /// inventory for a full system snapshot.
    pub fn save(&self, path: &str) -> std::io::Result<()> {
        if !path.to_ascii_lowercase().ends_with(".dsid") {
            return Err(std::io::Error::other("Use a .dsid file for the private baseline."));
        }
        let mut enc = Enc::new();
        for it in &self.items {
            enc.sys(it);
        }
        let data = enc.take();
        if self.items.len() > MAX_ROWS || data.len() as u64 + 18 > MAX_BASELINE {
            return Err(std::io::Error::other("Too many identifiers for a portable baseline."));
        }
        let mut w = std::fs::File::create_new(path)?;
        w.write_all(MAGIC)?;
        w.write_all(&self.time.to_le_bytes())?;
        w.write_all(&[self.partial as u8])?;
        w.write_all(&(self.items.len() as u32).to_le_bytes())?;
        w.write_all(&data)?;
        w.flush()
    }

    fn baseline(path: &str) -> std::io::Result<Self> {
        let invalid = || std::io::Error::other("Invalid or incomplete DeltaScope identity file.");
        let mut f = std::fs::File::open(path)?;
        let mut header = [0; 18];
        f.read_exact(&mut header)?;
        let count = u32::from_le_bytes(header[14..18].try_into().unwrap()) as usize;
        if &header[..5] != MAGIC || header[13] > 1 || !(1..=MAX_ROWS).contains(&count) {
            return Err(invalid());
        }
        let mut data = Vec::new();
        f.take(MAX_BASELINE + 1).read_to_end(&mut data)?;
        if data.len() as u64 + 18 > MAX_BASELINE {
            return Err(invalid());
        }
        let mut dec = Dec::from_raw(data);
        let mut items = Vec::new();
        for _ in 0..count {
            let it = dec.next_sys()?.ok_or_else(invalid)?;
            if !category(&it.category) || it.get("Identifier").is_none() || it.get("Value").is_none() {
                return Err(invalid());
            }
            items.push(it);
        }
        if !dec.at_end() || !recorded(&items) {
            return Err(invalid());
        }
        let machine = items.iter().find(|it| it.key == "Windows > Device name").and_then(|it| it.get("Value")).unwrap_or("").into();
        Ok(Self {
            items,
            time: u64::from_le_bytes(header[5..13].try_into().unwrap()),
            machine,
            path: path.into(),
            partial: header[13] != 0,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Present,
    Same,
    Changed,
    Added,
    Removed,
    Unavailable,
    Missing,
    Unrecorded,
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Present => "Present",
            Self::Same => "Unchanged",
            Self::Changed => "Changed",
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Unavailable => "Unavailable",
            Self::Missing => "Not present",
            Self::Unrecorded => "Not recorded",
        }
    }
    pub fn changed(self) -> bool {
        matches!(self, Self::Added | Self::Removed | Self::Changed)
    }
}

pub struct Row {
    pub before: Option<SysItem>,
    pub after: Option<SysItem>,
    pub state: State,
}

impl Row {
    pub fn item(&self) -> &SysItem {
        self.after.as_ref().or(self.before.as_ref()).unwrap()
    }
    pub fn get(&self, prop: &str) -> &str {
        self.item().get(prop).unwrap_or("")
    }
    pub fn visible(&self, before: bool, reveal: bool) -> &str {
        let it = if before { &self.before } else { &self.after };
        let Some(it) = it else { return "" };
        match it.get("Value").unwrap_or(UNREADABLE) {
            v @ (UNREADABLE | scan::MISSING) => v,
            v if reveal => v,
            _ => HIDDEN,
        }
    }
    pub fn matches(&self, search: &str, reveal: bool) -> bool {
        search.is_empty()
            || scan::matches_alias(self.get("Identifier"), search)
            || (self.get("Identifier") == scan::GDID
                && matches!(search, "globaldeviceid" | "global device identifier" | "lid" | "device puid"))
            || [self.get("Scope"), self.get("Identifier"), self.get("Evidence"), self.state.label()]
                .iter()
                .any(|s| s.to_lowercase().contains(search))
            || (reveal && self.before.iter().chain(&self.after).any(|it| it.props.values().any(|s| s.to_lowercase().contains(search))))
    }
}

/// Includes *unchanged* values. Two differently named computers or installations
/// may be compared explicitly. The result never claims they are the same device.
pub fn rows(before: Option<&Inventory>, after: &Inventory) -> Vec<Row> {
    let a = before.map_or(&[][..], |b| b.items.as_slice());
    let left = Gaps::new(a);
    let right = Gaps::new(&after.items);
    let mut all = BTreeMap::new();
    for (items, is_before) in [(a, true), (after.items.as_slice(), false)] {
        for it in items {
            let entry = all.entry((it.category.clone(), it.key.to_lowercase())).or_insert((None, None));
            if is_before {
                entry.0 = Some(it);
            } else {
                entry.1 = Some(it);
            }
        }
    }
    let mut rows: Vec<_> = all
        .into_values()
        .map(|(a, b)| {
            let state = if a.is_some_and(unavailable) || b.is_some_and(unavailable) {
                State::Unavailable
            } else if before.is_none() {
                if b.is_some_and(present) {
                    State::Present
                } else {
                    State::Missing
                }
            } else if a.is_none() && (before.is_some_and(|s| s.partial) || b.is_some_and(|it| left.unrecorded(it)))
                || b.is_none() && (after.partial || a.is_some_and(|it| right.unrecorded(it)))
            {
                State::Unrecorded
            } else if a.is_none() && b.is_some_and(|it| left.missing(it)) || b.is_none() && a.is_some_and(|it| right.missing(it)) {
                State::Unavailable
            } else {
                match (a.filter(|i| present(i)), b.filter(|i| present(i))) {
                    (Some(a), Some(b)) if a.get("Value") == b.get("Value") => State::Same,
                    (Some(_), Some(_)) => State::Changed,
                    (Some(_), None) => State::Removed,
                    (None, Some(_)) => State::Added,
                    _ => State::Missing,
                }
            };
            Row { before: a.cloned(), after: b.cloned(), state }
        })
        .collect();
    rows.sort_by_key(|r| {
        (
            SCOPE.iter().position(|s| *s == r.get("Scope")).unwrap_or(SCOPE.len()),
            match r.get("Identifier") {
                "Device name" => 0,
                scan::GDID => 0,
                "Device ID" => 1,
                "Machine GUID" => 2,
                "Product ID" => 3,
                "Machine SID" => 4,
                _ => 5,
            },
        )
    });
    rows
}

pub const SCOPE: &[&str] = &["Windows", "User", "Privacy", "Microsoft", "Hardware", "Storage", "Network", "Devices", "Applications"];

/// Mask before serialization, including the key (which can include an account,
/// network, profile or peripheral name) and the old/new data and summaries.
/// Raw snapshots and unrelated changes can still hold personal information.
pub fn shared(c: &Change) -> Cow<'_, Change> {
    let path = if category(&c.category) {
        let it = c.new_item.as_ref().or(c.old_item.as_ref());
        match it {
            Some(it) => format!("{} > {}", it.get("Scope").unwrap_or("Identity"), it.get("Identifier").unwrap_or("Identifier")),
            None => "Identifier".to_string(),
        }
    } else if c.category == "registry" {
        let Some(label) = c.value_name.as_deref().and_then(|n| scan::registry_label(&c.key_path, n)) else { return Cow::Borrowed(c) };
        format!("Registry > {label}")
    } else {
        return Cow::Borrowed(c);
    };
    let mut public = Change::new(&c.category, c.kind, path);
    public.summary = "Identifier hidden".into();
    public.sensitive = c.sensitive;
    public.noise = c.noise;
    public.info.extend(c.info.iter().filter(|(k, _)| matches!(k.as_str(), crate::model::PROGRAM | crate::model::CHANGED_AT)).cloned());
    Cow::Owned(public)
}

/// The local watch log must still match a particular slot to its writer.
/// Keep a short reference to the original path, never the ID value.
pub fn log_path(c: &Change) -> Option<String> {
    match shared(c) {
        Cow::Owned(masked) => Some(format!("{} [{}]", masked.path, scan::short_key(&c.path))),
        Cow::Borrowed(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ChangeKind, CompareResult, RegKeyRecord, RegValue, SnapshotHeader};
    use crate::{compare, report, scan, snapshot};

    fn test_item(label: &str, v: &str) -> SysItem {
        let mut it = SysItem::new("identity", format!("Windows > {label}"));
        it.set("Scope", "Windows");
        it.set("Identifier", label);
        it.set("Value", v);
        it.set("Context", "private-context-X9");
        it.set("Source", "private-source-X9");
        it
    }
    fn inventory(items: Vec<SysItem>) -> Inventory {
        Inventory { items, time: 1234, machine: "demo".into(), path: String::new(), partial: false }
    }
    fn temp(label: &str) -> String {
        std::env::temp_dir()
            .join(format!("DeltaScope-{}-{}-{label}", std::process::id(), win::filetime_now()))
            .to_string_lossy()
            .to_string()
    }
    #[test]
    fn reinstall_keeps_unchanged_ids_and_unknowns_separate() {
        let mut before = inventory(vec![
            test_item("Device name", "OLD-PC"),
            test_item("Machine GUID", "old"),
            test_item("Board", "ABCD"),
            test_item("Volume", "1234"),
            test_item("Only before", "gone"),
            test_item("Empty", scan::identity::MISSING),
        ]);
        let mut after = inventory(vec![
            test_item("Device name", "RENAMED-PC"),
            test_item("Machine GUID", "new"),
            test_item("Board", "ABCD"),
            test_item("Volume", UNREADABLE),
            test_item("Only after", "added"),
            test_item("Empty", scan::identity::MISSING),
        ]);
        after.machine = "another".into();
        after.items[2].set("Purpose", "Updated wording");
        let list = rows(Some(&before), &after);
        let state = |label| list.iter().find(|r| r.get("Identifier") == label).unwrap().state;
        assert_eq!(state("Machine GUID"), State::Changed);
        assert_eq!(state("Board"), State::Same);
        assert_eq!(state("Volume"), State::Unavailable);
        assert_eq!(state("Only before"), State::Removed);
        assert_eq!(state("Only after"), State::Added);
        assert_eq!(state("Empty"), State::Missing);
        let changes = compare::diff_system(&before.items, &after.items);
        assert_eq!(changes.len(), 4);
        assert_eq!(changes.iter().filter(|c| c.kind == ChangeKind::Modified).count(), 2);
        before.partial = true;
        assert!(rows(Some(&before), &after).iter().any(|r| r.get("Identifier") == "Only after" && r.state == State::Unrecorded));
    }

    #[test]
    fn failed_provider_does_not_remove_every_disk() {
        let mut disk = test_item("Drive", "serial");
        disk.set("Source", "Win32_DiskDrive.SerialNumber");
        let mut failure = test_item("Unavailable", UNREADABLE);
        failure.set("Incomplete", "Win32_DiskDrive");
        let a = inventory(vec![disk, test_item("Other", "old")]);
        let b = inventory(vec![failure, test_item("Other", "new")]);
        for (x, y) in [(&a, &b), (&b, &a)] {
            let changes = compare::diff_system(&x.items, &y.items);
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].path, "Windows > Other");
            assert!(rows(Some(x), y).iter().any(|r| r.get("Identifier") == "Drive" && r.state == State::Unavailable));
        }
    }

    #[test]
    fn coverage_separates_repeated_values_and_unavailable_sources() {
        let mut c = test_item("Tag", "same");
        c.set("Evidence", "Candidate");
        let stats = Coverage::from_items(&[
            c,
            test_item("Alias", "same"),
            test_item("Offline", UNREADABLE),
            test_item("Optional", scan::identity::MISSING),
        ]);
        assert_eq!((stats.fields, stats.present, stats.distinct, stats.candidates, stats.missing, stats.unavailable), (2, 2, 1, 1, 1, 1));
        assert!(!stats.summary().contains("same"));
    }

    #[test]
    fn new_sources_do_not_invent_changes_in_an_earlier_catalog() {
        let marker = test_item("Device name", "Example");
        let mut current = marker.clone();
        current.set("Inventory revision", "2");
        let mut id = test_item("New identifier", "present");
        id.set("Introduced", "2");
        let old = inventory(vec![marker]);
        let updated = inventory(vec![current.clone(), id]);
        for (a, b) in [(&old, &updated), (&updated, &old)] {
            let comparison = rows(Some(a), b);
            assert_eq!(comparison.iter().find(|r| r.get("Identifier") == "New identifier").unwrap().state, State::Unrecorded);
            assert!(compare::diff_system(&a.items, &b.items).is_empty());
        }
        let fresh = inventory(vec![current]);
        assert_eq!(rows(Some(&fresh), &updated).iter().filter(|r| r.state == State::Added).count(), 1);
        assert_eq!(compare::diff_system(&updated.items, &fresh.items).len(), 1);
    }

    #[test]
    fn installation_fields_are_masked_and_do_not_create_false_upgrades() {
        let path = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let value = RegValue::from_data("InstallDate".into(), win::REG_DWORD, &1704067200u32.to_le_bytes());
        let key = RegKeyRecord {
            path: path.into(),
            values: vec![value],
            ..Default::default()
        };
        let mut marker = test_item("Device name", "Example");
        marker.set("Inventory revision", "4");
        let old = inventory(vec![marker.clone()]);
        marker.set("Inventory revision", "5");
        let mut new = inventory(vec![marker]);
        scan::identity::legacy_registry(&mut new.items, [key].into_iter(), &ScanProgress::new()).unwrap();
        let list = rows(Some(&old), &new);
        let date = list.iter().find(|row| row.matches("installdate", false)).unwrap();
        assert_eq!(date.state, State::Unrecorded);
        assert_eq!(date.visible(false, false), HIDDEN);
        assert!(date.visible(false, true).starts_with("2024-01-01"));
        assert!(!date.matches("1704067200", false));
        assert!(compare::diff_system(&old.items, &new.items).is_empty());
        assert_eq!(
            scan::identity::registry_label(path, "installdate"),
            Some("Windows installation date")
        );
        assert!(scan::identity::matches_alias("Boot ID", "bootid"));
        assert_eq!(scan::identity::introduced("Claude Desktop installation ID"), Some(5));
        assert_eq!(scan::identity::introduced("TPM SRK public key"), Some(5));
    }

    #[test]
    fn gdid_from_saved_registry_is_searchable_masked_and_versioned() {
        let path = r"HKCU\Software\Microsoft\IdentityCRL\ExtendedProperties";
        let raw = "00180000000000ff";
        let value = "g:6755399441055999";
        let entry = RegValue::from_data("LID".into(), win::REG_SZ, &utf16(raw));
        let key = RegKeyRecord { path: path.into(), values: vec![entry.clone()], ..Default::default() };
        let mut previous = test_item("Device name", "Example");
        previous.set("Inventory revision", "2");
        let old = inventory(vec![previous.clone()]);
        previous.set("Inventory revision", "3");
        let mut current = inventory(vec![previous]);
        scan::identity::legacy_registry(&mut current.items, [key].into_iter(), &ScanProgress::new()).unwrap();
        assert_eq!(current.items.len(), 2);
        assert_eq!(Coverage::from_items(&current.items).candidates, 1);
        let gaps = Gaps::new(&old.items);
        assert!(gaps.missing_key("identity", &current.items[1].key));
        assert!(!gaps.missing_key("identity", "Windows > Device ID"));
        for (a, b) in [(&old, &current), (&current, &old)] {
            assert!(compare::diff_system(&a.items, &b.items).is_empty());
            let list = rows(Some(a), b);
            assert_eq!(list.iter().find(|r| r.matches("gdid", false)).unwrap().state, State::Unrecorded);
        }
        let list = rows(None, &current);
        let row = list.iter().find(|r| r.matches("globaldeviceid", false)).unwrap();
        assert!(row.matches("gdid", false) && row.matches("lid", false));
        assert!(!row.matches(value, false) && row.matches(value, true));
        assert_eq!(row.visible(false, false), HIDDEN);
        assert_eq!(row.visible(false, true), value);

        let file = temp("masked-gdid.json");
        report::write_identity(list.iter(), &file, true, false).unwrap();
        let output = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(file).unwrap();
        assert!(output.contains("GDID") && output.contains("Candidate"));
        assert!(!output.contains(raw) && !output.contains(value) && !output.contains("IdentityCRL"));
        let mut change = Change::new("registry", ChangeKind::Added, path);
        change.key_path = path.into();
        change.value_name = Some("lid".into());
        change.new_value = Some(entry);
        assert!(shared(&change).new_value.is_none());
    }

    #[test]
    fn other_profiles_are_redacted_without_importing_their_device_ids() {
        let value = RegValue::from_data("LID".into(), win::REG_SZ, &utf16("00180000000000ff"));
        let mut items = vec![];
        for root in [r"HKU\.DEFAULT", r"HKU\S-1-5-21-1-2-3-1000", r"HKEY_USERS\S-1-5-19"] {
            let path = format!(r"{root}\Software\Microsoft\IdentityCRL\ExtendedProperties");
            let mut change = Change::new("registry", ChangeKind::Modified, path.clone());
            change.key_path = path.clone();
            change.value_name = Some(value.name.clone());
            change.old_value = Some(value.clone());
            let masked = shared(&change);
            assert!(masked.old_value.is_none() && !masked.path.contains(root));
            let record = RegKeyRecord { path, values: vec![value.clone()], ..Default::default() };
            scan::identity::legacy_registry(&mut items, [record].into_iter(), &ScanProgress::new()).unwrap();
        }
        assert!(items.is_empty());
    }

    #[test]
    fn a_bad_config_only_affects_that_source() {
        let mut a = SysItem::new("appids", "a");
        a.set("Value", "first");
        a.set("Provider", "Application configuration");
        a.set("Source", r"C:\a\settings.json / user.id");
        let mut b = a.clone();
        b.key = "b".into();
        b.set("Source", r"C:\b\settings.json / user.id");
        let mut err = SysItem::new("appids", "error");
        err.set("Incomplete", "Application configuration");
        err.set("Unreadable path", r"C:\a\settings.json");
        let old = inventory(vec![a, b]);
        let new = inventory(vec![err]);
        let change = compare::diff_system(&old.items, &new.items);
        assert_eq!(change.len(), 1);
        assert_eq!(change[0].path, "b");
        assert_eq!(rows(Some(&old), &new).iter().find(|r| r.item().key == "a").unwrap().state, State::Unavailable);
    }

    #[test]
    fn legacy_snapshot_uses_its_own_active_control_set() {
        let mut items = vec![];
        let host = |set, name| RegKeyRecord {
            path: format!(r"HKLM\SYSTEM\ControlSet{set:03}\Services\Tcpip\Parameters"),
            values: vec![RegValue::from_data("Hostname".into(), win::REG_SZ, &utf16(name))],
            ..Default::default()
        };
        let select = RegKeyRecord {
            path: r"HKLM\SYSTEM\Select".into(),
            values: vec![RegValue::from_data("Current".into(), win::REG_DWORD, &1u32.to_le_bytes())],
            ..Default::default()
        };
        let keys = [host(1, "active"), host(2, "inactive"), select];
        scan::identity::legacy_registry(&mut items, keys.into_iter(), &ScanProgress::new()).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].get("Value"), Some("active"));
    }

    #[test]
    fn inaccessible_key_does_not_hide_unrelated_application_history() {
        let mut denied = SysItem::new("appids", "restricted");
        denied.set("Incomplete", "Application registry");
        denied.set("Unreadable path", r"HKLM\Software\Restricted");
        let items = [denied];
        let gaps = Gaps::new(&items);
        assert!(gaps.missing_key("appids", r"Applications > Device ID > HKLM\Software\Restricted\DeviceId"));
        assert!(!gaps.missing_key("appids", r"Applications > Device ID > HKLM\Software\Example\DeviceId"));
        assert!(!gaps.missing_key("identity", "Windows > Device name"));
        let mut unreadable = test_item("Machine GUID", "private-value");
        unreadable.set("Incomplete", "Windows");
        let list = rows(None, &inventory(vec![unreadable]));
        assert_eq!(list[0].visible(false, false), HIDDEN);
    }

    #[test]
    fn private_file_round_trip_and_truncation() {
        let file = temp("before.dsid");
        let a = inventory(vec![test_item("Device name", "Example"), test_item("Machine GUID", "Guid-1")]);
        a.save(&file).unwrap();
        assert!(a.save(&file).is_err(), "a backup should never be overwritten");
        let b = Inventory::load(&file, &ScanProgress::new()).unwrap();
        assert_eq!(a.time, b.time);
        assert_eq!(a.items, b.items);
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.pop();
        std::fs::write(&file, bytes).unwrap();
        assert!(Inventory::baseline(&file).is_err());
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn shareable_reports_never_serialize_private_rows() {
        let old = inventory(vec![test_item("Machine GUID", "private-before-X9")]);
        let new = inventory(vec![test_item("Machine GUID", "private-after-X9")]);
        let items = rows(Some(&old), &new);
        let path = temp("export");
        for json in [true, false] {
            for reveal in [true, false] {
                report::write_identity(items.iter(), &path, json, reveal).unwrap();
                let data = std::fs::read_to_string(&path).unwrap();
                assert!(data.contains("Machine GUID") && data.contains("Changed"));
                for field in ["before", "after", "context", "source"] {
                    assert_eq!(data.contains(&format!("private-{field}-X9")), reveal);
                }
            }
        }
        let mut changes = compare::diff_system(&old.items, &new.items);
        let mut registry = Change::new("registry", ChangeKind::Added, "private-path-X9");
        registry.key_path = r"HKLM\SOFTWARE\Microsoft\Cryptography".into();
        registry.value_name = Some("MachineGuid".into());
        registry.new_value = Some(RegValue::from_data("MachineGuid".into(), win::REG_SZ, &utf16("private-data-X9")));
        registry.summary = "private-summary-X9".into();
        changes.push(registry);
        let res = CompareResult { changes, ..Default::default() };
        for write in [report::write_html, report::write_json, report::write_csv] {
            write(&res, &path).unwrap();
            let data = std::fs::read_to_string(&path).unwrap();
            assert!(data.contains("Machine GUID") && !data.contains("-X9"));
        }
        for c in res.changes {
            let seen = crate::byprogram::Seen::of_change(&c);
            assert!(!seen.path.contains("-X9") && !seen.details.contains("-X9"));
            let ev = crate::monitor::LiveEvent::from_change(c, 1);
            assert!(!crate::background::csv_line(&ev).contains("-X9"));
        }
        std::fs::remove_file(path).unwrap();
    }

    fn utf16(s: &str) -> Vec<u8> {
        win::wide(s).into_iter().flat_map(u16::to_le_bytes).collect()
    }

    fn snap(name: &str, items: &[SysItem], registry: bool) -> String {
        let path = temp(name);
        let parts: Vec<String> = (0..6).map(|i| format!("{path}.part{i}")).collect();
        for (i, f) in parts.iter().enumerate() {
            let mut w = snapshot::SectionWriter::create(f).unwrap();
            if i == 1 && registry {
                w.key(&RegKeyRecord {
                    path: r"HKLM\SOFTWARE\Microsoft\Cryptography".into(),
                    values: vec![RegValue::from_data("MachineGuid".into(), win::REG_SZ, &utf16("from file"))],
                    ..Default::default()
                })
                .unwrap();
            }
            if i == 2 {
                for it in items {
                    w.sys(it).unwrap();
                }
            }
            w.finish().unwrap();
        }
        let h = SnapshotHeader {
            machine: "DELTASCOPE-DEMO".into(),
            user: "Example".into(),
            has_registry: registry,
            has_system: true,
            app_version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        };
        snapshot::commit(&path, &h, &parts).unwrap();
        path
    }

    #[test]
    fn snapshot_compatibility_and_history() {
        let p = ScanProgress::new();
        let old = snap("legacy.dsnap", &[], true);
        let a = snap("earlier.dsnap", &[test_item("Device name", "PC"), test_item("Machine GUID", "from file")], false);
        let b = snap("later.dsnap", &[test_item("Device name", "PC"), test_item("Machine GUID", "new id")], false);
        let legacy = Inventory::load(&old, &p).unwrap();
        assert!(legacy.partial);
        assert_eq!(legacy.items.iter().find(|i| i.key == "Windows > Machine GUID").unwrap().get("Value"), Some("from file"));
        let current = Inventory::load(&b, &p).unwrap();
        assert!(!current.partial);
        assert_eq!(rows(Some(&legacy), &current).iter().find(|r| r.get("Identifier") == "Machine GUID").unwrap().state, State::Changed);
        for (left, right) in [(&old, &a), (&a, &old)] {
            let res = compare::run(left, right, &p, false).unwrap();
            assert!(!res.changes.iter().any(|c| category(&c.category)));
            assert!(res.warnings.iter().any(|w| w.contains("identity inventory")));
        }
        let res = compare::run(&a, &b, &p, false).unwrap();
        assert_eq!(res.changes.len(), 1);
        let headers = [&old, &a, &b].iter().map(|f| SnapshotReader::read_header(f).unwrap()).collect();
        let history = crate::history::trace(&crate::history::Target::of_change(&res.changes[0]), headers, &p);
        assert!(matches!(history.steps[0].seen, crate::history::Seen::NotRecorded(_)));
        assert_eq!(history.steps[2].changes, [("Value".to_string(), "from file".to_string(), "new id".to_string())]);
        for f in [old, a, b] {
            std::fs::remove_file(f).unwrap();
        }
    }
}
