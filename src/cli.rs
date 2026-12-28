//! Command-line mode, for scripting and automation.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::contents::{self, Contents, Entry, Needle, Part, Sort};
use crate::model::{Change, CompareResult, ScanProgress};
use crate::monitor::{LiveEvent, LiveKind, Monitor, MonitorOptions};
use crate::program_filter::ProgramFilter;
use crate::scan::{self, ScanOptions};
use crate::settings::{self, Settings};
use crate::{byprogram, compare, dircompare, report, rules, text, undo, update, win};

const USAGE: &str = r#"DeltaScope - sees everything that changes on a Windows PC: files, registry, drivers,
services, tasks, processes, DLLs, ports, certificates and more.

Usage:
  DeltaScope.exe                                    Opens the window.
  DeltaScope-cli snap [name] [options]              Takes a snapshot.
      --root <folder>       Folder or drive to scan (repeatable, default: every fixed drive)
      --no-files            Skip the file inventory
      --no-registry         Skip the registry inventory
      --no-system           Skip system items, including identifiers from settings and the registry
      --no-mft              Never read the NTFS master file table directly (admin only; it also
                            records permissions and creation dates set back)
      --no-efi              Do not read the EFI system partition (read by default as administrator,
                            with the drives of the settings)
      --shadow-copy         Also keep a shadow copy of the drive, to bring deleted and changed files
                            back from (admin only; deleted with the snapshot)
      --wsl-files           Also read the files where the WSL distributions start programs (cron,
                            systemd, startup scripts, SSH keys...); this starts the distributions
      --out <folder>        Where to save the snapshot (default: the Snapshots folder)
  DeltaScope-cli compare <before> <after> [options]
      <before> <after>      Snapshot files, or "latest", "previous", or "now" (the current state)
      --html <file>         Writes an interactive HTML report
      --csv <file>          Writes the changes as CSV
      --json <file>         Writes the changes as JSON
      --undo <file.ps1>     Writes an undo script (simulation by default) and its .reg file
      --by-program <file.html>  Groups changes by the program that made them in an interactive report
      --include-noise       Also lists changes classified as noise
      --verbose             Prints every change, not only the summary
      --filter <text>       Keeps only changes whose path contains this text (repeatable)
      --diffs               Prints the lines that changed in text files, when an earlier version
                            was kept (shadow copy made with the snapshot, copy kept by the monitor)
      --no-signatures       Skips the digital signature checks
      --program <name>      Shows only the changes made by this program (repeatable), as for monitor:
                            the programs come from the background watch's log, for two snapshots
                            of this PC taken while it ran (as administrator)
      --hide-program <name> Hides the changes made by this program (repeatable)
  DeltaScope-cli diff <old file> <new file>         The lines that changed between two versions of a text
                                                    file (UTF-8, UTF-16 or ANSI), as diff -u writes them.
  DeltaScope-cli folders <folder1> <folder2> [options]
      Compares two folders or backups.
      --content             Also compares the bytes of same-size files (finds damaged copies)
      --html, --csv, --json, --verbose, --filter    As above
  DeltaScope-cli monitor [options]                  Shows changes as they happen, until Ctrl+C. As
                                                    administrator also DLLs loaded from writable
                                                    folders or side-loaded, drivers loaded, threads
                                                    started in another program, and scripts that
                                                    deserve a look (PowerShell, antimalware scans).
      --root <folder>       Folder or drive to watch (repeatable, default: every local drive)
      --no-files, --no-registry, --no-system
      --no-copies           Keeps no copies of new files (see "Keep copies of new files" in the window)
      --no-programs         Does not trace which program made each change (administrators)
      --program <name>      Shows only the changes made by this program (repeatable; administrators):
                            a name (setup or setup.exe), * and ? as wildcards (*setup*), a folder
                            (C:\Program Files\App) or a process number
      --hide-program <name> Hides the changes made by this program (repeatable; administrators)
      --reads               Also shows queries for identifiers with Registry enabled (administrators).
                            Follows the files read (administrators): every file the --program
                            programs read, and the sensitive files (saved passwords and cookies,
                            password vaults, registry hives, SSH and private keys, mailboxes) any
                            program reads; a summary per program and file is printed at the end
      --id-alerts <mode>    Mark identifier access as a point of interest (off, denied, all). Needs --reads and Registry
      --id-window-ms <ms>   Window for outbound activity after an ID query, 1000 to 30000 (default 5000). Needs --reads and --activity
      --include-noise       Also shows noise
      --log <file.csv>      Also writes the events to a CSV file (those the program filters keep)
      --activity <file.dsact>   Live process activity (also .json, .csv or .html). Optional --interval-ms 100|250|500|1000|2000, --regions
      --by-program <file.html>  When it stops, writes the changes grouped by the program that made
                            them (those the program filters keep)
      --duration <seconds>  Stops after this time
  DeltaScope-cli network [options]                  Shows which programs connect to which hosts, as it
                                                    happens, until Ctrl+C; then what each one sent and
                                                    received, and the names it looked up. As administrator
                                                    every packet is counted and the names are seen;
                                                    otherwise the connections are read every 2 seconds.
      --program <name>      Only this program (repeatable): a name, * and ? as wildcards, a folder
      --hide-program <name> Leaves this program out (repeatable)
      --local               Also the connections within this PC (loopback)
      --duration <seconds>  Stops after this time
  DeltaScope-cli network-log [day] [options]        What each program talked to on a day, as the
                                                    background watch recorded it (day: 2026-12-18,
                                                    default the latest), and the programs it saw on the
                                                    network for the first time.
      --find <text>         Only the programs and hosts that contain this text
      --days                Lists the days recorded
  DeltaScope-cli by-program [<day> | <file.csv>]... [options]
                                                    What each program created, modified, renamed or deleted:
                                                    files and folders, registry keys and values, system items.
                                                    From the background watch's log of a day (2026-12-18,
                                                    default the latest), or from CSV files of the live monitor
                                                    (Export > CSV or monitor --log). Administrator rights
                                                    are needed when tracing programs.
      --html <file>         Writes the interactive HTML page
      --csv <file>          Writes one line per program and item
      --find <text>         Only the programs whose path contains this text
      --include-noise       Also counts the changes classified as noise
      --verbose             Prints every item, not only the count per program
  DeltaScope-cli record [options] <program> [arguments]
                                                    Records an installation: takes a snapshot, runs the
                                                    program, waits until it and every program it started
                                                    have ended (Ctrl+C: the installation is done), takes
                                                    another snapshot and shows what changed. As
                                                    administrator, each change names the program that
                                                    made it, and other programs' changes are noise.
      --root, --no-files, --no-registry, --no-system, --no-mft, --no-efi, --wsl-files, --out
                                                    As for snap
      --html, --csv, --json, --undo, --by-program, --include-noise, --verbose, --filter, --no-signatures
                                                    As for compare
      --program, --hide-program    As for monitor
  DeltaScope-cli identity [now|<snapshot>|<file.dsid>] [options]
                            Local system and application IDs. Values are hidden by default.
      --before <file>       Compare with a snapshot or private baseline, including unchanged IDs
      --save <file.dsid>    Save the full private inventory for later comparison (contains raw IDs)
      --find <text>         Filter by scope, name or status
      --changes             Only identifiers known to have changed (requires --before)
      --summary             Coverage of the full inventory without individual rows
      --session-context     Show current display, power and idle time in the console only (identity now)
      --show-values         Reveal values and sources locally in the terminal
      --csv, --json         Save the filtered rows to a file, with values and sources masked
      --export-values       Include private values and sources in these exports
  DeltaScope-cli check [<snapshot>] [options]       Security check of the PC as it is now, or of a snapshot
                                                    (taken on this PC or another): what starts with Windows,
                                                    drivers, services, tasks, programs... and what deserves
                                                    a look (hijacks, unsigned programs...). Snapshots keep
                                                    the signatures and hashes of their programs: those are
                                                    checked on any PC.
      --all                 Prints every item, not only the points of interest
      --html, --csv, --json, --include-noise, --filter, --no-signatures    As above
  DeltaScope-cli show <snapshot> [<folder or key>] [options]
                                                    Shows what a snapshot holds, without comparing it (it can
                                                    come from another PC): a summary, or the contents of a
                                                    folder (C:\Users) or registry key (HKLM\SOFTWARE\...).
      --find <text>         Searches names below that folder or key, or everywhere: part of a name, or a
                            whole name with * and ? as wildcards (*.exe)
      --in-data             --find also searches the text of registry values
      --sort <size|modified|created>    Files: largest or most recent first
      --limit <n>           Prints at most n entries (default 1000)
  DeltaScope-cli timeline <snapshot> [options]      What happened day by day, as a snapshot tells it: files
                                                    created and modified, folders created, registry keys
                                                    changed, programs run, important events, files opened,
                                                    commands typed, devices plugged in and removed, BITS
                                                    transfers, program crashes.
      --day <2026-12-18>    Lists what happened that day, newest first (default: a count per day)
      --days <n>            The last n days with something (default 30)
      --only <kinds>        files, folders, registry, programs, events, opened, commands, devices, bits,
                            crashes (comma-separated)
      --find <text>         With --day: only the paths and names containing this text
      --limit <n>           Prints at most n entries (default 1000)
  DeltaScope-cli history <file, folder or key> [options]
                                                    What a file, folder, registry key or value, or system item
                                                    was in each saved snapshot of this PC, and what changed
                                                    from one snapshot to the next.
      --value <name>        A value of the key ("" for its default value)
      --category <name>     A system item of this category instead (services, drivers, tasks, startup...,
                            as "show" names them): DeltaScope-cli history Spooler --category services
      --in <folder>         Where the snapshots are (default: the Snapshots folder)
      --all-pcs             Also the snapshots taken on other PCs
      --changes             Only the snapshots where it appeared, changed or disappeared
  DeltaScope-cli save-memory <process ID or program file name>... [--out <folder>]
                                                    Saves the code found in the memory of these processes
                                                    (administrators), as the security check finds it: each
                                                    program or DLL loaded from memory (as it is in memory,
                                                    and rebuilt as a file), the program that replaced a
                                                    process's own, and writable and executable memory, with
                                                    a list of the files and their SHA-256 ("Saved code.txt").
                                                    Antivirus software may delete these files.
      --out <folder>        Where to save them (default: a new "Saved code <date time>" folder in the
                            current folder), one folder per process
  DeltaScope-cli list [--out <folder>]              Lists saved snapshots.
  DeltaScope-cli update-driver-list [--from <file>] Downloads the latest LOLDrivers list of known vulnerable
                                                    and malicious drivers, used by check, compare and monitor.
                                                    DeltaScope contacts www.loldrivers.io only for this.
      --from <drivers.json> Reads a drivers.json downloaded beforehand instead
  DeltaScope-cli check-update                       Asks GitHub for the number of the latest version of
                                                    DeltaScope and says whether it is newer than this one,
                                                    with the page of its files. Nothing is downloaded or
                                                    installed.

DeltaScope-cli.exe is the console version, for terminals and scripts: the shell waits for the result.
DeltaScope.exe accepts the same commands, but a terminal does not wait for it.
Exit codes: 0 success, 1 error, 2 bad arguments."#;

// ---------------------------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------------------------

static CONSOLE: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);

/// The window build has no console of its own: borrow the parent's, unless the output is redirected.
fn init_console() {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileType, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_UNKNOWN, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetConsoleMode, GetStdHandle, SetConsoleCtrlHandler, SetStdHandle, ATTACH_PARENT_PROCESS,
        STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    unsafe extern "system" fn on_ctrl(_: u32) -> i32 {
        STOP.store(true, Ordering::SeqCst);
        1
    }
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let usable = !h.is_null() && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN;
        if !usable && AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            let out = CreateFileW(
                crate::win::wide("CONOUT$").as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if out != INVALID_HANDLE_VALUE {
                SetStdHandle(STD_OUTPUT_HANDLE, out);
                SetStdHandle(STD_ERROR_HANDLE, out);
            }
            // The shell prompt was already printed: start on a new line.
            println!();
        }
        let mut mode = 0u32;
        CONSOLE.store(GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mut mode) != 0, Ordering::Relaxed);
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
}

/// Prints a line. Redirected output is UTF-8; symbols are made ASCII so old shells show them correctly.
fn say(s: &str) {
    let mut line = if CONSOLE.load(Ordering::Relaxed) {
        s.to_string()
    } else {
        s.replace('→', "->").replace('·', "|").replace('…', "...").replace('⚠', "!")
    };
    line.push_str("\r\n");
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(line.as_bytes());
    let _ = o.flush();
}

// ---------------------------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------------------------

struct Args(Vec<String>);

impl Args {
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(i) = self.0.iter().position(|x| x.eq_ignore_ascii_case(name)) else {
            return Ok(None);
        };
        if i + 1 >= self.0.len() {
            return Err(format!("Missing value after {}", name));
        }
        // "--json --include-noise": the value was forgotten, the next option is not a file name
        let next = &self.0[i + 1];
        if next.len() > 2 && next.starts_with("--") && next[2..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            return Err(format!("Missing value after {} (found the option {})", name, next));
        }
        let v = self.0.remove(i + 1);
        self.0.remove(i);
        Ok(Some(v))
    }

    fn values(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut v = Vec::new();
        while let Some(x) = self.value(name)? {
            v.push(x);
        }
        Ok(v)
    }

    fn flag(&mut self, name: &str) -> bool {
        match self.0.iter().position(|x| x.eq_ignore_ascii_case(name)) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }

    fn no_unknown_options(&self) -> Result<(), String> {
        match self.0.iter().find(|x| x.starts_with("--")) {
            Some(x) => Err(format!("Unknown option: {}", x)),
            None => Ok(()),
        }
    }
}

enum Fail {
    Usage(String),
    Error(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Self {
        Fail::Usage(s)
    }
}

/// Runs a command and returns the exit code.
pub fn run(args: Vec<String>) -> i32 {
    init_console();
    let cmd = args[0].to_ascii_lowercase();
    let mut rest = Args(args[1..].to_vec());
    let r = match cmd.as_str() {
        "snap" => snap(&mut rest),
        "compare" => compare_cmd(&mut rest),
        "folders" => folders(&mut rest),
        "monitor" => monitor(&mut rest),
        "record" => record(&mut rest),
        "list" => list(&mut rest),
        "identity" => identity_cmd(&mut rest),
        "check" => check(&mut rest),
        "show" => show(&mut rest),
        "timeline" => timeline_cmd(&mut rest),
        "history" => history_cmd(&mut rest),
        "diff" => diff_cmd(&mut rest),
        "network" => network_cmd(&mut rest),
        "network-log" => network_log_cmd(&mut rest),
        "by-program" => by_program_cmd(&mut rest),
        "update-driver-list" => update_driver_list(&mut rest),
        "check-update" => check_update(&mut rest),
        "save-memory" => save_memory(&mut rest),
        "help" | "-h" | "--help" | "/?" | "-?" => {
            say(USAGE);
            Ok(())
        }
        _ => Err(Fail::Usage(format!("Unknown command: {}", args[0]))),
    };
    match r {
        Ok(()) => 0,
        Err(Fail::Usage(e)) => {
            say(&e);
            say("");
            say(USAGE);
            2
        }
        Err(Fail::Error(e)) => {
            say(&format!("Error: {}", e));
            settings::log(&e);
            1
        }
    }
}

fn progress_line(p: &ScanProgress) -> String {
    format!(
        "  {} files, {} folders, {} registry keys, {} system items",
        text::num(ScanProgress::get(&p.files)),
        text::num(ScanProgress::get(&p.dirs)),
        text::num(ScanProgress::get(&p.keys)),
        text::num(ScanProgress::get(&p.sys_items))
    )
}

/// Runs `work` on a thread and prints progress every few seconds. Ctrl+C cancels it.
fn with_progress<T: Send>(p: &Arc<ScanProgress>, quiet: bool, work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        let h = s.spawn(work);
        let t = Instant::now();
        let mut last = Instant::now();
        while !h.is_finished() {
            std::thread::sleep(Duration::from_millis(100));
            if STOP.load(Ordering::Relaxed) {
                p.cancel.store(true, Ordering::Relaxed);
            }
            if !quiet && last.elapsed() >= Duration::from_secs(3) && CONSOLE.load(Ordering::Relaxed) {
                last = Instant::now();
                say(&format!("{} ({:.0} s)", progress_line(p), t.elapsed().as_secs_f64()));
            }
        }
        h.join().expect("worker thread")
    })
}

fn snapshot_options(a: &mut Args, s: &Settings) -> Result<ScanOptions, Fail> {
    let mut o = ScanOptions { prefer_mft: s.prefer_mft, ..Default::default() };
    let roots = a.values("--root")?;
    o.file_roots = if roots.is_empty() { s.file_roots() } else { roots };
    if a.flag("--no-files") {
        o.file_roots.clear();
    }
    o.registry = !a.flag("--no-registry");
    o.system = !a.flag("--no-system");
    if a.flag("--no-mft") {
        o.prefer_mft = false;
    }
    if a.flag("--no-efi") {
        if let Some(efi) = win::efi_partition() {
            o.file_roots.retain(|r| !crate::model::name_eq(r, &efi));
        }
    }
    o.shadow_copy = a.flag("--shadow-copy") || s.shadow_copies;
    if o.shadow_copy && !win::is_admin() {
        say("Note: no shadow copy is made without administrator rights.");
        o.shadow_copy = false;
    }
    o.wsl_files = (a.flag("--wsl-files") || s.wsl_files) && o.system;
    o.output_dir = a.value("--out")?.unwrap_or_else(settings::snapshot_dir);
    o.exclude.push(o.output_dir.clone());
    Ok(o)
}

fn snap(a: &mut Args) -> Result<(), Fail> {
    let s = Settings::load();
    let mut o = snapshot_options(a, &s)?;
    a.no_unknown_options()?;
    if !a.0.is_empty() {
        o.name = a.0.join(" ");
    }
    say(&format!("Taking snapshot \"{}\"…", o.name));
    let p = Arc::new(ScanProgress::new());
    let file = with_progress(&p, false, || scan::take_snapshot(&o, &p)).map_err(Fail::Error)?;
    let h = crate::snapshot::SnapshotReader::read_header(&file).map_err(|e| Fail::Error(e.to_string()))?;
    say(&format!("Saved: {}", file));
    say(&format!(
        "  {} files in {} folders, {} registry keys, {} values, {} system items, {} in {:.1} s",
        text::num(h.file_count),
        text::num(h.dir_count),
        text::num(h.key_count),
        text::num(h.value_count),
        text::num(h.sys_count),
        text::size(h.file_size),
        h.scan_ms as f64 / 1000.0
    ));
    if !h.file_method.is_empty() {
        say(&format!("  Files read with: {}", h.file_method));
    }
    for s in &h.shadows {
        say(&format!("  Shadow copy of {} made on {}: {}", s.volume, s.created, s.device));
    }
    for w in h.warnings.iter().take(10) {
        say(&format!("  Note: {}", w));
    }
    crate::recover::forget_orphan_shadows();
    Ok(())
}

/// Resolves "latest", "previous" and file names relative to the snapshot folder.
fn resolve_snapshot(arg: &str, dir: &str) -> Result<String, Fail> {
    let lower = arg.to_ascii_lowercase();
    if lower == "latest" || lower == "last" || lower == "previous" {
        let list = settings::list_snapshots(dir);
        let i = if lower == "previous" { 1 } else { 0 };
        return list
            .get(i)
            .map(|h| h.file_path.clone())
            .ok_or_else(|| Fail::Error(format!("There is no {} snapshot in {}", lower, dir)));
    }
    if std::path::Path::new(arg).exists() {
        return Ok(arg.to_string());
    }
    let in_dir = format!("{}\\{}", dir, arg);
    if std::path::Path::new(&in_dir).exists() {
        return Ok(in_dir);
    }
    Err(Fail::Error(format!("Snapshot not found: {}", arg)))
}

struct Output {
    html: Option<String>,
    csv: Option<String>,
    json: Option<String>,
    undo: Option<String>,
    /// The changes grouped by the program that made them
    by_program: Option<String>,
    include_noise: bool,
    verbose: bool,
    /// Prints the lines that changed in text files
    diffs: bool,
    filters: Vec<String>,
    /// Programs to show or hide (compare and record)
    programs: ProgramFilter,
}

fn output_options(a: &mut Args, comparison: bool) -> Result<Output, Fail> {
    Ok(Output {
        html: a.value("--html")?,
        csv: a.value("--csv")?,
        json: a.value("--json")?,
        undo: if comparison { a.value("--undo")? } else { None },
        by_program: if comparison { a.value("--by-program")? } else { None },
        include_noise: a.flag("--include-noise"),
        verbose: a.flag("--verbose"),
        diffs: a.flag("--diffs"),
        filters: a.values("--filter")?,
        programs: ProgramFilter::default(),
    })
}

/// Said when no change will name its program, as the program filter needs.
fn programs_unknown(p: &ProgramFilter) -> &'static str {
    if p.shows_only() {
        "Note: no change will name its program, so --program leaves them all out."
    } else {
        "Note: no change will name its program, so --hide-program hides none."
    }
}

fn absolute(p: &str) -> String {
    std::path::absolute(p).map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|_| p.to_string())
}

fn compare_cmd(a: &mut Args) -> Result<(), Fail> {
    let mut out = output_options(a, true)?;
    out.programs = ProgramFilter::from_lists(&a.values("--program")?, &a.values("--hide-program")?);
    let no_sig = a.flag("--no-signatures");
    let keep = a.flag("--keep");
    let dir = a.value("--out")?.unwrap_or_else(settings::snapshot_dir);
    a.no_unknown_options()?;
    if a.0.len() != 2 {
        return Err(Fail::Usage("compare needs two snapshots.".into()));
    }
    let before = resolve_snapshot(&a.0[0], &dir)?;
    let mut temp: Option<String> = None;
    let after = if a.0[1].eq_ignore_ascii_case("now") {
        // Same scope as the "before" snapshot, saved to a temporary file.
        let h = crate::snapshot::SnapshotReader::read_header(&before).map_err(|e| Fail::Error(e.to_string()))?;
        let s = Settings::load();
        let mut o = ScanOptions {
            name: if keep { scan::default_name() } else { "Current state".into() },
            file_roots: if h.has_files { h.file_roots.clone() } else { Vec::new() },
            registry: h.has_registry,
            reg_roots: h.reg_roots.clone(),
            system: h.has_system,
            prefer_mft: s.prefer_mft,
            wsl_files: s.wsl_files,
            output_dir: dir.clone(),
            ..Default::default()
        };
        o.exclude.push(dir.clone());
        if !keep {
            let f = std::env::temp_dir().join(format!("DeltaScope-now-{}.dsnap", std::process::id()));
            o.output_file = Some(f.to_string_lossy().to_string());
        }
        say("Reading the current state…");
        let p = Arc::new(ScanProgress::new());
        let f = with_progress(&p, false, || scan::take_snapshot(&o, &p)).map_err(Fail::Error)?;
        if !keep {
            temp = Some(f.clone());
        }
        f
    } else {
        resolve_snapshot(&a.0[1], &dir)?
    };
    let p = Arc::new(ScanProgress::new());
    let r = with_progress(&p, true, || compare::run(&before, &after, &p, !no_sig));
    if let Some(t) = temp {
        let _ = std::fs::remove_file(t);
    }
    let res = r.map_err(Fail::Error)?;
    say(&format!("Before: {} ({})", res.a.name, win::format_filetime(res.a.created)));
    say(&format!("After:  {} ({})", res.b.name, win::format_filetime(res.b.created)));
    if !out.programs.is_empty() {
        if res.changes.iter().any(|c| c.program().is_some()) {
            say(&format!("Program filter: {}", out.programs.text()));
        } else {
            say(programs_unknown(&out.programs));
        }
    }
    print_result(&res, &out, true)
}

/// Options of `record` come before the program; everything after the program is its own.
fn split_record_args(args: &[String]) -> (Vec<String>, Option<String>, Vec<String>) {
    const FLAGS: &[&str] = &[
        "--no-files",
        "--no-registry",
        "--no-system",
        "--no-mft",
        "--no-efi",
        "--shadow-copy",
        "--wsl-files",
        "--include-noise",
        "--verbose",
        "--no-signatures",
    ];
    const VALUES: &[&str] = &["--root", "--out", "--html", "--csv", "--json", "--undo", "--by-program", "--filter", "--program", "--hide-program"];
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if FLAGS.iter().any(|f| a.eq_ignore_ascii_case(f)) {
            opts.push(a.clone());
            i += 1;
        } else if VALUES.iter().any(|f| a.eq_ignore_ascii_case(f)) {
            opts.extend(args[i..(i + 2).min(args.len())].iter().cloned());
            i += 2;
        } else if a == "--" {
            i += 1;
            break;
        } else if a.starts_with("--") {
            // Unknown: reported by no_unknown_options
            opts.push(a.clone());
            i += 1;
        } else {
            break;
        }
    }
    let program = args.get(i).cloned();
    let rest = if i < args.len() { args[i + 1..].to_vec() } else { Vec::new() };
    (opts, program, rest)
}

fn record(a: &mut Args) -> Result<(), Fail> {
    let (opts, program, args) = split_record_args(&a.0);
    a.0.clear();
    let mut o = Args(opts);
    let mut out = output_options(&mut o, true)?;
    out.programs = ProgramFilter::from_lists(&o.values("--program")?, &o.values("--hide-program")?);
    let no_sig = o.flag("--no-signatures");
    let s = Settings::load();
    let scan = snapshot_options(&mut o, &s)?;
    o.no_unknown_options()?;
    let Some(program) = program else {
        return Err(Fail::Usage("record needs the program to run.".into()));
    };
    let program = absolute(&program);
    if !std::path::Path::new(&program).exists() {
        return Err(Fail::Error(format!("Not found: {}", program)));
    }
    if !win::is_admin() {
        say("Note: without administrator rights, DeltaScope cannot tell which program made each change: every change will be shown.");
        if !out.programs.is_empty() {
            say(programs_unknown(&out.programs));
        }
    }
    if !out.programs.is_empty() {
        say(&format!("Program filter: {}", out.programs.text()));
    }
    say("If the installation is done but a program keeps running (an app it opened, for example), press Ctrl+C.");
    let ro = crate::record::RecordOptions { program, args: crate::record::command_line(&args), scan, check_signatures: !no_sig };
    let rec = crate::record::Recording::default();
    let p = Arc::new(ScanProgress::new());
    let res = std::thread::scope(|sc| {
        let h = sc.spawn(|| crate::record::run(&ro, &rec, &p));
        let mut last = String::new();
        let mut last_time = Instant::now();
        while !h.is_finished() {
            std::thread::sleep(Duration::from_millis(100));
            if STOP.swap(false, Ordering::SeqCst) {
                if rec.done.load(Ordering::Relaxed) {
                    p.cancel.store(true, Ordering::Relaxed);
                } else {
                    rec.done.store(true, Ordering::Relaxed);
                    say("Ctrl+C: the installation is done (press Ctrl+C again to cancel).");
                }
            }
            // The waiting line changes with each program started: at most every 5 s
            let phase = p.phase();
            let waiting = phase.starts_with("Recording:") && last.starts_with("Recording:");
            if phase != last && !phase.is_empty() && (!waiting || last_time.elapsed() >= Duration::from_secs(5)) {
                say(&phase);
                last = phase;
                last_time = Instant::now();
            }
        }
        h.join().expect("record thread")
    })
    .map_err(Fail::Error)?;
    say(&format!("Before: {}", res.before));
    say(&format!("After:  {}", res.after));
    print_result(&res.result, &out, true)
}

fn folders(a: &mut Args) -> Result<(), Fail> {
    let out = output_options(a, false)?;
    let content = a.flag("--content");
    a.no_unknown_options()?;
    if a.0.len() != 2 {
        return Err(Fail::Usage("folders needs two folders.".into()));
    }
    say(&format!("Comparing {} with {}{}…", a.0[0], a.0[1], if content { " (contents too)" } else { "" }));
    let p = Arc::new(ScanProgress::new());
    let res = with_progress(&p, true, || dircompare::run(&a.0[0], &a.0[1], content, &p)).map_err(Fail::Error)?;
    say(&format!("First:  {} ({} files)", res.a.name, text::num(res.a.file_count)));
    say(&format!("Second: {} ({} files)", res.b.name, text::num(res.b.file_count)));
    print_result(&res, &out, false)
}

/// Files whose lines are printed at most, and lines of each.
const MAX_DIFFS: usize = 50;
const MAX_DIFF_LINES: usize = 400;

/// The lines that changed in the modified text files that have an earlier version.
fn print_diffs(shown: &[&Change]) {
    let files: Vec<(&Change, (String, String))> =
        shown.iter().filter_map(|c| crate::recover::earlier_version(c).map(|e| (*c, e))).take(MAX_DIFFS).collect();
    let modified = shown.iter().filter(|c| c.category == "files" && !c.is_dir && c.kind == crate::model::ChangeKind::Modified).count();
    say("");
    say(&format!(
        "Lines changed in text files ({} of {} modified files have an earlier version):",
        files.len(),
        text::num(modified as u64)
    ));
    for (c, (old, from)) in files {
        say("");
        match crate::textdiff::diff_files(&old, &c.path) {
            Ok(d) if d.same() => say(&format!("{}: the lines are the same (from {})", c.path, from)),
            Ok(d) => {
                let u = d.unified(&format!("{} (from {})", c.path, from), &format!("{} (now)", c.path));
                let lines: Vec<&str> = u.lines().collect();
                for l in lines.iter().take(MAX_DIFF_LINES) {
                    say(l);
                }
                if lines.len() > MAX_DIFF_LINES {
                    say(&format!("… and {} more lines", lines.len() - MAX_DIFF_LINES));
                }
            }
            Err(e) => say(&format!("{}: {}", c.path, e)),
        }
    }
}

/// Said after the changes by program when none names its program.
fn untraced_note(groups: &[byprogram::ProgramChanges]) -> &'static str {
    if groups.iter().any(|g| g.path != byprogram::UNTRACED) || groups.is_empty() {
        ""
    } else {
        " (no change names its program: DeltaScope names them when it watches as administrator)"
    }
}

/// What each program changed: from the background watch's log of a day, or from CSV files of the
/// live monitor.
fn by_program_cmd(a: &mut Args) -> Result<(), Fail> {
    let html = a.value("--html")?;
    let csv = a.value("--csv")?;
    let find = a.value("--find")?.unwrap_or_default().to_lowercase();
    let include_noise = a.flag("--include-noise");
    let verbose = a.flag("--verbose");
    a.no_unknown_options()?;
    let dir = crate::background::log_dir();
    // (file, what the page calls it)
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    for x in &a.0 {
        if crate::watchlog::is_day(x) {
            let f = dir.join(format!("{}.csv", x));
            if !f.is_file() {
                return Err(Fail::Error(format!("The background watch has no log of {}.", x)));
            }
            files.push((f, format!("Background watch, {}", x)));
        } else {
            let f = std::path::PathBuf::from(absolute(x));
            if !f.is_file() {
                return Err(Fail::Error(format!("No such file: {}", x)));
            }
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            files.push((f, name));
        }
    }
    if files.is_empty() {
        match crate::watchlog::days(&dir).last() {
            Some(d) => files.push((dir.join(format!("{}.csv", d)), format!("Background watch, {}", d))),
            None => {
                say("The background watch has no log yet: it records the changes as they happen (in the window: Live monitor > Watch in the background). A CSV file of the live monitor can be given instead.");
                return Ok(());
            }
        }
    }
    let mut groups = byprogram::from_logs(files.iter().map(|(f, _)| f.as_path())).map_err(Fail::Error)?;
    if !find.is_empty() {
        groups.retain(|g| g.path.to_lowercase().contains(&find));
    }
    let source = files.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>().join(", ");
    let (first, last) = byprogram::time_span(&groups);
    say(&format!("Changes by program: {}{}", source, if first.is_empty() { String::new() } else { format!(" ({} → {})", first, last) }));
    say("");
    say(&format!("{:<32} {:>9} {:>9} {:>9} {:>9}", "Program", "Files", "Registry", "Other", "Flagged"));
    let show = |v: u64| if v > 0 { text::num(v) } else { String::new() };
    let (mut programs, mut items, mut noise) = (0u64, 0u64, 0u64);
    for g in &groups {
        let es: Vec<&byprogram::Entry> = g.entries.iter().filter(|e| include_noise || !e.noise).collect();
        noise += (g.entries.len() - es.len()) as u64;
        if es.is_empty() {
            continue;
        }
        programs += 1;
        items += es.len() as u64;
        let files = es.iter().filter(|e| e.category == "files").count() as u64;
        let registry = es.iter().filter(|e| e.category == "registry").count() as u64;
        let flagged = es.iter().filter(|e| e.poi).count() as u64;
        say(&format!(
            "{:<32} {:>9} {:>9} {:>9} {:>9}",
            text::cut(g.name(), 31),
            show(files),
            show(registry),
            show(es.len() as u64 - files - registry),
            show(flagged)
        ));
        if verbose {
            if g.path != g.name() {
                say(&format!("    {}", g.path));
            }
            for e in &es {
                say(&format!(
                    "    {}{:<9}{:<20}{}{}",
                    if e.poi { "! " } else { "  " },
                    e.action.label(),
                    text::cut(rules::label(&e.category), 19),
                    e.path,
                    if e.events > 1 { format!(" (×{})", text::num(e.events)) } else { String::new() }
                ));
            }
        }
    }
    say(&format!(
        "Total: {} from {}{}{}",
        text::plural(items, "item"),
        text::plural(programs, "program"),
        if noise > 0 { format!(", {} more classified as noise (--include-noise)", text::num(noise)) } else { String::new() },
        untraced_note(&groups)
    ));
    if html.is_some() || csv.is_some() {
        say("");
    }
    if let Some(f) = &html {
        let f = absolute(f);
        report::write_by_program_html(&groups, &source, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("HTML page: {}", f));
    }
    if let Some(f) = &csv {
        let f = absolute(f);
        report::write_by_program_csv(&groups, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("CSV: {}", f));
    }
    Ok(())
}

/// Hosts and names printed for each program at the end
const NET_LIST: usize = 15;

/// A day of the network history the background watch keeps.
fn network_log_cmd(a: &mut Args) -> Result<(), Fail> {
    use crate::nethistory;
    let find = a.value("--find")?.unwrap_or_default().to_lowercase();
    let list = a.flag("--days");
    a.no_unknown_options()?;
    if a.0.len() > 1 {
        return Err(Fail::Usage(format!("Unexpected argument: {}", a.0[1])));
    }
    let dir = nethistory::dir();
    let days = nethistory::days(&dir);
    if days.is_empty() {
        say("No network history yet: the background watch records it (in the window: Live monitor > Watch in the background).");
        return Ok(());
    }
    if list {
        for d in &days {
            let rows = nethistory::read_day(&dir, d);
            let programs: std::collections::HashSet<String> = rows.iter().map(|r| r.program.to_uppercase()).collect();
            say(&format!("{}  {}, {}", d, text::plural(programs.len() as u64, "program"), text::plural(rows.len() as u64, "host")));
        }
        return Ok(());
    }
    let day = match a.0.first() {
        Some(d) if days.contains(d) => d.clone(),
        Some(d) => return Err(Fail::Error(format!("No network history for {} (see --days)", d))),
        None => days[0].clone(),
    };
    let rows: Vec<nethistory::Row> = nethistory::read_day(&dir, &day)
        .into_iter()
        .filter(|r| find.is_empty() || r.program.to_lowercase().contains(&find) || r.host.to_lowercase().contains(&find) || r.address.contains(&find))
        .collect();
    // Per program, the busiest first
    let mut by_program: std::collections::BTreeMap<String, Vec<&nethistory::Row>> = std::collections::BTreeMap::new();
    for r in &rows {
        by_program.entry(r.program.clone()).or_default().push(r);
    }
    let total = |v: &[&nethistory::Row]| v.iter().map(|r| r.sent + r.received).sum::<u64>();
    let mut programs: Vec<(String, Vec<&nethistory::Row>)> = by_program.into_iter().collect();
    programs.sort_by_key(|(_, v)| std::cmp::Reverse((total(v), v.len())));
    say(&format!("Network activity of {}: {}, {}", day, text::plural(programs.len() as u64, "program"), text::plural(rows.len() as u64, "host")));
    for (program, mut hosts) in programs {
        hosts.sort_by_key(|r| std::cmp::Reverse((r.sent + r.received, r.connections)));
        let bytes = total(&hosts);
        say("");
        say(&format!("{}{}", program, if bytes > 0 { format!("  ({})", text::size(bytes)) } else { String::new() }));
        for r in hosts {
            let traffic = if r.sent + r.received > 0 { format!(", sent {}, received {}", text::size(r.sent), text::size(r.received)) } else { String::new() };
            let host = if r.host == r.address { netwatch_endpoint(&r.address, r.port) } else { format!("{} ({})", r.host, netwatch_endpoint(&r.address, r.port)) };
            say(&format!(
                "  {} {} {}  {}–{}, {}{}",
                if r.incoming { "←" } else { "→" },
                r.proto,
                host,
                r.first.get(11..).unwrap_or(&r.first),
                r.last.get(11..).unwrap_or(&r.last),
                text::plural(r.connections, "connection"),
                traffic
            ));
        }
    }
    let first: Vec<(String, String)> = nethistory::known_programs(&dir).into_iter().filter(|(t, _)| t.starts_with(&day)).collect();
    if !first.is_empty() {
        say("");
        say(&format!("Seen on the network for the first time that day ({}):", first.len()));
        for (t, p) in first {
            say(&format!("  {}  {}", t.get(11..).unwrap_or(&t), p));
        }
    }
    Ok(())
}

fn netwatch_endpoint(addr: &str, port: u16) -> String {
    match addr.parse::<std::net::IpAddr>() {
        Ok(a) => crate::netwatch::endpoint(a, port),
        Err(_) => format!("{}:{}", addr, port),
    }
}

fn network_cmd(a: &mut Args) -> Result<(), Fail> {
    use crate::netwatch::{self, NetWatch, Source};
    let programs = ProgramFilter::from_lists(&a.values("--program")?, &a.values("--hide-program")?);
    let local = a.flag("--local");
    let duration = match a.value("--duration")? {
        Some(d) => Some(Duration::from_secs_f64(d.parse::<f64>().map_err(|_| Fail::Usage(format!("Not a number: {}", d)))?)),
        None => None,
    };
    a.no_unknown_options()?;
    if !a.0.is_empty() {
        return Err(Fail::Usage(format!("Unexpected argument: {}", a.0[0])));
    }
    // The event trace as administrator, else the connection table
    let mut tracer = None;
    if win::is_admin() {
        match crate::etw::Tracer::start(crate::etw::TraceOptions { network: true, ..Default::default() }) {
            Ok(t) => tracer = Some(t),
            Err(e) => say(&format!("The event trace could not start ({}): the connections are read every 2 seconds instead.", e)),
        }
    }
    let mut poller = None;
    let watch = match tracer.as_ref().and_then(|t| t.network()) {
        Some(w) => w,
        None => {
            let w = NetWatch::new(Source::Polling);
            let (stop_tx, stop_rx) = crossbeam_channel::bounded::<()>(1);
            let h = netwatch::start_polling(w.clone(), stop_rx).map_err(|e| Fail::Error(e.to_string()))?;
            poller = Some((stop_tx, h));
            w
        }
    };
    say(watch.source().note());
    if !programs.is_empty() {
        say(&format!("Program filter: {}", programs.text()));
    }
    say(&match duration {
        Some(d) => format!("Watching the network for {}…", text::duration(d)),
        None => "Watching the network until Ctrl+C…".to_string(),
    });
    say("");
    let t0 = Instant::now();
    let mut seq = 0u64;
    loop {
        let (news, next) = watch.news_since(seq);
        seq = next;
        for n in news.iter().filter(|n| (local || !n.local) && programs.keeps_program(&n.image, Some(n.pid))) {
            let arrow = if n.incoming { "←" } else { "→" };
            let mut notes: Vec<&str> = Vec::new();
            if n.incoming {
                notes.push("incoming");
            }
            if n.already {
                notes.push("already open");
            }
            say(&format!(
                "{}  {} [{}]  {} {} {}{}",
                win::format_time(n.time),
                crate::etw::file_name(&n.image),
                n.pid,
                arrow,
                netwatch::host(n.name.as_deref(), n.addr, n.port),
                n.proto.label(),
                if notes.is_empty() { String::new() } else { format!(" ({})", notes.join(", ")) }
            ));
        }
        if STOP.load(Ordering::Relaxed) || duration.is_some_and(|d| t0.elapsed() >= d) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if let Some(t) = &tracer {
        t.stop();
    }
    if let Some((stop_tx, h)) = poller {
        drop(stop_tx);
        let _ = h.join();
    }

    let traced = watch.source() == Source::Trace;
    let list: Vec<_> = watch.summaries(local, "").into_iter().filter(|s| s.pids.iter().any(|p| programs.keeps_program(&s.image, Some(*p)))).collect();
    say("");
    say(&format!("Network activity during {}, {}:", text::duration(t0.elapsed()), text::plural(list.len() as u64, "program")));
    for s in &list {
        let Some(d) = watch.detail(&s.image, local) else { continue };
        say("");
        let pids: Vec<String> = s.pids.iter().map(|p| p.to_string()).collect();
        say(&format!("{}  ({}; process {})", crate::etw::file_name(&s.image), s.image, pids.join(", ")));
        let mut facts = Vec::new();
        if traced {
            let t = netwatch::traffic(s.sent, s.received);
            facts.push(if t.is_empty() { "nothing sent or received".to_string() } else { t });
        }
        facts.push(format!("{}{}", text::plural(d.peers.len() as u64, "host"), if s.more_peers { " (more not listed)" } else { "" }));
        if traced {
            facts.push(format!("{} looked up", text::plural(d.lookups.len() as u64, "name")));
        }
        say(&format!("    {}", facts.join("; ")));
        for p in d.peers.iter().take(NET_LIST) {
            let mut notes: Vec<String> = Vec::new();
            if p.incoming {
                notes.push("incoming".into());
            }
            if p.local {
                notes.push("this PC".into());
            }
            if p.connections > 1 {
                notes.push(format!("{} connections", text::num(p.connections as u64)));
            }
            say(&format!(
                "    {} {}{}",
                p.proto.label(),
                netwatch::describe(p),
                if notes.is_empty() { String::new() } else { format!(" [{}]", notes.join(", ")) }
            ));
        }
        if d.peers.len() > NET_LIST {
            say(&format!("    … and {} more", text::plural((d.peers.len() - NET_LIST) as u64, "host")));
        }
        if !d.lookups.is_empty() {
            let names: Vec<String> = d
                .lookups
                .iter()
                .take(NET_LIST)
                .map(|l| if l.failed { format!("{} (not found)", l.name) } else { l.name.clone() })
                .collect();
            let more = if d.lookups.len() > NET_LIST { format!(" and {} more", d.lookups.len() - NET_LIST) } else { String::new() };
            say(&format!("    Looked up: {}{}", names.join(", "), more));
        }
    }
    Ok(())
}

fn diff_cmd(a: &mut Args) -> Result<(), Fail> {
    a.no_unknown_options()?;
    if a.0.len() != 2 {
        return Err(Fail::Usage("diff needs two files: the old version, then the new one.".into()));
    }
    let d = crate::textdiff::diff_files(&a.0[0], &a.0[1]).map_err(Fail::Error)?;
    if d.same() && d.notes().is_empty() {
        say("The lines are the same.");
        return Ok(());
    }
    let out = d.unified(&a.0[0], &a.0[1]);
    say(out.trim_end());
    say(&format!("{} added, {} removed", text::plural(d.added as u64, "line"), text::plural(d.removed as u64, "line")));
    Ok(())
}

fn print_result(res: &CompareResult, o: &Output, system: bool) -> Result<(), Fail> {
    for w in &res.warnings {
        say(&format!("Note: {}", w));
    }
    say("");
    let by_path = |c: &Change| o.filters.is_empty() || o.filters.iter().any(|f| c.path.to_lowercase().contains(&f.to_lowercase()));
    let shown: Vec<&Change> = res
        .changes
        .iter()
        .filter(|c| o.include_noise || !c.noise)
        .filter(|&c| by_path(c) && o.programs.matches(c))
        .collect();
    say(&format!("{:<32} {:>9} {:>9} {:>9} {:>9}", "Category", "Added", "Modified", "Deleted", "Flagged"));
    for id in rules::in_display_order(shown.iter().map(|c| c.category.as_str())) {
        let l: Vec<&&Change> = shown.iter().filter(|c| c.category == id).collect();
        let n = |k| l.iter().filter(|c| c.kind == k).count() as u64;
        say(&format!(
            "{:<32} {:>9} {:>9} {:>9} {:>9}",
            rules::label(id),
            text::num(n(crate::model::ChangeKind::Added)),
            text::num(n(crate::model::ChangeKind::Modified)),
            text::num(n(crate::model::ChangeKind::Deleted)),
            text::num(l.iter().filter(|c| c.sensitive).count() as u64)
        ));
    }
    let noise = res.changes.iter().filter(|c| c.noise).count() as u64;
    let left_out = res.changes.iter().filter(|&c| (o.include_noise || !c.noise) && by_path(c) && !o.programs.matches(c)).count() as u64;
    let mut hidden = Vec::new();
    if !o.include_noise && noise > 0 {
        hidden.push(format!("{} more hidden as noise", text::num(noise)));
    }
    if left_out > 0 {
        hidden.push(format!("{} left out by the program filter", text::num(left_out)));
    }
    say(&format!(
        "Total: {} changes{}, compared in {:.1} s",
        text::num(shown.len() as u64),
        if hidden.is_empty() { String::new() } else { format!(" ({})", hidden.join(", ")) },
        res.elapsed_ms as f64 / 1000.0
    ));

    if o.verbose {
        say("");
        for c in shown.iter().take(5000) {
            let c = &*crate::identity::shared(c);
            say(&format!(
                "{}{:<9}{:<24}{}{}",
                if c.sensitive { "! " } else { "  " },
                text::kind(c.kind),
                text::cut(rules::label(&c.category), 23),
                c.path,
                if c.noise { "   [noise]" } else { "" }
            ));
            if !c.summary.is_empty() {
                say(&format!("             {}", text::cut(&c.summary, 200)));
            }
            if !c.signer.is_empty() {
                say(&format!("             Signature: {}", c.signer));
            }
            for (k, v) in c.info.iter().filter(|(k, _)| [crate::model::PROGRAM, crate::model::CHANGED_AT, crate::model::RECOVERY].contains(&k.as_str())) {
                say(&format!("             {}: {}", k, text::cut(v, 200)));
            }
        }
        if shown.len() > 5000 {
            say(&format!("  … and {} more", shown.len() - 5000));
        }
    }

    if o.diffs {
        print_diffs(&shown);
    }

    let flagged: Vec<&&Change> = shown.iter().filter(|c| c.sensitive).collect();
    if !flagged.is_empty() {
        say("");
        say("Points of interest:");
        for c in flagged.iter().take(50) {
            say(&format!("  [{}] {}: {}", text::kind(c.kind), rules::label(&c.category), c.path));
            say(&format!(
                "      {}{}",
                c.reason,
                if c.signer.is_empty() { String::new() } else { format!(" | {}", c.signer) }
            ));
        }
        if flagged.len() > 50 {
            say(&format!("  … and {} more", flagged.len() - 50));
        }
    }

    let mut warnings = res.warnings.clone();
    if !o.programs.is_empty() {
        warnings.push(o.programs.note());
    }
    let filtered = CompareResult {
        a: res.a.clone(),
        b: res.b.clone(),
        changes: shown.iter().map(|c| (*c).clone()).collect(),
        warnings,
        elapsed_ms: res.elapsed_ms,
        audit: res.audit,
    };
    let need_full = o.include_noise && o.filters.is_empty() && o.programs.is_empty();
    let for_files = if need_full { res } else { &filtered };
    if o.html.is_some() || o.csv.is_some() || o.json.is_some() || o.undo.is_some() || o.by_program.is_some() {
        say("");
    }
    if let Some(f) = &o.html {
        // The HTML report has its own noise switch: give it every change that passes the filters.
        let all = CompareResult {
            changes: res
                .changes
                .iter()
                .filter(|&c| by_path(c) && o.programs.matches(c))
                .cloned()
                .collect(),
            ..filtered.clone()
        };
        let f = absolute(f);
        report::write_html(&all, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("HTML report: {}", f));
    }
    if let Some(f) = &o.csv {
        let f = absolute(f);
        report::write_csv(for_files, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("CSV: {}", f));
    }
    if let Some(f) = &o.json {
        let f = absolute(f);
        report::write_json(for_files, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("JSON: {}", f));
    }
    if let Some(f) = &o.by_program {
        // The page has its own noise switch, as the HTML report
        let changes = res.changes.iter().filter(|c| by_path(c));
        let groups = byprogram::group(changes.map(byprogram::Seen::of_change), &o.programs);
        let f = absolute(f);
        let source = format!("{} → {}", res.a.name, res.b.name);
        report::write_by_program_html(&groups, &source, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("Changes by program: {}{}", f, untraced_note(&groups)));
    }
    if let Some(f) = &o.undo {
        if !system {
            return Err(Fail::Usage("--undo only works with snapshot comparisons.".into()));
        }
        let f = absolute(f);
        let summary = undo::write_undo(res, &shown, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("Undo script: {} ({})", f, summary));
        say(&format!("  Simulate:  powershell -ExecutionPolicy Bypass -File \"{}\"", f));
        say(&format!("  Apply:     powershell -ExecutionPolicy Bypass -File \"{}\" -Apply", f));
    }
    Ok(())
}

fn check(a: &mut Args) -> Result<(), Fail> {
    let o = output_options(a, false)?;
    let no_sig = a.flag("--no-signatures");
    let all = a.flag("--all");
    a.no_unknown_options()?;
    if a.0.len() > 1 {
        return Err(Fail::Usage(format!("check takes one snapshot at most: {}", a.0.join(" "))));
    }
    let p = Arc::new(ScanProgress::new());
    let res = match a.0.first() {
        None => {
            say("Checking this PC…");
            with_progress(&p, false, || scan::security_check(&p, !no_sig)).map_err(Fail::Error)?
        }
        Some(s) => {
            let f = resolve_snapshot(s, &settings::snapshot_dir())?;
            say(&format!("Checking the snapshot {}…", f));
            with_progress(&p, false, || compare::audit_file(&f, &p, !no_sig)).map_err(Fail::Error)?
        }
    };
    let b = &res.b;
    if b.file_path.is_empty() {
        say(&format!(
            "Security check of {}, {}{}",
            b.machine,
            win::format_filetime(b.created),
            if b.admin { "" } else { " (not run as administrator)" }
        ));
    } else {
        say(&format!(
            "Security check of the snapshot \"{}\", taken on {} on {}{}",
            b.name,
            b.machine,
            win::format_filetime(b.created),
            if b.admin { "" } else { " without administrator rights" }
        ));
    }
    for w in &res.warnings {
        say(&format!("Note: {}", w));
    }
    let keep = |c: &&Change| {
        (o.include_noise || !c.noise)
            && (o.filters.is_empty() || o.filters.iter().any(|f| c.path.to_lowercase().contains(&f.to_lowercase())))
    };
    let shown: Vec<&Change> = res.changes.iter().filter(keep).collect();
    say("");
    say(&format!("{:<32} {:>9} {:>9}", "Category", "Items", "Flagged"));
    for id in rules::in_display_order(shown.iter().map(|c| c.category.as_str())) {
        let l: Vec<&&Change> = shown.iter().filter(|c| c.category == id).collect();
        let flagged = l.iter().filter(|c| c.sensitive).count() as u64;
        let flagged = if flagged > 0 { text::num(flagged) } else { String::new() };
        say(&format!("{:<32} {:>9} {:>9}", rules::label(id), text::num(l.len() as u64), flagged));
    }
    say(&format!("Total: {} items, checked in {:.1} s", text::num(shown.len() as u64), res.elapsed_ms as f64 / 1000.0));

    let print = |c: &Change| {
        let c = &*crate::identity::shared(c);
        say(&format!("{}{:<24}{}", if c.sensitive { "! " } else { "  " }, text::cut(rules::label(&c.category), 23), c.path));
        if c.sensitive {
            say(&format!("      {}", c.reason));
        }
        if !c.summary.is_empty() {
            say(&format!("      {}", text::cut(&c.summary, 200)));
        }
        if !c.signer.is_empty() {
            say(&format!("      Signature: {}", c.signer));
        }
        if c.sensitive {
            for (k, v) in &c.info {
                say(&format!("      {}: {}", k, v));
            }
        }
    };
    let flagged: Vec<&&Change> = shown.iter().filter(|c| c.sensitive).collect();
    say("");
    if flagged.is_empty() {
        say("No point of interest found.");
    } else {
        say(&format!("Points of interest ({}):", flagged.len()));
        for c in &flagged {
            print(c);
        }
    }
    if all {
        say("");
        say("Everything else:");
        for c in shown.iter().filter(|c| !c.sensitive) {
            print(c);
        }
    }

    let filtered = CompareResult { changes: shown.iter().map(|c| (*c).clone()).collect(), ..res.clone() };
    if o.html.is_some() || o.csv.is_some() || o.json.is_some() {
        say("");
    }
    if let Some(f) = &o.html {
        // The HTML report has its own noise switch: give it every item that passes the filters.
        let all = CompareResult {
            changes: res
                .changes
                .iter()
                .filter(|c| o.filters.is_empty() || o.filters.iter().any(|f| c.path.to_lowercase().contains(&f.to_lowercase())))
                .cloned()
                .collect(),
            ..res.clone()
        };
        let f = absolute(f);
        report::write_html(&all, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("HTML report: {}", f));
    }
    if let Some(f) = &o.csv {
        let f = absolute(f);
        report::write_csv(&filtered, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("CSV: {}", f));
    }
    if let Some(f) = &o.json {
        let f = absolute(f);
        report::write_json(&filtered, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        say(&format!("JSON: {}", f));
    }
    Ok(())
}

/// The identifiers present now or in a saved inventory.
fn identity_cmd(a: &mut Args) -> Result<(), Fail> {
    use crate::identity::{self, Inventory};
    let before = a.value("--before")?;
    let save = a.value("--save")?;
    let json = a.value("--json")?;
    let csv = a.value("--csv")?;
    let summary = a.flag("--summary");
    let context = a.flag("--session-context");
    let reveal = a.flag("--show-values");
    let export = a.flag("--export-values");
    let changed = a.flag("--changes");
    let search = a.value("--find")?.unwrap_or_default().to_lowercase();
    a.no_unknown_options()?;
    if a.0.len() > 1 {
        return Err(Fail::Usage("identity accepts one inventory and an optional --before file.".into()));
    }
    if changed && before.is_none() {
        return Err(Fail::Usage("--changes needs --before.".into()));
    }
    if export && json.is_none() && csv.is_none() {
        return Err(Fail::Usage("--export-values needs --json or --csv.".into()));
    }
    let dir = settings::snapshot_dir();
    let file = match a.0.first() {
        Some(v) if !v.eq_ignore_ascii_case("now") => resolve_snapshot(v, &dir)?,
        _ => String::new(),
    };
    let before = before.map(|v| resolve_snapshot(&v, &dir)).transpose()?;
    let p = Arc::new(ScanProgress::new());
    let load = |path: &str| with_progress(&p, true, || Inventory::load(path, &p)).map_err(Fail::Error);
    if context && !file.is_empty() {
        return Err(Fail::Usage("--session-context requires identity now.".into()));
    }
    let earlier = before.as_deref().map(load).transpose()?;
    let now = load(&file)?;
    if let Some(path) = save {
        now.save(&path).map_err(|e| Fail::Error(format!("Cannot save the private inventory: {e}")))?;
        say("Private baseline saved with the full identifiers. Keep this file private.");
    }
    if now.partial || earlier.as_ref().is_some_and(|s| s.partial) {
        say("Partial inventory from a snapshot without an identity scan. Missing coverage is marked as not recorded.");
    }
    let rows = identity::rows(earlier.as_ref(), &now);
    let shown: Vec<_> = rows
        .iter()
        .filter(|r| (!changed || r.state.changed()) && r.matches(&search, reveal))
        .collect();
    if context {
        for line in crate::scan::identity::session_context() {
            say(&line);
        }
    }
    let coverage = identity::Coverage::from_items(&now.items);
    say(&format!("Inventory: {}", coverage.summary()));
    for (reason, count) in &coverage.problems {
        say(&format!("  {reason}: {count}"));
    }
    if !summary && !reveal {
        say("Identifiers, paths and account names are hidden. Use --show-values to reveal them locally.");
    }
    let lines = if summary { &[][..] } else { shown.as_slice() };
    for r in lines {
        let key = if reveal { r.item().key.clone() } else { format!("{} > {}", r.get("Scope"), r.get("Identifier")) };
        let mut line = format!("{:<14} {}", r.state.label(), key);
        if !r.get("Evidence").is_empty() {
            line.push_str(&format!(" [{}]", r.get("Evidence")));
        }
        if reveal {
            if earlier.is_some() {
                line.push_str(&format!("  {} → {}", r.visible(true, true), r.visible(false, true)));
            } else {
                line.push_str(&format!("  {}", r.visible(false, true)));
            }
            line.push_str(&format!("\n               {}", r.get("Source")));
        }
        say(&line);
    }
    say(&format!("{} rows, {} changes.", shown.len(), shown.iter().filter(|r| r.state.changed()).count()));
    for (path, is_json) in [(json, true), (csv, false)] {
        if let Some(path) = path {
            report::write_identity(shown.iter().copied(), &path, is_json, export).map_err(|e| Fail::Error(e.to_string()))?;
        }
    }
    Ok(())
}

/// History of a file, key, value or system item.
fn history_cmd(a: &mut Args) -> Result<(), Fail> {
    use crate::history::{self, Seen, Target};
    let value = a.value("--value")?;
    let category = a.value("--category")?;
    let folder = a.value("--in")?;
    let all_pcs = a.flag("--all-pcs");
    let changes_only = a.flag("--changes");
    a.no_unknown_options()?;
    if a.0.len() != 1 {
        return Err(Fail::Usage("history needs one file, folder, registry key or system item.".into()));
    }
    let what = a.0[0].trim().trim_matches('"').to_string();
    let target = match (&category, crate::contents::registry_path(&what)) {
        (Some(cat), _) => {
            let id = rules::CATEGORIES
                .iter()
                .find(|(id, label)| id.eq_ignore_ascii_case(cat) || label.eq_ignore_ascii_case(cat))
                .map(|(id, _)| id.to_string())
                .ok_or_else(|| {
                    let names: Vec<&str> = rules::CATEGORIES.iter().map(|c| c.0).filter(|c| *c != "files" && *c != "registry").collect();
                    Fail::Usage(format!("Unknown category {}: {}", cat, names.join(", ")))
                })?;
            Target::Item { category: id, key: what }
        }
        (None, Some(key)) => match value {
            Some(name) => Target::Value { key, name },
            None => Target::Key(key),
        },
        (None, None) if value.is_some() => return Err(Fail::Usage("--value goes with a registry key.".into())),
        (None, None) => Target::Path(what.replace('/', "\\")),
    };
    let folders = vec![folder.unwrap_or_else(settings::snapshot_dir)];
    let machine = win::computer_name();
    let snaps = history::snapshots(&folders, if all_pcs { None } else { Some(machine.as_str()) });
    if snaps.is_empty() {
        return Err(Fail::Error(format!(
            "No snapshot {}in {}.",
            if all_pcs { "" } else { "of this PC " },
            folders[0]
        )));
    }
    let p = Arc::new(ScanProgress::new());
    let h = with_progress(&p, true, || history::trace(&target, snaps, &p));
    say(&format!(
        "History of {} in {}{} (read in {:.1} s)",
        target.label(),
        text::plural(h.steps.len() as u64, "snapshot"),
        if all_pcs { "" } else { " of this PC" },
        h.seconds
    ));
    for (file, e) in &h.unreadable {
        say(&format!("Note: could not read {}: {}", file, e));
    }
    let facts = |v: &[(String, String)]| {
        for (k, x) in v.iter().take(40) {
            say(&format!("        {}: {}", k, text::cut(x, 160)));
        }
        if v.len() > 40 {
            say(&format!("        ... and {} more", v.len() - 40));
        }
    };
    let mut shown = 0;
    let mut described = false;
    for s in &h.steps {
        if changes_only && !s.changed() {
            continue;
        }
        shown += 1;
        say(&format!("  {}  {:<28} {}", win::format_filetime(s.header.created), text::cut(&s.header.name, 28), s.summary));
        // What it is, the first time it is seen
        if let Seen::Present(v) = &s.seen {
            if !described || s.summary == history::APPEARED {
                facts(v);
                described = true;
            }
        }
        for (k, before, after) in &s.changes {
            let show = |x: &str| if x.is_empty() { "(none)".to_string() } else { text::cut(x, 120) };
            say(&format!("        {}: {} → {}", k, show(before), show(after)));
        }
    }
    if changes_only && shown == 0 {
        say("  It did not change in these snapshots.");
    }
    Ok(())
}

fn timeline_cmd(a: &mut Args) -> Result<(), Fail> {
    use crate::timeline::{self, At, What, DAY};
    let day = a.value("--day")?;
    let days: usize = match a.value("--days")? {
        None => 30,
        Some(n) => n.parse().map_err(|_| Fail::Usage(format!("--days takes a number, not {}", n)))?,
    };
    let limit: usize = match a.value("--limit")? {
        None => 1000,
        Some(n) => n.parse().map_err(|_| Fail::Usage(format!("--limit takes a number, not {}", n)))?,
    };
    let find = a.value("--find")?.map(|f| f.to_lowercase());
    let mut wanted = [true; What::COUNT];
    if let Some(only) = a.value("--only")? {
        wanted = [false; What::COUNT];
        for k in only.split(',').map(|k| k.trim().to_ascii_lowercase()) {
            let kinds: &[What] = match k.as_str() {
                "files" => &[What::FileCreated, What::FileModified],
                "folders" => &[What::FolderCreated],
                "registry" => &[What::KeyChanged],
                "programs" => &[What::ProgramRun],
                "events" => &[What::Event],
                "opened" => &[What::FileOpened],
                "commands" => &[What::CommandTyped],
                "devices" => &[What::DeviceConnected, What::DeviceRemoved],
                "bits" => &[What::Transfer],
                "crashes" => &[What::Crash],
                _ => {
                    return Err(Fail::Usage(format!(
                        "--only takes files, folders, registry, programs, events, opened, commands, devices, bits or crashes, not {}",
                        k
                    )))
                }
            };
            for w in kinds {
                wanted[w.index()] = true;
            }
        }
    }
    a.no_unknown_options()?;
    if a.0.len() != 1 {
        return Err(Fail::Usage("timeline needs a snapshot.".into()));
    }
    if find.is_some() && day.is_none() {
        return Err(Fail::Usage("--find goes with --day.".into()));
    }
    let file = resolve_snapshot(&a.0[0], &settings::snapshot_dir())?;
    let p = Arc::new(ScanProgress::new());
    let c = with_progress(&p, true, || Contents::load(&file, &p)).map_err(Fail::Error)?;
    for w in &c.warnings {
        say(&format!("Note: {}", w));
    }
    say(&format!("Timeline of the snapshot \"{}\", taken on {} on {}", c.header.name, c.header.machine, win::format_filetime(c.header.created)));
    if c.header.has_registry && c.keys.iter().all(|k| k.mtime == 0) {
        say("Note: this snapshot was taken by a version of DeltaScope that did not record when registry keys changed (before 2.4).");
    }
    match day {
        None => {
            let counts = timeline::days(&c);
            let shown: Vec<&(u64, [u64; What::COUNT])> =
                counts.days.iter().filter(|(_, n)| What::ALL.iter().any(|w| wanted[w.index()] && n[w.index()] > 0)).take(days).collect();
            say(&format!("The last {} with something:", text::plural(shown.len() as u64, "day")));
            for (d, n) in shown {
                let parts: Vec<String> =
                    What::ALL.iter().filter(|w| wanted[w.index()] && n[w.index()] > 0).map(|w| w.count(n[w.index()])).collect();
                say(&format!("  {:<24}{}", timeline::day_label(*d), parts.join(", ")));
            }
        }
        Some(d) => {
            let d = timeline::parse_day(&d).ok_or_else(|| Fail::Usage(format!("--day takes a date such as 2026-12-18, not {}", d)))?;
            let mut list = timeline::moments(&c, d * DAY, (d + 1) * DAY, &wanted);
            let path = |m: &timeline::Moment| match m.at {
                At::Files(e) => c.path(Part::Files, e),
                At::Registry(e) => c.path(Part::Registry, e),
                At::Item(i) => c
                    .system
                    .get(i as usize)
                    .map(|it| {
                        let mut s = format!("{}: {}", crate::rules::label(&it.category), crate::timeline::item_name(it));
                        if let Some(n) = timeline::item_moment_name(it, m.time, m.what) {
                            s.push_str(&format!(" ({})", n));
                        }
                        s
                    })
                    .unwrap_or_default(),
            };
            if let Some(f) = &find {
                list.retain(|m| path(m).to_lowercase().contains(f));
            }
            say(&format!("{}: {}", timeline::day_label(d), text::plural_of(list.len() as u64, "entry", "entries")));
            for m in list.iter().take(limit) {
                say(&format!("  {}  {:<22}{}", timeline::time_label(m.time), m.what.label(), path(m)));
            }
            if list.len() > limit {
                say(&format!("  … and {} more (--limit)", text::num((list.len() - limit) as u64)));
            }
        }
    }
    Ok(())
}

fn show(a: &mut Args) -> Result<(), Fail> {
    let find = a.value("--find")?;
    let in_data = a.flag("--in-data");
    let sort = match a.value("--sort")?.map(|s| s.to_ascii_lowercase()) {
        None => Sort::Name,
        Some(s) => match s.as_str() {
            "name" => Sort::Name,
            "size" => Sort::Size,
            "modified" => Sort::Modified,
            "created" => Sort::Created,
            _ => return Err(Fail::Usage(format!("--sort takes size, modified, created or name, not {}", s))),
        },
    };
    let limit: usize = match a.value("--limit")? {
        None => 1000,
        Some(n) => n.parse().map_err(|_| Fail::Usage(format!("--limit takes a number, not {}", n)))?,
    };
    a.no_unknown_options()?;
    if a.0.is_empty() || a.0.len() > 2 {
        return Err(Fail::Usage("show needs a snapshot, then a folder or registry key if you like.".into()));
    }
    if in_data && find.is_none() {
        return Err(Fail::Usage("--in-data goes with --find.".into()));
    }
    let file = resolve_snapshot(&a.0[0], &settings::snapshot_dir())?;
    let target = a.0.get(1).cloned();
    if target.is_none() && find.is_none() {
        return summary(&file);
    }
    let needle = match &find {
        Some(t) => Some(Needle::new(t, in_data).ok_or_else(|| Fail::Usage("--find needs a text.".into()))?),
        None => None,
    };
    let p = Arc::new(ScanProgress::new());
    let c = with_progress(&p, true, || Contents::load(&file, &p)).map_err(Fail::Error)?;
    for w in &c.warnings {
        say(&format!("Note: {}", w));
    }
    // Where to look: a folder or a key, or everywhere
    let places: Vec<(Part, Option<u32>)> = match &target {
        None => [(Part::Files, c.header.has_files), (Part::Registry, c.header.has_registry)]
            .into_iter()
            .filter(|(_, has)| *has)
            .map(|(part, _)| (part, None))
            .collect(),
        Some(t) => {
            let (part, path) = match contents::registry_path(t) {
                Some(k) => (Part::Registry, k),
                None => (Part::Files, t.clone()),
            };
            let has = if part == Part::Files { c.header.has_files } else { c.header.has_registry };
            if !has {
                return Err(Fail::Error(format!(
                    "This snapshot was taken without {}.",
                    if part == Part::Files { "files" } else { "the registry" }
                )));
            }
            match c.find(part, &path) {
                Some(n) => vec![(part, Some(n))],
                None => return Err(Fail::Error(format!("Not in this snapshot: {}", path))),
            }
        }
    };
    for (part, at) in places {
        let mut list = match &needle {
            Some(n) => c.search(part, at, n),
            None => c.list(part, at),
        };
        c.sort(part, &mut list, sort);
        let (nodes, items) = list.iter().fold((0u64, 0u64), |(n, i), e| match e {
            Entry::Node(_) => (n + 1, i),
            Entry::Item(_) => (n, i + 1),
        });
        let (node_word, item_word) = if part == Part::Files { ("folder", "file") } else { ("key", "value") };
        let place = match at {
            Some(n) => c.node_path(part, n),
            None if part == Part::Files => "the files".to_string(),
            None => "the registry".to_string(),
        };
        let counts = format!("{}, {}", text::plural(nodes, node_word), text::plural(items, item_word));
        say("");
        match &find {
            Some(t) => say(&format!("Search for \"{}\" in {}: {}", t, place, counts)),
            None => say(&format!("{}: {}", place, counts)),
        }
        for &e in list.iter().take(limit) {
            say(&entry_line(&c, part, e, needle.is_some()));
        }
        if list.len() > limit {
            say(&format!("  … and {} more (see --limit)", text::num((list.len() - limit) as u64)));
        }
    }
    Ok(())
}

/// One line of `show`: a folder or file, or a key or value. Search results show whole paths.
fn entry_line(c: &Contents, part: Part, e: Entry, whole: bool) -> String {
    let name = if whole { c.path(part, e) } else { c.name(part, e).to_string() };
    let date = |t: u64| if t == 0 { String::new() } else { win::format_filetime(t).get(..16).unwrap_or("").to_string() };
    match (part, e) {
        (Part::Files, Entry::Node(i)) => {
            let n = &c.dirs[i as usize];
            let note = if n.denied() { "  (could not be read)" } else if n.reparse() { "  (link, not followed)" } else { "" };
            format!("  {:<16}  {:>10}  {}{}", date(n.mtime), "<folder>", name, note)
        }
        (Part::Files, Entry::Item(i)) => {
            let f = &c.files[i as usize];
            format!("  {:<16}  {:>10}  {}", date(f.mtime), text::size(f.size), name)
        }
        (Part::Registry, Entry::Node(i)) => {
            let note = if c.keys[i as usize].denied() { "  (could not be read)" } else { "" };
            format!("  {:<22} {}{}", "<key>", name, note)
        }
        (Part::Registry, Entry::Item(i)) => {
            let v = c.value(i);
            let name = if whole { name } else { text::value_name(&name) };
            format!("  {:<22} {} = {}", text::reg_type(v.vtype), name, text::reg_value_text(&v, 160))
        }
    }
}

/// What a snapshot holds, from its header and its system items.
fn summary(file: &str) -> Result<(), Fail> {
    let r = crate::snapshot::SnapshotReader::open(file).map_err(|e| Fail::Error(format!("{}: {}", file, e)))?;
    let h = &r.header;
    say(&format!("Snapshot \"{}\"", h.name));
    say(&format!(
        "  Taken on {} on {} by {} ({})",
        win::format_filetime(h.created),
        h.machine,
        h.user,
        if h.admin { "administrator" } else { "without administrator rights" }
    ));
    if !h.os_version.is_empty() {
        say(&format!("  {}", h.os_version));
    }
    say(&format!("  File: {} ({}), made by DeltaScope {}", file, text::size(h.file_size), h.app_version));
    if h.has_files {
        say(&format!(
            "  Files: {} in {} folders, in {}{}",
            text::num(h.file_count),
            text::num(h.dir_count),
            h.roots_text(", "),
            if h.file_method.is_empty() { String::new() } else { format!(" (read with: {})", h.file_method) }
        ));
    } else {
        say("  Files: not scanned");
    }
    if h.has_registry {
        say(&format!("  Registry: {} keys, {} values, in {}", text::num(h.key_count), text::num(h.value_count), h.reg_roots.join(", ")));
    } else {
        say("  Registry: not scanned");
    }
    if h.has_system {
        let items = r.system().map_err(|e| Fail::Error(format!("{}: {}", file, e)))?;
        say(&format!("  System items: {}", text::num(items.len() as u64)));
        for id in rules::in_display_order(items.iter().map(|i| i.category.as_str())) {
            let n = items.iter().filter(|i| i.category == id).count();
            say(&format!("    {:<32} {:>8}", rules::label(id), text::num(n as u64)));
        }
    } else {
        say("  System items: not scanned");
    }
    for s in &h.shadows {
        say(&format!("  Shadow copy of {} made on {}", s.volume, s.created));
    }
    for w in h.warnings.iter().take(10) {
        say(&format!("  Note: {}", w));
    }
    say("");
    say("  The contents of a folder or key: DeltaScope-cli show <snapshot> \"C:\\Users\" (or HKLM\\SOFTWARE\\...)");
    say("  A search: DeltaScope-cli show <snapshot> --find <name>    Security check: DeltaScope-cli check <snapshot>");
    Ok(())
}

/// Downloads the latest list of known vulnerable and malicious drivers (the only network access).
fn update_driver_list(a: &mut Args) -> Result<(), Fail> {
    let from = a.value("--from")?;
    a.no_unknown_options()?;
    if !a.0.is_empty() {
        return Err(Fail::Usage(format!("update-driver-list takes no argument: {}", a.0.join(" "))));
    }
    say(&match &from {
        Some(f) => format!("Reading {}…", f),
        None => "Downloading the list of known vulnerable and malicious drivers from www.loldrivers.io…".to_string(),
    });
    let p = Arc::new(ScanProgress::new());
    let msg = with_progress(&p, true, || crate::loldrivers::update(from.as_deref(), &p)).map_err(Fail::Error)?;
    say(&msg);
    Ok(())
}

/// Says whether a newer version of DeltaScope is out, as GitHub tells it.
fn check_update(a: &mut Args) -> Result<(), Fail> {
    a.no_unknown_options()?;
    if !a.0.is_empty() {
        return Err(Fail::Usage(format!("check-update takes no argument: {}", a.0.join(" "))));
    }
    say("Asking GitHub for the latest version of DeltaScope…");
    let latest = update::latest().map_err(|e| Fail::Error(format!("Cannot check for a new version: {}", e)))?;
    let current = update::current();
    if latest > current {
        say(&format!("DeltaScope {} is out (this one is {}): {}", update::text(latest), update::text(current), update::release_page(latest)));
    } else {
        say(&format!("No newer version: the latest is DeltaScope {} (this one is {}).", update::text(latest), update::text(current)));
    }
    Ok(())
}

/// Saves the code found in the memory of processes, given by process ID or program file name.
fn save_memory(a: &mut Args) -> Result<(), Fail> {
    let out = a.value("--out")?;
    a.no_unknown_options()?;
    if a.0.is_empty() {
        return Err(Fail::Usage("save-memory needs a process ID or a program file name (svchost.exe).".into()));
    }
    if !win::is_admin() {
        return Err(Fail::Error("administrator rights are needed: run DeltaScope-cli from a terminal opened as administrator".into()));
    }
    let running = crate::scan::system::process_list();
    // (process ID, file name of its program)
    let mut targets: Vec<(u32, String)> = Vec::new();
    for arg in &a.0 {
        let name = crate::model::path_file_name(arg);
        let found: Vec<&(u32, u32, String)> = match arg.parse::<u32>() {
            Ok(pid) => running.iter().filter(|p| p.0 == pid).collect(),
            Err(_) => running
                .iter()
                .filter(|p| p.2.eq_ignore_ascii_case(name) || p.2.rsplit_once('.').is_some_and(|(stem, ext)| ext.eq_ignore_ascii_case("exe") && stem.eq_ignore_ascii_case(name)))
                .collect(),
        };
        if found.is_empty() {
            say(&format!("No running process matches {}.", arg));
        }
        for p in found {
            if !targets.iter().any(|t| t.0 == p.0) {
                targets.push((p.0, p.2.clone()));
            }
        }
    }
    if targets.is_empty() {
        return Err(Fail::Error(format!("no running process matches {}", a.0.join(" "))));
    }
    let folder = std::path::PathBuf::from(absolute(&out.unwrap_or_else(|| format!("Saved code {}", win::format_filetime_compact(win::filetime_now())))));
    let (mut files, mut bytes, mut failed) = (0usize, 0u64, 0usize);
    for (pid, exe) in &targets {
        let dir = folder.join(format!("{} {}", exe, pid));
        match crate::scan::memdump::save(*pid, &dir) {
            Ok(s) => {
                if s.files.is_empty() && s.missed.is_empty() {
                    say(&format!("{} (process {}): no code to save was found in this process now.", exe, pid));
                    continue;
                }
                say(&format!("{} (process {}): {}, {}, in {}", exe, pid, text::plural(s.files.len() as u64, "file"), text::size(s.bytes()), s.folder.display()));
                for f in &s.files {
                    say(&format!("  {:<60} {:>9}  {}", f.name, text::size(f.size), f.what));
                }
                for m in &s.missed {
                    say(&format!("  Not saved, or not whole: {}", m));
                }
                files += s.files.len();
                bytes += s.bytes();
            }
            Err(e) => {
                say(&format!("{} (process {}): {}", exe, pid, e));
                failed += 1;
            }
        }
    }
    if failed == targets.len() {
        return Err(Fail::Error("nothing could be saved".into()));
    }
    if files > 0 {
        say(&format!("{} ({}) saved in {}, listed with their SHA-256 in each folder's \"{}\".", text::plural(files as u64, "file"), text::size(bytes), folder.display(), crate::scan::memdump::INDEX));
    }
    Ok(())
}

fn list(a: &mut Args) -> Result<(), Fail> {
    let dir = a.value("--out")?.unwrap_or_else(settings::snapshot_dir);
    a.no_unknown_options()?;
    let list = settings::list_snapshots(&dir);
    say(&format!("{} in {}", text::plural(list.len() as u64, "snapshot"), dir));
    for h in &list {
        say(&format!(
            "  {}  {:<40} {:>12} files {:>12} reg. values  {:>9}  {}",
            win::format_filetime(h.created).get(..16).unwrap_or(""),
            text::cut(&h.name, 40),
            text::num(h.file_count),
            text::num(h.value_count),
            text::size(h.file_size),
            crate::model::path_file_name(&h.file_path)
        ));
    }
    Ok(())
}

fn csv_field(s: &str) -> String {
    if s.contains(['"', ',', '\n', '\r', ';']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn live_kind(k: LiveKind) -> &'static str {
    match k {
        LiveKind::Added => "Added",
        LiveKind::Modified => "Modified",
        LiveKind::Deleted => "Deleted",
        LiveKind::Renamed => "Renamed",
        LiveKind::Info => "Info",
    }
}

fn monitor(a: &mut Args) -> Result<(), Fail> {
    let mut o = MonitorOptions { file_roots: a.values("--root")?, ..Default::default() };
    o.exclude.push(settings::snapshot_dir());
    o.files = !a.flag("--no-files");
    o.registry = !a.flag("--no-registry");
    o.system = !a.flag("--no-system");
    o.programs = !a.flag("--no-programs");
    o.reads = a.flag("--reads");
    if let Some(mode) = a.value("--id-alerts")? {
        o.id_alerts =
            crate::id_access::Alerts::parse(&mode).ok_or_else(|| Fail::Usage("Expected --id-alerts off, denied or all.".into()))?;
        if !o.reads || !o.registry {
            return Err(Fail::Usage("--id-alerts needs --reads with Registry enabled.".into()));
        }
    }
    let activity = a.value("--activity")?;
    o.network = activity.is_some();
    if activity.is_some() {
        let interval = a
            .value("--interval-ms")?
            .unwrap_or_else(|| "500".into())
            .parse()
            .ok()
            .filter(|n| crate::activity::INTERVALS.contains(n))
            .ok_or_else(|| Fail::Usage("Invalid sampling interval".into()))?;
        let mut config = crate::activity::Config {
            interval,
            regions: a.flag("--regions"),
            ..Default::default()
        };
        if let Some(ms) = a.value("--id-window-ms")? {
            if !o.reads || !o.registry {
                return Err(Fail::Usage("--id-window-ms needs --reads with Registry enabled.".into()));
            }
            config.id_window_ms = ms
                .parse()
                .ok()
                .filter(|v| (1000..=30000).contains(v))
                .ok_or_else(|| Fail::Usage("Expected --id-window-ms between 1000 and 30000.".into()))?;
        }
        o.activity = Some(config);
    }
    let programs = ProgramFilter::from_lists(&a.values("--program")?, &a.values("--hide-program")?);
    if !o.programs && !programs.is_empty() {
        return Err(Fail::Usage("--program and --hide-program need the program of each change: leave out --no-programs.".into()));
    }
    if !o.programs && o.reads {
        return Err(Fail::Usage("--reads needs the event trace: leave out --no-programs.".into()));
    }
    if !a.flag("--no-copies") {
        o.vault = Some(Settings::load().vault());
    }
    let include_noise = a.flag("--include-noise");
    let log = a.value("--log")?;
    let by_program = a.value("--by-program")?;
    let duration = match a.value("--duration")? {
        Some(d) => Some(Duration::from_secs_f64(d.parse::<f64>().map_err(|_| Fail::Usage(format!("Not a number: {}", d)))?)),
        None => None,
    };
    a.no_unknown_options()?;
    if !a.0.is_empty() {
        return Err(Fail::Usage(format!("Unexpected argument: {}", a.0[0])));
    }
    let mut log_file = match &log {
        Some(f) => {
            let f = absolute(f);
            let new = !std::path::Path::new(&f).exists();
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&f)
                .map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
            if new {
                let _ = file.write_all(b"\xEF\xBB\xBFTime,Action,Category,Path,Details,Noise,Reason,Signature,Program\r\n");
            }
            Some(file)
        }
        None => None,
    };
    if !o.files && !o.registry && !o.system && o.activity.is_none() {
        return Err(Fail::Usage("Nothing to watch.".into()));
    }
    let reads = o.reads;
    let mut m = Monitor::start(o);
    m.set_read_programs(&programs);
    say("Watching for changes (Ctrl+C to stop)…");
    let first_status = m.status();
    say(&first_status);
    if reads && m.reads().is_none() {
        say("File and ID reads require administrator rights.");
    }
    if !programs.is_empty() {
        say(&format!("Program filter: {}", programs.text()));
        if !m.programs_traced() {
            say(programs_unknown(&programs));
        }
    }
    let t = Instant::now();
    let mut ready_said = false;
    let (mut shown, mut hidden, mut left_out) = (0u64, 0u64, 0u64);
    let mut groups = byprogram::Groups::default();
    loop {
        if STOP.load(Ordering::Relaxed) || duration.is_some_and(|d| t.elapsed() >= d) {
            break;
        }
        if !ready_said && m.is_ready() {
            ready_said = true;
            // Said again once everything is watched, unless nothing changed (files only start at once)
            let status = m.status();
            if status != first_status {
                say(&status);
            }
        }
        match m.events().recv_timeout(Duration::from_millis(200)) {
            Ok(ev) => {
                if !programs.matches(&ev.change) {
                    left_out += 1;
                    continue;
                }
                print_event(&ev, include_noise, &mut shown, &mut hidden);
                if by_program.is_some() {
                    if let Some(change) = byprogram::Seen::of_event(&ev) {
                        groups.add(change, &programs);
                    }
                }
                if let Some(f) = log_file.as_mut() {
                    let c = &*crate::identity::shared(&ev.change);
                    let line = format!(
                        "{},{},{},{},{},{},{},{},{}\r\n",
                        win::format_filetime(ev.time),
                        live_kind(ev.kind),
                        csv_field(rules::label(&c.category)),
                        csv_field(&c.path),
                        csv_field(&c.summary),
                        if c.noise { "yes" } else { "" },
                        csv_field(&c.reason),
                        csv_field(&c.signer),
                        csv_field(c.program().unwrap_or(""))
                    );
                    let _ = f.write_all(line.as_bytes());
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            // Counters can be the only producer when changes and ETW are off.
            Err(_) if activity.is_some() => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    m.stop();
    if let (Some(path), Some(w)) = (activity, &m.activity) {
        let mut session = w.session.lock().unwrap();
        session.filter_programs(&programs);
        crate::activity::export::write(std::path::Path::new(&absolute(&path)), &session)
            .map_err(|e| Fail::Error(e.to_string()))?;
    }
    if let Some(r) = m.reads() {
        print_reads(&r.list(), &programs);
    }
    say(&format!(
        "Stopped after {:.0} s: {} shown{}{}.",
        t.elapsed().as_secs_f64(),
        text::plural(shown, "change"),
        if hidden > 0 { format!(", {} hidden as noise", text::num(hidden)) } else { String::new() },
        if left_out > 0 { format!(", {} left out by the program filter", text::num(left_out)) } else { String::new() }
    ));
    if let Some(f) = &by_program {
        let groups = groups.finish();
        let f = absolute(f);
        let source = format!("Live monitor, {}", text::duration(t.elapsed()));
        report::write_by_program_html(&groups, &source, &f).map_err(|e| Fail::Error(format!("{}: {}", f, e)))?;
        if let Some(w) = &m.activity {
            crate::activity::export::companion(&f, &w.session.lock().unwrap()).map_err(|e| Fail::Error(e.to_string()))?;
        }
        say(&format!("Changes by program: {}{}", f, untraced_note(&groups)));
    }
    Ok(())
}

/// Files read shown per program at the end of a watch, at most.
const READS_SHOWN: usize = 30;

/// The files read, per program (the programs the filter keeps), the most read first.
fn print_reads(list: &[crate::reads::Read], programs: &ProgramFilter) {
    let mut by_program: Vec<(&str, Vec<&crate::reads::Read>)> = Vec::new();
    for r in list.iter().filter(|r| programs.keeps_program(&r.program, Some(r.pid))) {
        match by_program.iter_mut().find(|(p, _)| *p == &*r.program) {
            Some((_, v)) => v.push(r),
            None => by_program.push((&r.program, vec![r])),
        }
    }
    say("");
    if by_program.is_empty() {
        say("Files read: none seen.");
        return;
    }
    say("Files read:");
    for (program, mut files) in by_program {
        files.sort_by_key(|r| std::cmp::Reverse(r.bytes));
        let total: u64 = files.iter().map(|r| r.bytes).sum();
        say(&format!("  {} ({} in {})", program, text::size(total), text::plural(files.len() as u64, "file")));
        for r in files.iter().take(READS_SHOWN) {
            let mark = if r.flagged { "! " } else { "  " };
            let what = r.kind.map(|k| format!("  · {}", k.what())).unwrap_or_default();
            say(&format!(
                "    {}{:>10} {:>7}  {} → {}  {}{}",
                mark,
                text::size(r.bytes),
                text::plural(r.count, "read"),
                win::format_time(r.first),
                win::format_time(r.last),
                r.path,
                what
            ));
        }
        if files.len() > READS_SHOWN {
            say(&format!("    … and {} more", text::plural((files.len() - READS_SHOWN) as u64, "file")));
        }
    }
}

fn print_event(ev: &LiveEvent, include_noise: bool, shown: &mut u64, hidden: &mut u64) {
    let c = &*crate::identity::shared(&ev.change);
    if c.noise && !include_noise {
        *hidden += 1;
        return;
    }
    // The monitor's own messages are not changes
    if ev.kind != LiveKind::Info {
        *shown += 1;
    }
    let count = if ev.count > 1 { format!(" (changed {} times)", ev.count) } else { String::new() };
    say(&format!(
        "{} {}{:<9}{:<24}{}{}",
        win::format_time_ms(ev.time),
        if c.sensitive { "! " } else { "  " },
        live_kind(ev.kind),
        text::cut(rules::label(&c.category), 23),
        c.path,
        count
    ));
    let mut extra = Vec::new();
    if !c.summary.is_empty() && ev.kind != LiveKind::Info {
        extra.push(text::cut(&c.summary, 160));
    }
    if c.sensitive {
        extra.push(c.reason.clone());
    }
    if !c.signer.is_empty() {
        extra.push(format!("Signature: {}", c.signer));
    }
    if let Some(p) = c.program() {
        extra.push(format!("By: {}", p));
    }
    if let Some((_, r)) = c.info.iter().find(|(k, _)| k == crate::model::RECOVERY) {
        extra.push(format!("Can be recovered from {}", r));
    }
    if !extra.is_empty() {
        say(&format!("                 {}", extra.join("  ·  ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn record_options_come_before_the_program() {
        let all = strings(&["--program", "msiexec.exe", "--hide-program", "svchost.exe", "--no-files", r"C:\setup.exe", "--program", "x"]);
        let (opts, program, args) = split_record_args(&all);
        assert_eq!(opts, strings(&["--program", "msiexec.exe", "--hide-program", "svchost.exe", "--no-files"]));
        assert_eq!(program.as_deref(), Some(r"C:\setup.exe"));
        // What follows the program is its own
        assert_eq!(args, strings(&["--program", "x"]));
    }

    #[test]
    fn by_program_belongs_to_the_recording_only_before_the_program() {
        let args = strings(&["--by-program", "report.html", "setup.exe", "--by-program", "arg"]);
        let (opts, program, tail) = split_record_args(&args);
        let mut options = Args(opts);
        let Ok(output) = output_options(&mut options, true) else { panic!("record rejected --by-program") };
        assert_eq!(output.by_program.as_deref(), Some("report.html"));
        assert!(options.0.is_empty());
        assert_eq!(program.as_deref(), Some("setup.exe"));
        assert_eq!(tail, strings(&["--by-program", "arg"]));
        assert!(matches!(by_program_cmd(&mut Args(strings(&["--csv", "--verbose"]))), Err(Fail::Usage(_))));
    }

    #[test]
    fn program_filter_needs_the_programs() {
        let mut a = Args(strings(&["--no-programs", "--hide-program", "svchost.exe"]));
        assert!(matches!(monitor(&mut a), Err(Fail::Usage(e)) if e.contains("--no-programs")));
    }
}
