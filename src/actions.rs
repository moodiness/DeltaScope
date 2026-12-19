//! What the user can do from the window about a program: end one of its processes, or block its
//! network traffic in Windows Firewall (and lift that block). The window asks first, every time.

use windows::core::BSTR;
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
    NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIRECTION,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use crate::scan::system::ComGuard;
use crate::win;

/// Processes Windows cannot run without: ending one stops or restarts the PC.
const CRITICAL: &[&str] = &["csrss.exe", "wininit.exe", "smss.exe", "services.exe", "lsass.exe", "winlogon.exe", "system", "registry", "memory compression"];

/// The group DeltaScope's firewall rules belong to.
pub const RULE_GROUP: &str = "DeltaScope";

/// Why a process may not be ended from the window, if it may not.
pub fn cannot_end(pid: u32, image: &str) -> Option<&'static str> {
    let name = crate::etw::file_name(image).to_ascii_lowercase();
    if pid <= 4 || CRITICAL.contains(&name.as_str()) {
        Some("Windows needs this process: ending it would stop or restart the PC")
    } else if pid == std::process::id() {
        Some("This is DeltaScope itself")
    } else {
        None
    }
}

/// Ends a process. `started` (FILETIME, 0 if unknown) makes sure it is still the same process, not
/// a new one that got its process ID.
pub fn end_process(pid: u32, image: &str, started: u64) -> Result<(), String> {
    if let Some(why) = cannot_end(pid, image) {
        return Err(why.into());
    }
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(match win::last_error() {
                5 => "access denied: it belongs to another account or to Windows (administrator rights may help)".to_string(),
                87 => "it has already ended".to_string(),
                e => win::error_message(e),
            });
        }
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (z, z, z, z);
        let same = started == 0 || GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) == 0 || win::ft_to_u64(&c).abs_diff(started) < 20_000_000;
        let r = if !same {
            Err("it has already ended (another process now has its process ID)".to_string())
        } else if TerminateProcess(h, 1) == 0 {
            Err(win::error_message(win::last_error()))
        } else {
            Ok(())
        };
        CloseHandle(h);
        r
    }
}

fn rule_name(program: &str, dir: NET_FW_RULE_DIRECTION) -> String {
    format!("DeltaScope: block {} ({})", program, if dir == NET_FW_RULE_DIR_IN { "incoming" } else { "outgoing" })
}

fn policy() -> Result<INetFwPolicy2, String> {
    unsafe { CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(|e| format!("Windows Firewall did not answer: {}", e.message()))
}

/// Whether DeltaScope blocks this program in Windows Firewall.
pub fn is_blocked(program: &str) -> bool {
    let _com = ComGuard::new();
    let Ok(p) = policy() else { return false };
    let Ok(rules) = (unsafe { p.Rules() }) else { return false };
    unsafe { rules.Item(&BSTR::from(rule_name(program, NET_FW_RULE_DIR_OUT))) }.is_ok()
}

/// Blocks every connection of a program, outgoing and incoming, with two rules of Windows Firewall
/// (group "DeltaScope"). Needs administrator rights.
pub fn block_program(program: &str) -> Result<(), String> {
    if !win::is_admin() {
        return Err("administrator rights are needed to change the firewall rules".into());
    }
    if !program.contains('\\') {
        return Err("the full path of the program is not known".into());
    }
    let _com = ComGuard::new();
    let p = policy()?;
    unsafe {
        let rules = p.Rules().map_err(|e| e.message())?;
        for dir in [NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIR_IN] {
            let name = BSTR::from(rule_name(program, dir));
            if rules.Item(&name).is_ok() {
                continue;
            }
            let r: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).map_err(|e| e.message())?;
            r.SetName(&name).map_err(|e| e.message())?;
            r.SetDescription(&BSTR::from("Added from DeltaScope: blocks every connection of this program.")).map_err(|e| e.message())?;
            r.SetApplicationName(&BSTR::from(program)).map_err(|e| e.message())?;
            r.SetDirection(dir).map_err(|e| e.message())?;
            r.SetAction(NET_FW_ACTION_BLOCK).map_err(|e| e.message())?;
            r.SetProfiles(NET_FW_PROFILE2_ALL.0).map_err(|e| e.message())?;
            r.SetGrouping(&BSTR::from(RULE_GROUP)).map_err(|e| e.message())?;
            r.SetEnabled(VARIANT_TRUE).map_err(|e| e.message())?;
            rules.Add(&r).map_err(|e| format!("the rule could not be added: {}", e.message()))?;
        }
    }
    Ok(())
}

/// Removes the rules `block_program` added for a program. Needs administrator rights.
pub fn unblock_program(program: &str) -> Result<(), String> {
    if !win::is_admin() {
        return Err("administrator rights are needed to change the firewall rules".into());
    }
    let _com = ComGuard::new();
    let p = policy()?;
    unsafe {
        let rules = p.Rules().map_err(|e| e.message())?;
        for dir in [NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIR_IN] {
            let name = BSTR::from(rule_name(program, dir));
            // Several rules may share a name
            for _ in 0..16 {
                if rules.Item(&name).is_err() {
                    break;
                }
                rules.Remove(&name).map_err(|e| format!("the rule could not be removed: {}", e.message()))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_windows_needs_are_not_ended() {
        assert!(cannot_end(4, "System").is_some());
        assert!(cannot_end(700, r"C:\Windows\System32\lsass.exe").is_some());
        assert!(cannot_end(std::process::id(), r"C:\x\DeltaScope.exe").is_some());
        assert!(cannot_end(1234, r"C:\Windows\System32\notepad.exe").is_none());
        assert!(end_process(4, "System", 0).is_err());
    }

    /// Ends only a process this test started.
    #[test]
    fn ends_a_process_it_started() {
        let mut child = std::process::Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (_, _, created, _) = crate::proclog::details(pid);
        // Another start time: refused, the process lives on
        assert!(end_process(pid, r"C:\Windows\System32\PING.EXE", created + 100_000_000).is_err());
        assert!(child.try_wait().unwrap().is_none());
        end_process(pid, r"C:\Windows\System32\PING.EXE", created).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn rule_names() {
        assert_eq!(rule_name(r"C:\a\b.exe", NET_FW_RULE_DIR_OUT), r"DeltaScope: block C:\a\b.exe (outgoing)");
        assert_eq!(rule_name(r"C:\a\b.exe", NET_FW_RULE_DIR_IN), r"DeltaScope: block C:\a\b.exe (incoming)");
        if !win::is_admin() {
            assert!(block_program(r"C:\a\b.exe").unwrap_err().contains("administrator"));
        }
    }

    /// Lifts the test's block even when the test fails half-way.
    struct Unblock<'a>(&'a str);

    impl Drop for Unblock<'_> {
        fn drop(&mut self) {
            let _ = unblock_program(self.0);
        }
    }

    /// The rules of that name, read with PowerShell (another way in than DeltaScope's):
    /// "action|direction|enabled|group|program", one line each.
    fn rules_seen_by_powershell(name: &str) -> Vec<String> {
        let script = format!(
            "Get-NetFirewallRule -DisplayName '{}' -ErrorAction SilentlyContinue | ForEach-Object {{ \
             '{{0}}|{{1}}|{{2}}|{{3}}|{{4}}' -f $_.Action, $_.Direction, $_.Enabled, $_.Group, \
             ($_ | Get-NetFirewallApplicationFilter).Program }}",
            name.replace("'", "''")
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
    }

    /// Blocks a program in Windows Firewall and lifts the block: two rules added, read back, then
    /// removed. Needs administrator rights; the program is a copy of hostname.exe in a folder of
    /// its own, so no rule of the user's is touched.
    #[test]
    #[ignore]
    fn blocks_and_unblocks_a_program() {
        assert!(win::is_admin(), "needs administrator rights");
        let folder = std::env::temp_dir().join(format!("deltascope-firewall-test-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let exe = folder.join("deltascope-firewall-test.exe");
        std::fs::copy(r"C:\Windows\System32\hostname.exe", &exe).unwrap();
        let program = exe.to_string_lossy().to_string();
        assert!(!is_blocked(&program));
        let _guard = Unblock(&program);
        block_program(&program).unwrap();
        // A second time adds nothing
        block_program(&program).unwrap();
        assert!(is_blocked(&program));
        let _com = ComGuard::new();
        for (dir, word) in [(NET_FW_RULE_DIR_OUT, "Outbound"), (NET_FW_RULE_DIR_IN, "Inbound")] {
            let name = rule_name(&program, dir);
            unsafe {
                let r = policy().unwrap().Rules().unwrap().Item(&BSTR::from(name.as_str())).unwrap();
                assert_eq!(r.Action().unwrap(), NET_FW_ACTION_BLOCK);
                assert_eq!(r.Direction().unwrap(), dir);
                assert_eq!(r.Enabled().unwrap(), VARIANT_TRUE);
                assert_eq!(r.Profiles().unwrap(), NET_FW_PROFILE2_ALL.0);
                assert_eq!(r.Grouping().unwrap().display().to_string(), RULE_GROUP);
                assert!(r.ApplicationName().unwrap().display().to_string().eq_ignore_ascii_case(&program));
            }
            // The firewall's own commands see one rule, the same
            let seen = rules_seen_by_powershell(&name);
            assert_eq!(seen.len(), 1, "{} rules {}", seen.len(), word);
            assert_eq!(seen[0].to_lowercase(), format!("Block|{}|True|{}|{}", word, RULE_GROUP, program).to_lowercase(), "{}", word);
        }
        unblock_program(&program).unwrap();
        assert!(!is_blocked(&program));
        for dir in [NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIR_IN] {
            let name = rule_name(&program, dir);
            assert!(unsafe { policy().unwrap().Rules().unwrap().Item(&BSTR::from(name.as_str())) }.is_err());
            assert!(rules_seen_by_powershell(&name).is_empty());
        }
        let _ = std::fs::remove_dir_all(&folder);
        println!("blocked: 2 rules, read back the same by Windows Firewall and by PowerShell; block lifted: 0 rules left");
    }
}
