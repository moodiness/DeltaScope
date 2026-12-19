//! Saved credentials: the entries of Credential Manager (Control Panel > Credential Manager,
//! `cmdkey /list`) of the account DeltaScope runs as: the passwords Windows keeps for Remote
//! Desktop, shared folders and other PCs ("Windows credentials"), and those programs keep for
//! themselves ("Generic credentials"). Attackers save a credential to reach other PCs with it.
//!
//! Read with CredEnumerateW, without administrator rights: target, type, user name, persistence,
//! when it was last written and comment. The secret itself (CredentialBlob) is never copied,
//! kept nor shown: the buffer Windows returns is freed as soon as the other fields are read.
//! Windows gives each account only its own credentials, so other accounts' are never read.

use std::ptr::{null, null_mut};

use windows_sys::Win32::Security::Credentials::{
    CredEnumerateW, CredFree, CREDENTIALW, CRED_ENUMERATE_ALL_CREDENTIALS, CRED_PERSIST_ENTERPRISE,
    CRED_PERSIST_LOCAL_MACHINE, CRED_PERSIST_SESSION, CRED_TYPE_DOMAIN_CERTIFICATE, CRED_TYPE_DOMAIN_EXTENDED,
    CRED_TYPE_DOMAIN_PASSWORD, CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, CRED_TYPE_GENERIC, CRED_TYPE_GENERIC_CERTIFICATE,
};

use crate::model::{Change, ChangeKind, SysItem, SEP, UNREADABLE};
use crate::win::{self, from_wide_ptr};

/// Credentials read at most.
const MAX_CREDENTIALS: usize = 10_000;

pub const TYPE: &str = "Type";
pub const USER: &str = "User name";
pub const PERSISTENCE: &str = "Kept";
pub const LAST_WRITTEN: &str = "Last written";
pub const ACCOUNT: &str = "Account";

/// One credential, as Windows describes it (never its secret).
#[derive(Clone, Debug, Default)]
pub struct Credential {
    pub kind: u32,
    pub target: String,
    pub user: String,
    pub persist: u32,
    /// FILETIME (UTC)
    pub written: u64,
    pub comment: String,
    pub alias: String,
}

/// Every credential of the account DeltaScope runs as, keyed "<kind> > <target>".
pub fn items() -> Vec<SysItem> {
    let account = super::recent::current_account();
    match read() {
        Ok(list) => list.iter().map(|c| item(c, &account)).collect(),
        Err(e) => {
            let mut it = SysItem::new("credentials", UNREADABLE);
            it.set("Reason", e);
            vec![it]
        }
    }
}

/// The credentials of the current account. An account without any is not an error.
fn read() -> Result<Vec<Credential>, String> {
    const ERROR_NOT_FOUND: u32 = 1168;
    let mut count = 0u32;
    let mut list: *mut *mut CREDENTIALW = null_mut();
    // SAFETY: CredEnumerateW fills `count` and `list`; the array and every credential in it stay
    // valid until CredFree, and only the text fields are read from them (never CredentialBlob).
    unsafe {
        if CredEnumerateW(null(), CRED_ENUMERATE_ALL_CREDENTIALS, &mut count, &mut list) == 0 {
            let e = win::last_error();
            return if e == ERROR_NOT_FOUND { Ok(Vec::new()) } else { Err(win::error_message(e)) };
        }
        let mut out = Vec::with_capacity((count as usize).min(MAX_CREDENTIALS));
        for i in 0..(count as usize).min(MAX_CREDENTIALS) {
            let c = *list.add(i);
            if c.is_null() {
                continue;
            }
            let c = &*c;
            out.push(Credential {
                kind: c.Type,
                target: from_wide_ptr(c.TargetName),
                user: from_wide_ptr(c.UserName),
                persist: c.Persist,
                written: win::ft_to_u64(&c.LastWritten),
                comment: from_wide_ptr(c.Comment),
                alias: from_wide_ptr(c.TargetAlias),
            });
        }
        CredFree(list as *const _);
        Ok(out)
    }
}

/// Short name of a type, used in keys: what Credential Manager shows them under.
fn kind_name(kind: u32) -> &'static str {
    match kind {
        CRED_TYPE_GENERIC => "Generic",
        CRED_TYPE_DOMAIN_PASSWORD => "Windows",
        CRED_TYPE_DOMAIN_CERTIFICATE => "Windows certificate",
        CRED_TYPE_DOMAIN_VISIBLE_PASSWORD => "Windows visible password",
        CRED_TYPE_GENERIC_CERTIFICATE => "Generic certificate",
        CRED_TYPE_DOMAIN_EXTENDED => "Windows extended",
        _ => "Other",
    }
}

fn kind_text(kind: u32) -> String {
    match kind {
        CRED_TYPE_GENERIC => "Generic credential (kept by a program for itself)".into(),
        CRED_TYPE_DOMAIN_PASSWORD => "Windows credential (password used to sign in to another PC or server)".into(),
        CRED_TYPE_DOMAIN_CERTIFICATE => "Windows credential (certificate used to sign in to another PC or server)".into(),
        CRED_TYPE_DOMAIN_VISIBLE_PASSWORD => "Windows credential (password readable by programs)".into(),
        CRED_TYPE_GENERIC_CERTIFICATE => "Generic credential (certificate)".into(),
        CRED_TYPE_DOMAIN_EXTENDED => "Windows credential (extended)".into(),
        k => format!("Type {}", k),
    }
}

fn persist_text(p: u32) -> &'static str {
    match p {
        CRED_PERSIST_SESSION => "until sign-out",
        CRED_PERSIST_LOCAL_MACHINE => "on this PC",
        CRED_PERSIST_ENTERPRISE => "on this PC and roaming with the account",
        _ => "not saved",
    }
}

/// The item of a credential. Credentials kept until sign-out come and go: their changes are noise.
pub fn item(c: &Credential, account: &str) -> SysItem {
    let mut it = SysItem::new("credentials", format!("{}{}{}", kind_name(c.kind), SEP, c.target));
    it.noise = c.persist == CRED_PERSIST_SESSION;
    it.set(TYPE, kind_text(c.kind));
    it.set(USER, c.user.as_str());
    it.set(PERSISTENCE, persist_text(c.persist));
    if c.written != 0 {
        it.set(LAST_WRITTEN, win::format_filetime(c.written));
    }
    it.set("Comment", c.comment.as_str());
    it.set("Target alias", c.alias.as_str());
    it.set(ACCOUNT, account);
    it
}

/// A credential used to sign in to other PCs: a Windows credential (domain type), Remote Desktop
/// ones included.
fn is_windows(it: &SysItem) -> bool {
    it.key.starts_with(&format!("Windows{}", SEP)) || it.key.starts_with(&format!("Windows certificate{}", SEP))
}

fn target(it: &SysItem) -> &str {
    it.key.split_once(SEP).map_or(&it.key, |x| x.1)
}

/// Why a new credential deserves a look: one for Remote Desktop, or for signing in to another PC
/// or server. Generic ones (kept by programs for themselves) are left alone: programs add them
/// all the time.
pub fn change_reason(c: &Change) -> Option<&'static str> {
    let it = c.new_item.as_ref()?;
    if c.kind != ChangeKind::Added || it.noise || it.key == UNREADABLE {
        return None;
    }
    if target(it).to_ascii_uppercase().starts_with("TERMSRV/") {
        Some("New saved Remote Desktop credential (attackers save credentials to reach other PCs)")
    } else if is_windows(it) {
        Some("New saved credential for another PC or server (attackers save credentials to reach other PCs)")
    } else {
        None
    }
}

/// When the two snapshots were taken by different accounts, each read only its own credentials:
/// they are left out of both. True when something was left out.
pub fn drop_other_account(user_a: &str, user_b: &str, sa: &mut Vec<SysItem>, sb: &mut Vec<SysItem>) -> bool {
    if user_a.eq_ignore_ascii_case(user_b) {
        return false;
    }
    let had = sa.iter().chain(sb.iter()).any(|i| i.category == "credentials");
    sa.retain(|i| i.category != "credentials");
    sb.retain(|i| i.category != "credentials");
    had
}

/// What to do by hand to undo a new credential.
pub fn undo_note(c: &Change) -> Option<String> {
    let it = c.new_item.as_ref()?;
    (c.kind == ChangeKind::Added && it.key != UNREADABLE).then(|| {
        format!("Saved credentials: {} was added: remove it in Credential Manager, or with cmdkey /delete:{}", c.path, target(it))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn credential(kind: u32, target: &str, persist: u32) -> SysItem {
        let c = Credential { kind, target: target.into(), user: r"CONTOSO\bob".into(), persist, written: 133_000_000_000_000_000, ..Default::default() };
        item(&c, "Bob")
    }

    fn added(it: &SysItem) -> Change {
        crate::compare::sys_change(it, ChangeKind::Added)
    }

    #[test]
    fn credentials_become_items() {
        let rdp = credential(CRED_TYPE_DOMAIN_PASSWORD, "TERMSRV/server01", CRED_PERSIST_ENTERPRISE);
        assert_eq!(rdp.key, "Windows > TERMSRV/server01");
        assert_eq!(rdp.get(USER), Some(r"CONTOSO\bob"));
        assert_eq!(rdp.get(PERSISTENCE), Some("on this PC and roaming with the account"));
        assert!(rdp.get(LAST_WRITTEN).is_some_and(|t| t.len() == 19));
        assert!(!rdp.props.keys().any(|k| k.to_lowercase().contains("secret") || k.to_lowercase().contains("password")));
        assert_eq!(target(&rdp), "TERMSRV/server01");
        let session = credential(CRED_TYPE_GENERIC, "MicrosoftAccount:token", CRED_PERSIST_SESSION);
        assert!(session.noise);
        assert_eq!(session.key, "Generic > MicrosoftAccount:token");
    }

    #[test]
    fn points_of_interest() {
        let rdp = credential(CRED_TYPE_DOMAIN_PASSWORD, "TERMSRV/server01", CRED_PERSIST_LOCAL_MACHINE);
        let share = credential(CRED_TYPE_DOMAIN_PASSWORD, "fileserver", CRED_PERSIST_LOCAL_MACHINE);
        let generic = credential(CRED_TYPE_GENERIC, "git:https://github.com", CRED_PERSIST_LOCAL_MACHINE);
        let session = credential(CRED_TYPE_DOMAIN_PASSWORD, "server02", CRED_PERSIST_SESSION);
        assert!(change_reason(&added(&rdp)).is_some_and(|r| r.contains("Remote Desktop")));
        assert!(change_reason(&added(&share)).is_some_and(|r| r.contains("another PC")));
        assert!(change_reason(&added(&generic)).is_none());
        assert!(change_reason(&added(&session)).is_none());
        let mut modified = added(&rdp);
        modified.kind = ChangeKind::Modified;
        assert!(change_reason(&modified).is_none());
        // Present in a security check: never flagged by itself
        assert!(crate::rules::audit_reason(&added(&rdp)).is_none());
        let mut v = vec![added(&rdp), added(&generic)];
        crate::compare::classify(&mut v);
        assert!(v[0].sensitive && !v[1].sensitive);
        // Taken by two accounts: left out
        let (mut a, mut b) = (vec![rdp.clone()], vec![generic.clone()]);
        assert!(drop_other_account("bob", "alice", &mut a, &mut b) && a.is_empty() && b.is_empty());
        let (mut a, mut b) = (vec![rdp], vec![generic]);
        assert!(!drop_other_account("Bob", "bob", &mut a, &mut b) && a.len() == 1);
    }

    /// The credentials of the account the tests run as (counts only).
    #[test]
    fn credentials_of_this_pc() {
        let t = Instant::now();
        let items = items();
        let windows = items.iter().filter(|i| is_windows(i)).count();
        println!("{} saved credentials ({} Windows credentials) in {:.2?}", items.len(), windows, t.elapsed());
        // A logon session without a credential set (a service account) cannot be read: one marker
        if let Some(m) = items.iter().find(|i| i.key == UNREADABLE) {
            println!("not read: {:?}", m.get("Reason"));
            assert_eq!(items.len(), 1);
        }
        assert!(items.iter().all(|i| i.get("Comment").is_none_or(|c| c.len() < 4096)));
    }
}
