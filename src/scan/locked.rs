//! Copies of files that Windows keeps open (registry hives, databases), made in a temporary folder
//! of their own that is deleted afterwards, so that they can be opened with the usual Windows
//! functions without touching the originals: nothing is ever written next to them.
//!
//! A file is first read through Windows, which works when the program that keeps it open shares
//! it for reading. Otherwise, with administrator rights, its clusters are read from the volume
//! (`mft::copy_locked_file`, local NTFS drives only).

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Windows errors that mean another program keeps the file open without sharing it.
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;

/// A temporary folder, deleted with everything in it when dropped.
pub struct TempFolder {
    path: PathBuf,
}

impl TempFolder {
    /// A new empty folder "%TEMP%\DeltaScope-<what>-<process id>-<n>".
    pub fn new(what: &str) -> Result<TempFolder, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("DeltaScope-{}-{}-{}", what, std::process::id(), n));
        // A folder left by an earlier process with the same id
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).map_err(|e| format!("cannot create a temporary folder: {}", e))?;
        Ok(TempFolder { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of a file in the folder.
    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        // A registry hive or a database just closed can keep its files a moment longer
        for _ in 0..20 {
            match std::fs::remove_dir_all(&self.path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(100)),
                _ => return,
            }
        }
    }
}

/// How a copy was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Copied {
    /// Through Windows: the program that keeps the file open shares it.
    Shared,
    /// From the clusters of the volume.
    Raw,
}

/// Copies `src` to `dst` (a file in a temporary folder), through Windows when the file can be
/// opened, from the volume otherwise.
pub fn copy_file(src: &Path, dst: &Path) -> Result<Copied, String> {
    match copy_shared(src, dst) {
        Ok(()) => Ok(Copied::Shared),
        Err(e) if matches!(e.raw_os_error(), Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)) => {
            copy_raw(src, dst)?;
            Ok(Copied::Raw)
        }
        Err(e) => Err(format!("{}: {}", src.display(), e)),
    }
}

/// Copies a file from the clusters of its volume (administrator rights needed).
pub fn copy_raw(src: &Path, dst: &Path) -> Result<u64, String> {
    let out = File::create(dst).map_err(|e| format!("{}: {}", dst.display(), e))?;
    let mut out = BufWriter::new(out);
    let n = super::mft::copy_locked_file(&src.to_string_lossy(), &mut out)?;
    out.flush().map_err(|e| format!("{}: {}", dst.display(), e))?;
    Ok(n)
}

/// Opened sharing reading, writing and deleting with the program that keeps it open (the
/// default of the standard library on Windows).
fn copy_shared(src: &Path, dst: &Path) -> io::Result<()> {
    let mut input = File::open(src)?;
    let mut out = BufWriter::new(File::create(dst)?);
    io::copy(&mut input, &mut out)?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_folders_are_deleted() {
        let dir = TempFolder::new("test").unwrap();
        let path = dir.path().to_path_buf();
        std::fs::write(dir.file("a.txt"), b"x").unwrap();
        assert_eq!(copy_file(&dir.file("a.txt"), &dir.file("b.txt")).unwrap(), Copied::Shared);
        assert_eq!(std::fs::read(dir.file("b.txt")).unwrap(), b"x");
        assert!(copy_file(&dir.file("missing.txt"), &dir.file("c.txt")).is_err());
        drop(dir);
        assert!(!path.exists());
    }

    /// The registry hive of the account running the tests is always open without sharing: as
    /// administrator, it is copied from the volume.
    #[test]
    fn locked_files_of_this_pc() {
        let Some(profile) = std::env::var_os("USERPROFILE") else { return };
        let hive = Path::new(&profile).join("NTUSER.DAT");
        let dir = TempFolder::new("test").unwrap();
        let started = std::time::Instant::now();
        match copy_file(&hive, &dir.file("hive")) {
            Ok(how) => {
                let data = std::fs::read(dir.file("hive")).unwrap();
                println!("NTUSER.DAT copied ({:?}): {} bytes in {:?}", how, data.len(), started.elapsed());
                assert_eq!(&data[..4], b"regf");
            }
            Err(e) => {
                println!("NTUSER.DAT not copied: {}", e.replace(&*profile.to_string_lossy(), "<profile>"));
                assert!(!crate::win::is_admin(), "an administrator can copy a locked file");
            }
        }
        // A file that does not change: the copy from the volume is the same as the file
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = Path::new(&windir).join(r"System32\notepad.exe");
        if crate::win::is_admin() && notepad.exists() {
            let started = std::time::Instant::now();
            match copy_raw(&notepad, &dir.file("notepad")) {
                Ok(n) => {
                    println!("notepad.exe copied from the volume: {} bytes in {:?}", n, started.elapsed());
                    assert_eq!(std::fs::read(dir.file("notepad")).unwrap(), std::fs::read(&notepad).unwrap());
                }
                // Windows compresses some of its own files (CompactOS)
                Err(e) => println!("notepad.exe not copied from the volume: {}", e.replace(&windir, "<windows>")),
            }
        }
    }
}
