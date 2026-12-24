//! Little-endian PCAPNG 1.0, decimal 100 ns units. Only frames supplied by a
//! packet provider can reach this writer. Each rotated file is independently readable.
use super::*;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
// Reject UNC paths, mapped network drives and junctions resolving to remote
// storage. An ACL supplied to CreateDirectoryW is only effective on volumes
// supporting persistent ACLs.
pub(super) fn local_folder(dir: &Path) -> io::Result<()> {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::{
        Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW},
        System::SystemServices::FILE_PERSISTENT_ACLS,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    let invalid = || io::Error::other("Choose a local folder on a volume supporting file permissions");
    let drive = |dir: &Path| {
        let Some(Component::Prefix(prefix)) = dir.components().next() else { return Err(invalid()) };
        let (Prefix::Disk(c) | Prefix::VerbatimDisk(c)) = prefix.kind() else { return Err(invalid()) };
        let root = win::wide(&format!("{}:\\", c as char));
        if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
            return Err(invalid());
        }
        Ok(())
    };
    drive(dir)?;
    let canonical = dir.canonicalize()?;
    drive(&canonical)?;
    let mut root = vec![0u16; 32768];
    if unsafe { GetVolumePathNameW(win::wide(&canonical.to_string_lossy()).as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut flags = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 || flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(invalid());
    }
    Ok(())
}
pub fn private_folder(dir: &Path) -> io::Result<()> {
    local_folder(dir.parent().ok_or_else(|| io::Error::other("Missing capture parent folder"))?)?;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::*, SECURITY_ATTRIBUTES},
        Storage::FileSystem::CreateDirectoryW,
    };
    let sid = crate::etw::current_user_sid().ok_or_else(|| io::Error::other("Cannot restrict capture to current user"))?;
    let dacl = win::wide(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"));
    let path = win::wide(&dir.to_string_lossy());
    let mut sd = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let attr = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let result = if CreateDirectoryW(path.as_ptr(), &attr) == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
        LocalFree(sd);
        result
    }
}
const SHB: u32 = 0x0a0d0d0a;
fn start(kind: u32) -> Vec<u8> {
    [kind.to_le_bytes(), [0; 4]].concat()
}
fn put(b: &mut Vec<u8>, n: u32) {
    b.extend(n.to_le_bytes());
}
fn time(b: &mut Vec<u8>, utc: u64) {
    let t = utc.saturating_sub(UNIX_EPOCH_FT);
    put(b, (t >> 32) as u32);
    put(b, t as u32);
}
fn pad(b: &mut Vec<u8>) {
    b.resize(b.len().next_multiple_of(4), 0);
}
fn option(b: &mut Vec<u8>, kind: u16, v: &[u8]) {
    let v = &v[..v.len().min(65535)];
    b.extend(kind.to_le_bytes());
    b.extend((v.len() as u16).to_le_bytes());
    b.extend(v);
    pad(b);
}
fn finish(b: &mut Vec<u8>) {
    let n = (b.len() + 4) as u32;
    b[4..8].copy_from_slice(&n.to_le_bytes());
    put(b, n);
}
fn section() -> Vec<u8> {
    let mut b = start(SHB);
    put(&mut b, 0x1a2b3c4d);
    put(&mut b, 1);
    b.extend((-1i64).to_le_bytes());
    finish(&mut b);
    b
}
fn interface(link: u16, name: &str) -> Vec<u8> {
    let mut b = start(1);
    put(&mut b, link as u32);
    put(&mut b, 262144);
    option(&mut b, 2, name.as_bytes());
    option(&mut b, 9, &[7]);
    put(&mut b, 0);
    finish(&mut b);
    b
}
fn statistics(id: u32, count: u64, utc: u64) -> Vec<u8> {
    let mut b = start(5);
    put(&mut b, id);
    time(&mut b, utc);
    // isb_usrdeliv, only packets delivered to this file. System-wide loss is separate.
    option(&mut b, 8, &count.to_le_bytes());
    put(&mut b, 0);
    finish(&mut b);
    b
}
pub struct Writer {
    dir: PathBuf,
    name: String,
    file: Option<BufWriter<File>>,
    interfaces: Vec<(u16, u64)>,
    pub size: u64,
    pub parts: VecDeque<PathBuf>,
    limit: u64,
    rotate: bool,
    part: u64,
    last: u64,
    buffer: Vec<u8>,
    flushed: Instant,
}
impl Writer {
    pub fn rotations(&self) -> u64 {
        self.part.saturating_sub(1)
    }
    pub fn new(dir: PathBuf, name: String, limit: u64, rotate: bool) -> Self {
        Self {
            dir,
            name,
            file: None,
            interfaces: vec![],
            limit,
            size: 0,
            parts: VecDeque::new(),
            rotate,
            part: 0,
            last: 0,
            buffer: vec![],
            flushed: Instant::now(),
        }
    }
    fn begin(&mut self) -> io::Result<()> {
        self.part += 1;
        let path = self.dir.join(format!("packets-{:06}.pcapng", self.part));
        let mut f = BufWriter::with_capacity(256 * 1024, File::create_new(&path)?);
        self.parts.push_back(path);
        let b = section();
        f.write_all(&b)?;
        self.size = b.len() as u64;
        self.file = Some(f);
        self.interfaces.clear();
        Ok(())
    }
    pub fn close(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            for (i, &(_, count)) in self.interfaces.iter().enumerate() {
                let b = statistics(i as u32, count, self.last);
                f.write_all(&b)?;
                self.size += b.len() as u64;
            }
            f.flush()?;
        }
        Ok(())
    }
    pub fn flush(&mut self) -> io::Result<()> {
        if self.flushed.elapsed() >= Duration::from_millis(250) {
            if let Some(f) = &mut self.file {
                f.flush()?
            }
            self.flushed = Instant::now();
        }
        Ok(())
    }
    pub fn packet(&mut self, p: &Packet, n: usize, comment: &str) -> io::Result<bool> {
        if self.file.is_none() {
            self.begin()?;
        }
        let extra = if self.interfaces.iter().any(|(l, _)| *l == p.link) { 0 } else { interface(p.link, &self.name).len() };
        let required = (extra
            + 40
            + n.next_multiple_of(4)
            + comment.len().next_multiple_of(4)
            + 40 * (self.interfaces.len() + usize::from(extra > 0))) as u64;
        let segment = if self.rotate { self.limit / 2 } else { self.limit };
        if self.size + required > segment {
            self.close()?;
            if !self.rotate || required + 28 > segment {
                return Ok(false);
            }
            if self.parts.len() >= 2 {
                if let Some(old) = self.parts.front() {
                    std::fs::remove_file(old)?;
                }
                self.parts.pop_front();
            }
            self.begin()?;
        }
        let f = self.file.as_mut().unwrap();
        let id = match self.interfaces.iter().position(|(link, _)| *link == p.link) {
            Some(i) => i,
            None => {
                let b = interface(p.link, &self.name);
                f.write_all(&b)?;
                self.size += b.len() as u64;
                self.interfaces.push((p.link, 0));
                self.interfaces.len() - 1
            }
        };
        let b = &mut self.buffer;
        b.clear();
        put(b, 6);
        put(b, 0);
        put(b, id as u32);
        time(b, p.utc);
        put(b, n as u32);
        put(b, p.len);
        b.extend_from_slice(&p.data[..n]);
        pad(b);
        option(b, 1, comment.as_bytes());
        put(b, 0);
        finish(b);
        f.write_all(b)?;
        self.size += b.len() as u64;
        self.interfaces[id].1 += 1;
        self.last = p.utc;
        self.flush()?;
        Ok(true)
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
fn number(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
/// Read just the blocks produced above. Never manufacture packets, repack payloads,
/// or copy a partial trailing block if the source was interrupted.
pub fn subset(parts: &[PathBuf], target: &Path, accept: impl Fn(u64, u64) -> bool) -> io::Result<u64> {
    let mut out = BufWriter::new(File::create_new(target)?);
    let mut count = 0;
    for part in parts {
        let mut f = BufReader::new(File::open(part)?);
        let mut head = [0; 8];
        let mut block = vec![];
        let mut delivered = Vec::<(u64, u64)>::new();
        loop {
            if let Err(e) = f.read_exact(&mut head) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    break;
                }
                return Err(e);
            }
            let size = number(&head, 4) as usize;
            let kind = number(&head, 0);
            if !(12..=400000).contains(&size) || !size.is_multiple_of(4) {
                return Err(io::Error::other("Invalid PCAPNG length"));
            }
            block.resize(size, 0);
            block[..8].copy_from_slice(&head);
            if let Err(e) = f.read_exact(&mut block[8..]) {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    break;
                }
                return Err(e);
            }
            if number(&block, size - 4) as usize != size {
                return Err(io::Error::other("PCAPNG block length mismatch"));
            }
            match kind {
                SHB => out.write_all(&block)?,
                1 => {
                    out.write_all(&block)?;
                    delivered.push((0, 0));
                }
                6 if size >= 44 => {
                    let utc = ((number(&block, 12) as u64) << 32 | number(&block, 16) as u64).saturating_add(UNIX_EPOCH_FT);
                    let i = 28 + (number(&block, 20) as usize).next_multiple_of(4);
                    let Some(comment) = block.get(i + 4..size.saturating_sub(8)) else { continue };
                    let Some(id) = comment
                        .strip_prefix(b"flow=")
                        .and_then(|b| b.split(|c| *c == b' ').next())
                        .and_then(|v| std::str::from_utf8(v).ok())
                        .and_then(|s| s.parse::<u64>().ok())
                    else {
                        continue;
                    };
                    if accept(id, utc) {
                        let (n, last) =
                            delivered.get_mut(number(&block, 8) as usize).ok_or_else(|| io::Error::other("Missing PCAPNG interface"))?;
                        *n += 1;
                        *last = (*last).max(utc);
                        out.write_all(&block)?;
                        count += 1;
                    }
                }
                _ => {}
            }
        }
        // Emit statistics for the exported subset, never the counts of excluded flows.
        for (index, (n, last)) in delivered.into_iter().enumerate() {
            if n > 0 {
                out.write_all(&statistics(index as u32, n, last))?;
            }
        }
    }
    out.flush()?;
    Ok(count)
}
