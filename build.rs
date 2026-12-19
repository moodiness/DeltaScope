// Embeds into the executables (DeltaScope.exe, DeltaScope-cli.exe and the test runners):
// - app.manifest (DPI awareness, long paths, Windows 10/11 compatibility), with the version of
//   Cargo.toml in place of @VERSION@ and the processor of the target (x64 or ARM64) in place of
//   @ARCH@;
// - into the programs, an icon and version information, when the Windows SDK resource compiler
//   (rc.exe) is found.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=build.rs");
    let target = env::var("TARGET").unwrap_or_default();
    if !target.contains("windows-msvc") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let source = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("app.manifest");
    let text = fs::read_to_string(&source).expect("cannot read app.manifest");
    assert!(
        text.contains("@VERSION@") && text.contains("@ARCH@"),
        "app.manifest: its version must be @VERSION@ and its processorArchitecture @ARCH@, which build.rs replaces"
    );
    let (a, b, c) = version();
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default().as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => panic!("app.manifest: no processorArchitecture for {}", other),
    };
    let manifest = out.join("app.manifest");
    let text = text.replace("@VERSION@", &format!("{}.{}.{}.0", a, b, c)).replace("@ARCH@", arch);
    fs::write(&manifest, text).expect("cannot write the manifest");
    // The tests run with the manifest of the programs
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
    println!("cargo:rustc-link-arg=/MANIFESTUAC:NO");

    let programs = [
        ("DeltaScope", "DeltaScope - sees everything that changes on Windows"),
        ("DeltaScope-cli", "DeltaScope console version - sees everything that changes on Windows"),
    ];
    for (bin, description) in programs {
        match resources(&out, bin, description) {
            Ok(res) => println!("cargo:rustc-link-arg-bin={}={}", bin, res.display()),
            Err(e) => println!("cargo:warning=No icon or version information embedded in {}: {}", bin, e),
        }
    }
}

/// The version of Cargo.toml: (major, minor, patch).
fn version() -> (u32, u32, u32) {
    let v: Vec<u32> = env::var("CARGO_PKG_VERSION").unwrap().split('.').filter_map(|p| p.parse().ok()).collect();
    (v.first().copied().unwrap_or(0), v.get(1).copied().unwrap_or(0), v.get(2).copied().unwrap_or(0))
}

/// The rc.exe of the newest Windows 10/11 SDK: the one made for this PC's processor (ARM64), else
/// the x64 one. Its .res files are the same whatever the processor of the programs.
fn find_rc() -> Option<PathBuf> {
    let base = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let host = if env::var("HOST").unwrap_or_default().starts_with("aarch64") { "arm64" } else { "x64" };
    let mut best: Option<(Vec<u32>, PathBuf)> = None;
    for e in fs::read_dir(base).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let ver: Vec<u32> = name.split('.').filter_map(|p| p.parse().ok()).collect();
        let rc = [host, "x64"].iter().map(|d| e.path().join(d).join("rc.exe")).find(|p| p.is_file());
        if let Some(rc) = rc.filter(|_| ver.len() == 4 && best.as_ref().is_none_or(|(v, _)| ver > *v)) {
            best = Some((ver, rc));
        }
    }
    best.map(|(_, p)| p)
}

/// The icon and version information of one program, compiled into a .res file for the linker.
fn resources(out: &Path, bin: &str, description: &str) -> Result<PathBuf, String> {
    let rc = find_rc().ok_or("rc.exe not found")?;
    let ico = out.join("app.ico");
    fs::write(&ico, icon_file(&[16, 20, 24, 32, 40, 48, 64, 128, 256])).map_err(|e| e.to_string())?;
    let (a, b, c) = version();
    let script = format!(
        r#"1 ICON "{ico}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "FileDescription", "{description}"
      VALUE "ProductName", "DeltaScope"
      VALUE "FileVersion", "{a}.{b}.{c}"
      VALUE "ProductVersion", "{a}.{b}.{c}"
      VALUE "OriginalFilename", "{bin}.exe"
      VALUE "InternalName", "{bin}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        ico = ico.display().to_string().replace('\\', "\\\\")
    );
    let rc_file = out.join(format!("{}.rc", bin));
    fs::write(&rc_file, script).map_err(|e| e.to_string())?;
    let res = out.join(format!("{}.res", bin));
    let status = Command::new(&rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res)
        .arg(&rc_file)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("rc.exe failed ({})", status));
    }
    Ok(res)
}

/// The application icon (a delta), drawn at the given sizes, as an .ico file with 32-bit images.
fn icon_file(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| dib(s, &draw(s))).collect();
    let mut f = Vec::new();
    f.extend_from_slice(&[0, 0, 1, 0]);
    f.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (s, img) in sizes.iter().zip(&images) {
        let d = if *s >= 256 { 0u8 } else { *s as u8 };
        f.extend_from_slice(&[d, d, 0, 0]);
        f.extend_from_slice(&1u16.to_le_bytes());
        f.extend_from_slice(&32u16.to_le_bytes());
        f.extend_from_slice(&(img.len() as u32).to_le_bytes());
        f.extend_from_slice(&offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        f.extend_from_slice(&img);
    }
    f
}

/// One icon image: BITMAPINFOHEADER, bottom-up BGRA pixels, then an empty AND mask.
fn dib(s: u32, rgba: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    for v in [40u32, s, s * 2] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&32u16.to_le_bytes());
    for _ in 0..6 {
        d.extend_from_slice(&0u32.to_le_bytes());
    }
    for y in (0..s).rev() {
        for x in 0..s {
            let i = ((y * s + x) * 4) as usize;
            d.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    let mask_row = (s.div_ceil(32) * 4) as usize;
    d.extend(std::iter::repeat_n(0u8, mask_row * s as usize));
    d
}

/// Same drawing as the window icon (src/gui/mod.rs), scaled to `n` pixels.
fn draw(n: u32) -> Vec<u8> {
    let k = n as f32 / 64.0;
    let (ax, ay, bx, by, cx, cy) = (32.0 * k, 6.0 * k, 4.0 * k, 58.0 * k, 60.0 * k, 58.0 * k);
    let edge = |px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32| (x1 - x0) * (py - y0) - (y1 - y0) * (px - x0);
    let inside = |px: f32, py: f32| {
        let (e0, e1, e2) = (edge(px, py, ax, ay, bx, by), edge(px, py, bx, by, cx, cy), edge(px, py, cx, cy, ax, ay));
        (e0 <= 0.0 && e1 <= 0.0 && e2 <= 0.0) || (e0 >= 0.0 && e1 >= 0.0 && e2 >= 0.0)
    };
    let mut rgba = vec![0u8; (n * n * 4) as usize];
    for y in 0..n {
        for x in 0..n {
            let mut cover = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) / 4.0;
                    let py = y as f32 + (sy as f32 + 0.5) / 4.0;
                    let (qx, qy) = ((px - 32.0 * k) * 1.9 + 32.0 * k, (py - 44.0 * k) * 1.9 + 44.0 * k);
                    if inside(px, py) && !inside(qx, qy) {
                        cover += 1;
                    }
                }
            }
            let i = ((y * n + x) * 4) as usize;
            let t = y as f32 / n as f32;
            rgba[i] = (40.0 + 30.0 * t) as u8;
            rgba[i + 1] = (150.0 + 60.0 * t) as u8;
            rgba[i + 2] = (250.0 - 40.0 * t) as u8;
            rgba[i + 3] = (cover as f32 / 16.0 * 255.0) as u8;
        }
    }
    rgba
}
