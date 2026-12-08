use crate::scan::{home, Action, Item};
use std::fs;
use std::path::Path;
use std::process::Command;

const PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Tolak path yang terlalu dangkal: salah hapus di sini fatal.
fn guard(p: &Path) -> Result<(), String> {
    let h = home();
    let top = ["Library", "Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music", "Applications", "Public"];
    let is_top = p.parent() == Some(h.as_path()) && p.file_name().is_some_and(|n| top.iter().any(|t| n == *t));
    let ok = p.is_absolute() && p != h && !is_top && p.components().count() >= 4 && (p.starts_with(&h) || p.starts_with("/Users/Shared"));
    if ok { Ok(()) } else { Err(format!("ditolak demi keamanan: {}", p.display())) }
}

fn remove(p: &Path) -> Result<(), String> {
    guard(p)?;
    let md = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
    // remove_dir_all tidak mengikuti symlink, jadi isi di luar folder tidak ikut terhapus.
    let r = if md.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) };
    match r {
        // Sebagian tool (mis. DotSlash) sengaja membuat foldernya read-only; isinya tidak bisa dihapus sampai foldernya bisa ditulis lagi.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && md.is_dir() => {
            make_dirs_writable(p);
            fs::remove_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))
        }
        r => r.map_err(|e| format!("{}: {e}", p.display())),
    }
}

/// Tambah izin tulis pemilik ke semua folder milik user di bawah `p`. Symlink tidak diikuti.
fn make_dirs_writable(p: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = unsafe { libc::getuid() };
    let mut stack = vec![p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(md) = fs::symlink_metadata(&dir) else { continue };
        if !md.is_dir() || md.uid() != uid {
            continue;
        }
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(md.mode() | 0o700));
        if let Ok(rd) = fs::read_dir(&dir) {
            stack.extend(rd.flatten().map(|e| e.path()));
        }
    }
}

fn shell(cmd: &str) -> Result<(), String> {
    let out = Command::new("/bin/sh").arg("-c").arg(cmd).env("PATH", PATH).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(err.lines().last().unwrap_or("gagal").to_string())
    }
}

/// Jalankan perintah shell dengan izin admin (macOS meminta password).
pub fn admin(cmd: &str) -> Result<(), String> {
    let script = format!("do shell script \"{}\" with administrator privileges", cmd.replace('\\', "\\\\").replace('"', "\\\""));
    shell(&format!("osascript -e '{}'", script.replace('\'', "'\\''")))
}

pub fn run(item: &Item) -> Result<(), String> {
    match &item.action {
        Action::Remove => remove(item.path.as_deref().ok_or("tanpa path")?),
        Action::RemoveContents => {
            let dir = item.path.as_deref().ok_or("tanpa path")?;
            guard(dir)?;
            let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let errors: Vec<String> = rd.flatten().filter_map(|e| remove(&e.path()).err()).collect();
            match errors.len() {
                0 => Ok(()),
                n => Err(format!("{n} isi gagal dihapus, mis. {}", errors[0])),
            }
        }
        Action::Shell(cmd) => shell(cmd),
        Action::AdminShell(cmd) => admin(cmd),
        Action::Quarantine => crate::security::quarantine(item.path.as_deref().ok_or("tanpa path")?),
        Action::Uninstall(left) => crate::apps::uninstall(item.path.as_deref().ok_or("tanpa path")?, left),
        Action::None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Group, Risk};

    fn it(p: &Path, action: Action) -> Item {
        Item { group: Group::System, label: String::new(), path: Some(p.into()), size: None, risk: Risk::Safe, action, note: String::new(), checked: true }
    }

    #[test]
    fn guard_rejects_shallow_paths() {
        assert!(guard(Path::new("/")).is_err());
        assert!(guard(&home()).is_err());
        assert!(guard(&home().join("Library")).is_err());
        assert!(guard(Path::new("/System/Library/Caches/x")).is_err());
        assert!(guard(&home().join("Library/Caches/x")).is_ok());
    }

    #[test]
    fn removes_read_only_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let base = home().join(format!("Library/Caches/mac-cleaner-ro-{}", std::process::id()));
        fs::create_dir_all(base.join("a/b")).unwrap();
        fs::write(base.join("a/b/f"), b"x").unwrap();
        for d in ["a/b", "a"] {
            fs::set_permissions(base.join(d), fs::Permissions::from_mode(0o555)).unwrap();
        }
        run(&it(&base, Action::Remove)).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn remove_contents_keeps_dir_and_symlink_target() {
        let base = home().join(format!("Library/Caches/mac-cleaner-test-{}", std::process::id()));
        let dir = base.join("dir");
        let outside = base.join("outside");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(dir.join("sub/f"), b"x").unwrap();
        fs::write(outside.join("keep"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();

        run(&it(&dir, Action::RemoveContents)).unwrap();
        let left = fs::read_dir(&dir).unwrap().count();
        let kept = outside.join("keep").exists();
        fs::remove_dir_all(&base).unwrap();
        assert_eq!(left, 0);
        assert!(kept, "symlink target must survive");
    }
}
