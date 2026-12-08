//! Uninstall aplikasi sampai bersih: bundle .app beserta sisa filenya di ~/Library.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::i18n::bi;
use crate::scan::{disk_usage, home, Action, Group, Item, Progress, Risk};
use crate::security::{plist_value, sh_quote};

/// Folder di ~/Library tempat aplikasi meninggalkan data, preferensi, cache, dan agent.
const LIBRARY_DIRS: &[&str] = &[
    "Application Support",
    "Application Scripts",
    "Caches",
    "Containers",
    "Cookies",
    "Group Containers",
    "HTTPStorages",
    "LaunchAgents",
    "Logs",
    "Preferences",
    "Preferences/ByHost",
    "Saved Application State",
    "WebKit",
];

struct App {
    path: PathBuf,
    name: String,
    id: String,
}

fn app_roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/Applications"), home().join("Applications")]
}

/// Semua .app di /Applications dan ~/Applications, termasuk satu tingkat subfolder (mis. "/Applications/Adobe X/").
fn installed() -> Vec<App> {
    let mut bundles = Vec::new();
    for root in app_roots() {
        let Ok(rd) = fs::read_dir(&root) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if !md.is_dir() {
                continue;
            }
            if p.extension().is_some_and(|x| x == "app") {
                bundles.push(p);
            } else if let Ok(sub) = fs::read_dir(&p) {
                bundles.extend(sub.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "app") && !p.is_symlink()));
            }
        }
    }
    bundles
        .into_iter()
        .filter_map(|path| {
            let id = plist_value(&path.join("Contents/Info.plist"), "CFBundleIdentifier", "raw")?;
            let name = path.file_stem()?.to_string_lossy().to_string();
            // Aplikasi bawaan Apple dilindungi sistem, dan aplikasi ini sendiri tidak boleh menghapus dirinya.
            (!id.starts_with("com.apple.") && id != "local.mac-cleaner").then_some(App { path, name, id })
        })
        .collect()
}

/// Apakah nama file di ~/Library milik aplikasi ini. `others` = bundle id aplikasi lain yang masih terpasang.
pub fn belongs(file: &str, name: &str, id: &str, others: &[String]) -> bool {
    let f = file.to_lowercase();
    let owns = |id: &str| {
        let id = id.to_lowercase();
        f == id || f.starts_with(&format!("{id}.")) || f.ends_with(&format!(".{id}"))
    };
    if owns(id) {
        // com.google.Chrome tidak boleh ikut menghapus data com.google.Chrome.canary yang masih terpasang.
        let longer = others.iter().any(|o| o.len() > id.len() && o.to_lowercase().starts_with(&id.to_lowercase()) && owns(o));
        return !longer;
    }
    name.len() >= 3 && file == name
}

fn leftovers(app: &App, others: &[String]) -> Vec<PathBuf> {
    let lib = home().join("Library");
    let mut out = Vec::new();
    for d in LIBRARY_DIRS {
        let Ok(rd) = fs::read_dir(lib.join(d)) else { continue };
        for e in rd.flatten() {
            if belongs(&e.file_name().to_string_lossy(), &app.name, &app.id, others) {
                out.push(e.path());
            }
        }
    }
    out
}

fn kind(p: &Path) -> String {
    let lib = home().join("Library");
    p.parent().and_then(|d| d.strip_prefix(&lib).ok()).map(|d| d.display().to_string()).unwrap_or_default()
}

pub fn items(prog: &Progress) -> Vec<Item> {
    let apps = installed();
    let ids: Vec<String> = apps.iter().map(|a| a.id.clone()).collect();
    let mut out: Vec<Item> = apps
        .iter()
        .map(|a| {
            let left = leftovers(a, &ids);
            let mut kinds: Vec<String> = left.iter().map(|p| kind(p)).collect();
            kinds.sort();
            kinds.dedup();
            let note = if left.is_empty() {
                bi("Tidak ada sisa file di ~/Library.", "No leftover files in ~/Library.")
            } else {
                let k = kinds.join(", ");
                bi(format!("Aplikasi + {} sisa file: {k}.", left.len()), format!("App + {} leftover items: {k}.", left.len()))
            };
            Item { group: Group::Apps, label: a.name.clone(), path: Some(a.path.clone()), size: None, risk: Risk::Review, action: Action::Uninstall(left), note, checked: false }
        })
        .collect();
    std::thread::scope(|s| {
        let n = std::thread::available_parallelism().map_or(4, |n| n.get());
        let chunk = out.len().div_ceil(n).max(1);
        for part in out.chunks_mut(chunk) {
            s.spawn(|| {
                for it in part.iter_mut() {
                    let Action::Uninstall(left) = &it.action else { continue };
                    let app = it.path.as_deref().map_or(0, |p| disk_usage(p, prog));
                    it.size = Some(app + left.iter().map(|p| disk_usage(p, prog)).sum::<u64>());
                }
            });
        }
    });
    out
}

/// Pindahkan ke ~/.Trash dengan nama unik, supaya masih bisa dikembalikan sampai Trash dikosongkan.
fn trash(p: &Path, admin_ok: bool) -> Result<(), String> {
    let name = p.file_name().ok_or("tanpa nama")?.to_string_lossy().to_string();
    let mut dest = home().join(".Trash").join(&name);
    if fs::symlink_metadata(&dest).is_ok() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        dest = home().join(".Trash").join(format!("{stamp} {name}"));
    }
    match fs::rename(p, &dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        // Aplikasi App Store dimiliki root: pindahkan dengan izin admin.
        Err(e) if admin_ok && e.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::clean::admin(&format!("mv {} {}", sh_quote(&p.to_string_lossy()), sh_quote(&dest.to_string_lossy())))
        }
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn in_app_root(app: &Path) -> bool {
    let roots = app_roots();
    app.extension().is_some_and(|x| x == "app")
        && app.ancestors().skip(1).take(2).any(|a| roots.iter().any(|r| a == r))
}

pub fn uninstall(app: &Path, left: &[PathBuf]) -> Result<(), String> {
    if !in_app_root(app) {
        return Err(format!("ditolak demi keamanan: {}", app.display()));
    }
    let exe = format!("{}/Contents/MacOS/", app.display());
    if Command::new("pgrep").args(["-f", &exe]).output().is_ok_and(|o| o.status.success()) {
        return Err(format!("{} masih berjalan, tutup dulu", app.file_stem().unwrap_or_default().to_string_lossy()));
    }
    let lib = home().join("Library");
    let mut errors = Vec::new();
    for p in left {
        if !p.starts_with(&lib) || p.parent() == Some(lib.as_path()) {
            errors.push(format!("ditolak demi keamanan: {}", p.display()));
            continue;
        }
        if p.parent().is_some_and(|d| d.ends_with("LaunchAgents")) {
            let uid = unsafe { libc::getuid() };
            let _ = Command::new("launchctl").args(["bootout", &format!("gui/{uid}")]).arg(p).output();
        }
        if let Err(e) = trash(p, false) {
            errors.push(e);
        }
    }
    trash(app, true)?;
    match errors.len() {
        0 => Ok(()),
        n => Err(format!("aplikasi dihapus, tapi {n} sisa file gagal, mis. {}", errors[0])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_leftovers_by_bundle_id_and_name() {
        let others = vec!["com.google.Chrome".to_string(), "com.google.Chrome.canary".to_string()];
        let b = |f: &str| belongs(f, "Google Chrome", "com.google.Chrome", &others);
        assert!(b("com.google.Chrome"));
        assert!(b("com.google.Chrome.plist"));
        assert!(b("com.google.Chrome.savedState"));
        assert!(b("EQHXZ8M8AV.com.google.Chrome"));
        assert!(b("Google Chrome"));
        assert!(!b("com.google.Chrome.canary"));
        assert!(!b("com.google.Chrome.canary.plist"));
        assert!(!b("com.google.Keystone"));
        assert!(!belongs("Go", "Go", "com.x.go", &[]));
    }

    #[test]
    fn refuses_paths_outside_app_folders() {
        assert!(in_app_root(Path::new("/Applications/Slack.app")));
        assert!(in_app_root(Path::new("/Applications/Adobe/Photoshop.app")));
        assert!(!in_app_root(Path::new("/Applications")));
        assert!(!in_app_root(Path::new("/System/Applications/Notes.app")));
        assert!(!in_app_root(Path::new("/Applications/Slack.app/Contents/Helpers/x.app")));
        assert!(uninstall(Path::new("/Users/Shared/x.app"), &[]).is_err());
    }
}
