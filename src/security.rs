//! Pemeriksaan keamanan heuristik: tempat persistence malware macOS, adware yang dikenal,
//! tanda ransomware, aplikasi yang ditolak Gatekeeper, program tak bertanda tangan,
//! profil konfigurasi, dan ClamAV bila terpasang.
//!
//! Ini bukan antivirus berbasis signature lengkap; XProtect bawaan macOS tetap bekerja.
//! Temuan tidak pernah dicentang otomatis dan "dihapus" dengan dipindah ke karantina.

use crate::i18n::bi;
use crate::scan::{home, Action, Group, Item, Progress, Risk};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Nama adware/malware macOS yang dikenal, dicocokkan ke nama LaunchAgent, folder, dan aplikasi.
const KNOWN_BAD: &[&str] = &[
    "pirrit", "genieo", "vsearch", "mughthesec", "bundlore", "shlayer", "installmac", "advancedmaccleaner", "mackeeper", "searchmine", "searchbaron",
    "safefinder", "weknow", "chumsearch", "spigot", "conduit", "crossrider", "adload", "silver sparrow", "silversparrow", "xcsset", "cimpli", "smartshoppingbuddy",
    "macsearch", "maxofferdeal", "searchpulse", "operativeupdater", "nextsearch",
];

/// Ekstensi yang dipakai ransomware untuk file hasil enkripsi.
const RANSOM_EXT: &[&str] = &[
    "encrypted", "locked", "crypt", "crypted", "crypz", "cerber", "locky", "zepto", "odin", "wncry", "wnry", "wcry", "ransom", "lockbit", "conti", "ryk", "djvu",
    "clop", "akira", "blackcat", "phobos", "makop", "darkside", "revil", "sodinokibi", "keranger",
];

/// Potongan nama file catatan tebusan.
const RANSOM_NOTE: &[&str] = &[
    "how_to_decrypt", "how-to-decrypt", "how_to_recover", "decrypt_instructions", "decrypt-files", "readme_for_decrypt", "restore_my_files", "restore-my-files",
    "recovery_instructions", "your_files_are_encrypted", "!!!_read_me", "_readme.txt", "help_decrypt", "read_me_to_decrypt",
];

#[derive(Debug, PartialEq)]
pub enum RansomHit {
    Encrypted,
    Note,
}

/// Dipanggil untuk tiap file saat menelusuri home.
pub fn ransom_kind(path: &Path) -> Option<RansomHit> {
    let name = path.file_name()?.to_str()?.to_lowercase();
    if RANSOM_NOTE.iter().any(|n| name.contains(n)) && [".txt", ".html", ".hta", ".rtf"].iter().any(|e| name.ends_with(e)) {
        return Some(RansomHit::Note);
    }
    let ext = path.extension()?.to_str()?.to_lowercase();
    RANSOM_EXT.contains(&ext.as_str()).then_some(RansomHit::Encrypted)
}

pub fn known_bad(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase();
    KNOWN_BAD.iter().copied().find(|n| t.contains(n))
}

/// Lokasi yang dipakai malware untuk menyembunyikan program yang dijalankan otomatis.
pub fn suspicious_location(p: &str) -> bool {
    let tmp = ["/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/tmp/", "/users/shared/", "/private/var/folders/", "/var/folders/"];
    let lower = p.to_lowercase();
    tmp.iter().any(|t| lower.starts_with(t)) || Path::new(p).components().any(|c| c.as_os_str().to_str().is_some_and(|s| s.starts_with('.') && s.len() > 1))
}

/// Biner dari lokasi sistem atau Homebrew dianggap tepercaya (Homebrew memakai tanda tangan ad-hoc).
fn trusted_location(p: &str) -> bool {
    ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/opt/homebrew/", "/usr/local/Cellar/", "/usr/local/opt/", "/usr/local/bin/", "/Library/Apple/"]
        .iter()
        .any(|t| p.starts_with(t))
}

#[derive(Debug, PartialEq)]
pub enum Sig {
    Apple,
    DeveloperId,
    AdHoc,
    Unsigned,
    Invalid,
}

pub fn signature(path: &Path) -> Sig {
    let Ok(out) = Command::new("codesign").arg("-dv").arg("--verbose=2").arg(path).output() else { return Sig::Unsigned };
    let info = String::from_utf8_lossy(&out.stderr);
    if info.contains("not signed at all") {
        return Sig::Unsigned;
    }
    let valid = Command::new("codesign").arg("--verify").arg(path).output().is_ok_and(|o| o.status.success());
    if !valid {
        return Sig::Invalid;
    }
    if info.contains("Signature=adhoc") {
        Sig::AdHoc
    } else if info.contains("Authority=Apple") && !info.contains("Developer ID") {
        Sig::Apple
    } else {
        Sig::DeveloperId
    }
}

fn is_macho(path: &Path) -> bool {
    let mut buf = [0u8; 4];
    use std::io::Read;
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut buf)).is_ok() && matches!(u32::from_be_bytes(buf), 0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe | 0xcafebabe)
}

pub(crate) fn plist_value(plist: &Path, key: &str, fmt: &str) -> Option<String> {
    let out = Command::new("plutil").args(["-extract", key, fmt, "-o", "-"]).arg(plist).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Kutip untuk /bin/sh.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn quarantine_dir() -> PathBuf {
    home().join("Library/Application Support/mac-cleaner/Quarantine")
}

fn threat(label: String, path: Option<PathBuf>, action: Action, note: String, risk: Risk) -> Item {
    Item { group: Group::Security, label, path, size: None, risk, action, note, checked: false }
}

fn rel(p: &Path) -> String {
    let h = home();
    p.strip_prefix(&h).map(|r| format!("~/{}", r.display())).unwrap_or_else(|_| p.display().to_string())
}

/// LaunchAgent/LaunchDaemon: tempat paling umum malware macOS menjalankan dirinya otomatis.
fn launch_items(out: &mut Vec<Item>) {
    let h = home();
    let dirs = [(h.join("Library/LaunchAgents"), false), (PathBuf::from("/Library/LaunchAgents"), true), (PathBuf::from("/Library/LaunchDaemons"), true)];
    for (dir, system) in dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for plist in rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "plist")) {
            let bin = plist_value(&plist, "Program", "raw").or_else(|| plist_value(&plist, "ProgramArguments.0", "raw")).unwrap_or_default();
            let args = plist_value(&plist, "ProgramArguments", "json").unwrap_or_default();
            let name = plist.file_name().unwrap().to_string_lossy().to_string();
            let all = format!("{name} {bin} {args}");
            let script = ["curl ", "base64", "eval ", "osascript -e", "| sh", "|sh", "python -c", "python3 -c"].iter().any(|k| args.to_lowercase().contains(k));
            let bin_path = Path::new(&bin);
            let sig = if bin.is_empty() || trusted_location(&bin) || !bin_path.exists() { None } else { Some(signature(bin_path)) };
            let unsigned = matches!(sig, Some(Sig::Unsigned | Sig::AdHoc | Sig::Invalid));

            let (risk, why_id, why_en) = if let Some(bad) = known_bad(&all) {
                (Risk::Threat, format!("Cocok dengan adware/malware yang dikenal ({bad})."), format!("Matches known adware/malware ({bad})."))
            } else if (suspicious_location(&bin) || script) && (unsigned || trusted_location(&bin)) {
                (Risk::Threat, format!("Menjalankan {} dari lokasi atau skrip mencurigakan.", short(&bin)), format!("Runs {} from a suspicious location or script.", short(&bin)))
            } else if matches!(sig, Some(Sig::Invalid)) {
                (Risk::Threat, "Tanda tangan programnya rusak atau diubah.".into(), "The program's signature is broken or was modified.".into())
            } else if unsigned {
                (Risk::Review, format!("Program {} tidak bertanda tangan developer.", short(&bin)), format!("Program {} has no developer signature.", short(&bin)))
            } else {
                continue;
            };
            let kind = if dir.ends_with("LaunchDaemons") { "LaunchDaemon" } else { "LaunchAgent" };
            // Matikan agent lalu pindahkan plist ke karantina; versi /Library butuh password admin.
            let q = quarantine_dir();
            let cmd = if system {
                let domain = if kind == "LaunchDaemon" { "system" } else { "gui/$(stat -f %u /dev/console)" };
                Action::AdminShell(format!("launchctl bootout {domain} {p} 2>/dev/null; mkdir -p {q} && mv {p} {q}/", p = sh_quote(&plist.to_string_lossy()), q = sh_quote(&q.to_string_lossy())))
            } else {
                Action::Shell(format!("launchctl bootout gui/$(id -u) {p} 2>/dev/null; mkdir -p {q} && mv {p} {q}/", p = sh_quote(&plist.to_string_lossy()), q = sh_quote(&q.to_string_lossy())))
            };
            out.push(threat(bi(format!("{kind}: {name}"), format!("{kind}: {name}")), Some(plist), cmd, bi(why_id, why_en), risk));
        }
    }
}

fn short(p: &str) -> String {
    Path::new(p).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.to_string())
}

/// Aplikasi yang ditolak Gatekeeper (tidak bertanda tangan/ternotarisasi) atau bernama adware.
fn apps(out: &mut Vec<Item>, prog: &Progress) {
    let mut list: Vec<PathBuf> = Vec::new();
    for dir in [PathBuf::from("/Applications"), home().join("Applications"), home().join("Downloads"), home().join("Desktop")] {
        if let Ok(rd) = fs::read_dir(&dir) {
            list.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "app")));
        }
    }
    let results: Vec<Option<Item>> = std::thread::scope(|s| {
        let chunks: Vec<_> = list.chunks(list.len().div_ceil(8).max(1)).collect();
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|app| {
                            prog.files.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let name = app.file_stem().unwrap().to_string_lossy().to_string();
                            // Aplikasi ini sendiri ditandatangani ad-hoc saat di-build lokal.
                            if name == "Mac Cleaner" {
                                return None;
                            }
                            let label = bi(format!("Aplikasi: {name}"), format!("App: {name}"));
                            let quarantine = Action::Quarantine;
                            if let Some(bad) = known_bad(&name) {
                                return Some(threat(label, Some(app.clone()), quarantine, bi(format!("Cocok dengan adware yang dikenal ({bad})."), format!("Matches known adware ({bad}).")), Risk::Threat));
                            }
                            let out = Command::new("spctl").args(["-a", "-vv", "-t", "exec"]).arg(app).output().ok()?;
                            if out.status.success() {
                                return None;
                            }
                            let why = String::from_utf8_lossy(&out.stderr).lines().find(|l| l.contains("source=")).map(|l| l.trim().replace("source=", "")).unwrap_or_default();
                            let note = bi(
                                format!("Ditolak Gatekeeper ({why}). Belum tentu berbahaya: aplikasi yang Anda build sendiri juga ditolak."),
                                format!("Rejected by Gatekeeper ({why}). Not necessarily harmful: apps you built yourself are rejected too."),
                            );
                            Some(threat(label, Some(app.clone()), quarantine, note, Risk::Review))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    out.extend(results.into_iter().flatten());
}

/// Program Mach-O atau skrip .command tak bertanda tangan di tempat unduhan/berbagi.
fn loose_executables(out: &mut Vec<Item>) {
    let h = home();
    for dir in [h.join("Downloads"), h.join("Desktop"), PathBuf::from("/Users/Shared")] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for p in rd.flatten().map(|e| e.path()).filter(|p| p.is_file()) {
            let script = p.extension().is_some_and(|e| e == "command" || e == "terminal");
            if !(script || is_macho(&p)) {
                continue;
            }
            if !script && !matches!(signature(&p), Sig::Unsigned | Sig::AdHoc | Sig::Invalid) {
                continue;
            }
            let (id, en) = if script {
                ("Skrip yang bisa dijalankan dengan dobel klik. Pastikan Anda tahu asalnya.", "Script that runs on double-click. Make sure you know where it came from.")
            } else {
                ("Program tidak bertanda tangan. Jangan jalankan kalau asalnya tidak jelas.", "Unsigned program. Don't run it unless you trust its source.")
            };
            out.push(threat(bi(format!("Program: {}", rel(&p)), format!("Program: {}", rel(&p))), Some(p), Action::Quarantine, bi(id, en), Risk::Review));
        }
    }
}

/// Adware sering memasang profil konfigurasi untuk mengunci homepage/search engine browser.
fn profiles(out: &mut Vec<Item>) {
    let Ok(o) = Command::new("profiles").arg("list").output() else { return };
    let text = String::from_utf8_lossy(&o.stdout);
    let ids: Vec<&str> = text.lines().filter_map(|l| l.split("profileIdentifier:").nth(1)).map(str::trim).collect();
    for id in ids {
        let risk = if known_bad(id).is_some() { Risk::Threat } else { Risk::Review };
        let note = bi(
            "Profil konfigurasi bisa mengubah pengaturan browser dan jaringan. Hapus lewat System Settings → General → Device Management kalau Anda tidak memasangnya.",
            "Configuration profiles can change browser and network settings. Remove it in System Settings → General → Device Management if you didn't install it.",
        );
        out.push(threat(bi(format!("Profil konfigurasi: {id}"), format!("Configuration profile: {id}")), None, Action::None, note, risk));
    }
}

/// ClamAV (kalau terpasang) untuk deteksi virus berbasis signature di tempat unduhan.
fn clamav(out: &mut Vec<Item>) -> bool {
    let bin = ["/opt/homebrew/bin/clamscan", "/usr/local/bin/clamscan"].into_iter().find(|b| Path::new(b).exists());
    let Some(bin) = bin else { return false };
    let h = home();
    let targets: Vec<PathBuf> = [h.join("Downloads"), h.join("Desktop"), PathBuf::from("/Users/Shared")].into_iter().filter(|p| p.exists()).collect();
    let Ok(o) = Command::new(bin).args(["-r", "-i", "--no-summary", "--max-filesize=200M"]).args(&targets).output() else { return false };
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some((path, sig)) = line.strip_suffix(" FOUND").and_then(|l| l.rsplit_once(": ")) {
            let p = PathBuf::from(path);
            out.push(threat(bi(format!("Virus: {}", rel(&p)), format!("Virus: {}", rel(&p))), Some(p), Action::Quarantine, bi(format!("ClamAV mendeteksi {sig}."), format!("ClamAV detected {sig}.")), Risk::Threat));
        }
    }
    true
}

/// Semua pemeriksaan keamanan. `ransom` berisi temuan dari penelusuran home di `scan`.
pub fn check(prog: &Progress, ransom: Vec<(PathBuf, RansomHit)>) -> Vec<Item> {
    let mut out = Vec::new();
    launch_items(&mut out);
    apps(&mut out, prog);
    loose_executables(&mut out);
    profiles(&mut out);

    let encrypted: Vec<&PathBuf> = ransom.iter().filter(|(_, k)| *k == RansomHit::Encrypted).map(|(p, _)| p).collect();
    if !encrypted.is_empty() {
        // Sedikit file berekstensi mirip bisa kebetulan; banyak sekaligus adalah tanda kuat.
        let risk = if encrypted.len() >= 20 { Risk::Threat } else { Risk::Review };
        let n = encrypted.len();
        let note = bi(
            format!("{n} file berekstensi khas ransomware, mis. {}. Putuskan internet, jangan bayar tebusan, pulihkan dari backup.", rel(encrypted[0])),
            format!("{n} files with ransomware-style extensions, e.g. {}. Disconnect from the internet, don't pay, restore from backup.", rel(encrypted[0])),
        );
        let parent = encrypted[0].parent().map(Path::to_path_buf);
        out.push(threat(bi("Tanda ransomware: file terenkripsi", "Ransomware sign: encrypted files"), parent, Action::None, note, risk));
    }
    for (p, _) in ransom.iter().filter(|(_, k)| *k == RansomHit::Note) {
        let note = bi("Nama file seperti catatan tebusan ransomware.", "Filename looks like a ransomware ransom note.");
        out.push(threat(bi(format!("Catatan tebusan: {}", rel(p)), format!("Ransom note: {}", rel(p))), Some(p.clone()), Action::Quarantine, note, Risk::Threat));
    }
    if !clamav(&mut out) {
        let note = bi(
            "Untuk deteksi virus berbasis signature, pasang ClamAV: brew install clamav, lalu jalankan freshclam. Pemindaian berikutnya otomatis memakainya.",
            "For signature-based virus detection, install ClamAV: brew install clamav, then run freshclam. The next scan uses it automatically.",
        );
        out.push(threat(bi("ClamAV belum terpasang", "ClamAV is not installed"), None, Action::None, note, Risk::Info));
    }
    out
}

/// Pindahkan ke folder karantina (bisa dikembalikan manual dari Finder).
pub fn quarantine(p: &Path) -> Result<(), String> {
    let h = home();
    let top = ["Library", "Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music", "Applications", "Public"];
    let is_top = p.parent() == Some(h.as_path()) && p.file_name().is_some_and(|n| top.iter().any(|t| n == *t));
    let allowed = p.starts_with(&h) || p.starts_with("/Users/Shared") || p.starts_with("/Applications");
    if !p.is_absolute() || p == h || is_top || !allowed || p.components().count() < 3 {
        return Err(format!("ditolak demi keamanan: {}", p.display()));
    }
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let dest_dir = quarantine_dir().join(stamp.to_string());
    fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
    let dest = dest_dir.join(p.file_name().ok_or("tanpa nama")?);
    fs::rename(p, &dest).map_err(|e| format!("{}: {e}", p.display()))?;
    // Cabut izin eksekusi supaya tidak sengaja dijalankan dari karantina.
    if dest.is_file() {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ransomware_names() {
        assert_eq!(ransom_kind(Path::new("/u/Documents/report.docx.locked")), Some(RansomHit::Encrypted));
        assert_eq!(ransom_kind(Path::new("/u/Documents/photo.jpg.LOCKBIT")), Some(RansomHit::Encrypted));
        assert_eq!(ransom_kind(Path::new("/u/Desktop/HOW_TO_DECRYPT.txt")), Some(RansomHit::Note));
        assert_eq!(ransom_kind(Path::new("/u/Documents/report.docx")), None);
        assert_eq!(ransom_kind(Path::new("/u/how_to_decrypt.rs")), None);
    }

    #[test]
    fn matches_known_adware_and_locations() {
        assert_eq!(known_bad("com.pirrit.agent.plist"), Some("pirrit"));
        assert_eq!(known_bad("com.google.keystone.agent"), None);
        assert!(suspicious_location("/Users/Shared/.svc/run"));
        assert!(suspicious_location("/private/tmp/x"));
        assert!(suspicious_location("/Users/x/Library/Application Support/.hidden/bin"));
        assert!(!suspicious_location("/Applications/Slack.app/Contents/MacOS/Slack"));
    }

    #[test]
    fn quotes_for_shell() {
        assert_eq!(sh_quote("/a b/it's"), "'/a b/it'\\''s'");
    }

    #[test]
    fn quarantine_moves_and_refuses_top_level() {
        assert!(quarantine(&home().join("Documents")).is_err());
        assert!(quarantine(Path::new("/etc/hosts")).is_err());
        let f = home().join(format!("Library/Caches/mc-q-test-{}", std::process::id()));
        fs::write(&f, b"x").unwrap();
        quarantine(&f).unwrap();
        assert!(!f.exists());
        let found = fs::read_dir(quarantine_dir()).unwrap().flatten().any(|d| d.path().join(f.file_name().unwrap()).exists());
        // Bersihkan sisa test dari karantina.
        for d in fs::read_dir(quarantine_dir()).unwrap().flatten() {
            let _ = fs::remove_file(d.path().join(f.file_name().unwrap()));
            let _ = fs::remove_dir(d.path());
        }
        assert!(found);
    }
}
