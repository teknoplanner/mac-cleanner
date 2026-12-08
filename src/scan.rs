use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Risk {
    /// Dibuat ulang otomatis, tidak ada yang hilang.
    Safe,
    /// Aman, tapi harus download/build ulang.
    Redownload,
    /// Bisa berisi data yang masih dipakai. Tidak pernah dicentang otomatis.
    Review,
    /// Hanya informasi, tidak bisa dihapus dari aplikasi ini.
    Info,
    /// Temuan keamanan yang kemungkinan besar berbahaya. Tidak pernah dicentang otomatis.
    Threat,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Remove,
    RemoveContents,
    Shell(String),
    AdminShell(String),
    /// Pindahkan ke folder karantina (bisa dikembalikan), untuk temuan keamanan.
    Quarantine,
    /// Pindahkan aplikasi (path item) dan sisa filenya ke Trash.
    Uninstall(Vec<PathBuf>),
    None,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    Project,
    DevCache,
    AppCache,
    System,
    Large,
    AppData,
    Security,
    Apps,
}

impl Group {
    pub const ALL: [Group; 8] = [Group::Security, Group::Project, Group::DevCache, Group::AppCache, Group::System, Group::Large, Group::AppData, Group::Apps];

    pub fn title(self) -> &'static str {
        match self {
            Group::Project => t("Build & dependency project", "Project builds & dependencies"),
            Group::DevCache => t("Cache developer", "Developer caches"),
            Group::AppCache => t("Cache aplikasi", "App caches"),
            Group::System => t("Sistem & Trash", "System & Trash"),
            Group::Large => t("File besar & installer", "Large files & installers"),
            Group::AppData => t("Data aplikasi", "App data"),
            Group::Security => t("Keamanan", "Security"),
            Group::Apps => t("Hapus aplikasi", "Uninstall apps"),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Group::Project => t("node_modules, .next, Pods, build Android/iOS, Unity Library. Project yang aktif < 30 hari tidak dicentang.", "node_modules, .next, Pods, Android/iOS builds, Unity Library. Projects active in the last 30 days stay unchecked."),
            Group::DevCache => t("Gradle, Xcode, emulator, npm/yarn/pnpm/bun, Homebrew, Docker.", "Gradle, Xcode, emulators, npm/yarn/pnpm/bun, Homebrew, Docker."),
            Group::AppCache => t("Isi ~/Library/Caches. Dibuat ulang otomatis oleh aplikasinya.", "Contents of ~/Library/Caches. Apps rebuild them automatically."),
            Group::System => t("Trash, log, snapshot Time Machine, lampiran Mail, backup iPhone.", "Trash, logs, local Time Machine snapshots, Mail attachments, iPhone backups."),
            Group::Large => t("File di atas 500 MB dan installer di atas 50 MB. Tidak pernah dicentang otomatis.", "Files over 500 MB and installers over 50 MB. Never checked automatically."),
            Group::AppData => t("Hanya info. Hapus lewat pengaturan aplikasinya.", "Info only. Clear it from the app's own settings."),
            Group::Apps => t(
                "Aplikasi di /Applications dan ~/Applications beserta sisa filenya di ~/Library (data, cache, preferensi, container, LaunchAgent). Semua dipindah ke Trash. Aplikasi bawaan Apple tidak ditampilkan. Tidak pernah dicentang otomatis.",
                "Apps in /Applications and ~/Applications with their leftovers in ~/Library (data, caches, preferences, containers, LaunchAgents). Everything moves to the Trash. Built-in Apple apps are not listed. Never checked automatically.",
            ),
            Group::Security => t(
                "Pemeriksaan heuristik: LaunchAgent/Daemon, adware yang dikenal, tanda ransomware, aplikasi yang ditolak Gatekeeper, program tak bertanda tangan, profil konfigurasi, dan ClamAV bila terpasang. Bukan pengganti antivirus; XProtect bawaan macOS tetap aktif. Temuan dipindah ke karantina, bukan dihapus.",
                "Heuristic checks: LaunchAgents/Daemons, known adware, ransomware signs, apps rejected by Gatekeeper, unsigned programs, configuration profiles, and ClamAV if installed. Not a replacement for antivirus; macOS XProtect stays active. Findings are moved to quarantine, not deleted.",
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Item {
    pub group: Group,
    pub label: String,
    pub path: Option<PathBuf>,
    pub size: Option<u64>,
    pub risk: Risk,
    pub action: Action,
    pub note: String,
    pub checked: bool,
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub phase: Mutex<String>,
}

impl Progress {
    fn set(&self, s: &str) {
        *self.phase.lock().unwrap() = s.to_string();
    }
}

use crate::i18n::{bi, t, with_suffix};
use Risk::*;

/// (path relatif ke home, label, risk, hapus isi saja?, catatan)
const KNOWN: &[(&str, &str, Risk, bool, &str)] = &[
    (".Trash", "Trash", Safe, true, "Hapus permanen isi Trash. File yang dihapus di Finder baru benar-benar lega setelah ini.\x1fPermanently empties the Trash. Files deleted in Finder only free space after this."),
    ("Library/Logs", "Log aplikasi\x1fApp logs", Safe, true, ""),
    ("Library/Developer/Xcode/DerivedData", "Xcode DerivedData", Safe, true, "Build Xcode berikutnya lebih lama.\x1fThe next Xcode build takes longer."),
    ("Library/Developer/Xcode/DeviceLogs", "Xcode device logs", Safe, true, ""),
    ("Library/Developer/Xcode/iOS DeviceSupport", "Xcode iOS DeviceSupport", Redownload, true, "Dibuat ulang saat iPhone dicolok ke Xcode.\x1fRecreated when an iPhone is connected to Xcode."),
    ("Library/Developer/Xcode/watchOS DeviceSupport", "Xcode watchOS DeviceSupport", Redownload, true, ""),
    ("Library/Developer/Xcode/Archives", "Xcode Archives", Review, true, "Berisi dSYM build rilis lama. Simpan kalau masih perlu membaca crash log.\x1fHolds dSYMs of old release builds. Keep them if you still read crash logs."),
    ("Library/Developer/CoreSimulator/Caches", "Simulator iOS cache\x1fiOS Simulator cache", Safe, true, ""),
    ("Library/Containers/com.apple.mail/Data/Library/Mail Downloads", "Lampiran Mail yang pernah dibuka\x1fOpened Mail attachments", Safe, true, ""),
    ("Library/Application Support/MobileSync/Backup", "Backup iPhone/iPad lokal\x1fLocal iPhone/iPad backups", Review, true, "Hapus hanya kalau sudah punya backup lain (iCloud).\x1fDelete only if you have another backup (iCloud)."),
    ("Library/Application Support/JetBrains", "JetBrains settings, plugin, versi lama\x1fJetBrains settings, plugins, old versions", Review, false, "Berisi settings IDE. Cache JetBrains ada di item terpisah.\x1fContains IDE settings. JetBrains caches are a separate item."),
    ("Library/Android/sdk/system-images", "Android emulator system images", Review, false, "Emulator butuh image ini. Download ulang lewat SDK Manager.\x1fEmulators need these images. Download them again in SDK Manager."),
    ("Library/Android/sdk/ndk", "Android NDK (semua versi)\x1fAndroid NDK (all versions)", Review, false, "Project RN dengan native code butuh NDK. Gradle download ulang versi yang diminta.\x1fRN projects with native code need the NDK. Gradle downloads the requested version again."),
    (".android/avd", "Android emulator (AVD)", Review, true, "Menghapus semua emulator beserta datanya.\x1fDeletes all emulators and their data."),
    (".android/cache", "Android cache", Safe, true, ""),
    (".gradle/caches", "Gradle cache global\x1fGlobal Gradle cache", Redownload, false, "Build Android berikutnya download ulang semua dependency.\x1fThe next Android build downloads all dependencies again."),
    (".gradle/wrapper/dists", "Gradle distribusi (semua versi)\x1fGradle distributions (all versions)", Redownload, false, ""),
    (".gradle/daemon", "Gradle daemon log", Safe, false, ""),
    (".npm/_cacache", "npm cache", Redownload, false, ""),
    (".pnpm-store", "pnpm store", Redownload, false, ""),
    ("Library/pnpm/store", "pnpm store", Redownload, false, ""),
    (".yarn/berry/cache", "Yarn cache", Redownload, false, ""),
    (".bun/install/cache", "Bun cache", Redownload, false, ""),
    (".nvm/.cache", "nvm download cache", Safe, false, ""),
    (".cocoapods/repos", "CocoaPods spec repo", Redownload, false, "Dibuat ulang saat pod install --repo-update.\x1fRecreated by pod install --repo-update."),
    (".cargo/registry", "Cargo registry cache", Redownload, false, ""),
];

/// Folder hasil build/dependency di dalam project: (akhiran path, label, risk, dicentang hanya jika project tidak aktif, level naik ke root project)
const PROJECT: &[(&str, &str, Risk, bool, usize)] = &[
    ("node_modules", "node_modules", Redownload, true, 1),
    (".next", "Next.js build (.next)", Safe, false, 1),
    (".turbo", "Turborepo cache", Safe, false, 1),
    ("android/app/build", "Android build output", Safe, false, 3),
    ("android/build", "Android build output", Safe, false, 2),
    ("android/.gradle", "Android .gradle project cache", Safe, false, 2),
    ("android/app/.cxx", "Android native build (.cxx)", Safe, false, 3),
    ("ios/build", "iOS build output", Safe, false, 2),
    ("ios/Pods", "iOS Pods", Redownload, true, 2),
];

const STALE_DAYS: u64 = 30;
const BIG_FILE: u64 = 500_000_000;
const BIG_INSTALLER: u64 = 50_000_000;
const INFO_MIN: u64 = 1_000_000_000;
const INSTALLER_EXT: &[&str] = &["dmg", "pkg", "apk", "aab", "ipa", "xip", "iso"];
/// Bundle yang tidak boleh dimasuki: isinya satu kesatuan.
const BUNDLE_EXT: &[&str] = &["app", "photoslibrary", "musiclibrary", "tvlibrary", "imovielibrary", "fcpbundle", "xcarchive", "logicx", "band"];

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").expect("HOME"))
}

static UNITY: (&str, &str, Risk, bool, usize) = ("Library", "Unity Library (cache impor)\x1fUnity Library (import cache)", Redownload, true, 1);

pub fn project_rule(p: &Path) -> Option<&'static (&'static str, &'static str, Risk, bool, usize)> {
    // Folder Library di project Unity dibuat ulang saat project dibuka.
    let unity = p.file_name().is_some_and(|n| n == "Library") && p.parent().is_some_and(|d| d.join("Assets").is_dir() && d.join("ProjectSettings").is_dir());
    if unity {
        return Some(&UNITY);
    }
    PROJECT.iter().find(|r| p.ends_with(r.0))
}

fn ext_in(p: &Path, list: &[&str]) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| list.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// Folder yang tidak dimasuki oleh scan file (sudah ditangani terpisah atau bundle).
pub fn skip_descent(p: &Path, home: &Path) -> bool {
    let hidden = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.'));
    hidden || p == home.join("Library") || ext_in(p, BUNDLE_EXT) || project_rule(p).is_some()
}

/// Ukuran di disk (blok terpakai, seperti `du`), hardlink dihitung sekali.
pub fn disk_usage(p: &Path, prog: &Progress) -> u64 {
    let Ok(md) = fs::symlink_metadata(p) else { return 0 };
    if !md.is_dir() {
        return md.blocks() * 512;
    }
    let mut seen = HashSet::new();
    // Penelusuran biasa (bukan jwalk): fungsi ini dipanggil dari banyak thread sekaligus,
    // dan jwalk di pool rayon yang penuh berhenti diam-diam karena timeout.
    let mut stack = vec![p.to_path_buf()];
    let mut total = md.blocks() * 512;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            prog.files.fetch_add(1, Ordering::Relaxed);
            if m.is_dir() {
                stack.push(e.path());
            } else if m.nlink() > 1 && !seen.insert((m.dev(), m.ino())) {
                continue;
            }
            total += m.blocks() * 512;
        }
    }
    total
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Hari sejak project terakhir disentuh (commit/checkout, package.json, lockfile).
pub fn project_idle_days(root: &Path) -> Option<u64> {
    let marks = [".git/index", ".git/HEAD", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "ios/Podfile.lock", "android/build.gradle", "ProjectSettings/ProjectVersion.txt", "Assets"];
    let latest = marks.iter().filter_map(|m| mtime(&root.join(m))).max()?;
    Some(SystemTime::now().duration_since(latest).unwrap_or(Duration::ZERO).as_secs() / 86_400)
}

fn item(group: Group, label: String, path: PathBuf, risk: Risk, action: Action, note: String, checked: bool) -> Item {
    Item { group, label, path: Some(path), size: None, risk, action, note, checked }
}

fn rel(p: &Path, home: &Path) -> String {
    p.strip_prefix(home).map(|r| format!("~/{}", r.display())).unwrap_or_else(|_| p.display().to_string())
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn which(bin: &str) -> bool {
    ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].iter().any(|d| Path::new(d).join(bin).exists())
}

/// Data contoh untuk screenshot/demo (MC_DEMO=1), supaya path pribadi tidak ikut terpublikasi.
fn demo_items(prog: &Progress) -> Vec<Item> {
    use Group::*;
    let rows: &[(Group, &str, u64, Risk, Action, &str, bool)] = &[
        (DevCache, "Gradle cache global\x1fGlobal Gradle cache", 17_200_000_000, Redownload, Action::Remove, "Build Android berikutnya download ulang semua dependency.\x1fThe next Android build downloads all dependencies again.", true),
        (AppCache, "Cache aplikasi: Google\x1fApp cache: Google", 13_800_000_000, Safe, Action::Remove, "", true),
        (Project, "Unity Library (cache impor): ~/Projects/runner-game\x1fUnity Library (import cache): ~/Projects/runner-game", 8_600_000_000, Redownload, Action::Remove, "Project terakhir aktif 3 hari lalu.\x1fProject last active 3 days ago.", false),
        (DevCache, "Yarn cache", 7_000_000_000, Redownload, Action::Remove, "", true),
        (DevCache, "Xcode DerivedData", 6_200_000_000, Safe, Action::RemoveContents, "Build Xcode berikutnya lebih lama.\x1fThe next Xcode build takes longer.", true),
        (Project, "Android build output: ~/Projects/shop-app", 5_400_000_000, Safe, Action::Remove, "Project terakhir aktif 41 hari lalu.\x1fProject last active 41 days ago.", true),
        (DevCache, "Xcode iOS DeviceSupport", 4_800_000_000, Redownload, Action::RemoveContents, "Dibuat ulang saat iPhone dicolok ke Xcode.\x1fRecreated when an iPhone is connected to Xcode.", true),
        (Project, "node_modules: ~/Projects/shop-app", 4_400_000_000, Redownload, Action::Remove, "Project terakhir aktif 41 hari lalu.\x1fProject last active 41 days ago.", true),
        (Project, "Next.js build (.next): ~/Projects/web-dashboard", 2_600_000_000, Safe, Action::Remove, "Project terakhir aktif 2 hari lalu.\x1fProject last active 2 days ago.", true),
        (Project, "node_modules: ~/Projects/web-dashboard", 925_000_000, Redownload, Action::Remove, "Project terakhir aktif 2 hari lalu.\x1fProject last active 2 days ago.", false),
        (Project, "iOS Pods: ~/Projects/shop-app", 610_000_000, Redownload, Action::Remove, "Project terakhir aktif 41 hari lalu.\x1fProject last active 41 days ago.", true),
        (DevCache, "Android emulator (AVD)", 21_200_000_000, Review, Action::RemoveContents, "Menghapus semua emulator beserta datanya.\x1fDeletes all emulators and their data.", false),
        (DevCache, "Android emulator system images", 19_000_000_000, Review, Action::Remove, "Emulator butuh image ini. Download ulang lewat SDK Manager.\x1fEmulators need these images. Download them again in SDK Manager.", false),
        (AppCache, "Cache aplikasi: com.microsoft.VSCode.ShipIt\x1fApp cache: com.microsoft.VSCode.ShipIt", 907_000_000, Safe, Action::Remove, "", true),
        (AppCache, "Cache aplikasi: Homebrew\x1fApp cache: Homebrew", 1_000_000_000, Safe, Action::Remove, "", true),
        (System, "Trash", 3_100_000_000, Safe, Action::RemoveContents, "Hapus permanen isi Trash.\x1fPermanently empties the Trash.", true),
        (System, "Log aplikasi\x1fApp logs", 420_000_000, Safe, Action::RemoveContents, "", true),
        (Large, "Installer: ~/Downloads/Xcode_16.xip", 3_400_000_000, Review, Action::Remove, "Pastikan file ini tidak diperlukan lagi.\x1fMake sure you no longer need this file.", false),
        (Large, "File besar: ~/Movies/screen-recording.mov\x1fLarge file: ~/Movies/screen-recording.mov", 1_900_000_000, Review, Action::Remove, "Pastikan file ini tidak diperlukan lagi.\x1fMake sure you no longer need this file.", false),
        (AppData, "Data app: Google\x1fApp data: Google", 46_800_000_000, Info, Action::None, "Hapus lewat pengaturan aplikasinya, bukan dari sini.\x1fClear it from the app's own settings, not here.", false),
        (AppData, "Data app: Slack\x1fApp data: Slack", 2_300_000_000, Info, Action::None, "Hapus lewat pengaturan aplikasinya, bukan dari sini.\x1fClear it from the app's own settings, not here.", false),
    ];
    let demo_threats = [
        (
            "LaunchAgent: com.updater.helper.plist",
            Threat,
            Action::Quarantine,
            "Menjalankan helper dari lokasi atau skrip mencurigakan.\x1fRuns helper from a suspicious location or script.",
        ),
        (
            "Program: ~/Downloads/Player_Installer",
            Review,
            Action::Quarantine,
            "Program tidak bertanda tangan. Jangan jalankan kalau asalnya tidak jelas.\x1fUnsigned program. Don't run it unless you trust its source.",
        ),
        (
            "ClamAV belum terpasang\x1fClamAV is not installed",
            Info,
            Action::None,
            "Untuk deteksi virus berbasis signature, pasang ClamAV: brew install clamav.\x1fFor signature-based virus detection, install ClamAV: brew install clamav.",
        ),
    ];
    let threats = demo_threats.into_iter().map(|(label, risk, action, note)| Item { group: Security, label: label.into(), path: None, size: None, risk, action, note: note.into(), checked: false });
    for _ in 0..40 {
        prog.files.fetch_add(31_337, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut items: Vec<Item> = rows
        .iter()
        .map(|(group, label, size, risk, action, note, checked)| Item { group: *group, label: label.to_string(), path: None, size: Some(*size), risk: *risk, action: action.clone(), note: note.to_string(), checked: *checked })
        .collect();
    items.sort_by(|a, b| b.size.cmp(&a.size));
    items.extend(threats);
    let demo_apps = [
        ("Android Studio", 4_800_000_000_u64, "Aplikasi + 6 sisa file: Application Support, Caches, Logs, Preferences, Saved Application State.\x1fApp + 6 leftover items: Application Support, Caches, Logs, Preferences, Saved Application State."),
        ("Unity Hub", 1_300_000_000, "Aplikasi + 4 sisa file: Application Support, Caches, Preferences.\x1fApp + 4 leftover items: Application Support, Caches, Preferences."),
        ("Zoom", 410_000_000, "Aplikasi + 5 sisa file: Application Support, Caches, LaunchAgents, Preferences.\x1fApp + 5 leftover items: Application Support, Caches, LaunchAgents, Preferences."),
    ];
    items.extend(demo_apps.into_iter().map(|(label, size, note)| Item { group: Apps, label: label.into(), path: None, size: Some(size), risk: Review, action: Action::Uninstall(Vec::new()), note: note.into(), checked: false }));
    items
}

pub fn scan(prog: &Progress) -> Vec<Item> {
    if std::env::var_os("MC_DEMO").is_some() {
        return demo_items(prog);
    }
    let home = home();
    let mut items = Vec::new();

    prog.set(t("folder cache & developer", "cache & developer folders"));
    for (r, label, risk, contents, note) in KNOWN {
        let p = home.join(r);
        if p.exists() {
            let action = if *contents { Action::RemoveContents } else { Action::Remove };
            let system = [".Trash", "Library/Logs", "Library/Containers/com.apple.mail/Data/Library/Mail Downloads", "Library/Application Support/MobileSync/Backup"];
            let g = if system.contains(r) { Group::System } else { Group::DevCache };
            items.push(item(g, label.to_string(), p, *risk, action, note.to_string(), matches!(risk, Safe | Redownload)));
        }
    }
    let known: Vec<PathBuf> = items.iter().filter_map(|i| i.path.clone()).collect();
    for c in children(&home.join("Library/Caches")) {
        let name = c.file_name().unwrap().to_string_lossy().to_string();
        items.push(item(Group::AppCache, with_suffix("Cache aplikasi\x1fApp cache", &name), c, Safe, Action::Remove, String::new(), true));
    }
    for c in children(&home.join(".cache")) {
        let name = c.file_name().unwrap().to_string_lossy().to_string();
        items.push(item(Group::DevCache, with_suffix("Cache CLI\x1fCLI cache", &name), c, Redownload, Action::Remove, bi("Bisa berisi model/download besar yang diunduh ulang saat dipakai.", "May hold large models or downloads that are fetched again when needed."), true));
    }
    for parent in ["Library/Application Support", "Library/Containers", "Library/Group Containers"] {
        for c in children(&home.join(parent)) {
            if known.iter().any(|k| k.starts_with(&c)) {
                continue;
            }
            let name = c.file_name().unwrap().to_string_lossy().to_string();
            items.push(item(Group::AppData, with_suffix("Data app\x1fApp data", &name), c, Info, Action::None, "Hapus lewat pengaturan aplikasinya, bukan dari sini.\x1fClear it from the app's own settings, not here.".into(), false));
        }
    }

    let mut ransom = Vec::new();
    // Scan seluruh folder user: project build output, file besar, tanda ransomware.
    for root in [home.clone(), PathBuf::from("/Users/Shared")] {
        prog.set(&format!("{} {}", t("menelusuri", "walking"), rel(&root, &home)));
        let h = home.clone();
        let walk = jwalk::WalkDir::new(&root).skip_hidden(false).follow_links(false).process_read_dir(move |_, dir, _, kids| {
            for e in kids.iter_mut().flatten() {
                if e.file_type.is_dir() && skip_descent(&dir.join(&e.file_name), &h) {
                    e.read_children = None;
                }
            }
        });
        for e in walk.into_iter().flatten() {
            prog.files.fetch_add(1, Ordering::Relaxed);
            let p = e.path();
            if e.file_type.is_dir() {
                if let Some((_, label, risk, gated, up)) = project_rule(&p) {
                    let Some(proj) = p.ancestors().nth(*up) else { continue };
                    let idle = project_idle_days(proj);
                    let stale = idle.is_none_or(|d| d >= STALE_DAYS);
                    let note = match idle {
                        Some(d) => bi(format!("Project terakhir aktif {d} hari lalu."), format!("Project last active {d} days ago.")),
                        None => String::new(),
                    };
                    items.push(item(Group::Project, with_suffix(label, rel(proj, &home)), p, *risk, Action::Remove, note, !gated || stale));
                }
            } else if e.file_type.is_file() {
                if let Some(hit) = crate::security::ransom_kind(&p) {
                    ransom.push((p.clone(), hit));
                }
                let Ok(m) = fs::symlink_metadata(&p) else { continue };
                let size = m.blocks() * 512;
                let installer = ext_in(&p, INSTALLER_EXT);
                if size >= BIG_FILE || (installer && size >= BIG_INSTALLER) {
                    let label = if installer { "Installer\x1fInstaller" } else { "File besar\x1fLarge file" };
                    let mut it = item(Group::Large, with_suffix(label, rel(&p, &home)), p, Review, Action::Remove, "Pastikan file ini tidak diperlukan lagi.\x1fMake sure you no longer need this file.".into(), false);
                    it.size = Some(size);
                    items.push(it);
                }
            }
        }
    }

    prog.set(t("menghitung ukuran", "measuring sizes"));
    std::thread::scope(|s| {
        let n = std::thread::available_parallelism().map_or(4, |n| n.get());
        let chunk = items.len().div_ceil(n).max(1);
        for part in items.chunks_mut(chunk) {
            s.spawn(|| {
                for it in part.iter_mut().filter(|i| i.size.is_none()) {
                    it.size = it.path.as_deref().map(|p| disk_usage(p, prog));
                }
            });
        }
    });
    items.retain(|i| i.size.unwrap_or(0) > 0 && (i.risk != Info || i.size.unwrap_or(0) >= INFO_MIN));

    prog.set(t("perintah sistem", "system commands"));
    items.extend(command_items(&home));
    prog.set(t("pemeriksaan keamanan", "security checks"));
    items.extend(crate::security::check(prog, ransom));
    prog.set(t("aplikasi terpasang", "installed apps"));
    items.extend(crate::apps::items(prog));
    items.sort_by(|a, b| b.size.cmp(&a.size));
    items
}

fn command_items(home: &Path) -> Vec<Item> {
    let cmd = |label: &str, risk, action, note: String| Item { group: Group::DevCache, label: label.into(), path: None, size: None, risk, action, note, checked: risk == Safe };
    let mut out = Vec::new();
    let snaps = Command::new("tmutil").args(["listlocalsnapshots", "/"]).output().map(|o| String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.contains("com.apple.TimeMachine")).count()).unwrap_or(0);
    if snaps > 0 {
        let mut it = cmd(&bi(format!("Snapshot Time Machine lokal ({snaps})"), format!("Local Time Machine snapshots ({snaps})")), Safe, Action::AdminShell("tmutil deletelocalsnapshots /".into()), bi("Ruang dari file yang sudah dihapus sering tertahan di sini. Butuh password admin.", "Space from deleted files is often held here. Needs an admin password."));
        it.group = Group::System;
        out.push(it);
    }
    if Path::new("/usr/bin/xcrun").exists() && home.join("Library/Developer/CoreSimulator").exists() {
        out.push(cmd(&bi("Simulator iOS yang tidak tersedia", "Unavailable iOS simulators"), Safe, Action::Shell("xcrun simctl delete unavailable".into()), bi("Hapus simulator milik versi iOS yang sudah tidak terpasang.", "Deletes simulators of iOS versions that are no longer installed.")));
    }
    if which("brew") {
        out.push(cmd(&bi("Homebrew: versi lama paket", "Homebrew: old package versions"), Safe, Action::Shell("brew cleanup -s --prune=all".into()), String::new()));
    }
    if which("docker") {
        let raw = home.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw");
        let total = fs::symlink_metadata(&raw).map(|m| fmt_bytes(m.blocks() * 512)).unwrap_or_else(|_| "?".into());
        let note = bi(format!("Image harus di-pull ulang. Volume tidak dihapus. Docker harus berjalan. Disk Docker sekarang {total}."), format!("Images must be pulled again. Volumes are kept. Docker must be running. Docker disk is {total} now."));
        out.push(cmd(&bi("Docker: image & container tidak terpakai", "Docker: unused images & containers"), Review, Action::Shell("docker system prune -af".into()), note));
    }
    out
}

pub fn fmt_bytes(b: u64) -> String {
    // Satuan desimal, sama dengan Finder.
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < units.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", units[i]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_rules_match_by_suffix() {
        assert_eq!(project_rule(Path::new("/u/p/node_modules")).unwrap().1, "node_modules");
        assert_eq!(project_rule(Path::new("/u/p/android/app/build")).unwrap().0, "android/app/build");
        assert_eq!(project_rule(Path::new("/u/p/ios/Pods")).unwrap().0, "ios/Pods");
        assert!(project_rule(Path::new("/u/p/build")).is_none());
        assert!(project_rule(Path::new("/u/p/src")).is_none());
        let u = std::env::temp_dir().join(format!("mc-unity-{}", std::process::id()));
        fs::create_dir_all(u.join("Assets")).unwrap();
        fs::create_dir_all(u.join("ProjectSettings")).unwrap();
        let hit = project_rule(&u.join("Library")).map(|r| r.1);
        fs::remove_dir_all(&u).unwrap();
        assert_eq!(hit, Some("Unity Library (cache impor)\x1fUnity Library (import cache)"));
        assert!(project_rule(Path::new("/Users/x/Library")).is_none());
    }

    #[test]
    fn skips_library_hidden_bundles() {
        let h = Path::new("/Users/x");
        assert!(skip_descent(Path::new("/Users/x/Library"), h));
        assert!(skip_descent(Path::new("/Users/x/.gradle"), h));
        assert!(skip_descent(Path::new("/Users/x/Pictures/Photos Library.photoslibrary"), h));
        assert!(skip_descent(Path::new("/Users/x/p/node_modules"), h));
        assert!(!skip_descent(Path::new("/Users/x/Documents"), h));
    }

    #[test]
    fn disk_usage_counts_hardlink_once() {
        let d = std::env::temp_dir().join(format!("mc-du-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a"), vec![1u8; 100_000]).unwrap();
        fs::hard_link(d.join("a"), d.join("b")).unwrap();
        let one = disk_usage(&d.join("a"), &Progress::default());
        let all = disk_usage(&d, &Progress::default());
        fs::remove_dir_all(&d).unwrap();
        assert!(one >= 100_000);
        assert!(all < one * 2, "hardlink double counted: {all} vs {one}");
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1_500_000), "1.5 MB");
        assert_eq!(fmt_bytes(17_000_000_000), "17.0 GB");
    }
}
