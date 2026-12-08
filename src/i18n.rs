//! Dua bahasa: Indonesia dan English.
//!
//! Teks dinamis (label hasil scan) disimpan sebagai "indonesia\x1fenglish" lalu dipilih saat
//! ditampilkan, jadi ganti bahasa langsung berlaku tanpa scan ulang.

use std::fmt::Display;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static EN: AtomicBool = AtomicBool::new(false);
const SEP: char = '\x1f';

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Id,
    En,
}

pub fn lang() -> Lang {
    if EN.load(Ordering::Relaxed) { Lang::En } else { Lang::Id }
}

fn pref_file() -> PathBuf {
    crate::scan::home().join("Library/Application Support/mac-cleaner/lang")
}

/// Pilihan tersimpan, kalau tidak ada ikut bahasa macOS.
pub fn init() {
    let saved = std::fs::read_to_string(pref_file()).ok();
    let code = saved.or_else(|| {
        let out = std::process::Command::new("defaults").args(["read", "-g", "AppleLanguages"]).output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    });
    // AppleLanguages berisi daftar urut; bahasa pertama yang muncul menentukan.
    let first = code.unwrap_or_default().split(|c: char| !c.is_ascii_alphabetic() && c != '-').find(|s| s.len() >= 2).unwrap_or("id").to_lowercase();
    EN.store(!first.starts_with("id"), Ordering::Relaxed);
}

/// Ganti bahasa untuk sesi ini saja (dipakai mode screenshot), tanpa menyimpan pilihan.
pub fn set_session(l: Lang) {
    EN.store(l == Lang::En, Ordering::Relaxed);
}

pub fn set(l: Lang) {
    set_session(l);
    let f = pref_file();
    let _ = std::fs::create_dir_all(f.parent().unwrap());
    let _ = std::fs::write(f, if l == Lang::En { "en" } else { "id" });
}

/// Teks statis UI.
pub fn t(id: &'static str, en: &'static str) -> &'static str {
    if lang() == Lang::En { en } else { id }
}

/// Teks dinamis dua bahasa, dipilih nanti dengan [`pick`].
pub fn bi(id: impl Display, en: impl Display) -> String {
    format!("{id}{SEP}{en}")
}

pub fn pick_in(s: &str, l: Lang) -> &str {
    match s.split_once(SEP) {
        Some((id, en)) => if l == Lang::En { en } else { id },
        None => s,
    }
}

pub fn pick(s: &str) -> &str {
    pick_in(s, lang())
}

/// Gabung label dua bahasa dengan akhiran yang sama di kedua bahasa (mis. path).
pub fn with_suffix(label: &str, suffix: impl Display) -> String {
    bi(format!("{}: {suffix}", pick_in(label, Lang::Id)), format!("{}: {suffix}", pick_in(label, Lang::En)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_language_part() {
        let s = bi("Halo", "Hello");
        assert_eq!(pick_in(&s, Lang::Id), "Halo");
        assert_eq!(pick_in(&s, Lang::En), "Hello");
        assert_eq!(pick_in("plain", Lang::En), "plain");
        let w = with_suffix("Cache aplikasi\x1fApp cache", "~/x");
        assert_eq!(pick_in(&w, Lang::Id), "Cache aplikasi: ~/x");
        assert_eq!(pick_in(&w, Lang::En), "App cache: ~/x");
    }
}
