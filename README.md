<p align="center">
  <img src="assets/icon.png" width="128" alt="Ikon Mac Cleaner">
</p>

<h1 align="center">Mac Cleaner</h1>

<p align="center">
  Aplikasi desktop macOS (Rust) untuk mengosongkan storage yang dimakan cache, hasil build, dan file besar,<br>
  dibuat khusus untuk developer <b>mobile (React Native, Android, iOS, Unity)</b> dan <b>Next.js / Node</b>.
</p>

<p align="center">
  <a href="#english">English</a> ·
  <a href="#fitur">Fitur</a> ·
  <a href="#instalasi">Instalasi</a> ·
  <a href="#cara-pakai">Cara pakai</a> ·
  <a href="#bagaimana-aplikasi-menentukan-aman">Keamanan</a>
</p>

![Demo Mac Cleaner](docs/demo.gif)

> Semua screenshot dan GIF memakai **data contoh** (`MC_DEMO=1`), bukan isi Mac sungguhan.

## Kenapa aplikasi ini ada

Mac developer cepat penuh, dan menghapus file di Finder sering tidak terasa:

- Gradle, Xcode DerivedData, emulator Android, simulator iOS, `node_modules`, `.next`, dan cache Yarn/pnpm/Bun **tumbuh lagi** setiap kali build.
- File yang dihapus di Finder baru masuk **Trash**, dan ruang dari file yang sudah dihapus bisa tertahan di **snapshot Time Machine lokal**.
- Ruang terbesar sering ada di "System Data" (`~/Library`) yang tidak kelihatan di Finder.

Mac Cleaner memindai seluruh folder user, mengelompokkan apa yang ditemukan, lalu **hanya mencentang yang aman** untuk dihapus.

## Fitur

- **Pindai seluruh Mac** (folder home dan `/Users/Shared`) secara paralel. Di MacBook dengan ~460 GB data, pemindaian selesai sekitar 20 detik.
- **6 kategori** dengan total ukuran masing-masing:
  | Kategori | Contoh isi |
  |---|---|
  | Build & dependency project | `node_modules`, `.next`, `.turbo`, `ios/Pods`, `ios/build`, `android/app/build`, `android/.gradle`, `android/app/.cxx`, Unity `Library` |
  | Cache developer | Gradle, Xcode DerivedData/DeviceSupport/Archives, emulator Android (AVD, system image, NDK), npm/Yarn/pnpm/Bun, CocoaPods, Cargo, Homebrew, Docker |
  | Cache aplikasi | Isi `~/Library/Caches` per aplikasi |
  | Sistem & Trash | Trash, log, snapshot Time Machine lokal, lampiran Mail, backup iPhone |
  | File besar & installer | File ≥ 500 MB, serta `.dmg/.pkg/.apk/.aab/.ipa/.xip/.iso` ≥ 50 MB |
  | Data aplikasi (info) | Folder `Application Support` / `Containers` ≥ 1 GB. Hanya ditampilkan agar Anda tahu ke mana storage pergi. |
- **Rekomendasi aman otomatis.** `node_modules`/Pods/Unity `Library` di project yang **masih aktif (< 30 hari)** tidak dicentang.
- **Ring gauge storage** yang menunjukkan berapa ruang yang akan lega sebelum Anda menghapus.
- **Pencarian** item lintas kategori (⌘F).
- **Navigasi keyboard:** ⌘1–7 pindah halaman, ↑↓ pindah kategori, ⌘R pindai ulang, ⌘⌫ bersihkan, Esc kembali.
- **Dua bahasa:** Indonesia dan English. Otomatis mengikuti bahasa macOS, bisa diganti dari sidebar, dan pilihan diingat.
- **Tema terang/gelap** mengikuti macOS.
- **Animasi halus:** transisi halaman, sorotan sidebar yang bergeser, angka yang menghitung, kartu terangkat saat hover, dan baris yang muncul bertahap.
- Tombol **Finder** di tiap item untuk memeriksa isinya sebelum dihapus.

### Screenshot

| Ringkasan (gelap, English) | Kategori (terang, Indonesia) |
|---|---|
| ![Ringkasan](docs/overview-dark-en.png) | ![Kategori](docs/category-light-id.png) |
| **Pencarian** | **Konfirmasi hapus** |
| ![Pencarian](docs/search-dark-en.png) | ![Konfirmasi](docs/confirm-light-en.png) |

![Layar awal](docs/empty-dark-id.png)

## Instalasi

Butuh macOS 12+, [Rust](https://www.rust-lang.org/tools/install) (atau `brew install rust`), dan Python 3 dengan Pillow (hanya untuk membuat ulang ikon).

```bash
git clone https://github.com/teknoplanner/mac-cleanner.git
cd mac-cleanner
./bundle.sh
```

`bundle.sh` mem-build versi release dan memasang **`~/Applications/Mac Cleaner.app`**, yang bisa dibuka dari Launchpad atau Spotlight.

### Izinkan Full Disk Access

Tanpa izin ini macOS memblokir Trash, Mail, dan sebagian folder `~/Library`, sehingga hasil pindai tidak lengkap.

1. Buka aplikasi. Kalau izin belum aktif, sidebar menampilkan tautan **Buka System Settings**.
2. Di **Privacy & Security → Full Disk Access**, aktifkan **Mac Cleaner**.
3. Buka ulang aplikasi.

> Aplikasi ditandatangani ad-hoc. Setelah `./bundle.sh` dijalankan ulang, macOS menganggapnya aplikasi baru, jadi izin Full Disk Access mungkin perlu diaktifkan lagi.

## Cara pakai

1. Klik **Pindai** (atau ⌘R).
2. Lihat **Ringkasan**: berapa yang bisa dibersihkan dan kategori mana yang paling besar.
3. Buka kategori untuk mencentang atau membatalkan item. Klik ikon Finder untuk melihat isinya.
4. Klik **Bersihkan X GB**, lalu konfirmasi. **File dihapus permanen, tidak masuk Trash.**

Hasil pindai juga bisa dilihat di terminal tanpa menghapus apa pun:

```bash
"$HOME/Applications/Mac Cleaner.app/Contents/MacOS/mac-cleaner" --scan
```

## Bagaimana aplikasi menentukan "aman"

| Label | Artinya | Dicentang otomatis? |
|---|---|---|
| **Aman** | Dibuat ulang otomatis, tidak ada yang hilang (cache, build output, log) | Ya |
| **Download ulang** | Aman, tapi build/install berikutnya harus mengunduh ulang | Ya, kecuali `node_modules`/Pods/Unity `Library` milik project yang aktif < 30 hari |
| **Periksa dulu** | Bisa berisi data yang masih Anda perlukan (emulator, Archives, backup iPhone, file besar, Docker image) | Tidak pernah |
| **Info** | Data aplikasi. Hapus lewat aplikasinya sendiri | Tidak bisa dihapus dari sini |

"Aktif" dihitung dari waktu terakhir `.git/index`, `package.json`, lockfile, `Podfile.lock`, `build.gradle`, atau Unity `ProjectVersion.txt` berubah.

**Pengaman saat menghapus:**

- Hanya path di dalam home atau `/Users/Shared` yang boleh dihapus.
- `~`, `~/Library`, `~/Documents`, `~/Desktop`, `~/Downloads`, dan folder level atas lain selalu ditolak.
- Symlink tidak diikuti, jadi isi di luar folder target tidak ikut terhapus.
- Hardlink (misalnya store pnpm) dihitung sekali, jadi ukurannya tidak menggelembung.
- Bundle `.app`, Photos Library, dan sejenisnya tidak dimasuki saat memindai.
- Snapshot Time Machine dihapus lewat `tmutil` dan meminta password admin. Docker memakai `docker system prune -af`; volume tidak dihapus.

## Struktur kode

```
src/
  main.rs    UI (egui/eframe): sidebar, ringkasan, kategori, pencarian, dialog, animasi, pintasan
  scan.rs    Aturan dan logika pemindaian, kategori, ukuran di disk, data demo
  clean.rs   Penghapusan dengan pengaman path, serta perintah sistem (brew, simctl, tmutil, docker)
  i18n.rs    Bahasa Indonesia/English
assets/
  make_icon.py   Menggambar ikon dan membuat AppIcon.icns
bundle.sh        Build release dan pasang .app ke ~/Applications
docs/            Screenshot dan GIF demo
```

Menambah jenis sampah baru cukup dengan satu baris di tabel `KNOWN` (path global) atau `PROJECT` (folder di dalam project) di `src/scan.rs`.

## Pengembangan

```bash
cargo test                 # unit test: aturan pindai, pengaman hapus, symlink, hardlink, bahasa
cargo run --release        # jalankan aplikasi
MC_DEMO=1 cargo run        # jalankan dengan data contoh (tidak memindai disk)
```

Screenshot dan GIF di README dibuat otomatis oleh aplikasinya sendiri:

```bash
# Satu screenshot: MC_VIEW = empty | overview | search | confirm | 0–5 (nomor kategori)
MC_DEMO=1 MC_THEME=dark MC_LANG=en MC_SHOT=/tmp/shot.rgba MC_VIEW=overview ./target/release/mac-cleaner

# Rekam tour animasi sebagai frame (lalu gabungkan dengan ffmpeg menjadi GIF)
MC_DEMO=1 MC_SHOT=/tmp/tour MC_VIEW=tour ./target/release/mac-cleaner
```

## Batasan

- Hanya memindai home dan `/Users/Shared`. Simulator runtime di `/Library/Developer` butuh akses root dan tidak disentuh.
- Ruang "purgeable" APFS tidak dihitung sebagai ruang kosong. Angka kosong bisa sedikit berbeda dengan Finder.
- Hanya untuk macOS.

---

## English

**Mac Cleaner** is a native macOS app written in Rust (egui) that frees disk space taken by developer junk: Gradle, Xcode, Android emulators, `node_modules`, `.next`, Pods, Unity `Library`, package-manager caches, app caches, Trash, local Time Machine snapshots, and large files.

- It scans your home folder and groups findings into 6 categories.
- It **pre-selects only items that are safe to delete**. Dependencies of projects active in the last 30 days, emulators, archives, backups, and large files are never pre-selected.
- Deletion is permanent and guarded: it only touches paths inside your home folder or `/Users/Shared`, never top-level folders, and it never follows symlinks.
- The UI follows your macOS language (Indonesian or English, switchable in the sidebar) and light/dark theme. It has animated transitions and keyboard navigation (⌘1–7, ↑↓, ⌘F, ⌘R, ⌘⌫, Esc).

Install with `./bundle.sh`, then grant **Full Disk Access** in System Settings → Privacy & Security.
