<p align="center">
  <img src="assets/icon.png" width="128" alt="Mac Cleaner icon">
</p>

<h1 align="center">Mac Cleaner</h1>

<p align="center">
  A native macOS app written in Rust that frees disk space taken by caches, build output, and large files,<br>
  built for <b>mobile developers (React Native, Android, iOS, Unity)</b> and <b>Next.js / Node</b> developers.<br>
  It also uninstalls apps together with their leftovers and runs heuristic security checks for malware, adware, and ransomware signs.
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#how-it-decides-what-is-safe">Safety</a> ·
  <a href="#uninstalling-apps">Uninstall apps</a> ·
  <a href="#security-checks">Security checks</a>
</p>

![Mac Cleaner demo](docs/demo.gif)

> All screenshots and the GIF use **demo data** (`MC_DEMO=1`), not a real Mac.

## Why

A developer Mac fills up fast, and deleting files in Finder often doesn't help:

- Gradle, Xcode DerivedData, Android emulators, iOS simulators, `node_modules`, `.next`, and Yarn/pnpm/Bun caches **grow back** on every build.
- Files deleted in Finder go to the **Trash**, and space from deleted files can stay held by **local Time Machine snapshots**.
- Most of the space usually hides in "System Data" (`~/Library`), which Finder doesn't show.

Mac Cleaner scans your whole user folder, groups what it finds, and **pre-selects only what is safe to delete**.

## Features

- **Scans the whole Mac** (your home folder and `/Users/Shared`) in parallel. On a MacBook with ~460 GB of data, the storage scan takes about 20 seconds; with the security checks, about 45 seconds.
- **8 categories**, each with its total size:
  | Category | Examples |
  |---|---|
  | Security | Suspicious LaunchAgents/Daemons, known adware, ransomware signs, apps rejected by Gatekeeper, unsigned programs, configuration profiles, ClamAV results |
  | Project builds & dependencies | `node_modules`, `.next`, `.turbo`, `ios/Pods`, `ios/build`, `android/app/build`, `android/.gradle`, `android/app/.cxx`, Unity `Library` |
  | Developer caches | Gradle, Xcode DerivedData/DeviceSupport/Archives, Android emulators (AVD, system images, NDK), npm/Yarn/pnpm/Bun, CocoaPods, Cargo, Homebrew, Docker |
  | App caches | Per-app contents of `~/Library/Caches` |
  | System & Trash | Trash, logs, local Time Machine snapshots, Mail attachments, iPhone backups |
  | Large files & installers | Files ≥ 500 MB, and `.dmg/.pkg/.apk/.aab/.ipa/.xip/.iso` ≥ 50 MB |
  | App data (info) | `Application Support` / `Containers` folders ≥ 1 GB. Shown only so you know where your storage goes. |
  | Uninstall apps | Every third-party app in `/Applications` and `~/Applications` with the size of the app plus its leftovers in `~/Library` |
- **Safe defaults.** `node_modules`, Pods, and Unity `Library` folders of projects **active in the last 30 days** stay unchecked.
- **Storage ring gauge** that shows how much space you will get back before you delete anything.
- **Search** across all categories (⌘F).
- **Keyboard navigation:** ⌘1–9 jump between pages, ↑↓ switch categories, ⌘R rescan, ⌘⌫ clean, Esc go back.
- **Two languages:** Indonesian and English. It follows your macOS language, can be switched from the sidebar, and remembers your choice.
- **Light/dark theme** that follows macOS.
- **Animations:** page transitions, a sliding sidebar highlight, counting numbers, cards that lift on hover, and rows that fade in one after another.
- A **Finder** button on every item, so you can inspect it before deleting.

### Screenshots

| Overview (dark, English) | Security (light, English) |
|---|---|
| ![Overview](docs/overview-dark-en.png) | ![Security](docs/security-light-en.png) |
| **Category (light, Indonesian)** | **Search** |
| ![Category](docs/category-light-id.png) | ![Search](docs/search-dark-en.png) |
| **Uninstall apps** | **Clean confirmation** |
| ![Uninstall apps](docs/apps-dark-en.png) | ![Confirmation](docs/confirm-light-en.png) |

![Start screen](docs/empty-dark-id.png)

## Install

### Download

1. Download `Mac-Cleaner-<version>-arm64.dmg` from the [latest release](https://github.com/teknoplanner/mac-cleanner/releases/latest). It runs on Apple Silicon Macs (M1 or newer) with macOS 12+.
2. Open the DMG and drag **Mac Cleaner** into **Applications**.
3. The app is not notarized by Apple, so macOS blocks the first launch. Open it once, then go to **System Settings → Privacy & Security** and click **Open Anyway**. Or run:
   ```bash
   xattr -dr com.apple.quarantine "/Applications/Mac Cleaner.app"
   ```

### Build from source

Requires macOS 12+, [Rust](https://www.rust-lang.org/tools/install) (or `brew install rust`), and Python 3 with Pillow (only to regenerate the icon).

```bash
git clone https://github.com/teknoplanner/mac-cleanner.git
cd mac-cleanner
./bundle.sh
```

`bundle.sh` builds the release binary and installs **`~/Applications/Mac Cleaner.app`**, which you can open from Launchpad or Spotlight. `./bundle.sh --dmg` builds `dist/Mac-Cleaner-<version>-<arch>.dmg` instead.

### Grant Full Disk Access

Without it, macOS blocks the Trash, Mail, and parts of `~/Library`, so scan results are incomplete.

1. Open the app. If access is off, the sidebar shows an **Open System Settings** link.
2. In **Privacy & Security → Full Disk Access**, enable **Mac Cleaner**.
3. Reopen the app.

> The app is ad-hoc signed. After you install a new version or run `./bundle.sh` again, macOS treats it as a new app, so you may need to enable Full Disk Access again.

### Optional: ClamAV

For signature-based virus detection, install ClamAV. The next scan uses it automatically on Downloads, Desktop, and `/Users/Shared`.

```bash
brew install clamav
freshclam   # downloads virus definitions; see `brew info clamav` for the config file it needs
```

## Usage

1. Click **Scan** (or press ⌘R).
2. Check the **Overview**: how much you can free, which categories are largest, and whether the security check found anything.
3. Open a category to check or uncheck items. Click the Finder icon to see what's inside.
4. Click **Clean X GB**, then confirm. **Files are deleted permanently, not moved to the Trash.** Uninstalled apps go to the Trash, and security findings go to quarantine.

You can also print scan results in the terminal without deleting anything:

```bash
"/Applications/Mac Cleaner.app/Contents/MacOS/mac-cleaner" --scan   # or ~/Applications when built from source
```

## How it decides what is safe

| Label | Meaning | Checked by default? |
|---|---|---|
| **Safe** | Rebuilt automatically, nothing is lost (caches, build output, logs) | Yes |
| **Re-download** | Safe, but the next build or install downloads it again | Yes, except `node_modules`/Pods/Unity `Library` of projects active in the last 30 days |
| **Review first** | May contain data you still need (emulators, Archives, iPhone backups, large files, Docker images) | Never |
| **Info** | App data. Remove it from the app itself | Can't be deleted here |
| **Dangerous** | Security finding that matches a strong malware or ransomware sign | Never: you decide |

"Active" means `.git/index`, `package.json`, a lockfile, `Podfile.lock`, `build.gradle`, or Unity's `ProjectVersion.txt` changed in the last 30 days.

**Deletion safeguards:**

- Only paths inside your home folder or `/Users/Shared` can be deleted.
- `~`, `~/Library`, `~/Documents`, `~/Desktop`, `~/Downloads`, and other top-level folders are always refused.
- Symlinks are never followed, so nothing outside the target folder is deleted.
- Read-only folders you own (for example the DotSlash cache used by React Native DevTools) are made writable first, so they can be removed.
- Hardlinks (for example the pnpm store) are counted once, so sizes aren't inflated.
- `.app` bundles, the Photos Library, and similar packages are not entered while scanning.
- Time Machine snapshots are deleted with `tmutil` and ask for an admin password. Docker uses `docker system prune -af`; volumes are kept.

## Uninstalling apps

The **Uninstall apps** category lists every app in `/Applications` and `~/Applications` (including one level of subfolders). Built-in Apple apps (`com.apple.*`) and Mac Cleaner itself are not listed.

For each app it finds leftovers in `~/Library` by bundle ID and app name: `Application Support`, `Application Scripts`, `Caches`, `Containers`, `Cookies`, `Group Containers`, `HTTPStorages`, `LaunchAgents`, `Logs`, `Preferences`, `Saved Application State`, and `WebKit`.

When you clean a selected app:

- The app must be closed first. A running app is skipped with an error.
- LaunchAgents of the app are stopped with `launchctl bootout`.
- The app and all leftovers are **moved to the Trash**, so you can still restore them. Empty the Trash to free the space.
- Apps owned by root (most App Store apps) ask for an admin password.
- Leftovers of another installed app are never matched: removing `com.google.Chrome` keeps the data of `com.google.Chrome.canary`.
- Shared folders such as a Microsoft Office group container are kept, because other apps still use them. System-wide files in `/Library` are not touched.

## Security checks

The **Security** category runs heuristic checks during every scan:

| Check | What it looks for | Result |
|---|---|---|
| LaunchAgents & LaunchDaemons | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`: names of known adware (Pirrit, Genieo, Shlayer, Adload, Silver Sparrow, …), programs started from temp folders, hidden folders, or `/Users/Shared`, broken signatures, and unsigned programs | Dangerous or Review first |
| Applications | `.app` bundles in `/Applications`, `~/Applications`, Downloads, and Desktop that Gatekeeper (`spctl`) rejects or that match known adware | Dangerous or Review first |
| Loose programs | Unsigned Mach-O binaries and `.command` scripts in Downloads, Desktop, and `/Users/Shared` | Review first |
| Ransomware signs | Files with ransomware-style extensions (`.locky`, `.wncry`, `.lockbit`, `.djvu`, …) and ransom-note filenames found during the home scan. 20 or more encrypted files count as Dangerous. | Dangerous or Review first |
| Configuration profiles | Installed profiles (`profiles list`), which adware uses to lock browser settings | Review first, Dangerous if it matches known adware |
| ClamAV | Signature-based scan of Downloads, Desktop, and `/Users/Shared`, if ClamAV is installed | Dangerous |

**What happens when you clean a finding:**

- Files and apps are **moved to quarantine**, not deleted: `~/Library/Application Support/mac-cleaner/Quarantine/<timestamp>/`. Quarantined files lose their execute permission. To restore one, move it back from that folder (the **Open quarantine** button opens it).
- A LaunchAgent/Daemon is stopped with `launchctl bootout` and its plist is moved to quarantine. Items in `/Library` ask for an admin password.
- Ransomware warnings can't be "cleaned". The app tells you to disconnect from the internet, not to pay, and to restore from a backup.

> **This is not an antivirus.** The checks are heuristics: they can miss threats or flag legitimate software. macOS XProtect and Gatekeeper stay active and remain your main protection. Review every finding before you quarantine it.

## Code structure

```
src/
  main.rs      UI (egui/eframe): sidebar, overview, categories, search, dialogs, animations, shortcuts
  scan.rs      Scan rules and logic, categories, on-disk sizes, demo data
  security.rs  Security heuristics, Gatekeeper/codesign checks, ClamAV, quarantine
  apps.rs      App uninstaller: installed apps, leftover matching, move to Trash
  clean.rs     Deletion with path safeguards, and system commands (brew, simctl, tmutil, docker)
  i18n.rs      Indonesian/English strings
assets/
  make_icon.py Draws the icon and builds AppIcon.icns
bundle.sh      Builds the release binary and installs the .app into ~/Applications (--dmg: builds a DMG)
docs/          Screenshots and the demo GIF
```

To add a new kind of junk, add one line to the `KNOWN` table (global paths) or the `PROJECT` table (folders inside a project) in `src/scan.rs`. Known adware names and ransomware patterns live in `KNOWN_BAD`, `RANSOM_EXT`, and `RANSOM_NOTE` in `src/security.rs`.

## Development

```bash
cargo test                 # unit tests: scan rules, delete guards, symlinks, hardlinks, languages, security heuristics, quarantine, read-only folders, app leftover matching
cargo run --release        # run the app
MC_DEMO=1 cargo run        # run with demo data (no disk scan)
```

The screenshots and GIF in this README are generated by the app itself:

```bash
# One screenshot: MC_VIEW = empty | overview | search | confirm | 0–7 (category index, 0 = Security, 7 = Uninstall apps)
MC_DEMO=1 MC_THEME=dark MC_LANG=en MC_SHOT=/tmp/shot.rgba MC_VIEW=overview ./target/release/mac-cleaner

# Record the animated tour as frames (then combine them into a GIF with ffmpeg)
MC_DEMO=1 MC_SHOT=/tmp/tour MC_VIEW=tour ./target/release/mac-cleaner
```

## Limitations

- Only the home folder and `/Users/Shared` are scanned for junk. Simulator runtimes in `/Library/Developer` need root and are left alone.
- APFS "purgeable" space isn't counted as free, so the free-space number can differ slightly from Finder.
- Security checks are heuristics, not a full antivirus (see above).
- macOS only. The release DMG is Apple Silicon only; Intel Macs can build from source.
