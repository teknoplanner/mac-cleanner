#!/usr/bin/env bash
# Build release lalu pasang "Mac Cleaner.app" ke ~/Applications.
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release
APP="$HOME/Applications/Mac Cleaner.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
[[ -f assets/AppIcon.icns ]] || python3 assets/make_icon.py
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cp target/release/mac-cleaner "$APP/Contents/MacOS/mac-cleaner"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Mac Cleaner</string>
  <key>CFBundleIdentifier</key><string>local.mac-cleaner</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleExecutable</key><string>mac-cleaner</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
# Tanda tangan ad-hoc: wajib di Apple Silicon, dan izin Full Disk Access menempel ke tanda tangan ini.
codesign --force --sign - "$APP"
echo "Terpasang: $APP"
