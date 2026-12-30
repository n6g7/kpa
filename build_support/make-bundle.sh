#!/bin/sh
# Builds kpa's macOS app bundle: make-bundle.sh APP EXECUTABLE ICNS VERSION
# makes the directory APP (`kpa.app`) around a copy of EXECUTABLE, with ICNS as
# its icon and VERSION as its version. It is not signed: sign it afterwards
# (`codesign-adhoc.sh`).
#
# macOS gives a program a notification centre only if it is in a bundle
# (docs/design.md § How it is put together and § Notifications, and
# `docs/portability.md`). The bundle
# is never opened as an app: the launch agent and the CLI run
# `Contents/MacOS/kpa` itself. `LSUIElement` keeps it out of the Dock, and the
# keys below are the ones macOS wants of a bundle that asks it for
# notifications.
set -eu
app=$1
executable=$2
icon=$3
version=$4

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$executable" "$app/Contents/MacOS/kpa"
cp "$icon" "$app/Contents/Resources/kpa.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>fr.gnab.kpa</string>
  <key>CFBundleName</key>
  <string>kpa</string>
  <key>CFBundleDisplayName</key>
  <string>kpa</string>
  <key>CFBundleExecutable</key>
  <string>kpa</string>
  <key>CFBundleIconFile</key>
  <string>kpa</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleVersion</key>
  <string>$version</string>
  <key>CFBundleShortVersionString</key>
  <string>$version</string>
  <key>LSMinimumSystemVersion</key>
  <string>15.0</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST
