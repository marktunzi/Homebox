#!/bin/sh
# Builds the two Mac apps into dist/: HomeBox.app (for every Mac) and
# HomeBox Server.app (for the Mac mini that keeps the files).
set -e
cd "$(dirname "$0")"
cargo build --release --bin homebox --bin homebox-server-app
make_app() {
  name="$1"; exe="$2"; id="$3"
  app="dist/$name.app"
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS"
  cp "target/release/$exe" "$app/Contents/MacOS/$name"
  cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleDisplayName</key><string>$name</string>
<key>CFBundleExecutable</key><string>$name</string>
<key>CFBundleIdentifier</key><string>$id</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.3</string>
<key>CFBundleVersion</key><string>3</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>$name finds and talks to your HomeBox server on your home network.</string>
</dict></plist>
PLIST
  codesign --force --deep -s - "$app" >/dev/null 2>&1 || true
}
make_app "HomeBox" homebox com.homebox.app
make_app "HomeBox Server" homebox-server-app com.homebox.server
echo "Built: dist/HomeBox.app and dist/HomeBox Server.app"
