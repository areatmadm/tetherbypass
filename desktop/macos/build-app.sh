#!/bin/bash
set -euo pipefail

desktop_dir="$(cd "$(dirname "$0")/.." && pwd)"
app="$desktop_dir/target/TetherBypass.app"
arch="$(uname -m)"
case "$arch" in
    arm64|x86_64) ;;
    *) printf 'Unsupported Mac architecture: %s\n' "$arch" >&2; exit 1 ;;
esac

cargo build --locked --release --manifest-path "$desktop_dir/Cargo.toml"
mkdir -p "$app/Contents/MacOS" "$desktop_dir/target/swift-module-cache"
iconset="$desktop_dir/target/TetherBypass.iconset"
mkdir -p "$iconset" "$app/Contents/Resources"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$desktop_dir/assets/TetherBypass.png" \
        --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$desktop_dir/assets/TetherBypass.png" \
        --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil --convert icns "$iconset" --output "$app/Contents/Resources/TetherBypass.icns"
cp "$desktop_dir/macos/Info.plist" "$app/Contents/Info.plist"
cp "$desktop_dir/target/release/tb" "$app/Contents/MacOS/tb"
xcrun swiftc -O -parse-as-library -target "$arch-apple-macos13.0" \
    -module-cache-path "$desktop_dir/target/swift-module-cache" \
    "$desktop_dir/macos/Core.swift" "$desktop_dir/macos/TetherBypass.swift" -o "$app/Contents/MacOS/TetherBypass"
codesign --force --sign - "$app/Contents/MacOS/tb"
codesign --force --sign - "$app"
printf '%s\n' "$app"
