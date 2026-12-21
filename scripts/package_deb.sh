#!/bin/bash
# Package build/libbypass-x.dylib into a rootless .deb.
# Usage: bash scripts/package_deb.sh [path-to-dylib]
set -e

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DYLIB="${1:-$ROOT/build/libbypass-x.dylib}"
OUT="$ROOT/build/bypass-x-rootless.deb"

if [ ! -f "$DYLIB" ]; then
    echo "ERROR: dylib not found: $DYLIB"
    exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

TWEEN_DIR="$STAGE/root/var/jb/usr/lib/TweakInject"
SUBSTRATE_DIR="$STAGE/root/var/jb/Library/MobileSubstrate/DynamicLibraries"
mkdir -p "$TWEEN_DIR" "$SUBSTRATE_DIR" "$STAGE/ctrl"

cp "$DYLIB" "$TWEEN_DIR/libbypass-x.dylib"
cp "$DYLIB" "$SUBSTRATE_DIR/libbypass-x.dylib"
cp "$ROOT/vesper.plist" "$TWEEN_DIR/libbypass-x.plist"
cp "$ROOT/vesper.plist" "$SUBSTRATE_DIR/libbypass-x.plist"

cat > "$STAGE/ctrl/control" <<'EOF'
Package: com.vesper.bypassx
Name: Vesper Bypass X
Version: 1.0.0
Architecture: iphoneos-arm64
Description: Vesper Bypass X (Free Fire) tweak
Maintainer: vesper
Author: vesper
Section: Tweaks
Depends: mobilesubstrate
EOF

mkdir -p "$ROOT/build"
cd "$STAGE"
echo "2.0" > debian-binary
tar -czf control.tar.gz -C "$STAGE/ctrl" control
tar -czf data.tar.gz -C "$STAGE/root" .

rm -f "$OUT"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --root-owner-group -b "$STAGE/root" "$OUT" >/dev/null
else
    # .deb is an ar archive with these three members in this order.
    ar r "$OUT" debian-binary control.tar.gz data.tar.gz >/dev/null
fi

echo "[OK] $OUT"
ls -la "$OUT"
