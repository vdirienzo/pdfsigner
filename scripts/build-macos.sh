#!/usr/bin/env bash
# Build an unsigned PDFSigner.app, .zip and .dmg for Apple Silicon (arm64)
# with PyInstaller on macOS.
#
# Usage (on an Apple Silicon Mac):
#   ./scripts/build-macos.sh
#
# On Linux/Windows use the GitHub Actions workflow
# .github/workflows/build-macos.yml instead; macOS bundles cannot be
# cross-compiled and this project targets arm64 Macs (M1 and newer).
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: macOS builds must run on macOS (this host is $(uname -s))." >&2
  echo "Use the GitHub Actions workflow .github/workflows/build-macos.yml" >&2
  echo "or run this script on an Apple Silicon Mac." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ARCH="$(uname -m)"
if [[ "$ARCH" != "arm64" ]]; then
  echo "error: PDFSigner macOS builds target Apple Silicon (arm64) only; this Mac is $ARCH." >&2
  exit 1
fi
BUILD_DIR="$ROOT/build/macos"
DIST_DIR="$ROOT/dist"
APP_NAME="PDFSigner"

mkdir -p "$BUILD_DIR" "$DIST_DIR"

# 1. Build the .icns bundle icon from the square 512px app icon.
ICON_SRC="$ROOT/src/pdfsigner/gui/resources/icon512.png"
ICONSET="$BUILD_DIR/PDFSigner.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
for size in 16 32 64 128 256 512; do
  sips -z "$size" "$size" "$ICON_SRC" \
    --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
  retina=$((size * 2))
  sips -z "$retina" "$retina" "$ICON_SRC" \
    --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$BUILD_DIR/PDFSigner.icns"

# 2. Bundle the application with PyInstaller (PySide6 hooks included).
uv sync --frozen --python 3.12
uv run --python 3.12 python -c \
  'import platform, sys; m = platform.machine(); print("build arch:", m); assert m == "arm64", m'
uv run --python 3.12 --with pyinstaller pyinstaller \
  --noconfirm --clean --windowed \
  --name "$APP_NAME" \
  --target-architecture arm64 \
  --osx-bundle-identifier com.pdfsigner.app \
  --icon "$BUILD_DIR/PDFSigner.icns" \
  --distpath "$DIST_DIR" \
  --workpath "$BUILD_DIR/pyinstaller" \
  --specpath "$BUILD_DIR" \
  --collect-data pdfsigner \
  --collect-submodules pdfsigner \
  --copy-metadata pdfsigner \
  --collect-all pyhanko \
  --collect-all pyhanko_certvalidator \
  --collect-all asn1crypto \
  --collect-all oscrypto \
  --collect-all tzlocal \
  --collect-all click \
  --collect-all fitz \
  --collect-all reportlab \
  --collect-all qrcode \
  --collect-all keyring \
  "$ROOT/scripts/macos_launcher.py"

APP="$DIST_DIR/$APP_NAME.app"
if [[ ! -d "$APP" ]]; then
  echo "error: PyInstaller did not produce $APP" >&2
  exit 1
fi

# Stamp the real application version into the bundle metadata.
VERSION="$(uv run --python 3.12 python -c \
  'from importlib.metadata import version; print(version("pdfsigner"))')"
PLIST="$APP/Contents/Info.plist"
set_plist_key() {
  local key="$1" value="$2"
  /usr/libexec/PlistBuddy -c "Set :$key $value" "$PLIST" 2>/dev/null ||
    /usr/libexec/PlistBuddy -c "Add :$key string $value" "$PLIST"
}
set_plist_key CFBundleShortVersionString "$VERSION"
set_plist_key CFBundleVersion "$VERSION"
ALREADY_SET="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PLIST")"
if [[ "$ALREADY_SET" != "$VERSION" ]]; then
  echo "error: failed to stamp bundle version ($ALREADY_SET != $VERSION)" >&2
  exit 1
fi
echo "Bundle version: $VERSION"

BINARY_ARCHS="$(lipo -archs "$APP/Contents/MacOS/$APP_NAME")"
if [[ "$BINARY_ARCHS" != "arm64" ]]; then
  echo "error: expected an arm64 binary, got: $BINARY_ARCHS" >&2
  exit 1
fi
echo "Verified Apple Silicon binary: $BINARY_ARCHS"

# Ad-hoc signature so macOS can launch the local unsigned build.
codesign --force --deep --sign - "$APP"

# 3. Package as .zip (preserves the .app bundle) and .dmg.
ZIP="$DIST_DIR/${APP_NAME}-macOS-${ARCH}.zip"
DMG="$DIST_DIR/${APP_NAME}-macOS-${ARCH}.dmg"
rm -f "$ZIP" "$DMG"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
hdiutil create -volname "$APP_NAME" -srcfolder "$APP" -ov -format UDZO "$DMG" >/dev/null

echo "Built:"
echo "  $APP"
echo "  $ZIP"
echo "  $DMG"
echo
echo "This is an unsigned/ad-hoc build. If Gatekeeper blocks it on another Mac:"
echo "  xattr -dr com.apple.quarantine /Applications/PDFSigner.app"
echo "Then open PDFSigner.app (right-click -> Open on first launch)."
