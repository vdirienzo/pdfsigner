#!/usr/bin/env bash
# Build an unsigned PDFSigner.app, .zip and .dmg with PyInstaller on macOS.
#
# Usage (on a Mac):
#   ./scripts/build-macos.sh
#
# On Linux/Windows use the GitHub Actions workflow
# .github/workflows/build-macos.yml instead; macOS bundles cannot be
# cross-compiled.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: macOS builds must run on macOS (this host is $(uname -s))." >&2
  echo "Use the GitHub Actions workflow .github/workflows/build-macos.yml" >&2
  echo "or run this script on a Mac." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ARCH="$(uname -m)"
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
uv run --python 3.12 --with pyinstaller pyinstaller \
  --noconfirm --clean --windowed \
  --name "$APP_NAME" \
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
