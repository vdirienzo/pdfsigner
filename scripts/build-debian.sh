#!/usr/bin/env bash
# Build a self-contained Debian package (.deb) for PDFSigner.
#
# The application and its Python/Qt dependencies are bundled with PyInstaller
# under /opt/pdfsigner, so the package does not require pip or Debian Python
# packages for pyhanko, PySide6, PyMuPDF, etc. at runtime.
#
# Requirements: Linux, uv, dpkg-deb, dpkg (dpkg-dev), and the Qt runtime
# libraries used by the bundle so PyInstaller can resolve them.
#
# Usage:
#   ./scripts/build-debian.sh
#
# Output:
#   dist/PDFSigner-Debian-<arch>.deb

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: Debian packages must be built on Linux (this host is $(uname -s))." >&2
  exit 1
fi

for tool in uv dpkg-deb dpkg dpkg-query; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: missing required tool: $tool" >&2
    exit 1
  fi
done

ARCH="$(dpkg --print-architecture)"
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  x86_64) EXPECTED_ARCH="amd64" ;;
  aarch64 | arm64) EXPECTED_ARCH="arm64" ;;
  *)
    echo "error: unsupported host architecture: $HOST_ARCH" >&2
    exit 1
    ;;
esac
if [[ "$ARCH" != "$EXPECTED_ARCH" ]]; then
  echo "error: dpkg architecture $ARCH does not match host $HOST_ARCH" >&2
  exit 1
fi

VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' pyproject.toml | head -1)"
if [[ -z "$VERSION" ]]; then
  echo "error: could not read version from pyproject.toml" >&2
  exit 1
fi
DEB_VERSION="${VERSION}-1"

BUILD_DIR="$ROOT/build/debian"
VENV="$BUILD_DIR/venv"
BUNDLE_DIST="$BUILD_DIR/pyinstaller/dist"
BUNDLE="$BUNDLE_DIST/PDFSigner"
PKG_ROOT="$BUILD_DIR/deb-root"
OUTPUT_DIR="$ROOT/dist"
OUTPUT="$OUTPUT_DIR/PDFSigner-Debian-${ARCH}.deb"

echo "[1/5] Syncing Python 3.12 build environment..."
export UV_PROJECT_ENVIRONMENT="$VENV"
uv sync --frozen --python 3.12 --no-dev >/dev/null
uv pip install --python "$VENV/bin/python" pyinstaller >/dev/null

echo "[2/5] Building PyInstaller bundle..."
rm -rf "$BUNDLE_DIST" "$BUILD_DIR/work" "$BUILD_DIR/spec" "$PKG_ROOT"
if ! "$VENV/bin/python" -m PyInstaller \
  --noconfirm --clean --windowed \
  --name "PDFSigner" \
  --distpath "$BUNDLE_DIST" \
  --workpath "$BUILD_DIR/work" \
  --specpath "$BUILD_DIR/spec" \
  --collect-data pdfsigner \
  --collect-submodules pdfsigner \
  --copy-metadata pdfsigner \
  --copy-metadata pyhanko \
  --copy-metadata pyhanko-certvalidator \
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
  "$ROOT/scripts/linux_launcher.py" \
  > "$BUILD_DIR/pyinstaller.log" 2>&1; then
  tail -n 80 "$BUILD_DIR/pyinstaller.log" >&2
  exit 1
fi

if [[ ! -x "$BUNDLE/PDFSigner" ]]; then
  echo "error: PyInstaller did not produce $BUNDLE/PDFSigner" >&2
  exit 1
fi

echo "[3/5] Smoke-testing bundled CLI..."
PDFSIGNER_LAUNCH_MODE=cli "$BUNDLE/PDFSigner" --help >/dev/null

echo "[4/5] Collecting runtime dependencies and staging package..."
DEPENDS="$("$VENV/bin/python" - "$BUNDLE" <<'PY'
import os
import pathlib
import re
import subprocess
import sys

bundle = pathlib.Path(sys.argv[1]).resolve()
bundle_prefix = str(bundle) + os.sep
system_libs: set[str] = set()
missing: set[str] = set()
unowned: set[str] = set()
bundle_lib_names = {
    path.name for path in bundle.rglob("*") if path.is_file() and ".so" in path.name
}


def parse_ldd(path: pathlib.Path) -> None:
    result = subprocess.run(["ldd", str(path)], capture_output=True, text=True)
    for raw_line in result.stdout.splitlines():
        line = raw_line.strip()
        if "=>" in line:
            left, right = line.split("=>", 1)
            right = right.strip()
            if right.startswith("not found"):
                name = left.strip()
                if name not in bundle_lib_names:
                    missing.add(name)
                continue
            target = right.split(" (0x")[0].strip()
        elif line.startswith("/"):
            target = line.split(" (0x")[0].strip()
        else:
            continue
        if not target.startswith("/"):
            continue
        if not target.startswith(bundle_prefix):
            system_libs.add(target)
        real = os.path.realpath(target)
        if not real.startswith(bundle_prefix):
            system_libs.add(real)


for path in bundle.rglob("*"):
    if not path.is_file() or path.is_symlink():
        continue
    try:
        with path.open("rb") as handle:
            if handle.read(4) != b"\x7fELF":
                continue
    except OSError:
        continue
    parse_ldd(path)

if missing:
    print("error: bundle references missing libraries: " + ", ".join(sorted(missing)), file=sys.stderr)
    sys.exit(1)


def path_variants(path: str) -> list[str]:
    """Try merged-usr and unmerged-usr spellings for a system library."""
    variants = [path, os.path.realpath(path)]
    for candidate in list(variants):
        if candidate.startswith("/usr/"):
            variants.append(candidate[4:])
        elif candidate.startswith(("/lib/", "/lib64/", "/bin/", "/sbin/")):
            variants.append("/usr" + candidate)
    return list(dict.fromkeys(variants))


def owning_packages(path: str) -> set[str]:
    for candidate in path_variants(path):
        result = subprocess.run(["dpkg", "-S", candidate], capture_output=True, text=True)
        if result.returncode != 0:
            continue
        owners: set[str] = set()
        for line in result.stdout.splitlines():
            if line.startswith("diversion") or ":" not in line:
                continue
            owners.add(line.split(":", 1)[0].strip())
        if owners:
            return owners
    return set()


packages: set[str] = set()
for lib in sorted(system_libs):
    owners = owning_packages(lib)
    if not owners:
        unowned.add(lib)
        continue
    packages.update(owners)

if unowned:
    print("error: no Debian package owns libraries: " + ", ".join(sorted(unowned)), file=sys.stderr)
    sys.exit(1)

libc_version = subprocess.run(
    ["dpkg-query", "-W", "-f=${Version}", "libc6"], capture_output=True, text=True, check=True
).stdout
match = re.match(r"(\d+(?:\.\d+)*)", libc_version)
libc_constraint = f"libc6 (>= {match.group(1)})" if match else "libc6"
packages.discard("libc6")
ordered = [libc_constraint, *sorted(packages)]
# Needed for hardware-token workflows (NSS database and PKCS#11 modules).
ordered.append("libnss3-tools")
print(", ".join(dict.fromkeys(ordered)))
PY
)"
if [[ -z "$DEPENDS" ]]; then
  echo "error: failed to compute package dependencies" >&2
  exit 1
fi

install -d "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/opt/pdfsigner" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/share/applications" \
  "$PKG_ROOT/usr/share/metainfo" \
  "$PKG_ROOT/usr/share/doc/pdfsigner"

cp -a "$BUNDLE/." "$PKG_ROOT/opt/pdfsigner/"
chmod 755 "$PKG_ROOT/opt/pdfsigner/PDFSigner"

cat > "$PKG_ROOT/usr/bin/pdfsigner-gui" <<'EOF'
#!/bin/sh
PDFSIGNER_LAUNCH_MODE=gui exec /opt/pdfsigner/PDFSigner "$@"
EOF
cat > "$PKG_ROOT/usr/bin/pdfsigner" <<'EOF'
#!/bin/sh
PDFSIGNER_LAUNCH_MODE=cli exec /opt/pdfsigner/PDFSigner "$@"
EOF
cat > "$PKG_ROOT/usr/bin/pdfsigner-api" <<'EOF'
#!/bin/sh
PDFSIGNER_LAUNCH_MODE=api exec /opt/pdfsigner/PDFSigner "$@"
EOF
chmod 755 "$PKG_ROOT/usr/bin/pdfsigner-gui" "$PKG_ROOT/usr/bin/pdfsigner" \
  "$PKG_ROOT/usr/bin/pdfsigner-api"

install -Dm644 data/com.pdfsigner.app.desktop \
  "$PKG_ROOT/usr/share/applications/com.pdfsigner.app.desktop"
install -Dm644 data/com.pdfsigner.app.metainfo.xml \
  "$PKG_ROOT/usr/share/metainfo/com.pdfsigner.app.metainfo.xml"
for size in 16 32 48 64 128 256 512; do
  install -Dm644 "data/icons/${size}x${size}/apps/com.pdfsigner.app.png" \
    "$PKG_ROOT/usr/share/icons/hicolor/${size}x${size}/apps/com.pdfsigner.app.png"
done

install -Dm644 debian/copyright "$PKG_ROOT/usr/share/doc/pdfsigner/copyright"
gzip -9nc debian/changelog > "$PKG_ROOT/usr/share/doc/pdfsigner/changelog.Debian.gz"
if [[ -f CHANGELOG.md ]]; then
  gzip -9nc CHANGELOG.md > "$PKG_ROOT/usr/share/doc/pdfsigner/changelog.gz"
fi
chmod 644 "$PKG_ROOT/usr/share/doc/pdfsigner/"*

INSTALLED_SIZE="$(du -sk "$PKG_ROOT/opt" | cut -f1)"
cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: pdfsigner
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Homero Thompson del Lago del Terror <noreply@example.com>
Installed-Size: ${INSTALLED_SIZE}
Depends: ${DEPENDS}
Recommends: opensc, pcscd, libengine-pkcs11-openssl
Homepage: https://github.com/vdirienzo/pdfsigner
Description: Sign PDF documents with USB cryptographic tokens
 PDFSigner is a PySide6 (Qt 6) desktop application for digitally signing
 PDF documents using PKCS#11 USB cryptographic tokens.
 .
 Features:
  * PAdES-LTV signatures with TSA timestamps
  * Support for multiple token types (SafeNet, YubiKey, Nitrokey, OpenSC)
  * Batch signing with PIN cache
  * Visible signature stamps and live preview
  * Signature validation
  * CLI and GUI interfaces
 .
 Supported tokens include SafeNet eToken, YubiKey PIV, Nitrokey,
 and any OpenSC-compatible smart card.
EOF

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
  fi
fi
EOF
cat > "$PKG_ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
  fi
fi
EOF
chmod 755 "$PKG_ROOT/DEBIAN/postinst" "$PKG_ROOT/DEBIAN/postrm"

echo "[5/5] Building .deb..."
mkdir -p "$OUTPUT_DIR"
rm -f "$OUTPUT"
dpkg-deb --root-owner-group -Zxz --build "$PKG_ROOT" "$OUTPUT" >/dev/null

echo "Built: $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
echo "Install with: sudo apt install ./$(basename "$OUTPUT")"
