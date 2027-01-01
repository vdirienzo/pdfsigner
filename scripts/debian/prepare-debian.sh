#!/bin/bash
# prepare-debian.sh - Build the self-contained Debian package for PDFSigner
#
# Delegates to scripts/build-debian.sh, which bundles the app and its Python/Qt
# dependencies with PyInstaller and produces dist/PDFSigner-Debian-<arch>.deb.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

exec bash "$PROJECT_ROOT/scripts/build-debian.sh" "$@"
