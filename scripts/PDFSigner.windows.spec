# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Windows x64 onedir bundle.

Builds two executables sharing one _internal tree:
- PDFSigner.exe (windowed GUI)
- PDFSignerCLI.exe (console CLI/API)
"""

from pathlib import Path

from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

ROOT = Path(SPECPATH).resolve().parent
BUILD_DIR = ROOT / "build" / "windows"
ICON_PATH = BUILD_DIR / "PDFSigner.ico"
GUI_VERSION = BUILD_DIR / "PDFSigner.version.txt"
CLI_VERSION = BUILD_DIR / "PDFSignerCLI.version.txt"

datas = collect_data_files("pdfsigner")
hiddenimports = collect_submodules("pdfsigner")
datas += copy_metadata("pdfsigner")
datas += copy_metadata("pyhanko")
datas += copy_metadata("pyhanko-certvalidator")
datas += copy_metadata("keyring")

binaries = []
for package in (
    "pyhanko",
    "pyhanko_certvalidator",
    "asn1crypto",
    "oscrypto",
    "tzlocal",
    "click",
    "fitz",
    "reportlab",
    "qrcode",
    "keyring",
):
    package_datas, package_binaries, package_hiddenimports = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports

a = Analysis(
    [str(ROOT / "scripts" / "windows_launcher.py")],
    pathex=[str(ROOT / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe_gui = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="PDFSigner",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH),
    version=str(GUI_VERSION),
)
exe_cli = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="PDFSignerCLI",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH),
    version=str(CLI_VERSION),
)
coll = COLLECT(
    exe_gui,
    exe_cli,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="PDFSigner",
)
