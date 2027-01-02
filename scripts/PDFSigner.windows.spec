# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Windows x64 onedir bundle.

Builds two executables sharing one _internal tree:
- PDFSigner.exe (windowed GUI)
- PDFSignerCLI.exe (console CLI/API)

Only the Qt modules used by the PySide6 UI are bundled; unused Qt Addons,
WebEngine, QML/Quick and other heavy optional components are excluded so the
Windows build remains fast and small.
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

_DEV_MODULE_PREFIXES = (
    "test",
    "tests",
    "testing",
    "sample",
    "samples",
    "demo",
    "demos",
    "benchmark",
    "benchmarks",
)


def _is_runtime_module(name: str) -> bool:
    """Keep runtime modules; drop tests, samples and demos collected by hooks."""
    return not any(
        part.lower().startswith(_DEV_MODULE_PREFIXES) for part in name.split(".")
    )


datas = collect_data_files("pdfsigner")
hiddenimports = [
    name
    for name in collect_submodules("pdfsigner")
    if _is_runtime_module(name)
]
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
    package_datas, package_binaries, package_hiddenimports = collect_all(
        package,
        filter_submodules=_is_runtime_module,
    )
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports

# Unused heavy dependencies and optional components. Excluding these keeps the
# Windows bundle focused on signing/validation/QR/receipts and avoids pulling
# huge Qt WebEngine/Addons, QML, ML/data-science or dev tooling into the build.
excludes = [
    # Qt modules not imported by the PDFSigner GUI (QtCore/QtGui/QtWidgets/QtSvg/
    # QtNetwork are the only Qt Python modules required).
    "PySide6.Qt3DAnimation",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DExtras",
    "PySide6.Qt3DInput",
    "PySide6.Qt3DLogic",
    "PySide6.Qt3DRender",
    "PySide6.QtAxContainer",
    "PySide6.QtBluetooth",
    "PySide6.QtCharts",
    "PySide6.QtConcurrent",
    "PySide6.QtDBus",
    "PySide6.QtDataVisualization",
    "PySide6.QtDesigner",
    "PySide6.QtGraphs",
    "PySide6.QtGraphsWidgets",
    "PySide6.QtHelp",
    "PySide6.QtHttpServer",
    "PySide6.QtLocation",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtNfc",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtPositioning",
    "PySide6.QtPrintSupport",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuick3D",
    "PySide6.QtQuickControls2",
    "PySide6.QtQuickWidgets",
    "PySide6.QtRemoteObjects",
    "PySide6.QtScxml",
    "PySide6.QtSensors",
    "PySide6.QtSerialBus",
    "PySide6.QtSerialPort",
    "PySide6.QtSpatialAudio",
    "PySide6.QtSql",
    "PySide6.QtStateMachine",
    "PySide6.QtSvgWidgets",
    "PySide6.QtTest",
    "PySide6.QtTextToSpeech",
    "PySide6.QtUiTools",
    "PySide6.QtWebChannel",
    "PySide6.QtWebEngine",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
    # Other Qt bindings / optional toolkits that may be present in shared envs.
    "PyQt5",
    "PyQt6",
    "PySide2",
    "gi",
    "tkinter",
    # Heavy/unused runtime or data-science packages.
    "nltk",
    "pdfminer",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "onnxruntime",
    "pymupdf4llm",
    "zxingcpp",
    # python-magic is disabled on Windows at runtime (libmagic is unavailable);
    # excluding it also avoids probing incompatible MSYS/Cygwin DLLs.
    "magic",
    # Test/dev tooling.
    "pytest",
    "_pytest",
    "pluggy",
    "coverage",
    "mypy",
    "ruff",
    "IPython",
    "jupyter",
]

a = Analysis(
    [str(ROOT / "scripts" / "windows_launcher.py")],
    pathex=[str(ROOT / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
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
