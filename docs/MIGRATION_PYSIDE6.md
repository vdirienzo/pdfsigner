# GTK4/libadwaita → PySide6 migration notes

> UI modernization direction and component rules: see
> [`UI_UX_REDESIGN.md`](UI_UX_REDESIGN.md).

PDFSigner's desktop GUI now uses **PySide6 (Qt 6)** and runs on Linux, macOS and
Windows. The CLI, REST API, signing, validation, PKCS#11 and compliance code in
`src/pdfsigner/core/` were not changed.

## Run the new GUI

```bash
uv sync
uv run pdfsigner-gui

# Simulation mode (no hardware token required)
PDFSIGNER_DRY_RUN=true uv run pdfsigner-gui

# Open PDFs directly on launch
uv run pdfsigner-gui document1.pdf document2.pdf
```

The console entry point is unchanged:

```toml
pdfsigner-gui = "pdfsigner.gui.app:run_gui"
```

`PySide6` is now a regular dependency in `pyproject.toml`; GTK/PyGObject is no
longer needed or imported by any file under `src/pdfsigner/gui/`.

## New GUI layout

```
src/pdfsigner/gui/
├── app.py                     # QApplication, theme/language, entry point
├── main_window.py             # MainWindow, menus, shortcuts, workflows
├── workers.py                 # QObject workers + QThread bootstrap
├── services.py                # Thin adapters over core signing/token/validation APIs
├── models.py                  # Normalized GUI dataclasses
├── signature_options.py       # Pure signature-appearance/options logic
├── theme.py + styles.qss      # "Tinta y sello" tokens, IBM Plex fonts, Fusion QSS
├── icons.py                   # Theme-aware SVG icon registry + live refresh
├── components.py              # IconLabel + stylesheet repolish helper
├── recent_files.py            # JSON recent-files store (Qt-friendly, no GTK)
├── settings_store.py          # In-place TOML updates + reload_settings()
├── pdf_preview.py             # Pure PyMuPDF page rendering helpers
├── resources/                 # App icon, bundled IBM Plex fonts, SVG icons
├── widgets/
│   ├── ui_kit.py              # DialogHeader, KeyCap, Toast, elevation, brand mark
│   ├── file_list.py           # Drag & drop PDF list with per-file status
│   ├── cert_selector.py       # Token certificate selector widget
│   ├── job_panel.py           # Inline signing/validation progress + result panel
│   ├── signature_preview_panel.py  # Live PDF page + stamp preview
│   └── pdf_placement_view.py  # Interactive custom-position preview
└── dialogs/
    ├── pin_dialog.py
    ├── signature_options_dialog.py
    ├── position_preview_dialog.py
    ├── progress_dialog.py
    ├── validation_dialog.py
    ├── export_report_dialog.py
    ├── certificate_details_dialog.py
    ├── settings_dialog.py
    ├── template_editor_dialog.py
    ├── nss_wizard.py
    ├── about_dialog.py
    ├── help_dialog.py
    └── shortcuts_dialog.py
```

The old GTK-only `src/pdfsigner/gui/*` and `src/pdfsigner/ui/*` modules were
removed. The pure PDF preview helper moved from `ui/pdf_preview.py` to
`gui/pdf_preview.py`.

## How the GUI talks to the existing core

No signing or PKCS#11 logic was duplicated. `gui/services.py` wraps the same
core calls the old GUI and CLI used:

| Operation | Core API used |
|-----------|---------------|
| List certificates (real) | `NSSHandler.initialize/connect_token/authenticate` → `CertificateSelector.get_valid_certificates()` |
| List certificates (dry-run) | `MockNSSHandler` → `get_certificates()` (normalized to `CertificateChoice`) |
| Sign batch (real) | `NSSHandler` → `BatchManager.sign_batch(pdf_files=..., appearance=..., cert_id=..., progress_callback=..., template_override=..., reason=..., location=..., contact_info=...)` |
| Sign batch (dry-run) | `MockBatchManager.sign_batch(files=..., appearance=..., ...)` |
| Validate signatures | `PDFValidator.validate()` / `validate_pdf_signature` |
| Signature appearance | `SignatureAppearance`, `PositionPreference`, `CustomPosition`, `build_signature_appearance()` |
| Templates | `list_all_templates`, `load_template`, `render_preview`, `save_user_template`, `delete_user_template` |
| Reports | `ValidationReportGenerator`, `ReportOptions`, `ReportFormat` |
| Settings | `config.settings.get_settings/reload_settings` (TOML remains the source of truth) |

### Threading

* Blocking PKCS#11 reads and signing run in `QThread`s via `QObject` workers
  (`ListCertificatesWorker`, `SignWorker`) and communicate only through Qt
  signals. The GUI thread never opens a token session.
* Validation, background signature scanning and preview page rendering also
  run off the GUI thread.
* `SignWorker.cancel()` sets a thread-safe event; the core `BatchManager.cancel`
  is invoked for real batches and the simulated batch aborts at the next
  progress boundary.
* If the window is closed while signing, the worker is cancelled and the window
  waits for the thread instead of terminating it (avoids corrupting the
  PKCS#11 session).

### Dry-run

`PDFSIGNER_DRY_RUN=true` (or `dry_run = true` in `config.toml`) is read by the
existing pydantic settings. The GUI then:

* loads simulated certificates from `MockNSSHandler` without a PIN at startup;
* prefills the PIN dialog with `1234` and explains simulation mode;
* signs through `MockBatchManager`, producing `_signed.pdf` copies with visual
  stamps;
* displays a persistent warning badge in the window header.

### Token / PIN workflow

* **F5 / Refresh Certificates** asks for the PIN (real mode), then lists
  certificates in a background thread. The certificate selector in the main
  window shows subject, issuer, expiry and warnings for certificates expiring
  soon.
* The selected certificate's `pkcs11_id` is passed as `cert_id` to
  `BatchManager.sign_batch`, fixing the previous GTK GUI limitation where the
  selector existed but was never wired into signing.
* PIN cache settings (`pin_cache_enabled`, `pin_cache_timeout_seconds`) are
  honored. Authentication failures clear the cached PIN.
* Errors from `TokenNotFoundError`, `NSSConfigError`, `TokenAuthenticationError`
  and `CertificateNotFoundError` are shown with actionable guidance.

## Preserved features

* Main window ("Signing Desk"): two-pane workspace with brand header and quick
  icon actions, drag & drop/file picker (PDF files and directories), ordered
  de-duplicated file list, per-file semantic status badges, remove/clear
  actions, background signature scan, details dialog, inline `JobPanel` for
  live progress/cancellation/results, toast confirmations and light/dark
  "Tinta y sello" themes with IBM Plex typography and themed SVG icons.
* Signature options: two-column layout with live PDF page + stamp preview,
  invisible/visible templates, page selection (last/first/all/custom), position
  preferences, custom position preview with click/drag/keyboard support,
  reason/location/contact metadata.
* Progress dialog (also available as inline JobPanel) with per-file results,
  cancellation request and "open containing folder".
* Validation: batch validation, PAdES level and validity in rows, detailed
  validation dialog with semantic status cards, certificate details dialog,
  PDF/CSV/JSON report export with icon actions.
* Preferences: searchable icon sidebar, General (NSS, TSA presets, theme,
  language, log level, recent files, notifications), Signature (template
  preview/import/create/edit/delete, dimensions, QR, metadata, output suffix),
  Security (revocation, LTV, PIN cache, audit, FIPS), Healthcare
  (HIPAA/encryption), Compliance (Argentina Ley 25.506 preset + eIDAS + remote
  signing + seals), dependency-aware disabled controls and Restore defaults.
* Menus and shortcuts: `Ctrl+O`, `Ctrl+S`, `Ctrl+Shift+V`, `Ctrl+L`/`Delete`,
  `F5`, `Ctrl+,`, `Ctrl+?`, `F1`, `Ctrl+Q`; About and Help dialogs.
* Recent files menu and NSS setup wizard.
* Light/dark/system theme (Fusion + palette + QSS + bundled fonts + SVG icon
  registry) and i18n via the existing `_()` gettext helpers.
* Offscreen visual capture helper `scripts/capture_gui_screens.py` and design
  system documentation in `docs/UI_UX_REDESIGN.md`.

## Intentional differences / boundaries

* The legacy `core.recent` and `core.notifications` utilities have known GTK4
  issues and are no longer imported by the GUI. Their GTK/Gio imports are now
  optional so importing the package never fails on systems without PyGObject,
  but their GTK-backed behavior is unchanged when PyGObject is present. The
  PySide6 GUI uses `gui/recent_files.py` and native Qt/status feedback instead.
* The old orphan GTK dialogs (`EmergencyAccessDialog`, `ActivityMonitor`,
  currently unreferenced by the main window) were not ported; their core
  services remain available for a future dedicated Qt UI.
* Settings are now updated in place in `config.toml` (unrelated keys and
  comments are preserved) instead of rewriting the file from scratch.
* `CertificateSelector` now filters expired certificates and surfaces explicit
  errors instead of silently creating an unusable session.
* No stub/TODO workers remain: all UI actions connect to the real core APIs
  above.

## Security notes

* PIN input uses `QLineEdit.EchoMode.Password` with an explicit reveal toggle;
  PINs are cleared from worker requests after each job, and the optional PIN
  cache is cleared on authentication/token errors.
* PKCS#11 sessions are created and closed inside the worker thread; no session
  or token object crosses into the GUI thread.
* File names/paths and signature messages are rendered as plain text (no rich
  text/HTML interpretation).
* `config.toml` is written atomically and restricted to mode `0600`; unrelated
  settings and comments are preserved.
* Closing the window while signing requests cancellation and waits for worker
  threads instead of calling `QThread.terminate()` (which could corrupt the
  PKCS#11 session).
* `bandit -r src/pdfsigner/gui` reports no findings.

## Tests

Qt tests run headless with the offscreen platform plugin:

```bash
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui tests/e2e/test_gui_sign_flow.py -q
```

`tests/unit/gui/conftest.py` provides a session-scoped `QApplication` fixture.
The old GTK mock module and GTK-only GUI tests were removed.

## Packaging

* **PyInstaller**: PySide6 ships its own hooks; build in a clean environment
  (`--onedir`, e.g. `pyinstaller --name PDFSigner --windowed --collect-data pdfsigner -m pdfsigner.gui.app`).
  Add `--hidden-import` only if your PyInstaller version misses a submodule.
  Ensure package data includes `pdfsigner/gui/styles.qss`,
  `pdfsigner/gui/resources/*` and `pdfsigner/config/builtin_templates/*`
  (hatchling includes these package files in the wheel; verified with
  `uv build --wheel`).
* **Briefcase**: a PySide6 desktop bootstrap works as-is; the app entry point is
  `pdfsigner.gui.app:run_gui`. On Linux CI install Qt runtime libraries such as
  `libxcb-cursor0`, `libxkbcommon-x11-0`, `libegl1`; on macOS set the deployment
  target required by the PySide6 wheels (14.0+ for current releases).
* **Flatpak**: `flatpak/com.pdfsigner.app.yaml` targets
  `org.gnome.Platform//50` / `org.gnome.Sdk//50` and installs the full Python
  dependency set from `pyproject.toml` with the SDK Python 3.13. Build with
  `scripts/flatpak/build-flatpak.sh` (or `scripts/build-packages.sh --flatpak`);
  the result is `dist/flatpak/PDFSigner-<version>.flatpak`. AppStream catalog
  composition is disabled for the standalone bundle; desktop file, metainfo,
  icons and screenshots are installed under `/app/share`.
* **Windows**: `scripts/PDFSigner.windows.spec` builds a PyInstaller onedir
  bundle with `PDFSigner.exe` (windowed GUI) and `PDFSignerCLI.exe` (console
  CLI/API) sharing `_internal`, plus `.cmd` wrappers. `scripts/build-windows.ps1`
  generates the `.ico` and version resources, runs a CLI smoke test, creates
  `dist/PDFSigner-Windows-x64.zip` and optionally an Inno Setup installer.
  Builds are unsigned (sign with `signtool.exe` for distribution); run on
  Windows only because PyInstaller cannot cross-compile.
* Do **not** bundle token PKCS#11 vendor drivers unless licensing permits; they
  remain system-installed as before.
