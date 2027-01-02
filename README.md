<p align="center">
  <img src="src/pdfsigner/gui/resources/icon512.png" alt="PDFSigner" width="112" height="112">
</p>

<h1 align="center">PDFSigner</h1>

<p align="center">
  <strong>Desktop-first digital PDF signing with hardware tokens, long-term validation and compliance workflows.</strong>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.12+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+"></a>
  <a href="https://doc.qt.io/qtforpython-6/"><img src="https://img.shields.io/badge/PySide6-Qt_6-41CD52?style=flat-square&logo=qt&logoColor=white" alt="PySide6"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/PAdES-B--LTA-orange?style=flat-square" alt="PAdES B-LTA">
  <a href="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-macos.yml"><img src="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-macos.yml/badge.svg" alt="Build macOS app"></a>
  <a href="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-linux.yml"><img src="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-linux.yml/badge.svg" alt="Build Debian package"></a>
  <a href="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-windows.yml"><img src="https://github.com/vdirienzo/pdfsigner/actions/workflows/build-windows.yml/badge.svg" alt="Build Windows app"></a>
</p>

PDFSigner is a cross-platform application for signing PDF documents with
PKCS#11/NSS cryptographic tokens (SafeNet eToken, OpenSC, YubiKey, SoftHSM and
others) or PKCS#12 (`.p12`/`.pfx`) certificate files. It combines a focused
desktop UI built with PySide6/Qt 6, a CLI and a FastAPI REST API on top of the
same pyHanko-based signing core.

The desktop app ships as **Debian Linux** and **Apple Silicon macOS** bundles,
with Windows x64 bundles produced by the Windows build workflow, plus source
for Linux, Windows and macOS, with a bundled design system (IBM Plex
fonts, custom SVG icons, light/dark themes) and a two-pane "signing desk"
workspace: documents on the left, certificate, inline progress/results and
primary actions on the right.

## Screenshots

![PDFSigner main window — light theme](screenshots/main-window-light.png)

| Dark theme | Signature options with live preview |
|------------|-------------------------------------|
| ![Main window — dark theme](screenshots/main-window-dark.png) | ![Signature options](screenshots/signature-options.png) |

| Preferences | Signature validation |
|-------------|----------------------|
| ![Preferences](screenshots/settings.png) | ![Validation](screenshots/validation.png) |

## Highlights

- **Signing desk UI**: drag-and-drop document queue, token or PKCS#12
  certificate card, inline job panel with cancel/warnings/result and
  "Open folder", PIN/password prompts, accessible focus rings and WCAG AA
  contrast.
- **PAdES B-LTA**: PAdES B-B/B-T/B-LT/B-LTA signatures, DSS embedding
  (OCSP/CRL), archive timestamps, visible/invisible signatures, custom stamp
  templates, live PDF page + stamp preview and manual placement preview.
- **Trusted validation**: explicit system/custom trust roots (import CA or
  trust self-signed certificates in Preferences), offline DSS validation with
  optional network revocation, historical point-in-time validation with a
  trusted timestamp, separate DocTimeStamp validation, differentiates valid &
  trusted / intact but untrusted / revoked / expired / invalid, and reports
  anchor, fingerprint, revocation source and document timestamps.
- **PKCS#12 certificates**: import `.p12`/`.pfx` files from the certificate
  card, unlock with a password prompt, sign without NSS/PIN and use the file's
  certificate chain for LTV; secrets stay in memory only.
- **Encrypted PDFs**: sign password-protected PDFs after a password preflight
  (before options/preview), respecting owner/user permissions and preserving
  encryption, passwords, permissions and existing signatures incrementally.
- **Existing signature fields**: sign AcroForm `/Sig` fields without adding
  another field, preserving existing appearances or applying a stamp template,
  respecting `/Rect`, rotation, seed values and DocMDP/FieldMDP locks.
- **Collision-safe output**: never silently overwrites `_signed.pdf`; uses
  unique names (`file_signed (2).pdf`), atomic temp+replace commits and a
  Save copy / Replace / Cancel conflict dialog (CLI `--overwrite`, setting
  `output_overwrite`).
- **Validation reports**: batch validation, PAdES level detection,
  certificate details, trust status, eIDAS/qualified information and
  PDF/CSV/JSON report export.
- **Preferences**: searchable settings, dependency-aware controls, dirty
  tracking with confirmation, restore-defaults per page and live theme preview.
- **Compliance workflows**: HIPAA healthcare mode (AES-256 encryption, audit
  trails with HMAC integrity, sessions, emergency access), eIDAS trusted
  lists/seals, Argentina Ley 25.506 support, NIST/SOC 2 evidence helpers.
- **Automation**: full CLI for signing (including `--field` and `--overwrite`),
  validation, encryption, PII/PHI scanning and redaction; REST API with
  JWT/API-key auth and background jobs.

## Quick start

### Requirements

- Python **3.12+** and [uv](https://docs.astral.sh/uv/)
- PySide6 (installed by `uv sync`) — no GTK/libadwaita dependency
- A PKCS#11 token and NSS database for real signing; dry-run works without hardware

On minimal Debian/Ubuntu desktops the Qt runtime also needs:

```bash
sudo apt install libxcb-cursor0 libxkbcommon-x11-0 libegl1
```

For token support install `libnss3-tools` and `opensc` (or your vendor's PKCS#11
library), for example:

```bash
sudo apt install libnss3-tools opensc
mkdir -p ~/.nss && certutil -N -d sql:$HOME/.nss
```

On Windows install the token vendor's PKCS#11 driver and the NSS command-line
tools (`certutil.exe` from Mozilla/NSS, not the Windows built-in
`C:\Windows\System32\certutil.exe`). The Setup Wizard looks for NSS tools in
`PATH` and common locations such as `Program Files\NSS\bin`; set
`PDFSIGNER_CERTUTIL_PATH` to point to a specific `certutil.exe`.

### Run from source

```bash
git clone https://github.com/vdirienzo/pdfsigner.git
cd pdfsigner
curl -LsSf https://astral.sh/uv/install.sh | sh   # if uv is not installed yet
uv sync

# Desktop app in simulation mode (no token or PIN required)
PDFSIGNER_DRY_RUN=true uv run pdfsigner-gui

# Desktop app with a hardware token
uv run pdfsigner-gui

# CLI
uv run pdfsigner --dry-run sign document.pdf --visible
uv run pdfsigner validate signed.pdf

# REST API (set a JWT secret first)
export PDFSIGNER_API_JWT_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run pdfsigner-api   # http://localhost:8000/docs
```

## Desktop application

The GUI is built with **PySide6/Qt 6** and follows the "Tinta y sello" design
system (bundled IBM Plex Sans/Serif/Mono, theme-aware SVG icons, light/dark
themes). See [`docs/UI_UX_REDESIGN.md`](docs/UI_UX_REDESIGN.md) for the design
tokens and [`docs/MIGRATION_PYSIDE6.md`](docs/MIGRATION_PYSIDE6.md) for
architecture, threading and packaging notes.

### Signing a document

1. Add PDFs with **+ Add PDFs…**, `Ctrl+O`, or drag and drop them onto the window.
2. Load a certificate: press `F5` and enter the token PIN, or click **Import
   .p12…** on the certificate card and unlock the `.p12`/`.pfx` file. The
   signing rail shows the certificate, issuer, serial, source and expiry.
   Encrypted PDFs prompt for their password before options/preview.
3. Click **Sign PDFs** to choose stamp style, page, position (or custom placement
   in the interactive preview), an existing `/Sig` field, appearance handling
   and optional reason/location/contact metadata.
4. Enter the PIN or certificate password. If the destination `_signed.pdf`
   already exists, choose **Save copy**, **Replace** or **Cancel**. Progress,
   cancellation, non-fatal warnings and per-file results appear inline;
   **Open folder** takes you to the signed copies.
5. Use **Validate Signatures** to check existing signatures, trust anchors,
   revocation, timestamps and PAdES level, inspect each certificate and export
   a PDF/CSV/JSON report. Configure trusted roots in **Preferences → Security**.

### Keyboard shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+O` | Open PDFs |
| `Ctrl+S` | Sign PDFs |
| `Ctrl+Shift+V` | Validate signatures |
| `F5` | Refresh token certificates |
| `Ctrl+L` | Clear file list |
| `Ctrl+,` | Preferences |
| `Ctrl+?` | Keyboard shortcuts |
| `F1` | Help |
| `Ctrl+Q` | Quit |

## Linux (Debian / Ubuntu)

Download the latest `PDFSigner-Debian-amd64.deb` from the
[Releases page](https://github.com/vdirienzo/pdfsigner/releases/latest), then
install it with `apt` so runtime dependencies are resolved automatically:

```bash
sudo apt install ./PDFSigner-Debian-amd64.deb

pdfsigner-gui        # desktop app (also available in the applications menu)
pdfsigner --help     # CLI
pdfsigner-api        # REST API
```

The package is self-contained: Python, PySide6 and the signing stack live under
`/opt/pdfsigner` and are launched through `/usr/bin/pdfsigner*` wrappers. It
declares the Qt/X11 runtime libraries and `libnss3-tools`; `opensc`, `pcscd` and
your token's PKCS#11 driver are recommended for hardware tokens. To test the UI
without a token:

```bash
PDFSIGNER_DRY_RUN=true pdfsigner-gui
```

Build the package yourself on a Debian/Ubuntu Linux machine (native architecture
is detected, e.g. `amd64` or `arm64`):

```bash
git clone https://github.com/vdirienzo/pdfsigner.git
cd pdfsigner
./scripts/build-debian.sh
# -> dist/PDFSigner-Debian-amd64.deb
```

The **Build Debian package** workflow (`.github/workflows/build-linux.yml`)
builds the `amd64` package inside a `debian:bookworm` container for
compatibility with Debian 12, 13 and newer, and runs an offscreen GUI smoke test.

## Flatpak (Linux)

Flatpak bundles are built on Linux with `flatpak` and `flatpak-builder` using
the GNOME 50 runtime:

```bash
# Requirements: flatpak, flatpak-builder and network access for pip during build
./scripts/flatpak/build-flatpak.sh
# or: ./scripts/build-packages.sh --flatpak
# -> dist/flatpak/PDFSigner-1.1.0.flatpak

flatpak install --user dist/flatpak/PDFSigner-1.1.0.flatpak
flatpak run com.pdfsigner.app

# Test the installed app without a hardware token
PDFSIGNER_DRY_RUN=true flatpak run com.pdfsigner.app
```

The manifest (`flatpak/com.pdfsigner.app.yaml`) requires
`org.gnome.Platform//50` and `org.gnome.Sdk//50` (the build script installs
them for the current user from Flathub if missing). It installs the complete
Python dependency set from `pyproject.toml` into `/app` using the SDK's
Python 3.13, so the build needs network access once. The sandbox grants access
to the home directory (PDFs, `~/.nss`, config/audit data), `--device=all` and
`--socket=pcsc` for USB PKCS#11 tokens, read-only host OS access
(`--filesystem=host-os:ro`) so the host's PKCS#11 driver can be loaded from
`/run/host/usr/lib` (e.g. SafeNet `libeToken.so`), network access for TSA/eIDAS
services, and the secrets service for keyring. AppStream catalog composition
is disabled for the standalone bundle; `share/metainfo` is still installed.

## macOS (Apple Silicon)

macOS bundles are built **for Apple Silicon (arm64, M1 and newer) only** and
cannot be cross-compiled from Linux or Windows. Download the latest
`PDFSigner-macOS-arm64.zip` (signed and notarized with an Apple Developer ID in
the v1.1.0 release) or `PDFSigner-macOS-arm64.dmg` from the
[Releases page](https://github.com/vdirienzo/pdfsigner/releases/latest), or
build it yourself. The build supports:

- **GitHub Actions**: run the **Build macOS app** workflow
  (`.github/workflows/build-macos.yml`, manual dispatch or `v*` tags). It runs
  on a macOS arm64 runner (`macos-15`) and produces `PDFSigner.app` plus
  `PDFSigner-macOS-arm64.zip` and `PDFSigner-macOS-arm64.dmg` artifacts.
- **Local Apple Silicon Mac build**:

```bash
git clone https://github.com/vdirienzo/pdfsigner.git
cd pdfsigner
./scripts/build-macos.sh
```

The script rejects non-arm64 Macs, builds an arm64-only app, verifies the
executable architecture with `lipo`, and creates `dist/PDFSigner.app`, a `.zip`
and a `.dmg`. Install the token's PKCS#11 driver on the Mac and configure NSS
like on Linux.

Locally built bundles (`./scripts/build-macos.sh`) and the `.dmg` asset are
**ad-hoc signed and not notarized** (no Apple Developer ID is configured in the
script). On first launch macOS Gatekeeper may block those builds; allow them
from **System Settings → Privacy & Security → Open Anyway**, or remove the
quarantine attribute:

```bash
xattr -dr com.apple.quarantine /Applications/PDFSigner.app
```

For distribution to other users, sign and notarize the `.app` with an Apple
Developer ID certificate and `notarytool` before packaging. The v1.1.0
`PDFSigner-macOS-arm64.zip` release asset is already signed and notarized by
Apple. Intel Macs are not supported by these builds.

## Windows (x64)

Windows bundles must be built on Windows (PyInstaller cannot cross-compile
them). The bundle is a portable `.zip` with two executables sharing one runtime:

- `PDFSigner.exe` — desktop GUI.
- `PDFSignerCLI.exe` — console CLI; `pdfsigner.cmd` and `pdfsigner-api.cmd`
  wrappers select CLI and REST API modes.

Build in GitHub Actions with the **Build Windows app** workflow
(`.github/workflows/build-windows.yml`, manual dispatch or `v*` tags), or
locally on Windows with [uv](https://docs.astral.sh/uv/):

```powershell
./scripts/build-windows.ps1
# -> dist\PDFSigner\PDFSigner.exe + PDFSignerCLI.exe
# -> dist\PDFSigner-Windows-x64.zip
# -> optional Inno Setup installer if ISCC.exe is installed
```

The workflow runs the Windows portability tests, builds the bundle, and
smoke-tests the packaged CLI and the offscreen GUI. Install the token's PKCS#11
driver (SafeNet Authentication Client x64, OpenSC, etc.) and NSS tools
(`certutil.exe` from Mozilla/NSS) separately. Windows uses
`%APPDATA%\pdfsigner\nssdb` for the NSS database and
`%APPDATA%\pdfsigner\config.toml` for configuration, with legacy
`~/.nss`/`~/.config/pdfsigner` data used as fallback when already present;
audit logs, application data and backups live under
`%LOCALAPPDATA%\pdfsigner`.

Builds are **unsigned** (no Authenticode certificate is configured), so
Windows SmartScreen may show "Windows protected your PC": choose **More info →
Run anyway**. For external distribution sign `PDFSigner.exe`, `PDFSignerCLI.exe`
and the installer with `signtool.exe` using SHA-256 and a timestamp URL.

## CLI

```bash
# Sign with a visible stamp
uv run pdfsigner sign document.pdf --visible --page last --qr-code

# Sign with metadata and recursion
uv run pdfsigner sign ./documents -r --reason "Approved for release" \
  --location "New York, NY" --contact "signer@company.com"

# Sign an existing AcroForm signature field / overwrite an existing output
uv run pdfsigner sign form.pdf --field Signature1
uv run pdfsigner sign signed.pdf --overwrite

# Validate existing signatures
uv run pdfsigner validate document_signed.pdf

# Archive timestamp (PAdES B-LTA)
uv run pdfsigner archive-ts signed.pdf -t https://freetsa.org/tsr

# Token certificates
uv run pdfsigner list-certs

# Encrypt / decrypt (AES-256)
uv run pdfsigner encrypt document.pdf --password "Secret" --hipaa
uv run pdfsigner decrypt document_encrypted.pdf --password "Secret"

# PHI/PII scanning and redaction
uv run pdfsigner scan-pii document.pdf
uv run pdfsigner redact document.pdf --output redacted.pdf
```

Common `sign` options: `--visible`, `--page last|first|N`, `--qr-code`,
`--cert N`, `--field NAME`, `--overwrite`, `--reason`, `--location`,
`--contact`, `-r/--recursive`, `--scan-phi`, `--yes`. Add `--dry-run` before
the subcommand to simulate. Encrypted PDFs prompt for their password via
`getpass` (never argv); non-fatal warnings (for example LTV skipped on an
encrypted PDF or an incomplete PKCS#12 chain) are printed with the results.

## REST API

```bash
export PDFSIGNER_API_JWT_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run pdfsigner-api
```

Swagger UI: `http://localhost:8000/docs` · ReDoc: `http://localhost:8000/redoc`.
Authentication uses a JWT Bearer token (`POST /auth/token`) or `X-API-Key`.

| Area | Endpoints |
|------|-----------|
| Signing | `POST /api/v1/sign/`, `GET /api/v1/sign/{id}/status`, `GET /api/v1/sign/{id}/download` |
| Validation | `POST /api/v1/validate/`, `POST /api/v1/validate/batch` |
| Encryption | `POST /api/v1/encrypt/`, `POST /api/v1/decrypt/` |
| PHI / redaction | `POST /api/v1/phi/scan`, `POST /api/v1/redact/` |
| Users / sessions | `/api/v1/users/`, `/api/v1/sessions/`, `/api/v1/mfa/*` |
| Compliance / audit | `/api/v1/compliance/*`, `/api/v1/audit/`, `/api/v1/evidence/soc2` |
| GDPR / retention | `/api/v1/gdpr/*`, `/api/v1/retention/*`, `/api/v1/breach/notify` |
| Emergency access | `/api/v1/emergency/request`, `/api/v1/emergency/approve/{id}` |

## Configuration

Settings live in `~/.config/pdfsigner/config.toml` on Linux/macOS and
`%APPDATA%\pdfsigner\config.toml` on Windows (override with
`PDFSIGNER_CONFIG_PATH`), and can be edited from **Preferences** or by hand.
Common keys:

```toml
nss_db_path = "~/.nss"
tsa_url = "https://freetsa.org/tsr"

default_visible = true
default_page = "last"
signature_template = "default"
output_suffix = "_signed"
output_overwrite = false

# PAdES B-LT / B-LTA
ltv_enabled = true
ltv_fail_open = true
archive_ts_enabled = false
archive_ts_auto = false

# Validation trust (offline DSS by default; network opt-in)
# Native OS roots are loaded from Windows certificate stores, macOS keychains
# and Linux bundles/p11-kit with a 5-minute cache. "Trust Issuer…" in the
# validation dialog only adds the confirmed issuer to PDFSigner's own store.
validation_use_system_trust_store = true
validation_allow_network = false
validation_revocation_mode = "soft-fail"  # soft-fail | hard-fail | require
validation_network_timeout = 10
validation_custom_ca_dir = ""  # empty = ~/.config/pdfsigner/trusted_cas

# Healthcare / HIPAA
healthcare_mode = false
healthcare_session_timeout_minutes = 15
healthcare_max_sessions = 3
encryption_hipaa_mode = false
encryption_default_strength = "aes256"

# eIDAS / compliance
eidas_enabled = false
eidas_enforce_qualified = false
eidas_validation_mode = "eutl"
argentine_compliance_enabled = false
```

Compliance and security details live in [`docs/security/README.md`](docs/security/README.md)
and [`docs/argentina/NORMATIVA-ARG.md`](docs/argentina/NORMATIVA-ARG.md).

## Supported standards and platforms

- **PAdES**: B-B, B-T, B-LT (DSS) and B-LTA (archive timestamp), with offline
  validation, historical point-in-time validation and DocTimeStamps.
- **Trust management**: native OS trust stores (Windows/macOS/Linux), custom
  roots, trusted self-signed certificates, explicit fingerprint-confirmed
  "Trust Issuer…" action, OCSP/CRL/DSS revocation checking
  (`soft-fail`/`hard-fail`/`require`).
- **Credentials**: PKCS#11/NSS hardware tokens and PKCS#12 `.p12`/`.pfx`
  software certificates.
- **PDFs**: encrypted/password-protected PDFs (permissions respected, encryption
  preserved), existing AcroForm `/Sig` fields (appearance/seed constraints),
  incremental multi-signature.
- **eIDAS**: EU Trusted Lists, qualified validation, electronic seals.
- **Healthcare (HIPAA)**: encryption, HMAC audit integrity, sessions, RBAC,
  emergency access.
- **Argentina Ley 25.506**: ONTI-validated SafeNet eToken workflows, PAdES
  B-LT/LTA, licensed CA guidance in [`docs/argentina/`](docs/argentina/).
- **NIST 800-53 / SOC 2 / GDPR**: control definitions, evidence helpers,
  consent/breach and retention tooling.
- **Tokens**: SafeNet/Thales eToken, Luna HSM, YubiKey, Nitrokey, OpenSC,
  SoftHSM (configuration in `src/pdfsigner/core/token/pkcs11_libs.py`).

## Architecture

```
GUI (PySide6)        CLI (argparse)        REST API (FastAPI)
        \                  |                    /
         +------------ core/ (signing, validation, encryption,
                       compliance, audit, users, PKCS#11, eIDAS, GDPR)
```

| Area | Key modules |
|------|-------------|
| Signing | `core/signer/pdf_signer.py`, `signature_fields.py`, `output_paths.py`, `dss_manager.py`, `archive_ts_manager.py` |
| Credentials | `core/certificate/pkcs12_certificate.py`, `core/pdf_security.py`, `core/token/*` |
| Validation | `core/validator/pdf_validator.py`, `validation_context.py`, `core/certificate/trust_store.py`, `core/eidas/*` |
| Encryption | `core/encryption/*` |
| Audit / compliance | `core/audit/*`, `core/compliance/*`, `core/security/*` |
| Users / auth | `core/users/*`, `core/auth/*`, `api/routes/*` |
| Desktop GUI | `gui/app.py`, `gui/main_window.py`, `gui/dialogs/*`, `gui/widgets/*` |
| Design system | `gui/theme.py`, `gui/styles.qss`, `gui/icons.py`, `gui/components.py` |

Signing runs in six phases: prepare → signature fields → visual stamps →
cryptographic signature (pyHanko) → DSS (OCSP/CRL) → archive timestamp.
Encrypted PDFs are signed incrementally preserving `/Encrypt` and permissions
(LTV/archive timestamp are skipped with an explicit warning). Existing `/Sig`
fields are filled with `existing_fields_only=True` and never replaced by a new
field; output is written to a sibling temp file and committed atomically.

## Development and tests

```bash
uv sync

# GUI + end-to-end GUI flow (headless Qt offscreen)
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui tests/e2e/test_gui_sign_flow.py -q

# Visual regression goldens (10 screens, light/dark) and accessibility audit
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_visual.py -q
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_accessibility.py -q
UPDATE_GOLDENS=1 QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_visual.py -q

# Full suite (API integration tests need their environment/secrets configured)
uv run pytest -q

# Lint and type-check the GUI
uv run ruff check src/pdfsigner/gui tests/unit/gui
uv run mypy --follow-imports=skip src/pdfsigner/gui
```

The GUI test suite covers 800+ tests including trust status dialogs, PKCS#12
and PDF password flows, existing-field selection, conflict handling, theme
token contrast, SVG icon rendering, combo popup sizing, accessibility, lazy
i18n, real startup smoke and golden screenshots. Refresh README screenshots
with:

```bash
QT_QPA_PLATFORM=offscreen uv run python scripts/capture_gui_screens.py --out /tmp/pdfsigner-screens
```

## Packaging

- **Wheel**: `uv build --wheel` (bundles QSS, fonts, icons and templates).
- **macOS (Apple Silicon / arm64 only)**: `.github/workflows/build-macos.yml`
  or `./scripts/build-macos.sh` on an M-series Mac.
- **Linux / Debian**: `.github/workflows/build-linux.yml` or
  `./scripts/build-debian.sh` (self-contained `.deb`). `./scripts/build-packages.sh`
  builds AppImage, Flatpak and Snap; its `--deb` path delegates to the Debian
  builder.
- **Flatpak (Linux x86_64)**: `./scripts/flatpak/build-flatpak.sh` or
  `./scripts/build-packages.sh --flatpak` (GNOME Platform/SDK 50 manifest,
  `dist/flatpak/PDFSigner-<version>.flatpak`).
- **Windows (x64)**: `.github/workflows/build-windows.yml` or
  `./scripts/build-windows.ps1` on Windows (PyInstaller onedir bundle with
  `PDFSigner.exe`, `PDFSignerCLI.exe` and `.cmd` wrappers, packaged as
  `PDFSigner-Windows-x64.zip` plus optional Inno Setup installer). You can
  still run from source with `uv sync` and `uv run pdfsigner-gui`.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Qt `xcb` plugin error on Linux | Install `libxcb-cursor0 libxkbcommon-x11-0 libegl1` |
| Token not found | Check `lsusb`, `modutil -list -dbdir sql:$HOME/.nss`, then press `F5` |
| TSA timeout | Switch to another TSA URL in Preferences |
| API fails to start | Set `PDFSIGNER_API_JWT_SECRET_KEY` to a secure random value |
| macOS app blocked by Gatekeeper | Right-click → Open, or `xattr -dr com.apple.quarantine /Applications/PDFSigner.app` |
| `.deb` installs but app cannot open its Qt plugin | Install with `sudo apt install ./PDFSigner-Debian-amd64.deb` instead of `dpkg -i` alone |
| AppImage FUSE error | `./PDFSigner-*.AppImage --appimage-extract && ./squashfs-root/AppRun` |
| Flatpak build cannot find runtime/SDK | Install `flatpak-builder` and `org.gnome.Platform//50` + `org.gnome.Sdk//50`, or let `scripts/flatpak/build-flatpak.sh` install them with `flatpak install --user flathub ...` |
| Flatpak token not found | Install the token's PKCS#11 driver on the host (for example SafeNet Authentication Client); the Flatpak manifest exposes PC/SC and host PKCS#11 drivers read-only under `/run/host` |
| App shows "Simulation mode (dry-run)" | Check `dry_run = true` in `~/.config/pdfsigner/config.toml` (Windows: `%APPDATA%\pdfsigner\config.toml`) and unset `PDFSIGNER_DRY_RUN`; published packages do not bundle a dry-run config |
| "No valid certificates for signing" after PIN | The PIN may be correct but the token's signing certificate can be expired or lack signing key usage; verify its validity dates in the token and renew the certificate with the issuer |
| Windows SmartScreen warning | Unsigned build: **More info → Run anyway**; sign binaries with `signtool.exe` for distribution |
| Windows NSS setup fails | Install NSS tools (Mozilla/NSS or nss-win) and set `PDFSIGNER_CERTUTIL_PATH` if needed; do not use `C:\Windows\System32\certutil.exe` |
| Windows CLI prints nothing | Use `PDFSignerCLI.exe` or `pdfsigner.cmd`; `PDFSigner.exe` is the windowed GUI |
| Signature shows "Intact, untrusted signer" | The CMS is intact but the certificate chain is not trusted. Import the issuing CA or use **Trust self-signed…** in Preferences → Security, or enable network revocation/AIA fetching if appropriate |
| Encrypted PDF asks for password / validation says encrypted | PDFSigner prompts before options/preview and signs encrypted PDFs incrementally preserving `/Encrypt`; validation of encrypted PDFs requires a password-aware flow (returns an explicit encrypted-PDF error instead of reporting unsigned) |
| `_signed.pdf` already exists | Default is not to overwrite: choose **Save copy** (creates `file_signed (2).pdf`), **Replace**, or use `--overwrite` / `output_overwrite = true` |

## Documentation

- [UI/UX design system](docs/UI_UX_REDESIGN.md)
- [PySide6 migration notes](docs/MIGRATION_PYSIDE6.md)
- [Security documentation](docs/security/README.md)
- [Security audit](docs/security/SECURITY_AUDIT.md)
- [Argentina compliance](docs/argentina/NORMATIVA-ARG.md)
- [Standards compliance](docs/compliance/STANDARDS_COMPLIANCE.md)
- [Roadmap](docs/planning/ROADMAP_STATE_OF_ART.md)
- [Testing audit plan](docs/planning/TESTING_AUDIT_PLAN.md)
- [eIDAS 2 implementation plan](docs/EIDAS2_IMPLEMENTATION_PLAN.md)
- [QA improvement plan](docs/QA_IMPROVEMENT_PLAN.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT License — see [LICENSE](LICENSE).

<p align="center"><sub>Built with Python, PySide6, FastAPI and pyHanko.</sub></p>
