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
same pyHanko-based signing core. The desktop app, CLI (`sign --p12`) and REST
API support both credential types; the API can also be configured with a
server-side PKCS#11 token or PKCS#12 bundle.

Packaging scripts and GitHub Actions workflows build **Debian Linux**,
**Flatpak** and **Snap** bundles for Linux, **Apple Silicon macOS** and
**Windows x64** bundles, and the source runs on Linux, macOS and Windows.
The desktop app bundles a design system (IBM Plex fonts, custom SVG icons,
light/dark themes) and a two-pane "signing desk" workspace: documents on the
left, certificate, inline progress/results and primary actions on the right.
The running version is shown as a badge in the main header and in the Help
and About dialogs.

## Screenshots

![PDFSigner main window — light theme](screenshots/main-window-light.png)

| Dark theme | Signature options with live preview |
|------------|-------------------------------------|
| ![Main window — dark theme](screenshots/main-window-dark.png) | ![Signature options](screenshots/signature-options.png) |

| Preferences | Signature validation |
|-------------|----------------------|
| ![Preferences](screenshots/settings.png) | ![Validation](screenshots/validation.png) |

| Batch signing plan | Trust Issuer confirmation |
|--------------------|---------------------------|
| ![Batch signing plan](screenshots/batch-plan.png) | ![Trust Issuer confirmation](screenshots/trust-issuer.png) |

## Highlights

- **Signing desk UI**: drag-and-drop document queue, token or PKCS#12
  certificate card, inline job panel with cancel/warnings/results and
  "Open folder", PIN/password prompts, automatic post-sign verification
  feedback, accessible focus rings and WCAG AA contrast.
- **Batch signing plan**: each file in a batch is resolved independently
  before signing: a single usable existing `/Sig` field is selected
  automatically, documents without fields get a new automatically placed
  field, ambiguous or blocked files report their reasons, and predicted
  outputs/conflicts are shown. The GUI presents a reviewable per-file plan
  (target, placement, status) where you can resolve choices, skip files,
  keep shared placement for the whole batch or enable **Customize this file**
  to give selected files their own stamp template, page and custom position,
  and review output conflicts before **Continue**; CLI
  `--field auto`/`--skip-blocked` and API `field_name=auto` use the same
  per-file resolution rules (the API accepts `auto` only when exactly one
  usable `/Sig` field exists and returns structured 422 errors otherwise).
- **PAdES B-LTA**: PAdES B-B/B-T/B-LT/B-LTA signatures with real per-signature
  format-level assessment (signature timestamp, VRI/DSS evidence and archive
  timestamp coverage), DSS embedding (OCSP/CRL), archive timestamps,
  visible/invisible signatures, built-in/custom stamp templates, text stamp
  without a template, live PDF page + stamp preview and custom placement.
  Multi-page signing applies one cryptographic signature and renders
  visual-only stamp copies on the other pages incrementally, preserving
  existing signatures and encryption.
- **Trusted validation**: native OS trust roots (Windows certificate stores,
  macOS keychains, Linux bundles/p11-kit with certifi fallback), custom roots
  in PDFSigner's own store (import CA or trust self-signed certificates in
  Preferences), fingerprint-confirmed **Trust Issuer…** action in the
  validation dialog, offline DSS validation with opt-in network revocation,
  historical point-in-time validation with a trusted timestamp, separate
  DocTimeStamp validation, and distinct valid & trusted / intact but untrusted
  / revoked / expired / invalid states with anchor, fingerprint, revocation
  source and document timestamps.
- **Encrypted PDFs**: sign password-protected PDFs after a password preflight
  (before options/preview), respecting user/owner permissions and preserving
  encryption, passwords, permissions and existing signatures incrementally.
  Validation supports encrypted PDFs with an in-memory password: GUI prompts
  for user-initiated validation, CLI prompts via getpass or accepts
  `--password-stdin`, API accepts a multipart `password` field. LTV/archive
  timestamps on encrypted PDFs are skipped with an explicit warning.
- **Existing signature fields**: sign AcroForm `/Sig` fields without adding
  another field, preserving existing appearances or applying a stamp template,
  respecting `/Rect`, rotation, seed values and DocMDP/FieldMDP locks.
- **Collision-safe output**: never silently overwrites `_signed.pdf`; uses
  unique names (`file_signed (2).pdf`), atomic temp+replace commits and a
  Save copy / Replace / Cancel conflict dialog (CLI `--overwrite`, setting
  `output_overwrite`; configurable `output_suffix`).
- **Auto-verification**: after signing, the output is verified offline and the
  result reports whether it is valid, trusted and its verified PAdES level.
  Desktop keeps the output with a warning on verification failure; API marks
  the job failed without download. Dry-run/encrypted skips are reported
  explicitly.
- **Verification receipts**: generate a separate one-page PDF receipt for a
  verified signature without modifying the signed PDF. It records signer,
  field, full signed-file SHA-256, trust/timestamp details, verified PAdES
  level, warnings and an offline `scope=file` QR payload. Use **Save
  verification receipt…** in the GUI (signing result or validation dialog),
  `--receipt` in the CLI, or `receipt=true` plus
  `GET /api/v1/sign/{id}/receipt` in the REST API; receipt failures are
  warnings and never invalidate the signature. Together with automatic
  post-sign verification this forms the **Sign → Verify → Receipt** workflow.
- **Offline-verifiable QR**: visible stamps can carry a `pdfsigner://verify/1`
  payload bound to the field, certificate fingerprint and document prefix
  hash. `pdfsigner verify-qr` checks the payload, field, signature and
  fingerprint locally (optional QR image decoding via the `[qr]` extra with
  `zxing-cpp`); legacy JSON QR codes are rejected as unverifiable.
- **PKCS#12 certificates**: import `.p12`/`.pfx` files from the certificate
  card, unlock with a password prompt, sign without NSS/PIN and use the file's
  certificate chain; secrets stay in memory only. Optional recent profiles
  (`remember_pkcs12_profiles`) and short-lived in-memory password reuse
  (`p12_password_cache_enabled`) reduce repeated prompts. The CLI supports
  `sign --p12` with `--password-file`/`--password-stdin`/getpass, and the REST
  API can use a server-side PKCS#12 bundle or a per-request `p12_file` upload.
- **Validation reports**: batch validation, per-signature PAdES level, trust
  status, certificate details, eIDAS/qualified information and PDF/CSV/JSON
  report export.
- **Preferences**: searchable settings, dependency-aware controls, dirty
  tracking with confirmation, restore-defaults per page, live theme preview
  and shared appearance defaults (visibility, template or text stamp, width,
  height, image, QR and page); position is chosen in the signing options or
  preview.
- **Compliance workflows**: HIPAA healthcare mode (AES-256 encryption, audit
  trails with HMAC integrity, sessions, emergency access), eIDAS trusted
  lists/seals, Argentina Ley 25.506 support, NIST/SOC 2 evidence helpers.
- **Automation**: CLI for signing (`--field`, `--field auto`, `--skip-blocked`,
  `--overwrite`, `--template`, `--position`, `--tsa-url`, `--output-dir`,
  `--report`, `--receipt`, `--no-ltv`, `--page`, `--qr-code`, `--p12` with
  `--password-file`/`--password-stdin`), validation (including
  `--password-stdin` and `verify-qr`), encryption, PII/PHI scanning and
  redaction; REST API with JWT/API-key auth, real server-side or per-request
  PKCS#12 credentials, background signing jobs, `field_name=auto` resolution,
  optional verification receipts and verification status.

## Quick start

### Requirements

- Python **3.12+** and [uv](https://docs.astral.sh/uv/)
- PySide6 (installed by `uv sync`) — no GTK/libadwaita dependency
- For real signing you need either a PKCS#11 token with an NSS database (GUI,
  CLI and API `pkcs11` backend) or a PKCS#12 `.p12`/`.pfx` certificate file
  (GUI, CLI `sign --p12`, and API `pkcs12` backend or per-request upload).
  Dry-run works without hardware.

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

# REST API (set a JWT secret first; see "REST API" for signing credentials)
export PDFSIGNER_API_JWT_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run pdfsigner-api   # http://localhost:8000/health
```

OpenAPI documentation is disabled by default for production safety. Enable it
for development with `PDFSIGNER_API_DOCS_URL=/docs`,
`PDFSIGNER_API_REDOC_URL=/redoc` and `PDFSIGNER_API_OPENAPI_URL=/openapi.json`.

## Desktop application

The GUI is built with **PySide6/Qt 6** and follows the "Tinta y sello" design
system (bundled IBM Plex Sans/Serif/Mono, theme-aware SVG icons, light/dark
themes). See [`docs/UI_UX_REDESIGN.md`](docs/UI_UX_REDESIGN.md) for the design
tokens and [`docs/MIGRATION_PYSIDE6.md`](docs/MIGRATION_PYSIDE6.md) for
architecture, threading and packaging notes.

The **Signature options** dialog adapts its initial size to the available
screen area with visible margins, stays compact for common 1024×768 displays
and scrolls long batch plans internally while keeping the header and action
buttons visible. The current application version is displayed in the main
window header, Help and About dialogs.

### Signing a document

1. Add PDFs with **Add PDFs…**, `Ctrl+O`, or drag and drop them onto the window.
2. Load a certificate: press `F5` and enter the token PIN, or click **Import
   .p12…** on the certificate card and unlock the `.p12`/`.pfx` file. The
   signing rail shows the certificate, issuer, serial, source and expiry.
   Encrypted PDFs prompt for their password before options/preview; permissions
   are enforced and the owner password may be required.
3. Click **Sign PDFs** to choose a template or text stamp, page, position (or
   custom placement in the interactive preview), an existing `/Sig` field,
   appearance handling and optional reason/location/contact metadata. A page
   selection of "all" applies one cryptographic signature and visual-only
   copies on the other pages. For multiple files, the dialog shows a
   reviewable **Signing plan** table (file, target, placement, status) with
   predicted outputs and conflicts; resolve ambiguous targets inline, skip
   files, keep the shared placement for the whole batch, or select a file and
   tick **Customize this file** to give only that file its own stamp template,
   page and position — including **Custom (select in preview)…** — without
   changing the other files. The scope badge shows `Applies to: all files` or
   `Applies only to: <file>`, the live preview follows the selected row, and
   the plan table marks customized files with their custom coordinates.
   Untick **Customize this file** to return that file to the shared placement,
   then click **Continue**. Metadata (reason/location/contact) stays shared
   across the batch.
4. Enter the PIN or certificate password. If the destination `_signed.pdf`
   already exists, choose **Save copy** (for example `file_signed (2).pdf`),
   **Replace** or **Cancel**. Progress, cancellation, non-fatal warnings and
   per-file results appear inline; **Open folder** takes you to the signed
   copies. The output is verified offline automatically and reports validity,
   trust status and verified PAdES level; use **Save verification receipt…**
   in the signing result to save a separate receipt PDF without modifying the
   signed file.
5. Use **Validate Signatures** to check existing signatures, trust anchors,
   revocation, timestamps and per-signature PAdES level, inspect each
   certificate and export a PDF/CSV/JSON report. Encrypted PDFs ask for their
   password only for user-initiated validation. Configure trusted roots in
   **Preferences → Security**; when a signature is intact but untrusted, use
   **Trust Issuer…** in the validation dialog to confirm the issuer fingerprint
   and add it to PDFSigner's own trust store (not the OS keychain).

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

## Release downloads

Tagged `v*` releases trigger the GitHub Actions build workflows for Debian
(`.deb`), Flatpak, Snap, Apple Silicon macOS and Windows x64; the resulting
packages are available from the corresponding workflow run or the
[Releases page](https://github.com/vdirienzo/pdfsigner/releases/latest).
Each release publishes `SHA256SUMS.txt` alongside the downloadable packages.
Windows bundles are unsigned and macOS builds are ad-hoc signed and not
notarized; see the platform notes below for details and local build steps.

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
# -> dist/flatpak/PDFSigner-1.2.1.flatpak

flatpak install --user dist/flatpak/PDFSigner-1.2.1.flatpak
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

## Snap (Linux)

Snaps are built from `snap/snapcraft.yaml` (core24 base, KDE Neon 6 Qt 6
extension) with `snapcraft`, or through the **Build Snap** workflow
(`.github/workflows/build-snap.yml`):

```bash
# Requirements: snapcraft, plus LXD or Multipass for building
./scripts/snap/build-snap.sh
# or: ./scripts/build-packages.sh --snap
# -> dist/snap/pdfsigner_1.2.1_amd64.snap

sudo snap install --dangerous dist/snap/pdfsigner_1.2.1_amd64.snap
sudo snap connect pdfsigner:raw-usb
sudo snap connect pdfsigner:hardware-observe

pdfsigner              # desktop app (also available in the applications menu)
pdfsigner.cli --help   # CLI
pdfsigner.validate --help

# Test the installed app without a hardware token
PDFSIGNER_DRY_RUN=true pdfsigner
```

The Snap installs the Python dependency set from `pyproject.toml` with pip
during the build (network access is needed once) and stages NSS, OpenSC,
libmagic and Qt XCB runtime libraries. The NSS softoken (`libsoftokn3.so`)
comes from the staged `libnss3` package; there is no separate `libsoftokn3`
Ubuntu package. The `raw-usb` (and optionally `hardware-observe` /
`mount-observe` / `removable-media`) interfaces are required to access USB
cryptographic tokens; connect them with `sudo snap connect` after
installation.

## macOS (Apple Silicon)

macOS bundles are built **for Apple Silicon (arm64, M1 and newer) only** and
cannot be cross-compiled from Linux or Windows. Build them locally or with
GitHub Actions:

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

Builds produced by `./scripts/build-macos.sh` and by the GitHub Actions
workflow are **ad-hoc signed and not notarized** (no Apple Developer ID is
configured in the repository). On first launch macOS Gatekeeper may block
those builds; allow them from **System Settings → Privacy & Security → Open
Anyway**, or remove the quarantine attribute:

```bash
xattr -dr com.apple.quarantine /Applications/PDFSigner.app
```

For distribution to other users, sign and notarize the `.app` with an Apple
Developer ID certificate and `notarytool` before packaging. Intel Macs are not
supported by these builds.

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

The `sign` command signs with a PKCS#11/NSS token. Options left unspecified
use the configured appearance settings (`default_visible`, `signature_template`,
`default_page`, QR and dimensions); explicit flags override only those values.

```bash
# Sign with a visible stamp, template and QR payload
uv run pdfsigner sign document.pdf --visible --template default \
  --page last --position bottom_right --qr-code

# Sign with metadata, recursion, output directory and JSON report
uv run pdfsigner sign ./documents -r --reason "Approved for release" \
  --location "New York, NY" --contact "signer@company.com" \
  --output-dir out --report out/signing-report.json

# Sign an existing AcroForm /Sig field / overwrite an existing output
uv run pdfsigner sign form.pdf --field Signature1
uv run pdfsigner sign signed.pdf --overwrite

# Batch signing plan: resolve each PDF independently (one usable field,
# label-anchored new field, needs-choice or blocked reasons) and optionally
# skip blocked/ambiguous files and sign the rest
uv run pdfsigner sign batch/*.pdf --field auto --skip-blocked

# TSA override or disable DSS/LTV for this run
uv run pdfsigner sign document.pdf --tsa-url https://freetsa.org/tsr
uv run pdfsigner sign document.pdf --no-ltv

# Generate a separate verification receipt next to each verified output
uv run pdfsigner sign document.pdf --receipt

# Sign with a PKCS#12 file; password from file, stdin, or an interactive prompt
uv run pdfsigner sign document.pdf --p12 signer.p12 --password-file /run/secrets/p12
printf '%s\n' "$P12_PASSWORD" | uv run pdfsigner sign document.pdf \
  --p12 signer.p12 --password-stdin
uv run pdfsigner sign document.pdf --p12 signer.p12  # tty getpass prompt

# Validate existing signatures; encrypted PDFs prompt via getpass
uv run pdfsigner validate document_signed.pdf
printf '%s\n' "$PDF_PASSWORD" | uv run pdfsigner validate --password-stdin \
  document_encrypted_signed.pdf

# Verify a signed PDF against the QR payload printed/embedded in the stamp
uv run pdfsigner verify-qr signed.pdf --payload 'pdfsigner://verify/1?...'
# Optional image decoding requires the [qr] extra (zxing-cpp)
uv run pdfsigner verify-qr signed.pdf --qr-image qr.png

# Archive timestamp (PAdES B-LTA)
uv run pdfsigner archive-ts signed.pdf -t https://freetsa.org/tsr

# Token certificates
uv run pdfsigner list-certs

# Encrypt / decrypt (AES-256, CLI only)
uv run pdfsigner encrypt document.pdf --password "Secret" --deny-print
uv run pdfsigner decrypt document_encrypted.pdf --password "Secret"

# PHI/PII scanning and redaction
uv run pdfsigner scan-pii document.pdf
uv run pdfsigner redact document.pdf --output redacted.pdf
```

`sign` options:

- `--visible`, `--page last|first|all|N`, `--template NAME`,
  `--position auto|bottom_right|bottom_left|bottom_center|top_right|top_left`,
  `--qr-code`, `--field NAME|auto`, `--skip-blocked`, `--overwrite`,
  `--cert N`, `--reason`, `--location`, `--contact`, `--tsa-url URL`,
  `--output-dir DIR`, `--report PATH`, `--receipt`, `--no-ltv`,
  `--p12 FILE` with `--password-file PATH`/`--password-stdin` (or a tty
  `getpass` prompt), `-r/--recursive`, `--scan-phi`, `--yes/-y`.
- `--p12 FILE` signs with a PKCS#12 `.p12`/`.pfx` certificate instead of a
  token; it is mutually exclusive with `--cert`. `--password-file` and
  `--password-stdin` are mutually exclusive and require `--p12`; passwords are
  never read from argv and never logged.
- `--field auto` resolves each PDF independently through the signing plan
  (exactly one usable `/Sig` field is selected automatically, a document
  without fields gets a new field, multiple usable fields are ambiguous and
  blocked files report per-file reasons). Ambiguous/blocked files abort the
  batch before signing unless `--skip-blocked` is passed, in which case they
  are reported as skipped instead of failures. `--skip-blocked` is only valid
  with `--field auto`.
- `--page all` applies one cryptographic signature and visual-only copies of
  the stamp on the other pages. `--tsa-url` accepts a public `http`/`https`
  URL without embedded credentials; `--output-dir` creates the directory if
  missing and `--report` writes a JSON results report with per-file output,
  verification, warnings, verified PAdES level, and signing plan
  status/reasons for `--field auto`.
- `--no-ltv` disables DSS/LTV embedding for the signature.
- `--receipt` writes a separate `<output>_receipt.pdf` sibling for each
  verified signed output (it never modifies the signed PDF). Encrypted outputs
  reuse the PDF password collected for signing. Dry-run mode creates no receipt
  and reports a clear skip warning. Receipt generation failures are non-fatal
  warnings; the signed output and exit status are preserved, and `--report`
  includes the generated `receipt`/`receipt_path` path per file.
- Add global `--dry-run` before the subcommand to simulate without a token or
  PIN. Encrypted PDFs prompt for their password via `getpass` (never argv);
  non-fatal warnings (for example LTV skipped on an encrypted PDF) are printed
  with the results.
- `validate` supports `-r/--recursive` and `--password-stdin`. `verify-qr`
  supports `--payload`, `--qr-image` (optional `[qr]` extra) and
  `--password-stdin` for encrypted PDFs; legacy JSON QR codes are rejected as
  unverifiable.

## REST API

```bash
export PDFSIGNER_API_JWT_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run pdfsigner-api
# Health: http://localhost:8000/health
# Swagger (opt-in): PDFSIGNER_API_DOCS_URL=/docs PDFSIGNER_API_REDOC_URL=/redoc \
#   PDFSIGNER_API_OPENAPI_URL=/openapi.json uv run pdfsigner-api
```

Authentication uses a JWT Bearer token (`POST /auth/token`) or `X-API-Key`.
The API implements the same signing core as the GUI/CLI, with signing
credentials configured **server-side** (or supplied per request as a PKCS#12
upload when the PKCS#12 backend is selected); credentials are never stored in
jobs, logs or responses. If no signing backend is configured,
`POST /api/v1/sign/` returns `503` with `error_code=signing_not_configured`;
`GET /api/v1/sign/health` reports the selected backend and whether it is
configured.

### API signing configuration

Settings are read from `PDFSIGNER_API_*` environment variables (or `.env`):

| Environment variable | Default | Purpose |
|----------------------|---------|---------|
| `PDFSIGNER_API_JWT_SECRET_KEY` | — (required) | JWT signing secret, at least 32 characters |
| `PDFSIGNER_API_SIGNING_BACKEND` | `pkcs11` | `pkcs11` (NSS/token) or `pkcs12` (`.p12`/`.pfx`) |
| `PDFSIGNER_API_PKCS12_PATH` | unset | Server-side PKCS#12 bundle; must exist and be mode `0600` |
| `PDFSIGNER_API_PKCS12_PASSWORD` | unset | Password for the PKCS#12 bundle (`SecretStr`) |
| `PDFSIGNER_API_PKCS11_PIN` | unset | Token PIN (`SecretStr`) |
| `PDFSIGNER_API_PKCS11_PIN_FILE` | unset | File containing the token PIN; mode `0600` |
| `PDFSIGNER_API_PKCS11_TOKEN_LABEL` | unset | PKCS#11 token label to connect to |
| `PDFSIGNER_API_PKCS11_CERT_LABEL` | unset | Signing certificate label |
| `PDFSIGNER_API_PKCS11_CERT_ID_HEX` | unset | Signing certificate ID as hexadecimal bytes |
| `PDFSIGNER_API_SIGNING_MAX_CONCURRENCY` | `1` | Maximum concurrent signing jobs (1-32) |
| `PDFSIGNER_API_ALLOW_REQUEST_PIN` | `false` | Opt in to per-request `pin`; requires loopback host or TLS |
| `PDFSIGNER_API_HOST` / `PDFSIGNER_API_PORT` | `127.0.0.1` / `8000` | Server bind address |
| `PDFSIGNER_API_TLS_ENABLED` | `false` | Enable HTTPS with `TLS_CERT_PATH`/`TLS_KEY_PATH` |
| `PDFSIGNER_API_TLS_MIN_VERSION` | `TLSv1.2` | Minimum TLS version (`TLSv1.2`/`TLSv1.3`) |
| `PDFSIGNER_API_TLS_REQUIRE_CLIENT_CERT` | `false` | Enable mTLS (uses `TLS_CA_CERT_PATH` when set) |
| `PDFSIGNER_API_TLS_REDIRECT_HTTP` | `true` | Redirect HTTP to HTTPS when TLS is enabled |
| `PDFSIGNER_API_TLS_STRICT_MODE` | `false` | Reject HTTP instead of redirecting to HTTPS |
| `PDFSIGNER_API_DOCS_URL` / `PDFSIGNER_API_REDOC_URL` / `PDFSIGNER_API_OPENAPI_URL` | disabled | Opt-in OpenAPI documentation paths |

Secret files (`PKCS12_PATH`, `PKCS11_PIN_FILE`) must be owner-only (`chmod 600`);
secrets are never logged, persisted in jobs or returned in responses, and
per-request secrets are redacted from validation error payloads.

### Signing request (`POST /api/v1/sign/`)

Multipart form fields:

- `file` (required PDF upload), `reason`, `location`, `contact_info`
- `visible_signature`, `signature_page` (`first`, `last`, `all` or a positive
  page number), `signature_template` (built-in/custom name; empty disables the
  template), `signature_position` (`auto`, `bottom_right`, `bottom_left`,
  `bottom_center`, `top_right`, `top_left`)
- `qr_code` (requires a visible stamp; `qr_code=true` with
  `visible_signature=false` returns 422 `qr_requires_visible`)
- `field_name` (existing `/Sig` field, or `auto` to resolve only when the PDF
  has exactly one usable signature field; zero usable fields, multiple fields
  or blocked fields return 422 with `available_fields` and `reasons`),
  `width_mm`, `height_mm`
- `tsa_url` (public `http`/`https` URL without credentials; overrides the
  configured TSA without forwarding configured TSA credentials to another host)
- `embed_ltv` (default `true`), `add_archive_ts` (default `false`; requires
  `embed_ltv=true`, otherwise 422 `archive_requires_ltv`)
- `receipt` (default `false`; when `true`, a verified signature also generates
  a separate one-page verification receipt PDF without modifying the signed
  PDF; receipt generation delivers a non-fatal warning on failure)
- `pdf_password` (password for encrypted input PDFs; `SecretStr`)
- `p12_file` (optional per-request PKCS#12 `.p12`/`.pfx` upload, max 5 MB;
  requires `PDFSIGNER_API_SIGNING_BACKEND=pkcs12`, uses only that uploaded
  credential for the job and is deleted after signing; mutually exclusive with
  the token/PKCS#11 backend and per-request `pin`)
- `p12_password` (password for `p12_file`; `SecretStr`, memory only, required
  with `p12_file` and rejected without it)
- `pin` (only accepted when `allow_request_pin` is enabled)

Invalid input returns 422 with stable error codes (`invalid_page`,
`invalid_position`, `invalid_dimensions`, `invalid_tsa_url`,
`qr_requires_visible`, `archive_requires_ltv`, `password_required`,
`password_incorrect`, `owner_password_required`, `unsupported_encryption`,
`request_pin_not_allowed`, `p12_password_required`, `p12_file_required`,
`conflicting_credentials`, `p12_too_large`, `invalid_p12_file`,
`ambiguous_field`, `blocked_field`, `no_usable_field`,
`signing_credentials_invalid`);
an unknown signature template returns 400
`invalid_template`. The job response returns
`job_id`; `GET /api/v1/sign/{id}/status` reports `status`, `warnings`,
`error_code`, `verified`, `trusted` and the verified `pades_level`
(`B-B`/`B-T`/`B-LT`/`B-LTA`). Signed output is verified offline before download;
if verification fails the job is marked failed and no download is exposed.
`GET /api/v1/sign/{id}/download` serves the signed PDF. Status also reports
`receipt_available` (and `receipt_url`); when a receipt was requested and
generated, `GET /api/v1/sign/{id}/receipt` serves the separate verification
receipt PDF. Verification failures never produce a receipt.

### Validation requests

`POST /api/v1/validate/` (`file`), `POST /api/v1/validate/batch` (`files`, max
50) and `POST /api/v1/validate/eidas` (`file`) accept a multipart `password`
field for encrypted PDFs. Missing, incorrect or unsupported encryption returns
422 with `pdf_password_required`, `pdf_password_invalid` or
`pdf_encryption_unsupported`; validation never treats restricted permissions
as a reason to skip signature checks.

### API endpoints

| Area | Endpoints |
|------|-----------|
| Authentication | `POST /auth/token`, `POST /auth/refresh`, `GET /auth/me`, `POST /auth/logout` |
| Signing | `POST /api/v1/sign/`, `GET /api/v1/sign/{id}/status`, `GET /api/v1/sign/{id}/download`, `GET /api/v1/sign/{id}/receipt`, `GET /api/v1/sign/health` |
| Validation | `POST /api/v1/validate/`, `POST /api/v1/validate/batch`, `POST /api/v1/validate/eidas` |
| Certificates | `GET /api/v1/certificates/tokens`, `GET /api/v1/certificates/`, `GET /api/v1/certificates/{cert_id}`, `GET /api/v1/certificates/{cert_id}/chain` |
| PHI / redaction | `POST /api/v1/phi/scan`, `POST /api/v1/redact/regions`, `POST /api/v1/redact/auto`, `POST /api/v1/redact/preview` |
| Users / sessions / MFA | `/api/v1/users/*`, `/api/v1/sessions/*`, `/mfa/*`, `/api/v1/api-keys/*` |
| Compliance / evidence / security | `/api/v1/compliance/*`, `/api/v1/compliance/evidence/*`, `/api/v1/security/*`, `/api/v1/backup/*`, `/api/v1/seal/*` |
| GDPR / retention / breach / consent | `/api/v1/gdpr/*`, `/api/v1/retention/*`, `/api/v1/breach/*`, `/api/v1/consent/*` |
| Emergency access | `POST /api/v1/emergency/request`, `GET /api/v1/emergency/pending`, `POST /api/v1/emergency/{id}/approve`, `.../deny`, `.../revoke`, `GET /api/v1/emergency/status` |

PDF encryption/decryption (AES-256) is available via the CLI commands
`pdfsigner encrypt` and `pdfsigner decrypt`; there are no REST encrypt/decrypt
endpoints.

## Configuration

Settings live in `~/.config/pdfsigner/config.toml` on Linux/macOS and
`%APPDATA%\pdfsigner\config.toml` on Windows (override with
`PDFSIGNER_CONFIG_PATH`), and can be edited from **Preferences** or by hand.
Common keys:

```toml
nss_db_path = "~/.nss"
tsa_url = "https://freetsa.org/tsr"

# Appearance defaults (shared by GUI, CLI and API when not overridden)
default_visible = true
default_page = "last"
signature_template = ""       # empty = text stamp; or default/minimal/corporate/with_qr
signature_width_mm = 50
signature_height_mm = 20
qr_enabled = false
qr_position = "left"          # left | right

output_suffix = "_signed"
output_overwrite = false

# PAdES B-LT / B-LTA and post-sign verification
ltv_enabled = true
ltv_fail_open = true
archive_ts_enabled = false
archive_ts_auto = false
auto_verify_after_signing = true

# PKCS#12 friction controls (password is never written to disk/keyring)
remember_pkcs12_profiles = false       # opt-in recent profiles file (0600)
p12_password_cache_enabled = false     # opt-in in-memory reuse across batches
p12_password_cache_timeout_seconds = 300

# Validation trust (offline DSS by default; network opt-in)
# Native OS roots are loaded from Windows certificate stores, macOS keychains
# and Linux bundles/p11-kit with a 5-minute cache. "Trust Issuer…" in the
# validation dialog only adds the confirmed issuer to PDFSigner's own store.
validation_use_system_trust_store = true
validation_allow_network = false
validation_revocation_mode = "soft-fail"  # soft-fail | hard-fail | require
validation_network_timeout = 10
validation_custom_ca_dir = ""  # empty = PDFSigner app config trusted_cas directory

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

- **PAdES**: B-B, B-T, B-LT (DSS) and B-LTA (archive timestamp) with real
  per-signature format-level assessment (signature timestamp, VRI/DSS evidence
  for that signature and archive timestamp coverage), offline validation,
  historical point-in-time validation and separate DocTimeStamp validation.
- **Trust management**: native OS trust stores (Windows certificate stores,
  macOS keychains, Linux bundles/p11-kit with certifi fallback), PDFSigner
  custom root store, trusted self-signed certificates, explicit
  fingerprint-confirmed "Trust Issuer…" action, OCSP/CRL/DSS revocation
  checking (`soft-fail`/`hard-fail`/`require`), always passing explicit roots.
- **Credentials**: PKCS#11/NSS hardware tokens (GUI, CLI, API) and PKCS#12
  `.p12`/`.pfx` software certificates (GUI, CLI `--p12` with
  `--password-file`/`--password-stdin`/tty `getpass`, API server-side or
  per-request uploaded `p12_file`).
- **PDFs**: encrypted/password-protected PDFs for signing and validation
  (permissions respected, encryption preserved, password prompt/`--password-stdin`/
  API password), existing AcroForm `/Sig` fields (appearance/seed/lock
  constraints), incremental multi-signature and incremental multi-page visual
  stamps (one `/Sig`, visual-only copies on additional pages).
- **Verification**: automatic offline post-sign verification with real
  validity/trust/verified PAdES level; offline-verifiable QR payloads
  (`pdfsigner://verify/1?...`) checked by `pdfsigner verify-qr`; legacy JSON
  QR codes are rejected as unverifiable.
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
         +------------ src/pdfsigner/core/ (signing, validation,
                       encryption, compliance, audit, users,
                       PKCS#11, PKCS#12, eIDAS, GDPR)
```

| Area | Key modules (`src/pdfsigner/`) |
|------|--------------------------------|
| Signing | `core/signer/pdf_signer.py`, `appearance_defaults.py`, `output_paths.py`, `signature_fields.py`, `dss_manager.py`, `archive_ts_manager.py`, `stamp_builder.py` |
| Verification | `core/validator/post_sign.py`, `pdf_validator.py`, `pades_expectation.py`, `pades_assessment.py`, `core/stamp/qr_payload.py`, `core/signer/qr_verify.py` |
| Trust / validation | `core/validator/validation_context.py`, `core/platform/trust_sources.py`, `core/certificate/trust_store.py`, `trust_actions.py`, `core/eidas/*` |
| Credentials | `core/certificate/pkcs12_certificate.py`, `core/pdf_security.py`, `core/token/*` |
| Encryption | `core/encryption/*` |
| Audit / compliance | `core/audit/*`, `core/compliance/*`, `core/security/*` |
| Users / auth | `core/users/*`, `core/auth/*`, `api/config.py`, `api/routes/*` |
| Desktop GUI | `gui/app.py`, `gui/main_window.py`, `gui/services.py`, `gui/workers.py`, `gui/dialogs/*`, `gui/widgets/*` |
| Design system | `gui/theme.py`, `gui/styles.qss`, `gui/icons.py`, `gui/components.py` |

Signing runs in six phases: prepare → signature fields → visual stamps →
cryptographic signature (pyHanko) → DSS (OCSP/CRL) → archive timestamp.
Encrypted PDFs are signed incrementally preserving `/Encrypt` and permissions
(LTV/archive timestamp are skipped with an explicit warning). Existing `/Sig`
fields are filled without creating another field; multi-page stamps write one
cryptographic signature and apply visual-only stamp copies incrementally on
the same writer, preserving earlier signatures and encryption. Output is
written to a sibling temp file and committed atomically.

## Development and tests

```bash
uv sync

# GUI + end-to-end GUI flow (headless Qt offscreen)
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui tests/e2e/test_gui_sign_flow.py -q

# Visual regression goldens and accessibility audit
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_visual.py -q
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_accessibility.py -q
UPDATE_GOLDENS=1 QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_visual.py -q

# Documentation, version, CLI/API parity and i18n consistency
uv run pytest tests/unit/test_docs_consistency.py \
  tests/unit/test_version_consistency.py tests/unit/test_cli_api_parity.py \
  tests/unit/gui/test_qt_info_dialogs.py tests/unit/gui/test_qt_i18n_lazy.py -q

# Full suite (offline; API tests use conftest's test JWT secret)
uv run pytest -q

# Lint, format and type-check
uv run ruff check src tests
uv run mypy --follow-imports=skip src/pdfsigner/gui
```

The GUI test suite covers trust status dialogs, PKCS#12 and encrypted PDF
password flows, existing-field selection, conflict handling, automatic
verification, theme token contrast, SVG icon rendering, combo popup sizing,
accessibility, lazy i18n, real startup smoke and golden screenshots. Refresh
README screenshots with:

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
- **Flatpak (Linux x86_64)**: `.github/workflows/build-flatpak.yml`,
  `./scripts/flatpak/build-flatpak.sh` or
  `./scripts/build-packages.sh --flatpak` (GNOME Platform/SDK 50 manifest,
  `dist/flatpak/PDFSigner-<version>.flatpak`).
- **Snap (Linux x86_64)**: `.github/workflows/build-snap.yml` or
  `./scripts/snap/build-snap.sh` / `./scripts/build-packages.sh --snap`
  (`snap/snapcraft.yaml`, `dist/snap/pdfsigner_<version>_amd64.snap`).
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
| TSA timeout | Check connectivity and the TSA URL in Preferences. A configured TSA failure aborts signing instead of silently omitting the timestamp; archive timestamp failures are reported as warnings per `ltv_fail_open` |
| API fails to start | Set `PDFSIGNER_API_JWT_SECRET_KEY` to a secure random value (at least 32 characters) |
| API signing returns 503 `signing_not_configured` | Configure `PDFSIGNER_API_SIGNING_BACKEND` plus PKCS#12 (`PKCS12_PATH`/`PKCS12_PASSWORD`) or PKCS#11 (`PKCS11_PIN`/`PKCS11_PIN_FILE`) credentials; check `GET /api/v1/sign/health` |
| API Swagger/ReDoc returns 404 | OpenAPI docs are disabled by default; set `PDFSIGNER_API_DOCS_URL=/docs`, `PDFSIGNER_API_REDOC_URL=/redoc`, `PDFSIGNER_API_OPENAPI_URL=/openapi.json` |
| `verify-qr --qr-image` fails | Install the optional extra `uv sync --extra qr` (`zxing-cpp`) or pass the payload text with `--payload`; legacy JSON QR codes are unverifiable |
| macOS app blocked by Gatekeeper | Right-click → Open, or `xattr -dr com.apple.quarantine /Applications/PDFSigner.app` |
| `.deb` installs but app cannot open its Qt plugin | Install with `sudo apt install ./PDFSigner-Debian-amd64.deb` instead of `dpkg -i` alone |
| AppImage FUSE error | `./PDFSigner-*.AppImage --appimage-extract && ./squashfs-root/AppRun` |
| Flatpak build cannot find runtime/SDK | Install `flatpak-builder` and `org.gnome.Platform//50` + `org.gnome.Sdk//50`, or let `scripts/flatpak/build-flatpak.sh` install them with `flatpak install --user flathub ...` |
| Flatpak token not found | Install the token's PKCS#11 driver on the host (for example SafeNet Authentication Client); the Flatpak manifest exposes PC/SC and host PKCS#11 drivers read-only under `/run/host` |
| Snap build fails to start | Install `snapcraft` (`sudo snap install snapcraft --classic`) and LXD or Multipass for the build environment |
| Snap token not found | Connect the required interfaces: `sudo snap connect pdfsigner:raw-usb`, `sudo snap connect pdfsigner:hardware-observe`; check `snap connections pdfsigner` |
| App shows "Simulation mode (dry-run)" | Check `dry_run = true` in `~/.config/pdfsigner/config.toml` (Windows: `%APPDATA%\pdfsigner\config.toml`) and unset `PDFSIGNER_DRY_RUN`; published packages do not bundle a dry-run config |
| "No valid certificates for signing" after PIN | The PIN may be correct but the token's signing certificate can be expired or lack signing key usage; verify its validity dates in the token and renew the certificate with the issuer |
| Windows SmartScreen warning | Unsigned build: **More info → Run anyway**; sign binaries with `signtool.exe` for distribution |
| Windows NSS setup fails | Install NSS tools (Mozilla/NSS or nss-win) and set `PDFSIGNER_CERTUTIL_PATH` if needed; do not use `C:\Windows\System32\certutil.exe` |
| Windows CLI prints nothing | Use `PDFSignerCLI.exe` or `pdfsigner.cmd`; `PDFSigner.exe` is the windowed GUI |
| Signature shows "Intact, untrusted signer" | The CMS is intact but the certificate chain is not trusted. Import the issuing CA or use **Trust self-signed…** in Preferences → Security; for an intact signature in the validation dialog use **Trust Issuer…** and confirm the SHA-256 fingerprint to add the issuer to PDFSigner's own trust store. Native OS roots are loaded automatically; network revocation/AIA fetching is opt-in |
| Encrypted PDF asks for password / validation says encrypted | Signing prompts before options/preview and preserves `/Encrypt` and permissions incrementally (LTV/archive timestamp are skipped with a warning). Validation prompts in the GUI for user-initiated runs, uses `getpass` or `--password-stdin` in the CLI, and accepts multipart `password` in the API; missing/wrong/unsupported passwords return explicit error codes |
| Encrypted PDF cannot add a new field | User permissions may allow filling existing fields but not creating a new one; enter the owner password or choose an existing `/Sig` field |
| `_signed.pdf` already exists | Default is not to overwrite: choose **Save copy** (creates `file_signed (2).pdf`, then `file_signed (3).pdf`, …), **Replace**, or use `--overwrite` / `output_overwrite = true` |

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
