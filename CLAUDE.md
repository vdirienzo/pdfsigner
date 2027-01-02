# CLAUDE.md

## Project Overview

**PDFSigner** — cross-platform digital signing of PDF documents (desktop
PySide6/Qt 6 app, argparse CLI, FastAPI REST API) on a shared pyHanko signing
core. Supports PKCS#11/NSS hardware tokens and PKCS#12 (`.p12`/`.pfx`)
certificate files, PAdES B-B/B-T/B-LT/B-LTA with real per-signature level
assessment, encrypted PDF signing and validation, existing `/Sig` fields,
incremental multi-page visual stamps, automatic post-sign verification,
offline-verifiable QR payloads, native OS trust roots with a confirmed
“Trust Issuer…” action, and HIPAA/eIDAS/GDPR/compliance tooling.

**Stack:** Python 3.12+, uv, PySide6 (Qt 6), pyHanko 0.32, cryptography,
PyMuPDF, FastAPI, pytest, ruff, mypy.

**See also:** [`README.md`](README.md) for features, CLI flags, REST API
configuration/fields and packaging; `tests/` for the test suites; shared agent
rules in `~/AGENTS.md` (code and comments in English, reply in the user's
language).

**Version source:** `src/pdfsigner/__init__.py::__version__`. Keep
`pyproject.toml`, `debian/changelog` and `CHANGELOG.md` in sync; consistency is
enforced by `tests/unit/test_version_consistency.py`.

## Commands

```bash
# Run
uv run pdfsigner-gui
uv run pdfsigner --dry-run sign document.pdf --visible
uv run pdfsigner validate signed.pdf
uv run pdfsigner verify-qr signed.pdf --payload 'pdfsigner://verify/1?...'
uv run pdfsigner archive-ts signed.pdf
uv run pdfsigner encrypt document.pdf --password "Secret"   # CLI encryption
uv run pdfsigner decrypt document_encrypted.pdf --password "Secret"
uv run pdfsigner-api   # requires PDFSIGNER_API_JWT_SECRET_KEY

# Tests (offline; GUI tests run with Qt offscreen)
uv run pytest -q
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui -q

# Docs / version / help / CLI-API consistency
uv run pytest tests/unit/test_docs_consistency.py \
  tests/unit/test_version_consistency.py tests/unit/test_cli_api_parity.py \
  tests/unit/gui/test_qt_info_dialogs.py tests/unit/gui/test_qt_i18n_lazy.py -q

# Quality
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy --follow-imports=skip src/pdfsigner/gui
```

`tests/conftest.py` sets a test `PDFSIGNER_API_JWT_SECRET_KEY`; API tests run
without external services. GUI tests use the fixture in
`tests/unit/gui/conftest.py`.

## Layout

```text
src/pdfsigner/
  gui/        PySide6 app, dialogs, widgets, theme/QSS/icons, QThread workers
  cli/        argparse commands (sign, validate, verify-qr, archive-ts,
              encrypt, decrypt, scan-pii, redact)
  api/        FastAPI app, config, middleware, routes, schemas, services
  core/       signer, validator, stamp, certificate, platform, pdf_security,
              encryption, audit, compliance, eidas, gdpr, users, auth, ...
  config/     pydantic-settings Settings, built-in signature templates
  i18n/       gettext catalogs (en, es, pt, fr, de)
tests/        unit/, integration/, e2e/, fixtures/
```

The desktop UI is PySide6/Qt 6 only; recent files use the JSON store in
`gui/recent_files.py`.

## Architecture

```text
MainWindow → gui/services.py → gui/workers.py (QThread + Qt signals)
           → core/signer (BatchManager → PDFSigner → pyHanko)
REST API routes → api/services → same signing/validation core (server-side credentials)
CLI commands → same core
```

### Key modules

| Module | Purpose |
|--------|---------|
| `core/signer/pdf_signer.py` | Six signing phases + post-sign verification; incremental writes |
| `core/signer/appearance_defaults.py` | Shared appearance resolver (`appearance_from_settings`) |
| `core/signer/output_paths.py` | Collision-safe names, reservation and atomic commit |
| `core/signer/lta_handler.py` | TSA/LTA handler from settings and `--tsa-url` override |
| `core/signer/dss_manager.py`, `archive_ts_manager.py` | DSS/VRI embedding and archive timestamps |
| `core/validator/pdf_validator.py` | Signature validation, encrypted PDFs, PAdES assessment |
| `core/validator/validation_context.py` | Explicit trust roots, offline/network revocation policy |
| `core/validator/pades_expectation.py`, `pades_assessment.py` | Pre-sign expectation vs verified PAdES level |
| `core/validator/post_sign.py` | Offline `verify_signed_output` used after signing |
| `core/pdf_security.py` | Password authentication and permission checks for encrypted PDFs |
| `core/certificate/pkcs12_certificate.py` | PKCS#12 inspection and in-memory signer creation |
| `core/platform/trust_sources.py` | Native Windows/macOS/Linux trust root loaders |
| `core/certificate/trust_store.py`, `trust_actions.py` | Custom store and confirmed trust anchors |
| `core/stamp/qr_payload.py`, `core/signer/qr_verify.py` | Verifiable QR payload and offline verification |
| `api/config.py` | API settings, server-side signing credentials, TLS, `SecretStr` secrets |
| `gui/dialogs/help_dialog.py` | Lazy `help_html()` user guide; kept in sync by tests |
| `src/pdfsigner/i18n/locales/*` | `.po`/`.mo` catalogs for en, es, pt, fr, de |

## Patterns and invariants

- **Translations:** all user-visible GUI strings use `_()` from
  `pdfsigner.i18n`, never at module import time (lazy i18n test enforces it).
  When changing GUI text, update all five `.po` files and recompile `.mo`
  (`msgfmt -o pdfsigner.mo pdfsigner.po` or
  `python src/pdfsigner/i18n/extract_strings.py --compile`). Do not leave stale
  strings in catalogs.
- **Qt threading:** blocking core calls (PKCS#11, signing, validation) run in
  `QThread` workers in `gui/workers.py`; results return via Qt signals. Never
  block the GUI thread. Keep accessibility names/descriptions and use theme
  tokens/QSS/components (no inline stylesheets or hard-coded hex colours in
  GUI modules; theme/QSS own the palette).
- **Settings:** `Settings` (pydantic-settings) loads TOML from
  `~/.config/pdfsigner/config.toml` (`%APPDATA%\pdfsigner\config.toml` on
  Windows) plus `PDFSIGNER_*` env vars. `SettingsDialog` edits and saves via
  `collect_updates`. Resolve signature appearance only through
  `appearance_from_settings`: `default_visible` is the master switch; a selected
  template owns layout/size/image/QR; “text stamp” uses raw
  width/height/image/QR; explicit caller overrides win; QR can overlay a
  template without a QR layer.
- **Secrets:** never log, persist or echo PINs, `.p12`/PDF passwords, private
  keys or tokens. Use `SecretStr`/`repr=False`, clear in `finally` and when
  dialogs close. API signing credentials are server-side only; per-request PIN
  requires explicit `allow_request_pin` opt-in on loopback/TLS; sensitive
  validation inputs are redacted from 422 responses.
- **Signing:** never rewrite signed PDFs with PyMuPDF in signing flows. One
  cryptographic `/Sig`; multi-page “all” renders visual-only copies on the same
  incremental writer preserving prior signatures and `/Encrypt`. Encrypted PDFs
  keep encryption/permissions and skip LTV/archive timestamp with warnings.
  Never silently overwrite outputs (`_signed`, `file_signed (2).pdf`, …;
  explicit overwrite only), and commit atomically.
- **TSA/PAdES:** a configured TSA that fails aborts signing; archive timestamp
  failures respect `ltv_fail_open` and surface warnings. Report verified PAdES
  levels from per-signature VRI/DSS/timestamp-coverage assessment—never from
  settings or mere presence of `/DSS`. Trust (valid/trusted/untrusted) is
  separate from format level. Post-sign verification failure is a desktop
  warning that keeps the output, and a failed API job with no download.
- **Trust:** always pass explicit trust roots to pyHanko (never
  `trust_roots=None`). Native OS roots load from Windows certificate stores,
  macOS keychains and Linux bundles/p11-kit/certifi fallback. “Trust Issuer…”
  requires fingerprint confirmation and stores the issuer in PDFSigner's own
  trust store, never the OS keychain.
- **Encrypted validation:** `PDFValidator.validate(path, password=None)` exposes
  `encrypted` and `error_code` (`password_required`/`password_incorrect`/
  `unsupported_encryption`); CLI uses `getpass`/`--password-stdin` (never
  `--password` in argv); API takes multipart `password` and returns 422 codes.
- **Docs and consistency:** keep `help_html()`, `README.md`,
  `docs/security/README.md`, `CHANGELOG.md [Unreleased]` and CLI/API docs in
  sync with implemented behavior. `test_docs_consistency.py` introspects the
  CLI parser options and API form fields; `test_version_consistency.py` checks
  version metadata; `test_cli_api_parity.py` guards shared signing options.
  Do not document unimplemented features or stale claims.
- **Tests:** keep tests offline by mocking network/TSA/OS trust stores; use
  `tmp_path`; GUI tests run headless. Follow existing naming
  `test_<func>_<scenario>_<expected>`.
