# GUI UX/UI Redesign ("Tinta y sello") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:dispatching-parallel-agents. Steps use checkbox (`- [ ]`) syntax for tracking. Spec: `docs/superpowers/specs/2026-12-31-gui-ux-redesign-design.md`.

**Goal:** Rebuild the PySide6 desktop interface into a fluid, accessible, 2026-grade "signing desk" while preserving all signing/validation behavior, public widget attributes and settings keys.

**Architecture:** Foundation task creates the design system (theme tokens, bundled IBM Plex fonts, SVG icons + theme-aware icon registry, shared components, complete QSS vocabulary, design-system tests). Then five parallel workstreams with disjoint file ownership restyle/restructure their screens against that vocabulary, updating their own tests. A final cross-cutting task adds accessibility, golden screenshot and startup smoke tests, then full verification.

**Tech Stack:** Python 3.12, PySide6 6.12 (Qt6, Fusion), pytest + offscreen QPA, Pillow/fitz, ruff, mypy. No new runtime dependencies.

**Spec:** `docs/superpowers/specs/2026-12-31-gui-ux-redesign-design.md`

## Global Constraints

- Do NOT modify `src/pdfsigner/core/`, `src/pdfsigner/api/`, `src/pdfsigner/cli/`, or settings/config schema except as explicitly listed.
- No new runtime dependencies. Bundled assets only (OFL fonts, hand-authored SVGs).
- Working tree already has 124 uncommitted migration changes: do NOT git commit code files; do NOT revert/overwrite unrelated files. Only `docs/superpowers/...` may be committed by the coordinator.
- All colors in Python UI code must come from `theme` tokens/palette or `icons` tones — no hex literals in dialogs/widgets/main_window; QSS colors only via `$tokens`.
- No emoji in product UI; decorative glyphs replaced by themed SVG icons (`icons.apply_icon` / `components.IconLabel`) with accessible names.
- Preserve existing public widget attributes and objectNames asserted by existing tests unless the owning task explicitly updates that test; preserve all settings keys in `REQUIRED_UPDATE_KEYS` and all core service calls.
- Every behavior change is TDD: write/update test first, watch it fail, implement, watch pass. Each workstream runs `QT_QPA_PLATFORM=offscreen uv run pytest <its test files> -q` plus `uv run ruff check <its files>` and `uv run mypy src/pdfsigner/gui` and reports results.
- UI text is English source wrapped in `_()` (project convention); Spanish is the reply language to the user.
- Fonts/icons/QSS are package data: add hatchling artifacts and verify wheel contains them.

## Review Focus

- Encrypted/corrupt/large PDFs in Signature Options live preview must show inline guidance and never freeze/crash the dialog.
- Zero/one/many documents, long paths and 120-file lists in MainWindow: layout must not collapse, overflow the rail, or elide the action buttons.
- Missing token / wrong PIN / cancelled PIN / cancelled signing / validation failure: inline `JobPanel` returns to a usable state, PIN is never stored when cache is off, and buttons re-enable.
- Settings search with accents/case, no matches, then clear; toggling dependency masters off/on must re-enable dependent controls only when the feature is on; Cancel after dirty must confirm and theme must roll back.
- Light/dark theme switch with dialogs open and after Save: icons, fonts, focus rings, contrast and semantic colors stay legible; no hex/emoji leftovers.

---

### Task 1: Design foundation — theme, typography, icons, QSS, components, asset tests

**Files:**
- Modify: `src/pdfsigner/gui/theme.py`, `src/pdfsigner/gui/styles.qss`, `pyproject.toml` (wheel artifacts)
- Create: `src/pdfsigner/gui/icons.py`, `src/pdfsigner/gui/components.py`
- Create assets: `src/pdfsigner/gui/resources/fonts/*`, `src/pdfsigner/gui/resources/icons/*.svg`, `src/pdfsigner/gui/resources/icons/ui/*.svg`
- Test: `tests/unit/gui/test_qt_design_system.py` (new), `tests/unit/gui/test_qt_foundation.py` (theme section only)

**Interfaces:**
- `theme.LIGHT_TOKENS` / `theme.DARK_TOKENS`: exact keys/values in spec (add `focus`; all existing keys kept: `bg, surface, surface_alt, surface_raised, ink, muted, faint, border, border_strong, accent, accent_hover, accent_pressed, accent_text, accent_soft, accent_soft_text, success, success_soft, warning, warning_soft, error, error_soft, info, info_soft, selection, shadow, focus`).
- `theme.FONT_FAMILY = "IBM Plex Sans"`, `theme.FONT_SERIF_FAMILY = "IBM Plex Serif"`, `theme.FONT_MONO_FAMILY = "IBM Plex Mono"`; `theme.SPACE = {"xs":4,"sm":8,"md":12,"lg":16,"xl":24}`, `theme.RADIUS = {"sm":6,"md":10,"lg":14}`.
- `theme.current_tokens() -> dict[str, str]` (active theme tokens; defaults to light), `theme.load_fonts() -> tuple[str, ...]` (idempotent; registers bundled TTFs; returns loaded family names; tolerates missing files).
- `theme.render_stylesheet(theme: str) -> str` (returns `""` only if stylesheet file missing; strict substitution of `$tokens`; unknown `$name` raises `ValueError` naming the token; injects asset path tokens for QSS icons).
- `theme.apply_theme(app, theme="system") -> str` (existing semantics + load_fonts + app default font IBM Plex Sans 13px + active tokens update + `icons.refresh_icons()`).
- `icons.icon(name: str, tone: str = "ink", size: int = 18) -> QIcon`; tones: `ink, muted, faint, accent, on_accent, success, warning, error, info`; unknown name raises `KeyError`.
- `icons.apply_icon(target, name, tone="ink", size=18) -> None` for `QAbstractButton`/`QAction`; registers WeakSet binding so `icons.refresh_icons()` re-renders on theme change.
- `icons.pixmap(name, tone="ink", size=18) -> QPixmap`; `icons.available_icons() -> tuple[str, ...]`; `icons.clear_cache()`.
- `components.repolish(widget: QWidget) -> None`.
- `components.IconLabel(QLabel)`: constructor `IconLabel(name: str, tone: str = "ink", size: int = 18, parent=None)`; `.set_icon(name, tone="ink", size=18)`; transparent for mouse; accessible name optional parameter `accessible_name=""`; refreshes on theme change.
- Icon names (all must exist as 24x24 stroke SVG templates with `{color}` stroke placeholder unless noted): `add, alert-triangle, arrow-right, certificate, check, chevron-down, chevron-right, chevron-up, clock, copy, download, document, document-check, eye, eye-off, file-text, folder, folder-open, globe, help, info, key, lock, minus, pen, plus, refresh, search, settings, shield, shield-check, trash, user, x`. QSS UI assets in `resources/icons/ui/`: `check-light.svg`, `check-dark.svg`, `chevron-light.svg`, `chevron-dark.svg`, `radio-light.svg`, `radio-dark.svg`.
- Fonts (download with curl from IBM/plex master and google/fonts, include `OFL.txt` + `README.md` with source URLs): `IBMPlexSans-Regular.ttf`, `IBMPlexSans-Medium.ttf`, `IBMPlexSans-SemiBold.ttf` (`https://raw.githubusercontent.com/IBM/plex/master/packages/plex-sans/fonts/complete/ttf/...`), `IBMPlexSerif-SemiBold.ttf` (`https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexserif/...`), `IBMPlexMono-Regular.ttf` (`https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexmono/...`).
- QSS conventions available to all other tasks: legacy names preserved (`pageTitle, sectionTitle, dialogTitle, caption, muted, errorText, dryRunBadge, modeBadge, primaryButton, ghostButton, dangerButton, statusBadge[status=...], filePanel, actionDock, panelHeader, fileRow, emptyState, navList, helpText, templatePreviewLabel, signatureCard, ...`) plus new: `wordmark` (serif 26px), `dialogSubtitle`, `sectionHint`, `countChip`, `railPanel`, `card`, `fieldLabel`, `iconButton` (QToolButton), `jobPanel[status="idle|busy|success|warning|error"]`, `resultIcon`, `kbd`, `settingRow`, `settingHelp`, `pageHeader`, `banner[status=...]`. Style `QPushButton` (secondary base), `QToolButton`, `QLineEdit`, `QComboBox` (+ drop-down arrow image), `QSpinBox`, `QCheckBox`, `QRadioButton`, `QPlainTextEdit`, `QTextEdit`, `QTextBrowser#helpText`, `QListWidget`/`QListView`/`QTreeWidget`/`QTableWidget`, `QHeaderView`, `QTabBar`/`QTabWidget`, `QProgressBar`, `QMenuBar`, `QMenu`, `QStatusBar`, `QToolBar`, `QGroupBox` (card look), `QScrollBar`, `QToolTip`, `QScrollArea`. Include visible `:focus` rules for every interactive control; `:disabled` muted styles; no global `outline: none`. Dynamic properties `status`, `variant`, `warning`, `error` supported.

**Steps:**
- [ ] Download/bundle fonts + OFL/README; author SVG icon set + UI assets.
- [ ] Write failing `tests/unit/gui/test_qt_design_system.py`: contrast ratios (thresholds per spec pairs: text pairs ≥4.5, large ≥3.0, border_strong control boundary ≥3.0), all token keys present light/dark, strict unknown-token `ValueError`, no global `outline: none` and `:focus` selectors present, fonts files exist and `load_fonts()` loads `IBM Plex` families, every `available_icons()` renders non-null QIcon/QPixmap in light and dark, `apply_icon` + `refresh_icons` updates bound button after theme switch, `IconLabel` renders. Update `test_qt_foundation.py` theme tests (strict substitution/missing file/apply_theme still).
- [ ] Implement `theme.py`, `icons.py`, `components.py`, `styles.qss`; add hatchling artifacts:
  `artifacts = ["src/pdfsigner/gui/styles.qss", "src/pdfsigner/gui/resources/**"]`.
- [ ] Run `QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_design_system.py tests/unit/gui/test_qt_foundation.py -q`, `ruff check ...`, `mypy src/pdfsigner/gui`.
- [ ] Render a quick offscreen screenshot of a sample QWidget container with representative controls in light/dark to sanity-check QSS/font/icon loading (temp script, not committed).

**Acceptance:** tests green; tokens/typography/icons/QSS vocabulary complete; foundation agent reports exact exported names and any deviations. Other tasks must not edit `theme.py`, `styles.qss`, `icons.py`, `components.py`, font or icon resources.

---

### Task 2: Main window "Mesa de firma" + FileList + CertificateSelector + JobPanel

**Files:**
- Modify: `src/pdfsigner/gui/main_window.py`, `src/pdfsigner/gui/widgets/file_list.py`, `src/pdfsigner/gui/widgets/cert_selector.py`
- Create: `src/pdfsigner/gui/widgets/job_panel.py`
- Test: `tests/unit/gui/test_qt_main_window.py`, `tests/unit/gui/test_qt_file_list_and_cert_selector.py`, `tests/e2e/test_gui_sign_flow.py`

**Interfaces:**
- `JobPanel(QFrame)` signals: `cancel_requested = Signal()`, `open_folder_requested = Signal(object)`, `dismissed = Signal()`. Methods: `show_idle(text: str = "")`, `start(title: str, total: int)`, `set_progress(percent: int, text: str = "")`, `finish(tone: str, message: str, folder: Path | None = None, status: str = "done")` where tone in `success|warning|error|info`, `reset()`. Attributes for tests: `progress_bar`, `title_label`, `message_label`, `cancel_button`, `open_folder_button`, `dismiss_button`, property `busy: bool`, `status: str`.
- MainWindow: new `self.rail_panel` (QFrame objectName `railPanel`, fixed/min width 300–340), `self.job_panel` (JobPanel), header actions with icons (open/refresh/settings/help) via `icons.apply_icon`; keep attributes `file_list, cert_selector, sign_button, validate_button, info_label, dry_run_badge, title_label, subtitle_label, status_label, add_button, clear_button, progress_bar` (alias to `job_panel.progress_bar`), all existing QActions/menus/shortcuts except remove `Delete` from `clear_action` (keep Ctrl+L). Remove modal `ProgressDialog` usage from MainWindow (keep import/class for standalone; delete `_progress_dialog` usage; update tests/e2e fixtures).
- Signing flow: reuse in-memory `self._session_pin` set after certificate load during pending sign; `_request_signing_pin` returns cached/global PIN else `_session_pin` else `ask_pin`; clear `_session_pin` on finish/fail/cancel. Pending sign after load uses `cert_selector.selected_certificate()` (or first cert), no `QInputDialog` in that path. Preserve worker threading/cancel semantics.
- `FileListWidget`: add `add_requested = Signal()` emitted by empty-state CTA button (`empty_state.add_button`); keep `stack`, `empty_state`, `files_dropped`, row APIs, `statusBadge` text labels and status properties, `fileMeta` content, `fileName`, `Remove file`/`View signature details` accessible names. Rows use themed icons for info/remove (objectName `iconButton` or QToolButton), tooltip, full path in tooltip; ellipsize path visually if reasonable. Empty-state texts keep `Drop PDF files here` and `or use Open PDFs (Ctrl+O) to add documents`; add `Add PDFs…` CTA. Keep drag/drop behavior.
- `CertificateSelectorWidget`: preserve attrs (`title_label` sectionTitle, `combo`, `refresh_button` ghostButton, `details_label` caption/errorText, `warning_label`), preserve empty/loading/error/expiry semantics and tests; add icon on refresh/preview; structure details as compact certificate card (name/issuer/serial mono/expiry) via themed labels/icons; loading state includes clear busy text.

**Steps:**
- [ ] Update/add failing tests: two-pane structure (`rail_panel`, `job_panel`), header/badge/actions, empty-state CTA emits/`show_file_chooser`, inline job panel busy→finish and open-folder signal (monkeypatch `QDesktopServices.openUrl` or slot), no ProgressDialog instantiated, clear_action has no Delete shortcut, single-PIN flow (fake non-dry-run worker + `ask_pin` spy called once), selector-based multi-cert pick (no `QInputDialog`), file/cert widget row styling/attrs. Update e2e `test_gui_sign_flow.py` progress assertions to JobPanel.
- [ ] Implement `JobPanel` + main window two-pane layout/header/rail/empty state/wiring/icons; refine file_list and cert_selector visuals using QSS classes/icons only (no QSS edits).
- [ ] Verify: `QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui/test_qt_main_window.py tests/unit/gui/test_qt_file_list_and_cert_selector.py tests/e2e/test_gui_sign_flow.py -q`; ruff/mypy.

**Acceptance:** all listed tests pass; window renders light/dark clean, min size ≥ 820×560 (update test if needed), no modal progress dialog in flow, inline result has Open folder, single PIN prompt path tested; statusBar transient messages still contain `No PDF`, `no signatures`, `Settings saved` as existing tests expect.

---

### Task 3: Signature Options live preview + Position Preview + Template Editor

**Files:**
- Modify: `src/pdfsigner/gui/dialogs/signature_options_dialog.py`, `src/pdfsigner/gui/dialogs/position_preview_dialog.py`, `src/pdfsigner/gui/dialogs/template_editor_dialog.py`, `src/pdfsigner/gui/widgets/pdf_placement_view.py` (minimal styling only)
- Create: `src/pdfsigner/gui/widgets/signature_preview_panel.py`
- Test: `tests/unit/gui/test_qt_signature_options.py`, `tests/unit/gui/test_qt_position_preview.py`, `tests/unit/gui/test_qt_template_editor.py`

**Interfaces:**
- `SignaturePreviewPanel(QWidget)`: `__init__(parent=None)`, `set_files(files: list[Path])`, `set_preview(template: str, page_spec: str, visible: bool, appearance: SignatureAppearance | None = None, custom_position: CustomPosition | None = None)` (or equivalent documented signature); attributes `preview_label`/`placeholder_label`/`status_label`; accessible name "Signature preview"; renders first selected page at bounded size via `pdf_preview.render_pdf_page` + `determine_preview_page`; overlays template image (`render_template_qimage` reuse) or visible stamp box using position preference; catches `PdfPreviewError`/exceptions to inline friendly message (encrypted/corrupt/unavailable); debounce with `QTimer` (150 ms) and safe re-render on option changes; placeholder when no files. Must not require network/certificate. Keep preview logic isolated so tests can call render/update synchronously via helper (e.g. `refresh_now()`).
- `SignatureOptionsDialog`: two-column body (options cards left, preview panel right), resize ~880×600 with preview files / ≥560 without; keep all existing attributes (`template_combo`, `page_combo`, `custom_page_entry`, `position_combo`, `preview_button`, `position_summary_label`, `metadata_group`, `reason_entry`, `location_entry`, `contact_entry`, `cancel_button` ghostButton, `sign_button` primaryButton) and behavior (visibility rules, custom position preview flow, get_result). Labels use `setBuddy`; field controls get accessible names; icons on Preview/Sign buttons; no inline colors.
- `PositionPreviewDialog` / `PdfPlacementView` / `TemplateEditorDialog`: keep behavior/attrs, replace text glyph buttons (▲▼✕−/+ etc.) with themed icon buttons while preserving accessible names and tests updated; consistent headers (`dialogTitle`), footer buttons, card styling, buddy labels; no functional geometry changes.

**Steps:**
- [ ] Add failing tests: preview panel exists in SignatureOptionsDialog, renders real page/stamp for a temp PDF (assert non-null pixmap/state & status), updates when template/visible toggles, shows friendly inline message for corrupt/encrypted PDF, placeholder without files; preview timer de-bounce/test helper; existing options behaviors still pass. Update template/position tests for icon-based buttons.
- [ ] Implement preview panel + dialog layout/restyle + buddy/accessibility + icons; restyle position/template dialogs and glyph→icons.
- [ ] Verify own test files + ruff/mypy.

**Acceptance:** own tests green; no network/certificate needed; dialog visual checked light/dark; existing preview geometry tests unchanged.

---

### Task 4: Preferences dialog — search, row cards, dependencies, dirty/reset, live theme

**Files:**
- Modify: `src/pdfsigner/gui/dialogs/settings_dialog.py`
- Test: `tests/unit/gui/test_qt_settings_dialog.py`

**Interfaces:**
- Keep constructor `(parent=None, config_path=None)`, `settings_saved` signal, nav pages/labels/count (`General, Signature, Security, Healthcare, Compliance`), `nav_list`, `stack`, `save_button` primaryButton, `apply_button`, `cancel_button`, `status_label`, and every existing widget attribute/`_collect_updates` key contract (`REQUIRED_UPDATE_KEYS` unchanged). Keep dialog 900×640 modal.
- New: `self.search_edit` (QLineEdit, objectName `settingsSearch`, accessible name "Search settings", leading search icon, clear button); `self.dirty_label` (caption/status text "Unsaved changes", hidden when clean); `self.reset_button` (ghostButton "Restore defaults", resets current page to `Settings()` defaults, marks dirty); nav items with leading icons; group/row cards via `settingRow` + `settingHelp` labels (helper text from tooltips). Methods for tests: `_apply_search(query: str) -> None`, `_is_dirty() -> bool`, `_update_dependencies() -> None`, `_reset_current_page() -> None`, `_update_dirty_state() -> None`.
- Search: case/diacritic-insensitive (`unicodedata.normalize`) over label + tooltip/help + control text; hides non-matching setting rows and groups; hides nav entries with no matches and selects first matching page; empty query restores all rows/groups/nav; no-results state visible (e.g., `stack` shows a "No settings match" page/label `no_results_label`).
- Dependencies: computed from current widget states; disabled controls keep values for collection. Rules listed in spec (TSA local, recent limit, revocation, LTV, PIN timeout, FIPS strict, audit retention, healthcare sub-controls, QR position, eIDAS/remote/seal/Argentina strict).
- Dirty state: compare current collected updates + widget snapshot to initial; show/hide `dirty_label`; Cancel when dirty asks `QMessageBox.question` (Yes discard/reject, No stay); Save/Apply clear dirty after success.
- Live theme: `theme_combo.currentIndexChanged` calls `_apply_theme_after_save(QApplication.instance(), theme)` when changed; on Cancel/dirty discard restores previously applied theme using the same helper; Save persists (avoid double-apply only if tests expect exact call counts — update tests to assert semantics). Revert tests with monkeypatched `sd.apply_theme` compatible.
- Styling: section/card structure, row layout (title + description + control) using helpers; icons for nav and action buttons (browse, import/create/edit/delete template, show password eye), no inline colors; preserve functionality of template preview/import/create/edit/delete, TSA presets/password toggle, Argentina preset, eIDAS territories, remote preset.

**Steps:**
- [ ] Add failing tests: search filters General→TSA rows and hides others, matches card/diacritic (`Sesión`/`session`? use existing labels), empty query restores, no-results state; nav hidden for non-matching pages & auto-select; dependencies representative cases (recent limit, revocation timeout, LTV details, PIN timeout, FIPS strict, QR position, eIDAS fields, remote fields, Argentina strict, healthcare); `_is_dirty` false initially, true after change, false after save/apply; cancel with dirty triggers question Yes/No behavior; reset current page default values + dirty; live theme apply and cancel rollback; existing settings tests updated for new translations/structure without losing required keys.
- [ ] Implement helpers refactor (setting rows/groups), search, dependencies, dirty/confirm, reset, icons, live theme, style.
- [ ] Verify own test file + ruff/mypy.

**Acceptance:** `test_qt_settings_dialog.py` fully green; `REQUIRED_UPDATE_KEYS` exact; no regression in templates/TSA/eIDAS/Argentina/remote workflows; reset only changes current page widgets until Save.

---

### Task 5: Validation, Export Report, Certificate Details, Progress dialog

**Files:**
- Modify: `src/pdfsigner/gui/dialogs/validation_dialog.py`, `export_report_dialog.py`, `certificate_details_dialog.py`, `progress_dialog.py`
- Test: `tests/unit/gui/test_qt_validation_dialogs.py`, `tests/unit/gui/test_qt_progress_dialog.py`

**Interfaces:**
- ValidationDialog: keep `result`, `signature_cards`, `view_certificate_buttons`, `export_button`, `close_button`, `summary_icon`, `summary_label`, `unsigned_label`, `error_label`, `file_label`, `scroll_area`; add `state` attribute (`"empty"|"error"|"unsigned"|"signatures"`) and `empty_label`/`empty_title`. Behavior: `result is None` → neutral empty state (info icon, title "Not validated yet" or equivalent clear copy, no error styling, `error_label` absent/None, Close only); `result.error` → error state using actual error message (existing error copy contract may be updated in tests); unsigned → neutral state with document icon; signatures → summary icon/label + cards with status property and no inline colors. Remove `_SUCCESS_COLOR` etc.; semantic styling via QSS properties + components icons (`IconLabel`), no emoji ❌📄✓⚠✗. Keep export/certificate dialogs logic and tests.
- ExportReportDialog: tokenized icon for success (no inline hex), preserve behavior/attrs/tests.
- CertificateDetailsDialog: sections styled, copy buttons with icons & accessible names, keep tabs/sections/tests.
- ProgressDialog: keep modal/close-blocking/cancel/finish logic and attrs (`status_label`, `progress_bar`, `cancel_button`, rows with `status_label`, `output_label`, `folder_button` ghostButton, `rows`); replace glyph text with themed icons in `status_label` (e.g. `IconLabel` or QLabel with pixmap) and expose `status` property; update tests that asserted glyph chars to assert property/icon state; style header/cards/tokens, no hardcoded colors.

**Steps:**
- [ ] Update/add failing tests: neutral `None` state vs error state vs unsigned vs valid/invalid signatures; no emoji/inline hex in modules; semantic properties; export/certificate copy buttons have icons/names; ProgressDialog rows expose status and finish/cancel/glyph-free behavior.
- [ ] Implement with `icons`, `components.IconLabel`, `components.repolish`, QSS classes; remove `_SUCCESS_COLOR` etc.
- [ ] Verify tests + ruff/mypy.

**Acceptance:** `test_qt_validation_dialogs.py` and `test_qt_progress_dialog.py` green; dark mode uses tokens only; no emoji; signature cards visually styled.

---

### Task 6: PIN, NSS wizard, About, Help, Shortcuts

**Files:**
- Modify: `src/pdfsigner/gui/dialogs/pin_dialog.py`, `nss_wizard.py`, `about_dialog.py`, `help_dialog.py`, `shortcuts_dialog.py`
- Test: `tests/unit/gui/test_qt_pin_dialog.py`, `test_qt_nss_wizard.py`, `test_qt_info_dialogs.py`

**Interfaces:**
- PIN: keep `pin_entry` objectName `pin_entry`, `accept_button`, `cancel_button`, `show_pin_check`/toggle, `error_label`, `attempts_label`, dry-run prefill/hint, return/disable behavior; primary action text `Continue` (update tests) with accessible name; eye icons for show/hide; header/title hierarchy; icon button; no inline colors.
- NSS wizard: keep all pages/states/signals/attributes and worker behavior/tests; style with icon (shield/certificate), dialogTitle/pageTitle, tokenized colors, icons on buttons; default size sensible; no inline hex.
- About: keep version/links/legal notice/selectable scroll area/`close_button` default text "Close" (tests); add app icon (from resources icon.png), typography hierarchy, tokenized link colors; Close default button retains default status; style legal text browser via objectName.
- Help: update copy to real UI (`Add PDFs…` button instead of `'+'`; signature details/info button called "Details" or actual; keep required headings/keywords per updated tests: What is PDFSigner?, Requirements, How to sign..., Signature Options, Validate Signatures, Troubleshooting, Legal Notice, About PDFSigner, PySide6; mention Custom (select in preview), Preview, Validate, Export Report, error names). Build `help_html()` at call time; remove module-level `HTML_CONTENT` freeze (update tests to call `help_html()`; optional compatibility accessor accepted only if still lazy — prefer removing).
- Shortcuts: replace module-level `SHORTCUTS` with `shortcut_groups() -> list[tuple[str, list[tuple[str,str]]]]` built at call time via `_()`; remove Delete/Clear entry and reflect removed Delete shortcut; keep Ctrl+O/S/Shift+V/L/F5/Ctrl+,/?/F1/Q; update tests; style tree via QSS and item icons optional; Close default behavior.
- Buttons consistency: info dialogs Close default; primary styling where appropriate; icons applied via `icons.apply_icon`.

**Steps:**
- [ ] Update/add failing tests for PIN text/icons, Help copy + lazy html, shortcuts lazy data without Delete, About icon, NSS visuals/attrs; ensure existing functional tests (worker flow, PIN return/disabled, wizard cancel/retry) remain.
- [ ] Implement changes with icons/QSS classes; no module-level `_()` values; grep no emoji/inline hex.
- [ ] Verify tests + ruff/mypy.

**Acceptance:** three test files green; Help no longer mentions nonexistent `+`/old controls; shortcuts list matches actual bindings; no frozen translations.

---

### Task 7: Cross-cutting quality tests — accessibility, goldens, startup smoke, cleanup

**Files:**
- Create: `tests/unit/gui/test_qt_accessibility.py`, `tests/unit/gui/test_qt_visual.py`, goldens under `tests/unit/gui/golden/`
- Modify: `tests/unit/gui/test_qt_app.py` (real startup smoke), GUI test files to add `pytestmark = pytest.mark.gui` where appropriate, `tests/unit/gui/conftest.py` only if helper fixture needed (do not break)
- Cleanup: remove orphan `tests/unit/gui/__pycache__` old GTK files (if present), rename GTK-named fixture in `tests/e2e/test_features_v11_e2e.py`? only if safe (optional; do not destabilize core tests).

**Interfaces/requirements:**
- Accessibility test: builds MainWindow + each dialog (About, Help, Shortcuts, Settings, PIN, SignatureOptions, PositionPreview fixture if feasible, TemplateEditor fixture, ValidationDialog states, ExportReport, CertificateDetails, NSS wizard, Progress) offscreen; asserts every visible interactive control (buttons/toolbuttons/combos/lineedits/checkboxes/radios/spinboxes) has non-empty `accessibleName()` or non-empty text (for text buttons) or buddy/associated label (fields); icon-only buttons have accessibleName; no emoji codepoints in `src/pdfsigner/gui/**/*.py` (allow none; scan for common emoji ranges/specific glyphs list incl. ❌📄✓✗⚠○▲▼✕→? note `→` may appear in text? ensure removed from UI; scan allowlist if needed in non-UI docstrings? enforce none in gui source); `clear_action` has no `Delete`; QSS has no `* { outline: none; }`; hex literal scan outside `theme.py`, `icons.py`, `resources` (regex `#[0-9A-Fa-f]{6}` in dialogs/widgets/main_window/app/services? flag only UI files; fix leftovers).
- Visual tests: deterministic offscreen scenes (`MainWindow` empty + with files, Settings General, SignatureOptions with preview, Validation result, PIN dry-run, Progress busy/finish) in light and dark for a compact subset (≤10 goldens). Fixed sizes; fonts loaded; mock dialogs/workers as needed. `UPDATE_GOLDENS=1` regenerates; otherwise compare with PIL `ImageChops` tolerance (e.g., mean abs diff <= 2.0 and fraction of pixels differing > 24 <= 0.02) and give helpful message; `PDFSIGNER_SKIP_VISUAL=1` skips comparison; always assert `grab()` non-null/non-empty. Golden files committed as repo test assets (PNG).
- Startup smoke: real `apply_theme` + `MainWindow` without worker fakes (settings isolated non-dry-run to avoid token), show, process events, assert visible, icon/font loaded, close cleanly.
- Mark GUI test modules with `pytest.mark.gui` (at least all under `tests/unit/gui/test_qt_*.py` and visual/a11y).

**Steps:**
- [ ] Write failing tests for a11y audit/goldens (goldens may start missing → generate with UPDATE_GOLDENS=1 after UI tasks), smoke; fix any failures found across GUI source (coordinate if file owned by another task; as final phase you may edit any GUI file to fix cross-cutting a11y/color/emoji issues, keeping behavior/tests).
- [ ] Generate goldens after final UI; rerun visual tests without UPDATE_GOLDENS to confirm deterministic pass (run twice).
- [ ] Verify `QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui tests/e2e/test_gui_sign_flow.py -q`, ruff, mypy.

**Acceptance:** all new cross-cutting tests pass deterministically; golden regeneration documented (`UPDATE_GOLDENS=1`); no emoji/hex leftovers; a11y audit green across screens.

---

### Task 8: Final integration verification (coordinator)

- [ ] Review complete diff for unintended core changes; ensure only allowed files touched.
- [ ] Run full GUI suite + e2e: `QT_QPA_PLATFORM=offscreen uv run pytest tests/unit/gui tests/e2e/test_gui_sign_flow.py -q`.
- [ ] Run `uv run ruff check src/pdfsigner/gui tests/unit/gui tests/e2e/test_gui_sign_flow.py`, `uv run mypy src/pdfsigner/gui`.
- [ ] Render final light/dark screenshots of main window, settings, signature options, validation, PIN, help; inspect visually (frontend-design critique) and fix any glaring issue.
- [ ] Run broader suite `QT_QPA_PLATFORM=offscreen uv run pytest -q` (or core subset if full suite too slow/needs external tools) and report any pre-existing failures by name.
- [ ] Verify wheel packaging contains `styles.qss`, `resources/fonts/*`, `resources/icons/*` (`uv build --wheel` + `unzip -l`).
- [ ] Report results per workstream: tests counts, screenshots, known residual issues; no code commits made (docs commit optional).
