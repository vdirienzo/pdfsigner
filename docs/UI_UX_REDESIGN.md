# PDFSigner UI/UX modernization — "Tinta y sello"

## Audit of the previous interface

All screens were captured offscreen in light/dark before the redesign. Problems
found:

- Main window stacked two near-identical rounded cards (file list + action dock)
  with a plain header; no clear focus and poor use of horizontal space.
- Default Qt/Fusion controls (combo arrows, spin buttons, checkboxes, scrollbars)
  and `QGroupBox` titles crossing borders made settings/options dialogs look like
  default Qt forms.
- Settings had a narrow sidebar, right-aligned labels, clipped content and weak
  hierarchy; no search or dependency-aware controls.
- Template editor field rows overflowed horizontally (`Variable...` clipped) and
  the preview was below the fold.
- Help was unstyled raw HTML; Shortcuts was a plain tree; About was a wall of
  labels; NSS wizard was mostly empty centered text.
- Signature options had no page preview; signing progress was a separate modal
  dialog; feedback relied only on the status bar.
- The old application icon was 3D blue clipart inconsistent with a serious
  legal/compliance desktop tool.

## Direction

**"Tinta y sello" (Signing Desk)** — a calm, precise desktop instrument for
legal, healthcare and government signing. Not a generic SaaS dashboard.

- **Layout**: asymmetric two-pane workspace. Left: document workspace with drop
  zone and file rows. Right: persistent signing rail with certificate, inline
  `JobPanel` progress/results, status and primary action. Dialogs use a clear
  header, cards, consistent footers and one primary action.
- **Identity**: cool porcelain paper, deep ink typography (IBM Plex),
  verdigris seal accent reserved for primary/trust actions, amber for
  dry-run/expiry, semantic soft/strong status families, 1px hairlines, 6/10/14px
  radii, soft elevation only on main surfaces.
- **Typography**: bundled IBM Plex Sans (body), IBM Plex Serif (titles/wordmark),
  IBM Plex Mono (technical values). 26px wordmark, 22px page title, 18px dialog
  title, 15px section title, 13px body, 12px captions. Sentence case, plain
  active copy.
- **Iconography**: 34 themed 24×24 stroke SVG templates in
  `gui/resources/icons/*.svg`, rendered by `gui/icons.py` with current palette
  tokens, 2× DPR caching and automatic refresh on theme switch. QSS uses
  dedicated UI SVGs (`resources/icons/ui/`).
- **Motion**: subtle 150ms toast fade and hover/pressed/focus states only.

## Tokens (`src/pdfsigner/gui/theme.py`)

| Token | Light | Dark |
|-------|-------|------|
| bg | `#F2F5F3` | `#0E1516` |
| surface | `#FFFFFF` | `#151F21` |
| surface_alt | `#E8EFEC` | `#1C282A` |
| ink | `#0F1C1B` | `#E8F0EE` |
| muted | `#52615D` | `#9DACA8` |
| border | `#D3DEDA` | `#293A3C` |
| accent | `#0B6E63` | `#5CC3B2` |
| success | `#157A46` | `#5FC88E` |
| warning | `#7E5200` | `#E5B65A` |
| error | `#B42318` | `#F08A80` |
| info | `#1D5B8F` | `#7FB9EA` |

Spacing scale `4/8/12/16/24`, radii `6/10/14`; focus rings use `$focus` with
WCAG AA contrast. All text/background pairs are covered by tests.

## Shared components and assets

- `gui/widgets/ui_kit.py` — `DialogHeader`, `KeyCap`, `Toast`, `apply_shadow`,
  `brand_pixmap`.
- `gui/components.py` — `IconLabel` (theme-refreshing) and `repolish`.
- `gui/icons.py` — themed SVG icon registry (`icon`, `pixmap`, `apply_icon`,
  `refresh_icons`, `clear_cache`).
- `gui/widgets/job_panel.py` — inline idle/busy/result job panel replacing the
  modal progress dialog for the main workspace.
- `gui/widgets/signature_preview_panel.py` — live PDF page preview with signature
  stamp overlay in the signature options dialog.
- Bundled fonts in `gui/resources/fonts/` (IBM Plex, SIL OFL 1.1, `OFL.txt`).
- New application mark in `gui/resources/icon*.png` and `data/icons/**`
  (ink tile + porcelain document + verdigris signature + verification seal).

## Major UX flows

- **Main workspace**: brand header with quick icon actions; document drop zone
  with "Add PDFs…" CTA; file rows with semantic status badges and SVG actions;
  signing rail with certificate selector, summary, inline job panel, progress
  and primary/secondary actions; toast confirmations; light/dark themes.
- **Signature options**: two-column layout with form card, metadata card and a
  live page preview showing the stamp at the chosen page/position; template
  preview card.
- **Settings**: searchable sidebar with icons, page headers, card sections,
  dependency-aware disabled controls (e.g. TSA credentials only for remote TSA),
  Restore defaults, template preview/actions, eIDAS territories, Argentina
  preset and explicit footer actions.
- **Validation/reporting**: semantic summary card, signature cards with status
  edges/icons, icon buttons for certificate/export, no emoji/inline colors.
- **Onboarding/help**: branded About and NSS wizard, styled Help with themed
  HTML/CSS, shortcut dialog with painted keycaps, export/certificate detail
  dialogs with consistent headers and icon actions.

## Team split (parallel execution)

- **Design lead**: tokens/theme, QSS system, app icon, typography, SVG icon
  registry, shared components, visual review and integration.
- **Workspace engineer**: main window, file list, certificate selector, inline
  progress panel, live signature preview panel and workspace/e2e tests.
- **Preferences/template engineer**: searchable SettingsDialog and
  TemplateEditorDialog layout, hierarchy, overflow fixes and tests.
- **Task-dialog engineer**: PIN, signature options, progress, validation,
  export, certificate details and position preview dialogs.
- **Information-dialog engineer**: About, Help, Shortcuts and NSS wizard.
- **QA / accessibility engineer**: contrast, token/QSS integrity, typography,
  icon registry, `ui_kit`/`components` tests, forbidden-import scan and final
  offscreen screenshot review.

## Verification

- `tests/unit/gui` + `tests/e2e/test_gui_sign_flow.py`: **647 passed**,
  including accessibility audits and golden screenshot comparisons in
  `tests/unit/gui/golden/` (regenerate intentionally with `UPDATE_GOLDENS=1`).
- Full static checks: `ruff check`, `ruff format --check`, `mypy src/pdfsigner/gui`
  (34 files), `bandit -r src/pdfsigner/gui` clean.
- Offscreen visual capture:
  `QT_QPA_PLATFORM=offscreen uv run python scripts/capture_gui_screens.py --out /tmp/pdfsigner-screens`.
- Wheel build includes fonts, SVG icons, QSS and icon assets.
- README screenshots refreshed from the final PySide6 UI.
