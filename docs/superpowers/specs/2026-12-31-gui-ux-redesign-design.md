# GUI UX/UI Redesign — Design ("Tinta y sello")

**Date:** 2026-12-31
**Status:** Approved for implementation (approach B)
**Approach:** B — "Mesa de firma" (two-pane signing desk), incremental over the uncommitted PySide6 migration.

## Intent

PDFSigner is a PySide6 desktop app for legally valid digital PDF signing with
USB cryptographic tokens (PKCS#11/NSS), aimed at professionals who sign
documents in bursts (notaries, lawyers, accountants, healthcare/compliance
staff in Argentina and the EU).

The current GUI works and its "ink and verdigris" base is coherent, but it
reads like a themed Qt form: system typography, text-only toolbar, mixed
emoji/glyph/Fusion icons, hard-coded colors that break dark mode, invisible
keyboard focus, sparse dialogs, and a form-like preferences screen. This
design brings the interface to a deliberate, fluid, accessible 2026 desktop
standard without touching `core/`, the REST API or the CLI.

## Goals

- A complete design system "Tinta y sello": color, typography, spacing,
  radius, elevation, states, focus and iconography, first-class light/dark.
- Main window recomposed as a two-pane **signing desk**: document queue on
  the left, signing rail (certificate, live job panel, primary actions) on
  the right. Progress and results are inline and non-modal.
- One clear flow: options → certificate (loaded once, one PIN prompt per
  signing operation) → sign. No `QInputDialog` for certificate choice when
  the visible selector can be used.
- Redesigned key dialogs: Signature Options with a real page/stamp preview,
  Validation with correct empty/error/success states and semantic colors,
  PIN, NSS wizard, Help/Shortcuts/About updated to match the real UI, and
  ProgressDialog kept compatible for direct use.
- Settings dialog: icon navigation, search across rows, dependent controls
  disabled when their feature is off, unsaved-changes indicator and
  confirmation, restore current page to defaults, live theme preview with
  cancel rollback.
- Accessibility and keyboard: visible focus ring everywhere, accessible
  names for all controls (especially icon-only buttons), label buddies,
  no global `Delete` shortcut that silently clears the list, AA contrast.
- Tests: full GUI suite green plus new contrast, token, icon, font,
  accessibility, golden screenshot and real startup smoke tests.
- Copy and i18n hygiene in touched dialogs: no import-time `_()` constants,
  help text reflects the real controls.

## Non-goals

- No changes to `src/pdfsigner/core/`, REST API, CLI, or PKCS#11 logic.
- No new runtime Python dependencies. Fonts (OFL) and SVG icons are bundled
  static assets; only existing PySide6/Pillow/fitz are used.
- No frameless custom window chrome, no command palette, no separate
  Home/Sign/Validate views (approach C deferred).
- No settings schema/key changes; existing `config.toml` compatibility.
- No new languages or full `.po` catalogue refresh; only touched strings
  and plural/lazy-translation bugs in touched modules.
- No signing/preview geometry changes; `position_preview` semantics stay.

## Design direction — Tinta y sello

Subject grounding: legal archival documents, wax/ink seals, cryptographic
trust. The interface should feel like a quiet, precise signing desk with
document-grade typography, not a generic dashboard.

### Color tokens

Light (paper): `bg #F2F5F3`, `surface #FFFFFF`, `surface_alt #E8EFEC`,
`surface_raised #FFFFFF`, `ink #0F1C1B`, `muted #52615D`,
`faint #5F6E6A`, `border #D3DEDA`, `border_strong #7A9089`,
`accent #0B6E63`, `accent_hover #095B52`, `accent_pressed #074A43`,
`accent_text #FFFFFF`, `accent_soft #DCEFE9`,
`accent_soft_text #074E46`, `success #157A46`, `success_soft #E1F3E8`,
`warning #7E5200`, `warning_soft #FAF0D8`, `error #B42318`,
`error_soft #FCECE9`, `info #1D5B8F`, `info_soft #E5EFF8`,
`selection #CBE6DE`, `focus #0B6E63`, `shadow #1A0F1C1B`.

Dark (night desk): `bg #0E1516`, `surface #151F21`,
`surface_alt #1C282A`, `surface_raised #1A2628`, `ink #E8F0EE`,
`muted #9DACA8`, `faint #7F908C`, `border #293A3C`,
`border_strong #5A7376`, `accent #5CC3B2`, `accent_hover #76D2C2`,
`accent_pressed #49AD9D`, `accent_text #06231E`, `accent_soft #173B37`,
`accent_soft_text #A5E3D8`, `success #5FC88E`, `success_soft #173726`,
`warning #E5B65A`, `warning_soft #3A2E17`, `error #F08A80`,
`error_soft #3D201E`, `info #7FB9EA`, `info_soft #1A2E40`,
`selection #204A46`, `focus #5CC3B2`, `shadow #66000000`.

Verified ratios (WCAG 2.x): `ink/bg` 15.9, `muted/surface` 6.5/7.1,
`faint/surface` 5.35/5.0, `accent/surface` 6.1/7.9,
`accent_text/accent` 6.1/7.8, semantic-on-soft ≥ 4.5 light and ≥ 5.8 dark,
`border_strong/surface` ≥ 3.0 in both themes. `faint` is no longer used for
placeholder/disabled-only text without AA.

### Typography

Bundled IBM Plex family (OFL, static TTF in `gui/resources/fonts/`):
- **IBM Plex Sans** — all UI text and controls (400/500/600).
- **IBM Plex Serif SemiBold** — display: wordmark, page titles, dialog
  titles (archival/legal character, used sparingly).
- **IBM Plex Mono** — serial numbers, thumbprints, hashes, metadata.

Scale (px): 12 caption/badge/meta (minimum), 13 body/controls, 15 section
title, 18 dialog/page title, 26 wordmark. Weights 400/500/600 only (no
synthetic 550/650). Line-height comfortable; help text line length < 80ch.

### Layout concept

Main window — asymmetric 62/38 "mesa de firma":

```
┌ PDFSigner ─────────────────────────────── ● Simulación   ⚙  ? ┐
├────────────────────────────────────┬────────────────────────────┤
│ Documentos 3 ── [Añadir] [Limpiar] │ Firma                      │
│ ┌────────────────────────────────┐ │ Certificado                │
│ │ Contrato de alquiler.pdf  Listo│ │ [selector + detalles]      │
│ │ carpeta · sin firmas      ⓘ 🗑 │ │                            │
│ └────────────────────────────────┘ │ [panel de trabajo inline]  │
│ ┌────────────────────────────────┐ │  progreso / resultado      │
│ │ Poder notarial.pdf   Firmado   │ │  [Abrir carpeta]           │
│ └────────────────────────────────┘ │                            │
│  (vacío: ilustración + CTA)        │ [Validar]                  │
│                                     │ [Firmar PDFs]              │
└────────────────────────────────────┴────────────────────────────┘
```

Dialogs: consistent header (dialogTitle serif + subtitle + optional icon),
body cards, sticky footer with secondary/ghost Cancel left of primary
affirmative action. Settings: icon sidebar + search field; card groups
with settings rows (label + helper text + control), no dense label/control
form. Every surface uses the same radius (6/10/14) and spacing (4/8/12/16/24).

### Principles

1. **Document first**: the queue and the primary Sign action own the
   hierarchy; chrome recedes.
2. **One decision at a time**: options → certificate → PIN → result; the
   interface shows what remains, not everything at once.
3. **State in one place**: one inline job/status panel per operation; the
   status bar only shows transient confirmations.
4. **Quiet by default**: one memorable element (the signing rail with
   certificate + seal-green primary action); motion only answers a user
   action (120–160 ms), no decorative animation.
5. **Trust is visible**: expiry/validity shown as icon + text, not color
   alone; serials and hashes in mono; no emoji in product chrome.
6. **Accessible by construction**: focus ring never removed, names on all
   controls, AA contrast, keyboard-complete.

## UX decisions

### Main window

- Header row inside the window: wordmark + subtitle, dry-run badge, and
  quick actions; native menu bar kept. Toolbar text-only removed; actions
  move to header/rail with icons (open, refresh, preferences, help).
- Left panel: Documents header with count, `Add PDFs…` (icon) and `Clear`
  (ghost/danger icon), file list with refined rows (badge, name, path,
  status message), empty state with illustration + `Add PDFs…` CTA
  (`add_requested` signal wired to file chooser).
- Right rail (`railPanel`, ~320 px): certificate selector, inline
  `JobPanel`, and stacked full-width `Validate Signatures` (secondary,
  shield icon) and `Sign PDFs` (primary, seal/pen icon).
- `JobPanel` (new widget): idle hint, busy state (title, status, progress
  bar, Cancel), finished state (icon + summary message, `Open folder`
  when an output exists, dismiss). MainWindow uses it for signing and
  validation instead of the modal `ProgressDialog`; `ProgressDialog`
  stays available as a restyled class for direct use.
- Clear shortcut: remove global `Delete`; keep `Ctrl+L`. The help and
  shortcuts dialogs are updated.
- Signing flow: reuse the PIN entered to load certificates during the
  same signing operation in memory (one prompt, never persisted unless
  `pin_cache_enabled`); clear it on finish/failure/cancel. Certificate
  choice uses the visible selector; `QInputDialog` is not used when
  certificates were loaded by the flow.

### Signature Options

- Two-column responsive dialog (options left, live preview right) with
  `SignaturePreviewPanel` (new widget): renders the first selected PDF
  page via `pdf_preview` and overlays the current stamp template/position;
  debounced on option changes; graceful inline message when files are
  missing/encrypted/corrupt; placeholder when no preview files.
- Field labels associated via `setBuddy`; visible-only controls keep the
  existing dynamic show/hide rules; preview/position dialog untouched
  functionally.
- Position Preview and Template Editor: consistent tokens, icons instead
  of text glyphs (accessible names preserved), no behavior change.

### Preferences (Settings)

- Sidebar items with icons; search field with search icon and clear
  action filters rows (case/diacritic-insensitive), hides pages with no
  matches, jumps to first matching page, restores all when cleared.
- Groups rendered as cards; rows show label + helper text + control.
- Dependency rules (disabled + visually muted, not hidden):
  - TSA URL/user/password rows disabled when source is local time.
  - Recent limit disabled when recent tracking off.
  - Revocation details disabled when revocation check off; LTV details
    when LTV off; PIN timeout when PIN cache off; FIPS strict when FIPS
    off; audit retention when audit off.
  - Healthcare session/emergency/encryption sub-controls follow their
    enabling checkboxes; QR position follows QR check; eIDAS/remote/seal
    controls follow their toggles; Argentina strict follows Argentina.
- Dirty tracking: "Unsaved changes" indicator; Cancel with unsaved changes
  asks confirmation (`QMessageBox.question`); Save/Apply clear it.
- `Restore defaults` (ghost) resets the current page to `Settings()`
  defaults and marks dirty; nothing persists until Save.
- Theme combo previews live via `apply_theme`; Cancel restores the
  previous theme; Save persists. Language still notes restart required.

### Other dialogs

- Validation: neutral "Not validated yet" state for `result is None`;
  error state only for `result.error`; signed/unsigned states with icons
  and semantic properties (no inline hex colors, no emoji); summary
  counts; cards use `signatureCard[status=...]` QSS; export primary only
  when signatures exist.
- Export report and certificate details: tokenized styling, icons for
  copy/check, scrollable selectable text preserved.
- PIN: clear hierarchy, dry-run hint, attempts label, show/hide PIN
  toggle with eye icons, primary CTA `Continue`, default/return behavior
  preserved.
- NSS wizard: welcome/success/error pages styled with icon + tokens;
  existing async state machine untouched.
- About/Help/Shortcuts: icon in About, links tokenized, Close is the
  default button in info dialogs; Help copy refers to actual controls
  (`Add PDFs…`, info button/Details, Preview, Validate, Export Report);
  shortcuts list drops Delete; translations built at call time (no
  module-level `HTML_CONTENT`/`SHORTCUTS` frozen strings).

## Accessibility

- Remove `* { outline: none; }`; uniform visible `:focus` rings for all
  buttons, tool buttons, inputs, combos, checkboxes/radios, list/tree
  items, tabs and menus.
- Every icon-only button has `accessibleName` and tooltip; label buddies
  for form fields; decorative icons hidden from accessibility.
- Keyboard shortcuts preserved (except removed Delete); Esc closes,
  Enter accepts affirmative action in dialogs; tab order sanity tested.
- Contrast tests assert AA text pairs and 3:1 control boundaries.

## Testing strategy

- Existing suite stays green (update tests for intentional behavior
  changes: inline job panel, removed Delete shortcut, validation empty
  state, help copy, shortcut grouping, live theme preview).
- New `test_qt_design_system.py`: contrast pairs (light/dark), QSS strict
  token substitution, no global outline removal, focus selectors present,
  fonts bundled/loaded, every icon renders non-null and refreshes on
  theme change.
- New `test_qt_accessibility.py`: control accessible names, buddies,
  no emoji in GUI source, focus policy, shortcut removal.
- New `test_qt_visual.py`: offscreen `widget.grab()` goldens for key
  surfaces in light/dark with `UPDATE_GOLDENS=1` regeneration and
  tolerance comparison; smoke draw for every dialog.
- Real startup smoke without fakes (QApplication/theme/MainWindow).
- Verification commands: GUI pytest suite + e2e GUI flow, `ruff check`
  on GUI/tests, `mypy src/pdfsigner/gui`, full pytest at the end.
- No git commits of code: the working tree already contains 124
  uncommitted migration files. Design/plan docs may be committed by path.

## Gap analysis of the initial plan

| Gap found | Resolution in this design/plan |
|---|---|
| No concrete token/type/asset spec; "modern" was undefined | Exact light/dark tokens, contrast-verified; bundled IBM Plex fonts (OFL) with license; custom SVG icon set and theme-aware `icons.py`. |
| Live theme switching would leave stale-colored icons/fonts | Icon registry (`icons.apply_icon`/`IconLabel`) refreshed from `apply_theme`; app font set in theme; golden tests in both themes. |
| QSS `url()` assets path/recoloring and strictness unspecified | Theme injects resolved asset paths and uses strict token substitution (unknown token raises); QSS assets per theme; test enforces. |
| Parallel agents would collide on shared files/tests | Foundation task owns theme/QSS/icons/fonts/components/tests; later workstreams have disjoint file ownership and report only. |
| Dirty tree (uncommitted migration) | Code changes stay uncommitted in tree; no commits of code; docs committed by path only. |
| Undecided behavior changes (Delete, PIN double prompt, cert `QInputDialog`, progress modal, validation None state) | Explicit decisions above and tests updated in owning tasks. |
| Settings dialog 1470-line refactor risk (search/dependencies/reset) | Refactor only generic row/group helpers; preserve every widget attribute and `_collect_updates` keys; tests assert required keys and behaviors; reset scope limited to current page. |
| i18n frozen strings (`HTML_CONTENT`, `SHORTCUTS`, module `STATUS_LABELS`) | Build translations at call time in touched modules; remove stale Delete entry; tests updated. |
| Golden test flakiness & no baseline | Deterministic offscreen, fixed sizes, bundled fonts, small golden set (≤8), tolerant pixel diff, `UPDATE_GOLDENS=1`, smoke `grab().isNull()` as fast failure. |
| Packaging of new assets | Explicit hatchling wheel artifacts for QSS/fonts/icons; verification builds wheel and checks assets present. |
| Coverage/test structure gaps (no CI, gui omitted) | Scope: local verification suite + markers on GUI tests + smoke/a11y/visual tests; CI workflow and coverage-policy change left as follow-up to avoid unrelated repo churn. |
| Missing copy/UX decisions (validation empty, help inaccuracies, pluralization) | Copy rules in this spec; plural/lazy fixes only in touched modules; help tests updated. |
| Risk of parallel UI agents needing new QSS rules/icons not yet invented | Foundation defines the complete icon list and QSS component vocabulary used by all later tasks. |

## Risks and mitigations

- **Visual regressions in untested flows**: golden tests for key surfaces
  + full existing suite; screenshot review before completion.
- **Threading/PIN regressions in MainWindow**: preserve worker signals and
  cancellation; PIN reuse limited to in-memory field cleared in finish/
  failure/cancel; new unit tests for single-prompt and cancel paths.
- **Settings key loss during refactor**: `_collect_updates` mapping stays
  intact; existing `REQUIRED_UPDATE_KEYS` test remains; reset/apply tested.
- **Font rendering differences**: static bundled fonts loaded explicitly;
  golden tolerance; fallback to system font if files missing.
- **Residual hard-coded colors/emoji**: design-system test scans for hex
  colors in non-theme GUI modules and an accessibility test scans emoji
  glyphs; fix as part of tasks.
