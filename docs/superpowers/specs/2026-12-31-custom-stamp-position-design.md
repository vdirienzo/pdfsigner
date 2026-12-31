# Custom stamp position with PDF preview — Design

**Date:** 2026-12-31
**Status:** Approved for implementation
**Approach:** A — "Custom (select in preview)..." opens an interactive PDF preview

## Intent

Let the user choose the exact place on a PDF page where the visible signature stamp is drawn, instead of only using the named presets (auto, corners, bottom-center). The user sees the actual PDF page, drags or clicks the stamp outline, and that position is used by the real signer and by dry-run mode.

## Goals

- Add a `Custom (select in preview)...` option to the Signature Options dialog.
- Preview the selected PDF page (render via PyMuPDF) and the selected stamp template.
- Store one normalized placement that works across selected pages and batch files.
- Keep preview, real signing and dry-run placement geometrically consistent.
- Preserve existing named positions, API, CLI and configuration compatibility.
- Keep the preview accessible by pointer and keyboard, localized and non-blocking on render errors.

## Non-goals

- No per-page distinct positions (one normalized position applies to every selected page).
- No PDF password prompt in the preview; encrypted/corrupt PDFs show an inline error.
- No new REST API or CLI flags in this iteration.
- No persistence of custom coordinates in `config.toml`.
- No change to the existing `AUTO` content-avoidance heuristic (known legacy limitation); custom placement bypasses content avoidance because it is an explicit user choice.
- No zoom/pan controls beyond fit-to-view; a scroll container also handles tall pages.

## Decisions

### Coordinate model

- `CustomPosition(x, y)` is an immutable value object: normalized center of the stamp in **displayed page space** (rotated CropBox, top-left origin, y down), each coordinate in `[0, 1]`.
- `core/pdf_analyzer/page_geometry.py` owns all conversions:
  - display rect ↔ PDF default user space (`SigFieldSpec.box`);
  - display rect → rectangle accepted by PyMuPDF for insertion;
  - PDF box → display rect for preview;
  - clamping and uniform scale-down when the stamp is larger than the page;
  - preview canvas fit/mapping and stamp contain/bottom-left layout.
- Wrong or out-of-range coordinates fail fast (`ValueError`); `CUSTOM` never falls back to bottom-right.

### Data model

- Add `PositionPreference.CUSTOM = "custom"`.
- Append `custom_position: CustomPosition | None = None` to `SignatureAppearance`.
- Invariant for visible signatures: `CUSTOM` requires a valid `CustomPosition`; a custom position requires `CUSTOM`. Invisible signatures ignore/clear custom state.
- `PositionFinder.find_position(..., *, custom_position=None)` handles `CUSTOM` explicitly; other preference modes keep their behavior.
- `create_signature_field_specs`, `create_signature_field_with_stamps` and `PDFSigner` forward the custom position. `MultiSignatureHandler` uses the shared page resolution and custom position.
- Visual stamps for additional pages are converted through the same geometry helper.

### Stamp fidelity

- Extract `render_template_image()` in `template_renderer.py`: returns a PIL image with no temp file, does not mutate caller variables.
- `render_template()` keeps returning a temp PNG for backward compatibility; `render_preview()` delegates to the shared renderer and downsamples.
- `stamp_builder` builds the template stamp from the shared PIL image (`images.PdfImage(image)`), avoiding temp-file leaks.
- PyHanko `STRETCH_TO_FIT` is uniform contain anchored bottom-left. Preview draws the template fitted inside the field box with the same rule.
- When a template is selected in the options dialog, its `width_mm`/`height_mm` define the effective stamp field size; otherwise the appearance/settings defaults apply.
- Preview uses sample signer/organization/date and a placeholder QR; never hashes the PDF or requires a certificate.

### Dry-run parity

- `MockBatchManager` forwards `appearance` custom position, width/height and template override to the stamp simulator.
- `add_stamp_to_pdf` gains optional keyword parameters for custom position, explicit stamp size and template rendering; direct legacy calls keep their previous behavior.
- Mock placement for custom positions uses the shared page geometry helper and the same effective stamp size.
- Add an injectable delay parameter (default keeps 0.5 s) for fast tests.

### Preview and UX

- New `ui/pdf_preview.py`: pure page-count/page-selection helpers and `render_pdf_page() -> RenderedPage`; typed `PdfPreviewError`, bytes copied before closing the document.
- New `ui/widgets/pdf_placement_view.py`: focusable `Gtk.DrawingArea` with Cairo drawing; click outside stamp centers it, drag from inside moves it with clamping, arrow keys move 1 mm (Shift: 10 mm), PageUp/PageDown change page; accessible labels, cursor feedback and focus ring.
- New `ui/dialogs/position_preview_dialog.py`: modal `Adw.Window` following `TemplateEditorDialog`; page navigation, loading/error states, Cancel/Use This Position, async render via worker thread with generation token.
- Options dialog: add `custom` position item and a Preview button; Cancel restores previous position; Apply stores the custom position and shows a summary; invisible template clears custom state.
- Page selection stays independent: the same normalized position is applied to all pages selected by Page and to all batch files. Preview opens the first selected page and lets the user inspect other pages without changing Page.
- Preview file is the first ordered file from the file list; missing/corrupt/encrypted files show an inline error and do not block signing with named positions.
- `FileListWidget` keeps deterministic insertion order.

### Compatibility, i18n and tests

- API/CLI unchanged; new fields are optional with defaults.
- All new strings use `_()`; add `src/pdfsigner/ui` to `extract_strings.py`; update help dialog.
- Pure geometry/state tests run without GTK; GUI mocks extend `conftest_gui.py` for new widgets; real GTK behavior is verified manually in a smoke run.
- Existing tests updated only where contracts intentionally change (`SignatureOptionsDialog` call args, new enum handling, mock parity).
