# Custom Stamp Position with PDF Preview Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a custom visible-signature position selected from an interactive PDF preview, consistent across preview, real signing and dry-run.

**Architecture:** A pure geometry layer in `core/pdf_analyzer/page_geometry.py` is the single source of truth for display/page/PDF/fitz coordinate conversion and clamping. `SignatureAppearance` carries an optional normalized `CustomPosition`; core signing, visual stamps, dry-run and the GTK preview all consume that contract. A shared template image renderer keeps preview and final stamp appearance aligned.

**Tech Stack:** Python 3.12+, PyMuPDF (`fitz`), pyHanko, PIL/Pillow, GTK4/libadwaita (PyGObject), pytest.

**Spec:** `docs/superpowers/specs/2026-12-31-custom-stamp-position-design.md`

## Global Constraints

- Code, identifiers and comments in English; user-facing strings wrapped in `_()`.
- Do not break existing `PositionPreference` values or existing `SignatureAppearance` positional/keyword construction.
- New optional function parameters are keyword-only with defaults where existing callers/tests rely on positional calls.
- `CustomPosition` coordinates are normalized `[0, 1]`, finite, measured in displayed page space (top-left origin, y down).
- `CUSTOM` without coordinates raises; never silently fall back to bottom-right.
- Do not change public REST API schemas or CLI flags in this iteration.
- Tests that import GTK mocks must import `tests.unit.conftest_gui` first; pure geometry tests must not import GTK.

## Review Focus

- Rotated pages (`/Rotate 90/180/270`) and nonzero `CropBox`/`MediaBox` offsets: preview marker and signed/inserted stamp must land at the same displayed position.
- Stamp larger than a page: uniform scale-down and clamping, never an off-page box.
- MagicMock `SignatureAppearance` objects in existing tests: new attribute access must use type/shape guards, not truthiness.
- Preview/render failures (encrypted, corrupt, unreadable PDF) must not block the options dialog or signing with named positions.
- Dry-run mock output must place custom stamps at the same normalized position and size as real signing.

---

### Task 1: Page geometry foundation

**Files:**
- Create: `src/pdfsigner/core/pdf_analyzer/page_geometry.py`
- Create: `tests/unit/test_page_geometry.py`

**Interfaces:**
- Consumes: PyMuPDF `fitz` page objects.
- Produces:
  - `CustomPosition` frozen dataclass (`x: float`, `y: float`; validates finite and range).
  - `PageLayout` frozen dataclass (`scale`, `offset_x`, `offset_y`, `page_width`, `page_height`, `canvas_width`, `canvas_height`).
  - `resolve_custom_display_rect(position, page_width, page_height, stamp_width, stamp_height) -> tuple[float, float, float, float]`
  - `clamp_custom_position(position, page_width, page_height, stamp_width, stamp_height) -> CustomPosition`
  - `display_rect_to_pdf_box(page: fitz.Page, rect) -> tuple[float, float, float, float]`
  - `pdf_box_to_display_rect(page: fitz.Page, box) -> tuple[float, float, float, float]`
  - `pdf_box_to_fitz_rect(page: fitz.Page, box) -> fitz.Rect` (rectangle accepted by `page.insert_image` for that page)
  - `fit_page_in_canvas(page_width, page_height, canvas_width, canvas_height, padding=0.0) -> PageLayout`
  - `canvas_to_display_point(layout, x, y) -> tuple[float, float] | None`
  - `display_to_canvas_rect(layout, rect) -> tuple[float, float, float, float]`
  - `fit_stamp_in_box(image_width, image_height, box_width, box_height) -> tuple[float, float, float, float]` (uniform contain, anchored bottom-left in display coordinates).

- [ ] **Step 1: Write failing geometry tests** in `tests/unit/test_page_geometry.py`:
  - `test_custom_position_rejects_nan_and_out_of_range`
  - `test_resolve_custom_rect_clamps_to_edges` (center `(0,0)`/`(1,1)` keeps full stamp inside page).
  - `test_resolve_custom_rect_scales_oversized_stamp_uniformly` (stamp wider/taller than page scales by min ratio).
  - `test_clamp_custom_position_returns_actual_clamped_center`.
  - Parametrized over `rotation in (0, 90, 180, 270)` and CropBox `Rect(50, 100, 350, 500)` on a `400x600` page:
    - `test_display_pdf_box_round_trip` for center and corner-ish rects (`display_rect_to_pdf_box` → `pdf_box_to_display_rect` within `1e-4`).
    - `test_center_maps_to_cropbox_center_in_pdf_space` (center display point → PDF `(200, 300)`).
    - `test_pdf_box_to_fitz_rect_inserts_at_display_position`: create PDF with PIL red image bytes, `page.insert_image(helper_rect, stream=..., keep_proportion=False)`, render pixmap, assert red pixel bbox matches expected display rect within 3 px (tests PyMuPDF insertion space).
  - `test_fit_page_in_canvas_centers_and_preserves_aspect`.
  - `test_canvas_to_display_point_returns_none_in_padding`.
  - `test_display_to_canvas_rect_scales`.
  - `test_fit_stamp_in_box_is_contain_bottom_left` (e.g. image `600x120` in box `300x200` → `(0, 140, 300, 60)`).

- [ ] **Step 2: Run tests, expect import/AttributeError failure**:
  `uv run pytest tests/unit/test_page_geometry.py -q`

- [ ] **Step 3: Implement `page_geometry.py`** with pure functions above. Use PyMuPDF matrices/cropbox/mediabox explicitly; probe/verify insertion coordinate convention with the Task 1 insertion test. Validate positive finite page/stamp dims in `resolve_custom_display_rect`.

- [ ] **Step 4: Run tests**:
  `uv run pytest tests/unit/test_page_geometry.py -q` → all pass.

- [ ] **Step 5: Commit**:
  `git add src/pdfsigner/core/pdf_analyzer/page_geometry.py tests/unit/test_page_geometry.py && git commit -m "feat(core): add signature placement geometry helpers"`

---

### Task 2: Core custom-position signing integration

**Files:**
- Modify: `src/pdfsigner/core/pdf_analyzer/content_analyzer.py` (add `get_page` method)
- Modify: `src/pdfsigner/core/pdf_analyzer/position_finder.py`
- Modify: `src/pdfsigner/core/signer/pdf_signer.py`
- Modify: `src/pdfsigner/core/signer/signature_field.py`
- Modify: `src/pdfsigner/core/signer/multi_signer.py`
- Modify: `src/pdfsigner/core/signer/stamp_builder.py` (`add_visual_stamps_to_pdf` conversion)
- Create: `tests/unit/test_custom_position_core.py`

**Interfaces:**
- Consumes: `CustomPosition`, `resolve_custom_display_rect`, `display_rect_to_pdf_box`, `pdf_box_to_fitz_rect` from Task 1.
- Produces:
  - `PositionPreference.CUSTOM = "custom"`.
  - `SignatureAppearance.custom_position: CustomPosition | None = None`.
  - `ContentAnalyzer.get_page(page_number: int) -> fitz.Page`.
  - `PositionFinder.find_position(page_number, sig_width, sig_height, preference=PositionPreference.AUTO, *, custom_position: CustomPosition | None = None)`.
  - `create_signature_field_specs(..., *, custom_position: CustomPosition | None = None)` and `create_signature_field_with_stamps(..., *, custom_position: CustomPosition | None = None)`.
  - `add_visual_stamps_to_pdf` uses `pdf_box_to_fitz_rect`.

- [ ] **Step 1: Write failing tests** in `tests/unit/test_custom_position_core.py`:
  - `test_signature_appearance_validates_custom_invariants` (visible+CUSTOM without pos raises; CUSTOM+pos valid; pos with non-CUSTOM raises; invisible clears/ignores).
  - `test_position_finder_custom_uses_display_geometry` (real PDF via `tmp_path`, center/corner position produces PDF box matching `display_rect_to_pdf_box`; no `PAGE_MARGIN` applied).
  - `test_position_finder_custom_without_coords_raises`.
  - `test_position_finder_unknown_preference_raises_instead_of_fallback`.
  - `test_create_signature_field_with_stamps_custom_multipage` (`page="all"`, two pages, first page field box and remaining `StampPosition` boxes match per-page geometry).
  - `test_pdf_signer_passes_custom_position` (patch `create_signature_field_with_stamps`, call `PDFSigner.sign_pdf` or helper path; assert keyword forwarded).
  - `test_multi_signer_custom_position_and_magicmock_compat` (real custom position path; MagicMock appearance with legacy preference still takes legacy path and does not treat mock attribute as custom).
  - `test_add_visual_stamps_rotated_cropbox_lands_in_expected_display_rect` (generate rotated/cropped PDF, insert visual stamp via `add_visual_stamps_to_pdf` using PDF box from geometry, render, assert red/colored image appears at expected display region).

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_custom_position_core.py -q`

- [ ] **Step 3: Implement core changes**:
  - `SignatureAppearance.__post_init__` validation (accept `CustomPosition`; reject wrong type; enforce visible+CUSTOM invariant; do not crash on legacy `MagicMock` usages outside real dataclass instances).
  - `PositionFinder`: branch on `CUSTOM` before preset map; use `analyzer.get_page(page_number)` and geometry; replace `positions.get(preference, bottom_right)` fallback with explicit `CUSTOM`/`ValueError` for unknown.
  - `signature_field`: forward `custom_position` through both functions and to `find_position`.
  - `PDFSigner.sign_pdf`: pass `custom_position=appearance.custom_position`.
  - `MultiSignatureHandler`: use `get_pages_to_sign` for page selection (keep `last`/`first`/int behavior), pass validated custom position, guard MagicMock attribute types (`isinstance(custom, CustomPosition)`).
  - `stamp_builder.add_visual_stamps_to_pdf`: use `pdf_box_to_fitz_rect(page, (pos.x, pos.y, pos.x + pos.width, pos.y + pos.height))`.

- [ ] **Step 4: Run focused and regression tests**:
  `uv run pytest tests/unit/test_custom_position_core.py tests/unit/test_position_finder.py tests/unit/test_signature_field.py tests/unit/test_multi_signer.py tests/unit/test_pdf_signer.py -q` → all pass (update any intentionally changed expectations only with reason).

- [ ] **Step 5: Commit**:
  `git add <modified files> tests/unit/test_custom_position_core.py && git commit -m "feat(core): support custom signature position in signing pipeline"`

---

### Task 3: Shared template image renderer and stamp builder

**Files:**
- Modify: `src/pdfsigner/core/signature/template_renderer.py`
- Modify: `src/pdfsigner/core/signature/__init__.py` (export `render_template_image`)
- Modify: `src/pdfsigner/core/signer/stamp_builder.py`
- Modify: `tests/unit/test_template_renderer.py`
- Create: `tests/unit/test_stamp_plan.py` (or extend existing stamp builder tests)

**Interfaces:**
- Consumes: existing `Template`, `Layer`, `render_template`, `render_preview`.
- Produces:
  - `render_template_image(template, variables=None, templates_dir=None, qr_image=None) -> PIL.Image.Image` (RGB, dimensions `_mm_to_px(template.width_mm) x _mm_to_px(template.height_mm)`, no temp file, does not mutate caller `variables`).
  - `render_template(...)` still returns `Path` temp PNG, using `render_template_image`.
  - `render_preview(template, width_px=400, height_px=None, templates_dir=None)` delegates to `render_template_image` and resizes to requested dimensions.
  - `stamp_builder.render_template_stamp_image(template_name, signer_name, input_path, appearance, organization=None) -> PIL.Image.Image | None`; `build_stamp_style` uses it and wraps PIL image in `images.PdfImage(image)` (no temp file for template branch). Keep `render_template_stamp` path wrapper for compatibility.

- [ ] **Step 1: Write failing tests**:
  - `test_render_template_image_no_tempfile_and_no_variable_mutation` (monkeypatch `tempfile.NamedTemporaryFile` to raise; input dict remains unchanged; returns RGB image with expected size).
  - `test_render_template_still_writes_png` (existing tests remain, path exists and unlinks).
  - `test_render_preview_uses_shared_renderer` (monkeypatch `render_template_image` to return known image, call `render_preview(width_px=300, height_px=100)`, assert resize and result mode/size).
  - `test_render_preview_builtin_templates_are_non_blank` (for `default`, `corporate`, `minimal`, `with_qr`).
  - `test_build_stamp_style_template_uses_pil_image` (patch `render_template_stamp_image` returning small PIL image; assert returned `TextStampStyle` has background and no temp path access; invisible returns None).
  - `test_template_preview_fallback_when_template_missing` (returns None and style falls back to text without raising).

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_template_renderer.py tests/unit/test_stamp_plan.py -q`

- [ ] **Step 3: Implement** extraction in `template_renderer.py` and `stamp_builder.py`. Ensure caller variables are copied before adding default date. Use `get_builtin_templates_dir()` as existing callers do; do not change `render_preview` public defaults unexpectedly.

- [ ] **Step 4: Run focused tests**:
  `uv run pytest tests/unit/test_template_renderer.py tests/unit/test_stamp_plan.py tests/unit/test_signature_template.py tests/unit/test_pdf_signer.py -q` → pass.

- [ ] **Step 5: Commit**:
  `git add ... && git commit -m "refactor(stamp): share template image renderer for preview and signing"`

---

### Task 4: Dry-run mock parity for custom position and templates

**Files:**
- Modify: `src/pdfsigner/core/mock/mock_batch.py`
- Modify: `src/pdfsigner/core/mock/stamp_simulator.py`
- Create/Modify: `tests/unit/test_mock_batch.py`, `tests/unit/test_stamp_simulator.py`, `tests/integration/test_custom_position_dryrun.py`

**Interfaces:**
- Consumes: `CustomPosition`, `resolve_custom_display_rect`, `pdf_box_to_fitz_rect`, template renderer from Task 3.
- Produces:
  - `MockBatchManager.__init__(..., delay: float = 0.5)` or `sign_batch(..., delay: float | None = None)`; tests can disable sleep.
  - `MockBatchManager.sign_batch` forwards effective `custom_position`, `width_mm`, `height_mm`, `template_override`, `qr_enabled`, `page`.
  - `add_stamp_to_pdf(..., *, custom_position: CustomPosition | None = None, stamp_width_pt: float | None = None, stamp_height_pt: float | None = None, template_name: str | None = None)`; when appearance/custom/template provided, use geometry and rendered template image; legacy direct calls preserve existing `get_stamp_rect` and image dimensions.

- [ ] **Step 1: Write failing tests**:
  - `test_mock_batch_custom_position_embeds_image_at_normalized_center` (generate A4 PDF via fitz, `SignatureAppearance(visible=True, position_preference=CUSTOM, custom_position=CustomPosition(0.25, 0.75), width_mm=50, height_mm=20)`, `sign_batch(..., delay=0)`, open output with fitz, find image bbox, assert normalized center ≈ (0.25, 0.75) and width/height ≈ mm→pt within tolerance).
  - `test_mock_batch_custom_position_clamps_to_page_edge` and scales oversized stamp.
  - `test_mock_batch_template_override_renders_template_not_demo` (template `minimal`/`corporate`, assert embedded image aspect/dimensions match template/render and output exists).
  - `test_add_stamp_to_pdf_legacy_defaults_unchanged` (existing `test_stamp_simulator.py` expectations remain; add explicit test for default margin/dim behavior if needed).
  - `test_mock_batch_delay_injectable` (uses monkeypatch/time to ensure no long sleep).
  - `test_mock_batch_invisible_copy_unchanged` (no embedded images, file copied).

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_mock_batch.py tests/unit/test_stamp_simulator.py tests/integration/test_custom_position_dryrun.py -q`

- [ ] **Step 3: Implement** appearance extraction with type guards, geometry placement, optional template rendering with demo signer/org variables and placeholder/real QR as appropriate, `page.insert_image(fitted_fitz_rect, stream=..., keep_proportion=False)` for appearance path. Keep legacy parameters/defaults intact; preserve `MockBatchProgress` API (including `percentage`). Ensure page parsing for custom matches `get_pages_to_sign` or document parity.

- [ ] **Step 4: Run tests**:
  `uv run pytest tests/unit/test_mock_batch.py tests/unit/test_stamp_simulator.py tests/integration/test_custom_position_dryrun.py tests/e2e/test_signing_e2e.py -q` → pass (update only expectations changed by intentional parity).

- [ ] **Step 5: Commit**:
  `git add ... && git commit -m "feat(mock): honor custom stamp placement and templates in dry-run"`

---

### Task 5: Preview rendering service and deterministic file order

**Files:**
- Create: `src/pdfsigner/ui/pdf_preview.py`
- Create: `tests/unit/test_pdf_preview_service.py`
- Modify: `src/pdfsigner/gui/file_list_widget.py`
- Create: `tests/unit/test_file_list_order.py`

**Interfaces:**
- Produces in `ui/pdf_preview.py`:
  - `class PdfPreviewError(Exception)` with `kind: str` (`"encrypted"`, `"corrupt"`, `"unreadable"`, `"out_of_range"`).
  - `@dataclass(frozen=True) RenderedPage(page_index: int, width_px: int, height_px: int, stride: int, samples: bytes, display_width: float, display_height: float)`.
  - `get_pdf_page_count(pdf_path: Path) -> int`
  - `determine_preview_page(pdf_path: Path, page_spec: str) -> tuple[int, int]` (returns page index, total pages; uses `get_pages_to_sign` from core, first selected page; invalid/empty falls back to last).
  - `render_pdf_page(pdf_path: Path, page_index: int, max_width_px: int, max_height_px: int) -> RenderedPage` (fitz render, copies bytes, rotation/CropBox-aware display dims = `page.rect.width/height`).
- `FileListWidget._file_paths` becomes insertion-ordered mapping (`dict[Path, None]`); `get_files()` returns paths in insertion order; `add_file` deduplicates; remove/clear keep working; update `FileRow._on_remove_clicked`.

- [ ] **Step 1: Write failing tests**:
  - `test_determine_preview_page_last_first_all_custom_range_and_invalid` (create 3-page PDF; `last`→2, `first`→0, `all`→0, `"2"`→1, `"1,3"`→0, `"bad"`→2).
  - `test_render_pdf_page_returns_rgb_bytes_with_stride_and_display_size` (3-page PDF, page 1; check `len(samples) == stride * height_px`, display dims > 0, bytes non-empty).
  - `test_render_pdf_page_rotation_swaps_display_dimensions` (set page rotation 90 on 400x600 → display width > display height).
  - `test_render_pdf_page_encrypted_raises_typed_error` (create encrypted PDF with fitz `save(encryption=fitz.PDF_ENCRYPT_AES_256, owner_pw=..., user_pw=...)`; expect `PdfPreviewError.kind == "encrypted"`).
  - `test_render_pdf_page_corrupt_file_raises_typed_error`.
  - `test_render_pdf_page_out_of_range_raises_typed_error`.
  - `test_file_list_preserves_insertion_order_and_deduplicates` (with `conftest_gui` and patched `FileRow`/`PDFValidator`).

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_pdf_preview_service.py tests/unit/test_file_list_order.py -q`

- [ ] **Step 3: Implement** preview service and ordered file list. Ensure fitz doc closed in `finally`/context; catch `RuntimeError`/`fitz.FileDataError` etc. and wrap in `PdfPreviewError` with `__cause__`. `determine_preview_page` uses `ContentAnalyzer`/fitz page count and core `get_pages_to_sign` (guard invalid page spec).

- [ ] **Step 4: Run tests**:
  `uv run pytest tests/unit/test_pdf_preview_service.py tests/unit/test_file_list_order.py tests/e2e/test_gui_sign_flow.py -q` → pass.

- [ ] **Step 5: Commit**:
  `git add ... && git commit -m "feat(ui): add PDF preview render service and ordered file list"`

---

### Task 6: Interactive placement view and preview dialog

**Files:**
- Create: `src/pdfsigner/ui/widgets/pdf_placement_view.py`
- Create: `src/pdfsigner/ui/dialogs/position_preview_dialog.py`
- Modify: `src/pdfsigner/ui/widgets/__init__.py`
- Modify: `src/pdfsigner/ui/dialogs/__init__.py`
- Modify: `tests/unit/conftest_gui.py` (add `Window`, gesture/controller/widget classes to mockable lists)
- Create: `tests/unit/test_position_preview_widgets.py`

**Interfaces:**
- `PdfPlacementView(Gtk.DrawingArea)`:
  - `__init__(on_position_changed: Callable[[CustomPosition], None] | None = None, on_page_requested: Callable[[int], None] | None = None)` (page_requested delta -1/+1).
  - `set_page(pixbuf: GdkPixbuf.Pixbuf, display_width: float, display_height: float) -> None`
  - `set_stamp_size(width_mm: float, height_mm: float) -> None`
  - `set_template_image(pixbuf: GdkPixbuf.Pixbuf | None) -> None`
  - `set_position(position: CustomPosition) -> None`
  - `get_position() -> CustomPosition`
  - Draws page fit-to-widget with padding, template image fitted bottom-left in field rect (or neutral outline if None), high-contrast outline. Clicks outside stamp center it; drags starting inside move preserving offset; arrows nudge 1 mm (Shift 10 mm); PageUp/PageDown call `on_page_requested(-1/+1)`. Clamps via Task 1 geometry. Accessible name/description and position readout callback.
- `PositionPreviewDialog(Adw.Window)`:
  - `__init__(parent, pdf_path: Path, page_spec: str, template_name: str, width_mm: float, height_mm: float, initial_position: CustomPosition | None = None, on_apply: Callable[[CustomPosition], None] | None = None, on_cancel: Callable[[], None] | None = None, file_count: int = 1)`
  - Lazy/async `render_pdf_page` in daemon thread + `GLib.idle_add`; generation token; handles `PdfPreviewError` with inline localized error and disabled Apply; page navigation; template preview from `render_preview` (sample variables) if available; Cancel/close calls `on_cancel` unless applied; Apply calls `on_apply(view.get_position())` and closes.
  - No blocking `Gtk.Dialog.run()`.

- [ ] **Step 1: Write failing tests**:
  - Pure geometry tests for canvas/drag mapping already in Task 1; add tests here for helper methods or a pure `clamp` path exposed via view? Because GTK is mocked, test construction with `conftest_gui`: monkeypatch `PositionPreviewDialog` dependencies? At minimum:
    - `test_pdf_placement_view_constructs_with_controllers_and_accessible_props` (instantiate with mocks; assert draw func/controllers created, set_page/set_position/get_position state transitions with fake numbers; use a fake layout? We can monkeypatch `display_to_canvas_rect` etc or use view methods that don't need real GTK; MagicMock instance class is GtkBase metaclass, `super().__init__` MagicMock; attributes we assign work; methods callable).
    - `test_position_preview_dialog_cancel_apply_callbacks_guard` (instantiate; call internal `_handle_apply`/`_handle_cancel` with a fake view/state; assert callbacks called once, no callback on error/loading).
    - `test_position_preview_dialog_renders_selected_page_and_navigates` (monkeypatch `render_pdf_page` to return deterministic `RenderedPage` and `GLib.idle_add` synchronous; instantiate; call `_load_page(0)`; assert page index/dimensions applied to view; next/prev calls).
    - `test_template_preview_fallback_when_render_fails`.
  - Because GTK mocks make widget state simplistic, structure code with small pure/helper methods to test state transitions without real GTK event loop.

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_position_preview_widgets.py -q`

- [ ] **Step 3: Implement** `PdfPlacementView` and `PositionPreviewDialog` with GTK4 APIs (`Gtk.DrawingArea.set_draw_func`, `Gtk.GestureClick`, `Gtk.GestureDrag`, `Gtk.EventControllerKey`, `Gtk.EventControllerFocus`, `set_focusable`, `Gtk.EventControllerMotion`), `GdkPixbuf.Pixbuf.new_from_bytes(GLib.Bytes.new(samples), ...)`, `Gdk.cairo_set_source_pixbuf`, `GLib.idle_add` returning `False`. Use `_()` for all strings and `set_accessible`. Add new mockable classes to `conftest_gui.py` (`Adw.Window`, `Gtk.GestureClick`, `Gtk.GestureDrag`, `Gtk.GestureSingle`, `Gtk.EventControllerMotion`, `Gtk.EventControllerFocus`, `Gtk.Picture`). Handle close-request cancellation.

- [ ] **Step 4: Run tests**:
  `uv run pytest tests/unit/test_position_preview_widgets.py tests/e2e/test_gui_sign_flow.py -q` → pass.

- [ ] **Step 5: Commit**:
  `git add ... && git commit -m "feat(ui): add interactive PDF placement preview dialog"`

---

### Task 7: Options dialog integration, handler wiring, i18n and help

**Files:**
- Modify: `src/pdfsigner/ui/dialogs/options_dialog.py`
- Modify: `src/pdfsigner/gui/signing_handler.py`
- Modify: `src/pdfsigner/i18n/extract_strings.py`
- Modify: `src/pdfsigner/gui/help_dialog.py`
- Modify: `tests/unit/test_signing_handler.py`
- Create: `tests/unit/test_options_dialog_custom.py`

**Interfaces:**
- `SignatureOptionsDialog.__init__(..., preview_files: list[Path] | None = None)` optional trailing kwarg.
- Pure module-level helpers (for GTK-independent tests):
  - `resolve_template_dimensions(template_id: str, fallback_width: float, fallback_height: float) -> tuple[float, float]`
  - `build_signature_appearance(default_appearance: SignatureAppearance, template_id: str, page: str, position_id: str, custom_position: CustomPosition | None, width_mm: float, height_mm: float) -> SignatureAppearance`
- Position combo adds `("custom", _("Custom (select in preview)..."))`; preview button next to combo.
- `get_appearance()`:
  - invisible template: `visible=False`, `custom_position=None`, named/reset position, preserves existing field defaults.
  - visible + custom: `position_preference=PositionPreference.CUSTOM`, `custom_position=CustomPosition`.
  - uses `load_template(template_id)` dimensions for `width_mm`/`height_mm` when available; otherwise `default_appearance.width_mm/height_mm`; uses `dataclasses.replace(self.default_appearance, ...)` to preserve all fields.
- Selecting custom opens `PositionPreviewDialog` with first `preview_files` entry, current page spec, template, dimensions, initial position; Cancel restores previous position; Apply stores custom position and keeps `"custom"` selected; Preview button reopens.
- `SigningHandler.sign_files(files)` passes `preview_files=files` (and default appearance from settings if implemented) to dialog; test updated accordingly.
- Add `src/pdfsigner/ui` to `get_source_dirs()` in `extract_strings.py`; update help dialog rows with custom position. Add `_()` around new strings.

- [ ] **Step 1: Write failing tests**:
  - `test_resolve_template_dimensions_uses_template_size_and_fallback` for pure helper in options dialog.
  - `test_get_appearance_preserves_fields_and_custom_position` (instantiate dialog with GTK mocks? use helper methods; set `_custom_position`, set active ids via attributes/monkeypatch; if mocks make ComboBoxText state hard, extract pure `build_signature_appearance(default_appearance, template_id, page, position_id, custom_position, template_size)` and test that; dialog delegates to it).
  - `test_options_dialog_custom_selection_opens_preview_and_cancel_restores` (patch `PositionPreviewDialog`, drive handlers with fake responses; assert preview called with first file/page spec/dimensions; cancel restores previous id; apply stores CustomPosition).
  - `test_options_dialog_invisible_template_clears_custom`.
  - `test_signing_handler_passes_preview_files` (update existing exact-call assertion; also test fake `/test/doc.pdf` does not crash because preview is lazy).
  - `test_extract_strings_includes_ui_directory` (call `get_source_dirs()` assert ui path present).

- [ ] **Step 2: Run tests, expect failures**:
  `uv run pytest tests/unit/test_options_dialog_custom.py tests/unit/test_signing_handler.py -q`

- [ ] **Step 3: Implement** options dialog integration (guard signal recursion with `_updating_position` flag, lazy preview file access, inline error/no preview behavior), handler call update, i18n extraction path, help dialog text. Factor pure helpers for appearance construction/template size so tests don't depend on stateful GTK mocks.

- [ ] **Step 4: Run focused and broad tests**:
  `uv run pytest tests/unit/test_options_dialog_custom.py tests/unit/test_signing_handler.py tests/unit/test_signature_metadata.py tests/e2e/test_gui_sign_flow.py tests/e2e/test_cli_workflows.py -q` → pass.

- [ ] **Step 5: Commit**:
  `git add ... && git commit -m "feat(gui): integrate custom stamp preview into signature options"`

---

## Final verification (after all tasks)

- Run equipment checks: `uv run pytest -q` (full suite; note pre-existing slow tests) and focused `uv run pytest tests/unit/test_page_geometry.py tests/unit/test_custom_position_core.py tests/unit/test_pdf_preview_service.py tests/unit/test_position_preview_widgets.py tests/unit/test_options_dialog_custom.py tests/unit/test_mock_batch.py tests/unit/test_stamp_simulator.py -q`.
- Manual smoke: start `uv run pdfsigner-gui` with dry-run, open a 3-page PDF, open Signature Options, choose Custom, verify preview renders, drag/click/arrow keys move stamp, Apply, Sign with dry-run and inspect output page for stamp at selected place.
- Verify `git diff --stat` and ensure unrelated untracked files are untouched.
