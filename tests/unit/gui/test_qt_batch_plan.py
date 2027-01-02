"""Reviewable batch signing plan GUI/worker/service tests."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from pyhanko.pdf_utils.generic import (
    ArrayObject,
    DictionaryObject,
    NumberObject,
    pdf_name,
    pdf_string,
)
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import SigSeedValueSpec

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    pdf_box_to_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.batch_manager import BatchResult
from pdfsigner.core.signer.pdf_signer import SignatureAppearance, SigningResult
from pdfsigner.core.signer.signing_plan import (
    SigningPlanOverride,
    build_signing_plan,
)
from pdfsigner.core.validator.post_sign import SignedOutputVerification
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from pdfsigner.gui import services
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.models import SignRequest
from pdfsigner.gui.signature_options import (
    NEW_FIELD_VALUE,
    TEXT_STAMP_VALUE,
    plan_defaults_from_settings,
    plan_output_conflicts,
    plan_predicted_outputs,
)
from pdfsigner.gui.workers import SigningPlanWorker
from tests.fixtures.form_pdf import create_pdf_with_fields

pytestmark = pytest.mark.gui


def _settings(**overrides):
    values = {
        "signature_template": "",
        "default_signature_reason": "",
        "default_signature_location": "",
        "default_signature_contact": "",
        "output_suffix": "_signed",
        "output_overwrite": False,
        "default_visible": True,
        "default_page": "last",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _appearance(**overrides):
    values = {
        "visible": True,
        "page": "last",
        "position_preference": PositionPreference.BOTTOM_RIGHT,
    }
    values.update(overrides)
    return SignatureAppearance(**values)


def _plain_pdf(path: Path, text: str = "Document body") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _plain_pdf_with_size(path: Path, width: float, height: float) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=width, height=height)
        page.insert_text((72, 72), "Document body")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _placement_center_ratio(path: Path, placement) -> tuple[float, float]:
    doc = fitz.open(str(path))
    try:
        page = doc[placement.page_index]
        display = pdf_box_to_display_rect(page, placement.rect)
        width = float(page.rect.width)
        height = float(page.rect.height)
        return (
            (display[0] + display[2]) / 2.0 / width,
            (display[1] + display[3]) / 2.0 / height,
        )
    finally:
        doc.close()


def _defaults(settings=None, appearance=None, *, overwrite=False):
    settings = settings or _settings()
    appearance = appearance or _appearance()
    return plan_defaults_from_settings(
        settings,
        appearance=appearance,
        template="",
        metadata={},
        overwrite=overwrite,
    )


def _plan(files, settings=None, appearance=None, passwords=None, overrides=None):
    return build_signing_plan(
        files,
        passwords or {},
        _defaults(settings, appearance),
        overrides or {},
    )


def _seed_pdf(path: Path) -> Path:
    writer = PdfFileWriter()
    page = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): ArrayObject([NumberObject(v) for v in (0, 0, 612, 792)]),
            pdf_name("/Resources"): DictionaryObject(),
            pdf_name("/Annots"): ArrayObject(),
        }
    )
    page_ref = writer.insert_page(page)
    field = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Annot"),
            pdf_name("/Subtype"): pdf_name("/Widget"),
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string("SeedField"),
            pdf_name("/Rect"): ArrayObject([NumberObject(v) for v in (72, 72, 272, 132)]),
            pdf_name("/P"): page_ref,
            pdf_name("/Ff"): NumberObject(0),
            pdf_name("/F"): NumberObject(4),
        }
    )
    seed = SigSeedValueSpec(reasons="Required reason")
    field[pdf_name("/SV")] = writer.add_object(seed.as_pdf_object())
    field_ref = writer.add_object(field)
    page[pdf_name("/Annots")].append(field_ref)
    writer.root[pdf_name("/AcroForm")] = DictionaryObject(
        {
            pdf_name("/Fields"): ArrayObject([field_ref]),
            pdf_name("/SigFlags"): NumberObject(3),
        }
    )
    with path.open("wb") as output:
        writer.write(output)
    return path


def _dialog(plan, settings=None, **kwargs):
    files = [entry.input_path for entry in plan.entries]
    settings = settings or _settings()
    return SignatureOptionsDialog(
        preview_files=files,
        default_appearance=plan.defaults.appearance,
        settings=settings,
        plan=plan,
        **kwargs,
    )


class TestBatchPlanDialog:
    def test_batch_table_has_required_columns_and_single_file_keeps_layout(self, qapp, tmp_path):
        first = _plain_pdf(tmp_path / "first.pdf")
        second = _plain_pdf(tmp_path / "second.pdf")
        plan = _plan([first, second])
        dialog = _dialog(plan)
        try:
            assert dialog.plan_table.rowCount() == 2
            headers = [
                dialog.plan_table.horizontalHeaderItem(index).text()
                for index in range(dialog.plan_table.columnCount())
            ]
            assert headers == ["File", "Target", "Placement", "Status"]
            assert dialog.plan_table.item(0, 0).text() == "first.pdf"
            assert dialog.sign_button.text() == "Continue"
            assert dialog.plan_table.accessibleName()
        finally:
            dialog.deleteLater()

        single = _plan([first])
        single_dialog = _dialog(single)
        try:
            assert not hasattr(single_dialog, "plan_table")
            assert not hasattr(single_dialog, "plan_section")
            assert single_dialog.sign_button.text() == "Sign"
        finally:
            single_dialog.deleteLater()

    def test_row_selection_drives_preview_panel_and_target_controls(self, qapp, tmp_path):
        first = create_pdf_with_fields(
            tmp_path / "one.pdf",
            [{"name": "FirstField", "page": 0, "rect": (50, 50, 200, 100)}],
        )
        second = create_pdf_with_fields(
            tmp_path / "two.pdf",
            [
                {"name": "SecondField", "page": 1, "rect": (60, 60, 210, 110)},
            ],
            pages=2,
        )
        plan = _plan([first, second])
        dialog = _dialog(plan)
        try:
            assert dialog.preview_panel.active_path == first
            assert dialog.field_combo.findData("FirstField") > 0
            assert dialog.field_combo.findData("SecondField") == -1
            assert dialog._plan.entries[0].field_name == "FirstField"

            dialog.plan_table.selectRow(1)
            assert dialog.preview_panel.active_path == second
            assert dialog.field_combo.findData("SecondField") > 0
            assert dialog.field_combo.findData("FirstField") == -1
            assert dialog.get_selected_field_name() == "SecondField"
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.page_index == 1
            assert dialog.preview_panel.last_field_name == "SecondField"
        finally:
            dialog.deleteLater()

    def test_multiple_fields_picker_resolves_needs_choice_and_enables_continue(
        self, qapp, tmp_path
    ):
        ambiguous = create_pdf_with_fields(
            tmp_path / "ambiguous.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )
        ready = create_pdf_with_fields(
            tmp_path / "ready.pdf",
            [{"name": "Only", "page": 0, "rect": (50, 50, 200, 100)}],
        )
        plan = _plan([ambiguous, ready])
        assert plan.entries[0].status == "needs_choice"
        dialog = _dialog(plan)
        try:
            assert dialog.sign_button.isEnabled() is False
            assert "Needs a choice" in dialog.plan_table.item(0, 3).text()
            combo = dialog._row_combos[0]
            assert combo.findData("S1") > 0
            assert combo.findData("S2") > 0
            assert combo.findData(NEW_FIELD_VALUE) > 0

            combo.setCurrentIndex(combo.findData("S1"))
            assert dialog._plan.entries[0].status == "ready"
            assert dialog._plan.entries[0].target == "field"
            assert dialog._plan.entries[0].field_name == "S1"
            assert dialog.sign_button.isEnabled() is True
            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[0].field_name == "S1"
        finally:
            dialog.deleteLater()

    def test_new_signature_field_available_for_needs_choice(self, qapp, tmp_path):
        pdf = create_pdf_with_fields(
            tmp_path / "pick.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )
        other = _plain_pdf(tmp_path / "other.pdf")
        dialog = _dialog(_plan([pdf, other]))
        try:
            combo = dialog._row_combos[0]
            combo.setCurrentIndex(combo.findData(NEW_FIELD_VALUE))
            assert dialog._plan.entries[0].target == "new"
            assert dialog._plan.entries[0].status == "ready"
            assert dialog._plan.entries[0].field_name is None
            assert dialog.sign_button.isEnabled() is True
        finally:
            dialog.deleteLater()

    def test_explicit_skip_unblocks_needs_choice_and_reports_skipped(self, qapp, tmp_path):
        ambiguous = create_pdf_with_fields(
            tmp_path / "skip.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )
        ready = _plain_pdf(tmp_path / "plain.pdf")
        plan = _plan([ambiguous, ready])
        dialog = _dialog(plan)
        try:
            assert dialog.sign_button.isEnabled() is False
            dialog.plan_table.selectRow(0)
            dialog.skip_file_checkbox.setChecked(True)
            assert dialog._plan.entries[0].status == "skipped"
            assert "Skipped" in dialog.plan_table.item(0, 3).text()
            assert dialog.sign_button.isEnabled() is True
            dialog.skip_file_checkbox.setChecked(False)
            assert dialog._plan.entries[0].status in ("needs_choice", "ready", "blocked")
        finally:
            dialog.deleteLater()

    def test_pinned_override_survives_shared_option_changes(self, qapp, tmp_path):
        first = _plain_pdf(tmp_path / "one.pdf")
        second = _plain_pdf(tmp_path / "two.pdf")
        plan = _plan([first, second])
        dialog = _dialog(plan)
        try:
            dialog.plan_table.selectRow(1)
            before = dialog._plan.entries[1].placement
            assert before is not None
            dialog.pin_override_checkbox.setChecked(True)
            dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("top_left"))
            assert dialog._plan.entries[1].placement != before
            assert dialog._plan.entries[0].placement == before
            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[1].placement != before
            assert result.plan.entries[0].placement == before
            assert "two.pdf" in result.plan.entries[1].input_path.name
        finally:
            dialog.deleteLater()

    def test_per_file_custom_position_in_batch(self, qapp, tmp_path):
        portrait = _plain_pdf_with_size(tmp_path / "portrait.pdf", 400, 600)
        landscape = _plain_pdf_with_size(tmp_path / "landscape.pdf", 800, 400)
        plan = _plan([portrait, landscape])
        dialog = _dialog(plan)
        try:
            dialog.plan_table.selectRow(0)
            dialog.pin_override_checkbox.setChecked(True)
            first_position = CustomPosition(0.25, 0.25)
            dialog._on_preview_applied(first_position)

            entry0 = dialog._plan.entries[0]
            entry1 = dialog._plan.entries[1]
            assert entry0.placement is not None
            assert entry0.appearance is not None
            assert entry0.appearance.position_preference is PositionPreference.CUSTOM
            assert entry0.appearance.custom_position == first_position
            assert _placement_center_ratio(portrait, entry0.placement) == pytest.approx(
                (0.25, 0.25), abs=0.02
            )
            assert entry1.placement is not None
            assert entry1.appearance is not None
            assert entry1.appearance.position_preference is PositionPreference.BOTTOM_RIGHT

            dialog.plan_table.selectRow(1)
            assert dialog.position_combo.currentData() == "bottom_right"
            dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("top_left"))
            assert dialog._plan.entries[0].placement.rect == entry0.placement.rect
            shared_top_left = dialog._plan.entries[1].placement
            assert shared_top_left is not None

            dialog.pin_override_checkbox.setChecked(True)
            second_position = CustomPosition(0.75, 0.6)
            dialog._on_preview_applied(second_position)
            assert _placement_center_ratio(
                portrait, dialog._plan.entries[0].placement
            ) == pytest.approx((0.25, 0.25), abs=0.02)
            assert _placement_center_ratio(
                landscape, dialog._plan.entries[1].placement
            ) == pytest.approx((0.75, 0.6), abs=0.02)
            assert "Custom" in dialog.plan_table.item(0, 2).text()
            assert "Custom" in dialog.plan_table.item(1, 2).text()

            dialog.plan_table.selectRow(0)
            assert dialog.position_combo.currentData() == "custom"
            assert dialog._custom_position == first_position
            assert "portrait.pdf" in dialog.edit_scope_label.text()
            dialog.plan_table.selectRow(1)
            assert dialog.position_combo.currentData() == "custom"
            assert dialog._custom_position == second_position

            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[0].appearance is not None
            assert result.plan.entries[1].appearance is not None
            assert result.plan.entries[0].appearance.custom_position == first_position
            assert result.plan.entries[1].appearance.custom_position == second_position

            dialog.plan_table.selectRow(1)
            dialog.pin_override_checkbox.setChecked(False)
            entry1_shared = dialog._plan.entries[1]
            assert entry1_shared.appearance is not None
            assert entry1_shared.appearance.position_preference is PositionPreference.TOP_LEFT
            assert entry1_shared.appearance.custom_position is None
            assert "Custom" not in dialog.plan_table.item(1, 2).text()
            assert dialog._custom_position is None
            assert "all files" in dialog.edit_scope_label.text().lower()
            assert dialog._plan.entries[0].appearance.custom_position == first_position
        finally:
            dialog.deleteLater()

    def test_shared_custom_position_still_applies_to_all_files(self, qapp, tmp_path):
        first = _plain_pdf(tmp_path / "first.pdf")
        second = _plain_pdf(tmp_path / "second.pdf")
        dialog = _dialog(_plan([first, second]))
        try:
            chosen = CustomPosition(0.4, 0.5)
            dialog._on_preview_applied(chosen)
            for entry in dialog._plan.entries:
                assert entry.appearance is not None
                assert entry.appearance.position_preference is PositionPreference.CUSTOM
                assert entry.appearance.custom_position == chosen
                assert entry.placement is not None
                assert _placement_center_ratio(entry.input_path, entry.placement) == (
                    pytest.approx((0.4, 0.5), abs=0.02)
                )
        finally:
            dialog.deleteLater()

    def test_customized_file_template_and_page_do_not_change_shared_defaults(self, qapp, tmp_path):
        first = _plain_pdf(tmp_path / "one.pdf")
        second = _plain_pdf(tmp_path / "two.pdf")
        dialog = _dialog(_plan([first, second]))
        try:
            dialog.plan_table.selectRow(0)
            dialog.pin_override_checkbox.setChecked(True)
            template_index = dialog.template_combo.findData("corporate")
            assert template_index >= 0
            dialog.template_combo.setCurrentIndex(template_index)
            dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("first"))
            entry0 = dialog._plan.entries[0]
            entry1 = dialog._plan.entries[1]
            assert entry0.appearance is not None
            assert entry0.appearance.template == "corporate"
            assert entry0.appearance.page == "first"
            assert entry1.appearance is not None
            assert entry1.appearance.template == ""
            assert entry1.appearance.page == "last"

            dialog.plan_table.selectRow(1)
            assert dialog.get_selected_template_choice() == TEXT_STAMP_VALUE
            assert dialog.page_combo.currentData() == "last"
            assert "all files" in dialog.edit_scope_label.text().lower()
            dialog.plan_table.selectRow(0)
            assert dialog.get_selected_template_choice() == "corporate"
            assert dialog.page_combo.currentData() == "first"
            assert "one.pdf" in dialog.edit_scope_label.text()
        finally:
            dialog.deleteLater()

    def test_customized_file_uses_single_file_scope_in_position_preview(
        self, qapp, tmp_path, monkeypatch
    ):
        from pdfsigner.gui.dialogs import signature_options_dialog as dialog_mod

        created: list[dict[str, object]] = []

        class FakePositionPreviewDialog:
            def __init__(self, **kwargs):
                created.append(kwargs)

            def show(self):
                pass

        monkeypatch.setattr(dialog_mod, "PositionPreviewDialog", FakePositionPreviewDialog)
        first = _plain_pdf(tmp_path / "one.pdf")
        second = _plain_pdf(tmp_path / "two.pdf")
        dialog = _dialog(_plan([first, second]))
        try:
            dialog.plan_table.selectRow(1)
            dialog.pin_override_checkbox.setChecked(True)
            dialog._on_preview_applied(CustomPosition(0.3, 0.7))
            dialog.preview_button.click()
            assert created
            assert created[-1]["pdf_path"] == second
            assert created[-1]["file_count"] == 1
            assert created[-1]["initial_position"] == CustomPosition(0.3, 0.7)
        finally:
            dialog.deleteLater()

    def test_predicted_outputs_and_conflicts_are_shown(self, qapp, tmp_path):
        first = _plain_pdf(tmp_path / "doc1.pdf")
        second = _plain_pdf(tmp_path / "doc2.pdf")
        existing = tmp_path / "doc1_signed.pdf"
        existing.write_bytes(b"%PDF-1.4 old")
        plan = _plan([first, second])
        assert plan_output_conflicts(plan) == [existing]
        assert plan_predicted_outputs(plan) == [
            tmp_path / "doc1_signed (2).pdf",
            tmp_path / "doc2_signed.pdf",
        ]
        dialog = _dialog(plan)
        try:
            outputs_text = dialog.plan_outputs_label.text()
            conflicts_text = dialog.plan_conflicts_label.text()
            assert "doc1_signed" in outputs_text
            assert "doc2_signed.pdf" in outputs_text
            assert "doc1_signed.pdf" in conflicts_text
        finally:
            dialog.deleteLater()

    def test_encrypted_file_plan_and_dialog_use_password_without_storing_it(self, qapp, tmp_path):
        encrypted = create_pdf_with_fields(
            tmp_path / "secret.pdf",
            [{"name": "EncryptedSig", "page": 0, "rect": (50, 50, 200, 100)}],
            user_password="pdf-secret",  # noqa: S106
            owner_password="owner-secret",  # noqa: S106
        )
        defaults = _defaults()
        worker = SigningPlanWorker([encrypted], {encrypted: "pdf-secret"}, defaults)
        captured: list[object] = []
        worker.finished.connect(captured.append)
        worker.run()
        assert len(captured) == 1
        plan = captured[0]
        assert plan.entries[0].status == "ready"
        assert plan.entries[0].field_name == "EncryptedSig"
        assert "pdf-secret" not in repr(plan)
        assert "pdf-secret" not in str(plan)
        assert worker._passwords == {}

        dialog = _dialog(plan, pdf_passwords={encrypted: "pdf-secret"})
        try:
            assert dialog.field_combo.findData("EncryptedSig") > 0
            assert dialog.get_selected_field_name() == "EncryptedSig"
            dialog.accept()
            assert dialog.pdf_passwords == {}
            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[0].status == "ready"
            assert result.plan.entries[0].field_name == "EncryptedSig"
            assert "pdf-secret" not in repr(result.plan)
        finally:
            dialog.deleteLater()

    @pytest.mark.parametrize(
        "kind",
        ["locked", "filled", "seed"],
    )
    def test_single_file_blocked_plan_shows_reason_and_does_not_silent_new_field(
        self, qapp, tmp_path, kind
    ):
        if kind == "locked":
            pdf = create_pdf_with_fields(
                tmp_path / "single_locked.pdf",
                [{"name": "Locked", "page": 0, "readonly": True}],
            )
        elif kind == "filled":
            pdf = create_pdf_with_fields(
                tmp_path / "single_filled.pdf",
                [{"name": "Filled", "page": 0, "signed": True}],
            )
        else:
            pdf = _seed_pdf(tmp_path / "single_seed.pdf")
        plan = _plan([pdf])
        assert plan.entries[0].status == "blocked"
        assert plan.entries[0].blocker_codes
        dialog = _dialog(plan)
        try:
            assert dialog.sign_button.isEnabled() is False
            assert dialog.field_combo.currentIndex() == -1
            assert not dialog.field_info_label.isHidden()
            reason_text = dialog.field_info_label.text().lower()
            assert "blocked" in reason_text or "unavailable" in reason_text
            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[0].status == "blocked"
            assert result.plan.entries[0].target == "blocked"

            dialog.field_combo.setCurrentIndex(0)
            assert dialog._plan is not None
            assert dialog._plan.entries[0].status == "ready"
            assert dialog._plan.entries[0].target == "new"
            assert dialog.sign_button.isEnabled() is True
        finally:
            dialog.deleteLater()

    def test_single_file_needs_choice_requires_explicit_choice(self, qapp, tmp_path):
        pdf = create_pdf_with_fields(
            tmp_path / "single_ambiguous.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )
        plan = _plan([pdf])
        assert plan.entries[0].status == "needs_choice"
        dialog = _dialog(plan)
        try:
            assert dialog.sign_button.isEnabled() is False
            assert dialog.field_combo.currentIndex() == -1
            result = dialog.get_result()
            assert result.plan is not None
            assert result.plan.entries[0].status == "needs_choice"
            dialog.field_combo.setCurrentIndex(dialog.field_combo.findData("S1"))
            assert dialog._plan.entries[0].status == "ready"
            assert dialog._plan.entries[0].field_name == "S1"
            assert dialog.sign_button.isEnabled() is True
        finally:
            dialog.deleteLater()

    def test_skipped_entries_have_no_predicted_outputs_or_conflicts(self, qapp, tmp_path):
        ready = _plain_pdf(tmp_path / "ready.pdf")
        skipped = _plain_pdf(tmp_path / "skipped.pdf")
        existing = tmp_path / "skipped_signed.pdf"
        existing.write_bytes(b"%PDF-1.4 old")
        plan = _plan(
            [ready, skipped],
            overrides={skipped: SigningPlanOverride(target="skip")},
        )
        assert plan.entries[1].status == "skipped"
        assert plan.entries[1].output_hint is not None
        assert plan_predicted_outputs(plan) == [tmp_path / "ready_signed.pdf"]
        assert plan_output_conflicts(plan) == []
        # Defensive filter also applies to externally constructed plans.
        forged = replace(plan.entries[1], output_hint=existing)
        forged_plan = replace(plan, entries=(plan.entries[0], forged))
        assert plan_predicted_outputs(forged_plan) == [tmp_path / "ready_signed.pdf"]
        assert plan_output_conflicts(forged_plan) == []
        dialog = _dialog(plan)
        try:
            assert "skipped_signed.pdf" not in dialog.plan_outputs_label.text()
            assert "none" in dialog.plan_conflicts_label.text().lower()
        finally:
            dialog.deleteLater()

    def test_dialog_accept_guard_keeps_blocked_needs_choice_open(self, qapp, tmp_path):
        ambiguous = create_pdf_with_fields(
            tmp_path / "guard.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )
        other = _plain_pdf(tmp_path / "guard_other.pdf")
        dialog = _dialog(_plan([ambiguous, other]))
        try:
            assert dialog.sign_button.isEnabled() is False
            dialog.accept()
            assert dialog.result() == 0
            assert dialog.isVisible() is False
        finally:
            dialog.deleteLater()


class TestPlanExecutionServices:
    def test_sign_files_real_plan_uses_batch_manager_sign_plan(self, tmp_path, monkeypatch):
        pdf = _plain_pdf(tmp_path / "planned.pdf")
        output = tmp_path / "planned_signed.pdf"
        settings = SimpleNamespace(
            nss_db_path=tmp_path / ".nss",
            output_suffix="_signed",
            output_overwrite=False,
            tsa_url="",
        )
        plan = build_signing_plan([pdf], {}, _defaults(_settings()))
        captured: dict[str, object] = {}

        class FakeNSSHandler:
            def __init__(self, **kwargs):
                pass

            def initialize(self):
                pass

            def connect_token(self):
                pass

            def authenticate(self, pin):
                captured["pin"] = pin

            def close(self):
                pass

        class FakeLTA:
            pass

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                captured["handler"] = handler

            def sign_plan(self, plan_arg, auth, progress_callback, *, overwrite=None):
                captured["plan"] = plan_arg
                captured["auth"] = dict(auth)
                captured["overwrite"] = overwrite
                output.write_bytes(b"%PDF-1.4 signed")
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf,
                            output_path=output,
                            field_name="Signature1",
                            verification=SignedOutputVerification(
                                checked=True,
                                signature_field="Signature1",
                                valid=True,
                                trusted=True,
                                pades_level=PAdESLevel.B_B,
                                status=SignatureStatus.VALID,
                                reasons=(),
                                error=None,
                            ),
                            pades_level=PAdESLevel.B_B,
                        )
                    ],
                )

        monkeypatch.setattr(services, "get_settings", lambda: settings)
        monkeypatch.setattr(services, "NSSHandler", FakeNSSHandler)
        monkeypatch.setattr(
            services.LTAHandler,
            "from_settings",
            classmethod(lambda cls, *args, **kwargs: FakeLTA()),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)

        outcome = services.sign_files(
            SignRequest(
                files=[pdf],
                pin="1234",
                dry_run=False,
                plan=plan,
                pdf_passwords={pdf: "pdf-secret"},  # noqa: S106
            )
        )

        assert captured["plan"] is plan
        assert captured["auth"] == {pdf.resolve(): "pdf-secret"}  # noqa: S105
        assert captured["overwrite"] is False
        assert outcome.successful == 1
        assert outcome.results[0].verified is True
        assert outcome.results[0].trusted is True
        assert outcome.results[0].field_name == "Signature1"

    def test_dry_run_plan_skips_blocked_and_reports_not_failure(self, tmp_path, monkeypatch):
        ready = _plain_pdf(tmp_path / "ready.pdf")
        missing = tmp_path / "missing.pdf"
        settings = SimpleNamespace(
            output_suffix="_signed",
            output_overwrite=False,
            dry_run=True,
        )
        monkeypatch.setattr(services, "get_settings", lambda: settings)
        monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _seconds: None)
        plan = _plan([ready, missing], settings=_settings())
        assert plan.entries[1].status == "blocked"

        outcome = services.sign_files(
            SignRequest(
                files=[ready, missing],
                dry_run=True,
                simulation_delay=0.0,
                plan=plan,
            )
        )

        assert outcome.failed == 0
        assert outcome.successful == 1
        assert outcome.skipped == 1
        assert outcome.skipped_files
        assert "not found" in outcome.skipped_files[0][1].lower()
        output = tmp_path / "ready_signed.pdf"
        assert output.exists()
        assert outcome.results[0].verification_skipped_reason == "dry_run"
