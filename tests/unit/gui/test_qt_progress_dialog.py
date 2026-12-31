"""Tests for the PySide6 ProgressDialog."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from PySide6.QtGui import QCloseEvent, QDesktopServices

from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.dialogs import progress_dialog as progress_module
from pdfsigner.gui.dialogs.progress_dialog import (
    STATUS_CANCELLED,
    STATUS_ERROR,
    STATUS_PENDING,
    STATUS_PROCESSING,
    STATUS_SIGNED,
    ProgressDialog,
)
from pdfsigner.gui.models import ProgressInfo, SignFileResult, SignOutcome

pytestmark = pytest.mark.gui


def test_construct_lists_files_as_pending(qapp):
    files = [Path("/documents/a.pdf"), Path("/documents/b.pdf")]
    dialog = ProgressDialog(files=files)

    assert dialog.isModal()
    assert dialog.windowTitle() == "Signing documents…"
    assert dialog.progress_bar.minimum() == 0
    assert dialog.progress_bar.maximum() == 100
    assert dialog.progress_bar.value() == 0
    assert dialog.status_label.text() == "Preparing..."
    assert dialog.status_label.property("status") == STATUS_PENDING
    assert dialog.status == STATUS_PENDING
    assert dialog.cancel_button.text() == "Cancel"
    assert dialog.cancel_button.isEnabled()
    assert not dialog.is_finished()

    for path in files:
        row = dialog._rows_by_path[path]
        assert row.status == STATUS_PENDING
        assert isinstance(row.status_label, IconLabel)
        assert row.status_label.text() == ""
        assert row.status_label.property("status") == STATUS_PENDING
        assert row.status_label.accessibleName() != ""
        assert not row.status_label.pixmap().isNull()
        assert row.status_label.styleSheet() == ""
        assert row.name_label.text() == path.name
        assert row.folder_button.isHidden()
        assert row.output_label.isHidden()
        assert row.output_icon.isHidden()


def test_set_progress_updates_bar_status_and_row(qapp):
    files = [Path("/documents/a.pdf"), Path("/documents/b.pdf")]
    dialog = ProgressDialog(files=files)

    progress = ProgressInfo(
        total=2,
        completed=0,
        failed=0,
        current_file="b.pdf",
        current_path=Path("/documents/b.pdf"),
        percentage=50,
    )
    dialog.set_progress(progress)

    assert dialog.progress_bar.value() == 50
    assert dialog.status_label.text() == "Signing: b.pdf"
    assert dialog.status_label.property("status") == STATUS_PROCESSING
    assert dialog.status == STATUS_PROCESSING
    row_b = dialog._rows_by_path[Path("/documents/b.pdf")]
    row_a = dialog._rows_by_path[Path("/documents/a.pdf")]
    assert row_b.status == STATUS_PROCESSING
    assert isinstance(row_b.status_label, IconLabel)
    assert row_b.status_label.text() == ""
    assert row_b.status_label.property("status") == "processing"
    assert row_b.status_label.accessibleName() != ""
    assert not row_b.status_label.pixmap().isNull()
    assert row_a.status == STATUS_PENDING
    assert row_a.status_label.property("status") == STATUS_PENDING

    # Basename fallback when only current_file is supplied.
    dialog.set_progress(
        ProgressInfo(total=2, completed=1, failed=0, current_file="a.pdf", percentage=25)
    )
    assert dialog.progress_bar.value() == 25
    assert dialog.status_label.text() == "Signing: a.pdf"
    assert dialog._rows_by_path[Path("/documents/a.pdf")].status == STATUS_PROCESSING
    # The previous processing row goes back to pending.
    assert row_b.status == STATUS_PENDING

    dialog.set_progress(ProgressInfo(total=2, completed=2, failed=0, percentage=75))
    assert dialog.status_label.text() == "Completed"


def test_mark_file_complete_success_and_folder_button(qapp, monkeypatch):
    output = Path("/documents/out/a_signed.pdf")
    dialog = ProgressDialog(files=[Path("/documents/a.pdf")])

    dialog.mark_file_complete(Path("/documents/a.pdf"), True, output)
    row = dialog._rows_by_path[Path("/documents/a.pdf")]

    assert row.status == STATUS_SIGNED
    assert isinstance(row.status_label, IconLabel)
    assert row.status_label.text() == ""
    assert row.status_label.property("status") == STATUS_SIGNED
    assert row.status_label.accessibleName() != ""
    assert not row.status_label.pixmap().isNull()
    assert row.output_label.text() == str(output)
    assert not row.output_label.isHidden()
    assert not row.output_icon.isHidden()
    assert isinstance(row.output_icon, IconLabel)
    assert not row.output_icon.pixmap().isNull()
    assert row.output_icon.accessibleName() != ""
    assert row.output_label.toolTip() == str(output)
    assert not row.folder_button.isHidden()
    assert row.folder_button.toolTip() == "Open containing folder"
    assert row.folder_button.objectName() == "ghostButton"
    assert not row.folder_button.icon().isNull()

    opened: list[object] = []
    monkeypatch.setattr(
        QDesktopServices,
        "openUrl",
        lambda url: opened.append(url) or True,
    )
    row.folder_button.click()
    assert len(opened) == 1
    assert opened[0].toLocalFile() == str(output.parent)


def test_finish_with_mixed_results_updates_rows_and_close(qapp):
    files = [Path("/documents/a.pdf"), Path("/documents/b.pdf"), Path("/documents/c.pdf")]
    output_a = Path("/documents/out/a_signed.pdf")
    dialog = ProgressDialog(files=files)
    dialog.set_progress(
        ProgressInfo(total=3, completed=1, failed=0, current_file="b.pdf", percentage=40)
    )

    outcome = SignOutcome(
        total=3,
        successful=2,
        failed=1,
        results=[
            SignFileResult(success=True, input_path=files[0], output_path=output_a),
            SignFileResult(success=False, input_path=files[1], output_path=None, error="Bad PIN"),
            SignFileResult(success=True, input_path=files[2], output_path=None),
        ],
    )
    dialog.finish(outcome)

    assert dialog.is_finished()
    assert dialog.progress_bar.value() == 100
    assert dialog.status_label.text() == "Completed with errors"
    assert dialog.status_label.property("status") == STATUS_ERROR
    assert dialog.status == STATUS_ERROR
    assert dialog.progress_bar.property("status") == "error"
    assert dialog.windowTitle() == "Signing completed"
    assert dialog.cancel_button.text() == "Close"
    assert dialog.cancel_button.isEnabled()

    row_a = dialog._rows_by_path[files[0]]
    row_b = dialog._rows_by_path[files[1]]
    row_c = dialog._rows_by_path[files[2]]

    assert row_a.status == STATUS_SIGNED
    assert row_a.status_label.property("status") == STATUS_SIGNED
    assert not row_a.status_label.pixmap().isNull()
    assert not row_a.folder_button.isHidden()

    assert row_b.status == STATUS_ERROR
    assert row_b.status_label.property("status") == STATUS_ERROR
    assert row_b.status_label.accessibleName() != ""
    assert not row_b.status_label.pixmap().isNull()
    assert row_b.output_label.text() == "Bad PIN"
    assert not row_b.output_label.isHidden()
    assert not row_b.output_icon.isHidden()
    assert not row_b.output_icon.pixmap().isNull()
    assert row_b.folder_button.isHidden()

    assert row_c.status == STATUS_SIGNED
    assert row_c.status_label.property("status") == STATUS_SIGNED
    assert row_c.folder_button.isHidden()


def test_finish_all_successful_sets_completed(qapp):
    files = [Path("/documents/a.pdf")]
    output = Path("/documents/out/a_signed.pdf")
    dialog = ProgressDialog(files=files)
    dialog.finish(
        SignOutcome(
            total=1,
            successful=1,
            failed=0,
            results=[SignFileResult(True, files[0], output)],
        )
    )
    assert dialog.status_label.text() == "Completed"
    assert dialog.status_label.property("status") == STATUS_SIGNED
    assert dialog.status == STATUS_SIGNED
    assert dialog.progress_bar.value() == 100
    assert dialog.progress_bar.property("status") == "success"


def test_cancel_button_emits_signal_and_disables(qapp):
    dialog = ProgressDialog(files=[Path("/documents/a.pdf")])
    received: list[bool] = []
    dialog.cancel_requested.connect(lambda: received.append(True))

    dialog.cancel_button.click()

    assert received == [True]
    assert not dialog.cancel_button.isEnabled()
    assert dialog.status_label.text() == "Cancelling…"
    assert dialog.status_label.property("status") == STATUS_CANCELLED
    assert dialog.status == STATUS_CANCELLED
    assert dialog.is_cancelled()


def test_close_blocked_before_finish_and_allowed_after(qapp):
    files = [Path("/documents/a.pdf")]
    dialog = ProgressDialog(files=files)

    event = QCloseEvent()
    dialog.closeEvent(event)
    assert not event.isAccepted()

    dialog.reject()
    assert not dialog.is_finished()

    dialog.finish(SignOutcome(total=1, successful=0, failed=1, results=[]))

    event_after = QCloseEvent()
    dialog.closeEvent(event_after)
    assert event_after.isAccepted()
    dialog.reject()
    assert dialog.is_finished()


def test_finish_cancelled_outcome_marks_remaining_cancelled(qapp):
    files = [Path("/documents/a.pdf"), Path("/documents/b.pdf")]
    output_a = Path("/documents/out/a_signed.pdf")
    dialog = ProgressDialog(files=files)
    dialog.set_progress(
        ProgressInfo(
            total=2,
            completed=1,
            failed=0,
            current_file="b.pdf",
            current_path=files[1],
            percentage=50,
        )
    )

    dialog.finish(
        SignOutcome(
            total=2,
            successful=1,
            failed=0,
            results=[SignFileResult(True, files[0], output_a)],
            cancelled=True,
        )
    )

    assert dialog.is_cancelled()
    assert dialog.progress_bar.value() == 50
    assert dialog.status_label.text() == "Signing cancelled"
    assert dialog.status_label.property("status") == STATUS_CANCELLED
    assert dialog.status == STATUS_CANCELLED
    assert dialog.progress_bar.property("status") == "warning"
    assert dialog.cancel_button.text() == "Close"

    row_a = dialog._rows_by_path[files[0]]
    row_b = dialog._rows_by_path[files[1]]
    assert row_a.status == STATUS_SIGNED
    assert not row_a.folder_button.isHidden()
    assert row_b.status == STATUS_CANCELLED
    assert row_b.status_label.property("status") == STATUS_CANCELLED
    assert row_b.status_label.accessibleName() != ""
    assert not row_b.status_label.pixmap().isNull()
    assert row_b.folder_button.isHidden()
    assert row_b.output_label.isHidden()
    assert row_b.output_icon.isHidden()


def test_duplicate_basenames_use_path_keys(qapp):
    files = [Path("/documents/dir1/report.pdf"), Path("/documents/dir2/report.pdf")]
    output = Path("/documents/dir2/report_signed.pdf")
    dialog = ProgressDialog(files=files)

    dialog.finish(
        SignOutcome(
            total=2,
            successful=1,
            failed=0,
            results=[SignFileResult(True, files[1], output)],
        )
    )

    row_first = dialog._rows_by_path[files[0]]
    row_second = dialog._rows_by_path[files[1]]
    assert row_first.status == STATUS_PENDING
    assert row_first.status_label.property("status") == STATUS_PENDING
    assert row_second.status == STATUS_SIGNED
    assert row_second.status_label.property("status") == STATUS_SIGNED
    assert not row_second.folder_button.isHidden()
    assert row_first.folder_button.isHidden()


def test_modern_header_and_progress_count(qapp):
    files = [Path("/documents/a.pdf"), Path("/documents/b.pdf")]
    dialog = ProgressDialog(files=files)
    assert dialog.header.title_label.text() == "Signing documents"
    assert "Keep the token connected" in dialog.header.subtitle_label.text()
    assert dialog.progress_count_label.objectName() == "caption"
    assert dialog.progress_count_label.text() == "0 of 2"
    assert dialog._rows_by_path[files[0]].container.objectName() == "insetCard"

    dialog.set_progress(
        ProgressInfo(total=2, completed=1, failed=0, current_file="b.pdf", percentage=50)
    )
    assert dialog.progress_count_label.text() == "1 of 2"

    dialog.finish(SignOutcome(total=2, successful=2, failed=0, results=[]))
    assert dialog.progress_count_label.text() == "2 of 2"
    assert dialog.header.title_label.text() == "Signing completed"


def test_progress_rows_icon_states_and_styles(qapp):
    files = [Path("/documents/a.pdf")]
    dialog = ProgressDialog(files=files)
    row = dialog._rows_by_path[files[0]]
    seen: dict[str, str] = {}
    for status in (
        STATUS_PENDING,
        STATUS_PROCESSING,
        STATUS_SIGNED,
        STATUS_ERROR,
        STATUS_CANCELLED,
    ):
        dialog._set_row_status(row, status)
        assert row.status_label.property("status") == status
        assert row.status == status
        seen[status] = row.status_label.accessibleName()
        assert not row.status_label.pixmap().isNull()
    assert len(set(seen.values())) == 5


def test_progress_dialog_source_has_no_inline_colors_or_glyphs():
    source = Path(progress_module.__file__).read_text(encoding="utf-8")
    assert not hasattr(progress_module, "STATUS_GLYPHS")
    assert "setStyleSheet" not in source
    assert re.search(r"#[0-9A-Fa-f]{6}\b", source) is None
    for glyph in ("○", "→", "✓", "✗", "–"):
        assert glyph not in source, f"progress_dialog.py contains glyph {glyph!r}"
