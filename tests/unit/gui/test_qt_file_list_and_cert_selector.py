"""Tests for the PySide6 file list and certificate selector widgets."""

from __future__ import annotations

from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import QLabel, QPushButton, QToolButton

from pdfsigner.gui.models import CertificateChoice
from pdfsigner.gui.widgets.cert_selector import (
    CertificateSelectorWidget,
    format_certificate_date,
)
from pdfsigner.gui.widgets.file_list import (
    FileListWidget,
    FileRowWidget,
    extract_local_paths,
)

pytestmark = [
    pytest.mark.gui,
    # PySide6 6.12 deprecates the public QDragEnterEvent constructor used to
    # simulate a drag in this test; the production drag handler is unaffected.
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]


def make_cert(
    name: str = "Alice",
    *,
    pkcs11_id: bytes = b"id-1",
    days: int = 30,
    expiring: bool = False,
    not_after: str = "2030-05-20T12:34:56+00:00",
    issuer: str = "CN=Test CA,O=Example",
    serial: str = "0A1B2C3D",
) -> CertificateChoice:
    return CertificateChoice(
        label=name,
        display_name=name,
        subject=f"CN={name},O=Example",
        issuer=issuer,
        serial_number=serial,
        not_before="2025-01-01T00:00:00+00:00",
        not_after=not_after,
        pkcs11_id=pkcs11_id,
        days_until_expiry=days,
        is_expiring_soon=expiring,
        can_sign=True,
    )


def drop_event_for(mime: QMimeData) -> QDropEvent:
    return QDropEvent(
        QPointF(10.0, 10.0),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )


# ---------------------------------------------------------------------------
# FileListWidget
# ---------------------------------------------------------------------------


def test_file_list_initial_empty_state(qapp):
    widget = FileListWidget()

    assert widget.get_files() == []
    assert widget.get_file_count() == 0
    assert widget.get_signed_count() == 0
    assert widget.get_unsigned_files() == []
    assert widget.acceptDrops() is True
    assert widget.stack.currentWidget() is widget.empty_state

    texts = [label.text() for label in widget.empty_state.findChildren(QLabel)]
    assert "Drop PDF files here" in texts
    assert "or use Open PDFs (Ctrl+O) to add documents" in texts


def test_file_list_empty_state_has_no_add_cta_and_styles(qapp):
    widget = FileListWidget()

    assert widget.empty_state.testAttribute(Qt.WidgetAttribute.WA_StyledBackground) is True
    texts = [label.text() for label in widget.empty_state.findChildren(QLabel)]
    assert "PDF · processed locally" in texts

    # The only "Add PDFs…" button lives in the Documents panel header.
    assert widget.empty_state.findChild(QPushButton, "emptyAction") is None
    assert widget.empty_state.findChildren(QPushButton) == []
    assert not hasattr(widget.empty_state, "add_button")
    assert not hasattr(widget.empty_state, "browse_button")
    assert not hasattr(widget.empty_state, "add_requested")
    assert not hasattr(widget, "add_requested")
    assert not hasattr(widget, "browse_requested")


def test_file_list_drag_active_property_and_reset(qapp):
    widget = FileListWidget()
    pdf = Path("/documents/drag-active.pdf")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(pdf))])

    enter = QDragEnterEvent(
        QPoint(5, 5),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    widget.dragEnterEvent(enter)
    assert enter.isAccepted() is True
    assert widget.property("dragActive") is True
    assert widget.empty_state.property("dragActive") is True

    dropped = drop_event_for(mime)
    widget.dropEvent(dropped)
    assert widget.property("dragActive") is False
    assert widget.empty_state.property("dragActive") is False


def test_file_list_add_dedupe_and_filter(qapp):
    widget = FileListWidget()
    changes: list[bool] = []
    widget.files_changed.connect(lambda: changes.append(True))

    first = Path("/nonexistent/reports/first.pdf")
    second = Path("/nonexistent/reports/SECOND.PDF")
    third = Path("/nonexistent/reports/third.Pdf")
    text_file = Path("/nonexistent/reports/notes.txt")

    assert widget.add_file(first) is True
    assert widget.add_file(first) is False  # duplicate
    assert widget.add_file(second) is True
    assert widget.add_file(text_file) is False  # non-PDF extension
    assert widget.add_file(third) is True
    assert widget.add_file("/nonexistent/reports/fourth.PDF") is True

    expected = [first, second, third, Path("/nonexistent/reports/fourth.PDF")]
    assert widget.get_files() == expected
    assert widget.get_file_count() == 4
    assert len(changes) == 4
    assert widget.stack.currentWidget() is widget.scroll_area
    assert widget.empty_state.isHidden() is True
    assert len(widget.findChildren(FileRowWidget)) == 4


def test_file_list_row_content_and_info_signal(qapp):
    widget = FileListWidget()
    path = Path("/home/user/Documents/contract.pdf")
    widget.add_file(path)

    row = widget.findChild(FileRowWidget)
    assert row is not None
    assert row.objectName() == "fileRow"

    badge = row.findChild(QLabel, "statusBadge")
    assert badge is not None
    assert badge.text() == "Ready"
    assert badge.property("status") == "pending"

    name_labels = row.findChildren(QLabel, "fileName")
    assert [label.text() for label in name_labels] == ["contract.pdf"]
    assert name_labels[0].toolTip() == str(path)
    assert row.toolTip() == str(path)
    meta_texts = [label.text() for label in row.findChildren(QLabel, "fileMeta")]
    assert "/home/user/Documents" in meta_texts

    received: list[Path] = []
    widget.info_requested.connect(received.append)
    info_buttons = [
        button
        for button in row.findChildren(QToolButton)
        if button.accessibleName() == "View signature details"
    ]
    assert len(info_buttons) == 1
    assert info_buttons[0].toolTip() == "View signature details"
    assert info_buttons[0].objectName() == "infoButton"
    assert not info_buttons[0].icon().isNull()
    info_buttons[0].click()
    assert received == [path]

    remove_buttons = [
        button
        for button in row.findChildren(QToolButton)
        if button.accessibleName() == "Remove file"
    ]
    assert len(remove_buttons) == 1
    assert remove_buttons[0].toolTip() == "Remove file"
    assert remove_buttons[0].objectName() == "removeButton"
    assert not remove_buttons[0].icon().isNull()


def test_file_list_remove_and_clear_emit_changes(qapp):
    widget = FileListWidget()
    paths = [Path(f"/docs/file{i}.pdf") for i in range(3)]
    for path in paths:
        widget.add_file(path)

    changes: list[bool] = []
    widget.files_changed.connect(lambda: changes.append(True))

    widget.remove_file(paths[1])
    assert widget.get_files() == [paths[0], paths[2]]
    assert widget.get_file_count() == 2
    assert len(changes) == 1
    assert len(widget.findChildren(FileRowWidget)) == 2
    assert widget.get_status(paths[1]) == ""

    widget.remove_file(Path("/docs/missing.pdf"))
    assert len(changes) == 1  # no-op

    widget.clear()
    assert widget.get_files() == []
    assert widget.get_file_count() == 0
    assert len(changes) == 2
    assert widget.findChildren(FileRowWidget) == []
    assert widget.stack.currentWidget() is widget.empty_state
    assert widget.empty_state.isHidden() is False


def test_file_list_remove_button_removes_row(qapp):
    widget = FileListWidget()
    path = Path("/docs/removable.pdf")
    widget.add_file(path)
    changes: list[bool] = []
    widget.files_changed.connect(lambda: changes.append(True))

    row = widget.findChild(FileRowWidget)
    assert row is not None
    remove_button = next(
        button
        for button in row.findChildren(QToolButton)
        if button.accessibleName() == "Remove file"
    )
    remove_button.click()

    assert widget.get_files() == []
    assert len(changes) == 1
    assert widget.stack.currentWidget() is widget.empty_state


def test_file_list_status_updates_badge_and_counts(qapp):
    widget = FileListWidget()
    first = Path("/docs/a.pdf")
    second = Path("/docs/b.pdf")
    widget.add_file(first)
    widget.add_file(second)

    assert widget.get_status(first) == "pending"
    assert widget.get_message(first) == ""
    assert widget.get_unsigned_files() == [first, second]
    assert widget.get_signed_count() == 0

    expected_labels = {
        "pending": "Ready",
        "processing": "Signing…",
        "signed": "Signed",
        "error": "Error",
        "warning": "Review",
        "cancelled": "Cancelled",
    }
    rows = {row.path: row for row in widget.findChildren(FileRowWidget)}
    badge = rows[first].findChild(QLabel, "statusBadge")
    assert badge is not None

    for status, label in expected_labels.items():
        message = f"message for {status}"
        widget.update_file_status(first, status, message)
        assert widget.get_status(first) == status
        assert widget.get_message(first) == message
        assert badge.property("status") == status
        assert badge.text() == label
        meta_texts = [lbl.text() for lbl in rows[first].findChildren(QLabel, "fileMeta")]
        assert message in meta_texts

    widget.update_file_status(first, "signed", "done")
    assert widget.get_signed_count() == 1
    assert widget.get_unsigned_files() == [second]

    widget.update_file_status(Path("/docs/unknown.pdf"), "error", "ignored")
    assert widget.get_status(Path("/docs/unknown.pdf")) == ""


def test_file_list_set_progress_by_path_and_basename(qapp):
    widget = FileListWidget()
    first = Path("/docs/a/first.pdf")
    second = Path("/docs/b/second.pdf")
    widget.add_file(first)
    widget.add_file(second)

    widget.set_progress(first, "processing", "Signing")
    assert widget.get_status(first) == "processing"
    assert widget.get_message(first) == "Signing"

    widget.set_progress("second.pdf", "signed", "Signed OK")
    assert widget.get_status(second) == "signed"
    assert widget.get_message(second) == "Signed OK"

    widget.set_progress("/docs/a/first.pdf", "warning", "Check stamp")
    assert widget.get_status(first) == "warning"
    assert widget.get_message(first) == "Check stamp"

    widget.set_progress("missing.pdf", "error", "nope")
    assert widget.get_status(first) == "warning"


def test_file_list_drag_and_drop_emits_paths(qapp):
    widget = FileListWidget()
    first = Path("/documents/dropped one.pdf")
    second = Path("/documents/dropped-two.PDF")
    remote = QUrl("https://example.com/remote.pdf")

    mime = QMimeData()
    mime.setUrls(
        [
            QUrl.fromLocalFile(str(first)),
            remote,
            QUrl.fromLocalFile(str(second)),
        ]
    )

    assert extract_local_paths(mime) == [first, second]
    assert extract_local_paths(QMimeData()) == []

    enter = QDragEnterEvent(
        QPoint(5, 5),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    widget.dragEnterEvent(enter)
    assert enter.isAccepted() is True

    empty_mime = QMimeData()
    ignored_enter = QDragEnterEvent(
        QPoint(5, 5),
        Qt.DropAction.CopyAction,
        empty_mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    widget.dragEnterEvent(ignored_enter)
    assert ignored_enter.isAccepted() is False

    dropped: list[list[Path]] = []
    widget.files_dropped.connect(dropped.append)
    drop = drop_event_for(mime)
    widget.dropEvent(drop)
    assert drop.isAccepted() is True
    assert dropped == [[first, second]]
    # The widget only forwards dropped paths; MainWindow adds them.
    assert widget.get_file_count() == 0

    remote_mime = QMimeData()
    remote_mime.setUrls([remote])
    remote_drop = drop_event_for(remote_mime)
    widget.dropEvent(remote_drop)
    assert remote_drop.isAccepted() is False
    assert len(dropped) == 1


def test_file_list_preserves_order_with_many_files(qapp):
    widget = FileListWidget()
    paths = [Path(f"/bulk/doc-{index:03d}.pdf") for index in range(120)]
    for path in paths:
        assert widget.add_file(path) is True

    assert widget.get_files() == paths
    assert widget.get_file_count() == 120
    widget.remove_file(paths[60])
    assert widget.get_files() == paths[:60] + paths[61:]


# ---------------------------------------------------------------------------
# CertificateSelectorWidget
# ---------------------------------------------------------------------------


def test_cert_selector_initial_state_and_refresh(qapp):
    widget = CertificateSelectorWidget()

    assert widget.combo.count() == 0
    assert widget.combo.isEnabled() is False
    assert widget.selected_certificate() is None
    assert widget.details_label.text() == "No certificate loaded"
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.wordWrap() is True
    assert widget.warning_label.isHidden() is True
    assert widget.title_label.text() == "Signing certificate"
    assert widget.title_label.objectName() == "sectionTitle"
    assert widget.refresh_button.text() == "Refresh"
    assert widget.refresh_button.objectName() == "ghostButton"
    assert widget.refresh_button.toolTip() == "Reload certificates from the token (F5)"
    assert widget.refresh_button.accessibleName() != ""
    assert not widget.refresh_button.icon().isNull()
    assert widget.warning_label.objectName() == "statusBadge"
    assert widget.warning_label.property("status") == "warning"

    requested: list[bool] = []
    widget.refresh_requested.connect(lambda: requested.append(True))
    widget.refresh_button.click()
    assert requested == [True]


def test_cert_selector_populates_combo_and_details(qapp):
    widget = CertificateSelectorWidget()
    alice = make_cert(
        "Alice",
        pkcs11_id=b"alice",
        days=30,
        not_after="2030-05-20T12:34:56+00:00",
        issuer="CN=Test CA,O=Example",
        serial="0A1B2C3D",
    )
    bob = make_cert("Bob", pkcs11_id=b"bob", days=5, expiring=True)

    changes: list[CertificateChoice | None] = []
    widget.selection_changed.connect(changes.append)
    widget.set_certificates([alice, bob])

    assert widget.combo.count() == 2
    assert widget.combo.itemText(0) == "Alice · 30 d"
    assert widget.combo.itemText(1) == "Bob · 5 d"
    assert widget.combo.itemData(0) == alice
    assert widget.combo.itemData(1) == bob
    combo_tooltip = widget.combo.toolTip()
    assert "Alice" in combo_tooltip
    assert "Valid until: 2030-05-20" in combo_tooltip
    assert "Expires in 30 day(s)" in combo_tooltip
    item_tooltip = str(widget.combo.itemData(0, Qt.ItemDataRole.ToolTipRole))
    assert "Alice" in item_tooltip
    assert "Valid until: 2030-05-20" in item_tooltip
    assert "Expires in 30 day(s)" in item_tooltip
    assert widget.combo.isEnabled() is True
    assert widget.combo.currentIndex() == 0
    assert widget.selected_certificate() == alice
    assert changes == [alice]

    details = widget.details_label.text()
    assert "Alice" in details
    assert "CN=Test CA,O=Example" in details
    assert "0A1B2C3D" in details
    assert "IBM Plex Mono" in details
    assert "2030-05-20" in details
    assert "Expires in 30 day(s)" in details
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.property("role") == "details"
    assert widget.details_label.property("warning") is False
    assert widget.warning_label.isHidden() is True


def test_cert_selector_preserves_selection_and_select_by_id(qapp):
    widget = CertificateSelectorWidget()
    alice = make_cert("Alice", pkcs11_id=b"alice", days=30)
    bob = make_cert("Bob", pkcs11_id=b"bob", days=10)
    widget.set_certificates([alice, bob])

    changes: list[CertificateChoice | None] = []
    widget.selection_changed.connect(changes.append)

    assert widget.select_by_id(b"bob") is True
    assert widget.combo.currentIndex() == 1
    assert widget.selected_certificate() == bob
    assert changes[-1] == bob
    assert "10 day(s)" in widget.details_label.text()

    assert widget.select_by_id(b"missing") is False
    assert widget.selected_certificate() == bob

    alice_updated = make_cert(
        "Alice Updated",
        pkcs11_id=b"alice",
        days=45,
    )
    changes.clear()
    widget.set_certificates([bob, alice_updated])
    assert widget.selected_certificate() == bob
    assert widget.combo.currentIndex() == 0
    assert changes == [bob]

    changes.clear()
    widget.set_certificates([alice_updated])
    assert widget.selected_certificate() == alice_updated
    assert widget.combo.currentIndex() == 0
    assert changes == [alice_updated]


def test_cert_selector_expiry_warning_and_expired_states(qapp):
    widget = CertificateSelectorWidget()
    soon = make_cert("Soon", pkcs11_id=b"soon", days=5, expiring=True)
    widget.set_certificates([soon])

    assert widget.combo.itemText(0) == "Soon · 5 d"
    details = widget.details_label.text()
    assert "Expires in 5 day(s)" in details
    assert "expiring soon" in details.lower()
    assert widget.details_label.property("warning") is True
    assert widget.warning_label.isHidden() is False
    assert widget.warning_label.text() == "Expiring soon"

    expired = make_cert("Old", pkcs11_id=b"old", days=-2, expiring=True)
    widget.set_certificates([expired])
    assert widget.combo.itemText(0) == "Old · expired"
    assert "Expired" in widget.combo.toolTip()
    expired_tooltip = str(widget.combo.itemData(0, Qt.ItemDataRole.ToolTipRole))
    assert "Expired" in expired_tooltip
    assert "Expired" in widget.details_label.text()
    assert widget.details_label.property("warning") is True
    assert widget.warning_label.isHidden() is False
    assert widget.warning_label.text() == "Expired"


def test_format_certificate_date():
    assert format_certificate_date("2030-05-20T12:34:56+00:00") == "2030-05-20"
    assert format_certificate_date("2030-05-20T00:00:00Z") == "2030-05-20"
    assert format_certificate_date("2030-05-20") == "2030-05-20"
    assert format_certificate_date("") == ""


def test_cert_selector_details_inset_role_and_state_properties(qapp):
    widget = CertificateSelectorWidget()
    assert widget.details_label.property("role") == "details"
    assert widget.combo.accessibleDescription()
    assert widget.refresh_button.accessibleDescription()

    alice = make_cert("Alice", pkcs11_id=b"alice", days=30)
    widget.set_certificates([alice])
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.property("role") == "details"
    assert widget.details_label.property("error") is False
    assert widget.details_label.property("warning") is False

    soon = make_cert("Soon", pkcs11_id=b"soon", days=5, expiring=True)
    widget.set_certificates([soon])
    assert widget.details_label.property("role") == "details"
    assert widget.details_label.property("warning") is True
    assert widget.details_label.property("error") is False

    widget.set_empty_state("Token not found", is_error=True)
    assert widget.details_label.objectName() == "errorText"
    assert widget.details_label.property("role") == "details"
    assert widget.details_label.property("error") is True
    assert widget.details_label.property("warning") is False

    widget.set_loading(True)
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.property("role") == "details"
    assert widget.details_label.property("error") is False
    assert widget.details_label.property("warning") is False


def test_cert_selector_long_issuer_wraps_in_details(qapp):
    widget = CertificateSelectorWidget()
    long_issuer = "CN=Very Long Certificate Authority Name,O=Example Organization,C=AR"
    widget.set_certificates([make_cert("Alice", issuer=long_issuer)])
    assert widget.details_label.wordWrap() is True
    assert long_issuer in widget.details_label.text()


def test_cert_selector_loading_preserves_items_and_selection(qapp):
    widget = CertificateSelectorWidget()
    alice = make_cert("Alice", pkcs11_id=b"alice")
    bob = make_cert("Bob", pkcs11_id=b"bob", days=12, serial="BOB-SERIAL")
    widget.set_certificates([alice, bob])
    assert widget.select_by_id(b"bob") is True

    changes: list[CertificateChoice | None] = []
    widget.selection_changed.connect(changes.append)

    widget.set_loading(True)
    assert widget.combo.isEnabled() is False
    assert widget.refresh_button.isEnabled() is False
    assert widget.combo.count() == 2
    assert widget.selected_certificate() == bob
    assert "Reading certificates from token…" in widget.details_label.text()
    assert widget.details_label.objectName() == "caption"
    assert widget.warning_label.isHidden() is True
    assert changes == []

    widget.set_loading(False)
    assert widget.combo.isEnabled() is True
    assert widget.refresh_button.isEnabled() is True
    assert widget.selected_certificate() == bob
    assert "BOB-SERIAL" in widget.details_label.text()
    assert "Expires in 12 day(s)" in widget.details_label.text()
    assert "Reading certificates" not in widget.details_label.text()


def test_cert_selector_loading_without_items_restores_empty_state(qapp):
    widget = CertificateSelectorWidget()
    widget.set_loading(True)
    assert "Reading certificates from token…" in widget.details_label.text()
    assert widget.refresh_button.isEnabled() is False

    widget.set_loading(False)
    assert widget.refresh_button.isEnabled() is True
    assert widget.combo.isEnabled() is False
    assert widget.details_label.text() == "No certificate loaded"
    assert widget.details_label.objectName() == "caption"


def test_cert_selector_empty_and_error_states(qapp):
    widget = CertificateSelectorWidget()
    alice = make_cert("Alice", pkcs11_id=b"alice")
    widget.set_certificates([alice])

    changes: list[CertificateChoice | None] = []
    widget.selection_changed.connect(changes.append)

    widget.set_empty_state("Token not found", is_error=True)
    assert widget.combo.count() == 0
    assert widget.combo.isEnabled() is False
    assert widget.selected_certificate() is None
    assert widget.details_label.text() == "Token not found"
    assert widget.details_label.objectName() == "errorText"
    assert widget.details_label.property("error") is True
    assert widget.details_label.property("warning") is False
    assert widget.refresh_button.isEnabled() is True
    assert widget.warning_label.isHidden() is True
    assert changes[-1] is None

    widget.set_empty_state("No certificates on token.")
    assert widget.details_label.text() == "No certificates on token."
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.property("error") is False

    widget.set_empty_state("Another error", is_error=True)
    widget.set_certificates([alice])
    assert widget.details_label.objectName() == "caption"
    assert widget.details_label.property("error") is False
    assert widget.selected_certificate() == alice
    assert widget.combo.isEnabled() is True
