"""Tests for the Qt PIN entry dialog."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialog, QLineEdit

from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.dialogs.pin_dialog import PinDialog, ask_pin

pytestmark = pytest.mark.gui


class TestPinDialog:
    def test_accept_disabled_when_empty(self, qapp):
        dialog = PinDialog()
        assert isinstance(dialog, QDialog)
        assert dialog.pin_entry.objectName() == "pin_entry"
        assert dialog.pin_entry.echoMode() == QLineEdit.EchoMode.Password
        assert not dialog.ok_button.isEnabled()
        assert dialog.error_label.isHidden()

        dialog.pin_entry.setText("1234")
        assert dialog.ok_button.isEnabled()

        dialog.clear()
        assert dialog.get_pin() == ""
        assert not dialog.ok_button.isEnabled()

    def test_primary_action_text_icon_and_alias(self, qapp):
        dialog = PinDialog()
        assert dialog.ok_button.text() == "Continue"
        assert dialog.accept_button is dialog.ok_button
        assert dialog.ok_button.objectName() == "primaryButton"
        assert dialog.ok_button.isDefault()
        assert "Continue" in dialog.ok_button.accessibleName()
        assert not dialog.ok_button.icon().isNull()
        assert dialog.cancel_button.objectName() == "ghostButton"
        assert not dialog.cancel_button.isDefault()
        assert dialog.cancel_button.autoDefault() is False
        assert dialog.styleSheet() == ""

    def test_header_uses_lock_icon_and_title_hierarchy(self, qapp):
        dialog = PinDialog()
        assert isinstance(dialog.brand_tile, IconLabel)
        assert dialog.brand_tile.objectName() == "brandTile"
        assert not dialog.brand_tile.pixmap().isNull()
        assert dialog.header.title_label.objectName() == "dialogTitle"
        assert dialog.header.subtitle_label.objectName() == "caption"

    def test_accept_does_not_accept_empty_pin(self, qapp):
        dialog = PinDialog()
        dialog.accept()
        assert dialog.result() != QDialog.DialogCode.Accepted

        dialog.pin_entry.setText("9876")
        assert dialog.pin == "9876"
        dialog.accept()
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert dialog.get_pin() == "9876"

    def test_show_pin_toggle_changes_echo_mode_and_icon(self, qapp):
        dialog = PinDialog()
        assert dialog.show_pin_toggle.text() == "Show PIN"
        assert dialog.show_pin_toggle.accessibleName() == "Show PIN"
        assert dialog.show_pin_check is dialog.show_pin_toggle
        assert dialog.pin_entry.echoMode() == QLineEdit.EchoMode.Password
        assert not dialog.show_pin_toggle.icon().isNull()
        hidden_icon_key = dialog.show_pin_toggle.icon().cacheKey()

        dialog.show_pin_toggle.setChecked(True)
        assert dialog.pin_entry.echoMode() == QLineEdit.EchoMode.Normal
        assert dialog.show_pin_toggle.icon().cacheKey() != hidden_icon_key

        dialog.show_pin_toggle.setChecked(False)
        assert dialog.pin_entry.echoMode() == QLineEdit.EchoMode.Password
        assert dialog.show_pin_toggle.icon().cacheKey() == hidden_icon_key

    def test_return_accepts_non_empty_pin(self, qapp):
        dialog = PinDialog()
        dialog.show()
        qapp.processEvents()
        dialog.pin_entry.setFocus()
        dialog.pin_entry.setText("secret")
        QTest.keyClick(dialog.pin_entry, Qt.Key.Key_Return)
        qapp.processEvents()
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert dialog.get_pin() == "secret"
        dialog.close()

    def test_return_does_not_accept_empty_pin(self, qapp):
        dialog = PinDialog()
        dialog.show()
        qapp.processEvents()
        dialog.pin_entry.setFocus()
        QTest.keyClick(dialog.pin_entry, Qt.Key.Key_Return)
        qapp.processEvents()
        assert dialog.result() != QDialog.DialogCode.Accepted
        dialog.close()

    def test_show_error_visible_and_clear_hides(self, qapp):
        dialog = PinDialog()
        dialog.pin_entry.setText("wrong")
        dialog.show_error("Incorrect PIN")
        assert not dialog.error_label.isHidden()
        assert dialog.error_label.objectName() == "errorText"
        assert dialog.error_label.text() == "Incorrect PIN"

        dialog.pin_entry.setText("another")
        assert dialog.error_label.isHidden()

    def test_attempts_label_warning_for_low_attempts(self, qapp):
        low = PinDialog(attempts_remaining=2)
        assert low.attempts_label is not None
        assert "2" in low.attempts_label.text()
        assert low.attempts_label.objectName() == "errorText"

        high = PinDialog(attempts_remaining=5)
        assert high.attempts_label is not None
        assert "5" in high.attempts_label.text()
        assert high.attempts_label.objectName() == "caption"

    def test_dry_run_prefills_pin_and_shows_hint(self, qapp):
        dialog = PinDialog(dry_run=True)
        assert dialog.get_pin() == "1234"
        assert dialog.ok_button.isEnabled()
        assert hasattr(dialog, "dry_run_hint")
        assert not dialog.dry_run_hint.isHidden()
        assert dialog.dry_run_hint.objectName() == "dryRunBadge"
        assert "Simulation mode (dry-run)" in dialog.dry_run_hint.text()
        assert "non-empty PIN" in dialog.dry_run_hint.text()

        normal = PinDialog()
        assert normal.get_pin() == ""
        assert not hasattr(normal, "dry_run_hint")

    def test_modern_header_preserves_message_and_actions(self, qapp):
        dialog = PinDialog(message="Enter your token PIN", attempts_remaining=3)
        assert dialog.header.title_label.text() == "Enter Token PIN"
        assert dialog.message_label.text() == "Enter your token PIN"
        assert dialog.message_label.objectName() == "signingSummary"
        assert not dialog.brand_tile.pixmap().isNull()
        assert dialog.cancel_button.objectName() == "ghostButton"
        assert dialog.ok_button.objectName() == "primaryButton"
        assert dialog.ok_button.text() == "Continue"
        assert dialog.attempts_label is not None
        assert dialog.attempts_label.objectName() == "caption"


class TestAskPin:
    def test_ask_pin_cancelled_returns_none(self, qapp):
        with patch.object(PinDialog, "exec", return_value=QDialog.DialogCode.Rejected) as exec_mock:
            result = ask_pin(parent=None, message="Enter token PIN", dry_run=True)
        assert result is None
        exec_mock.assert_called_once_with()

    def test_ask_pin_accepted_returns_pin_and_accepts_keywords(self, qapp):
        with patch.object(PinDialog, "exec", return_value=QDialog.DialogCode.Accepted):
            result = ask_pin(parent=None, message="Enter token PIN", dry_run=True)
        assert result == "1234"

    def test_static_ask_pin_alias(self, qapp):
        with patch.object(PinDialog, "exec", return_value=QDialog.DialogCode.Rejected):
            assert PinDialog.ask_pin(parent=None, message="Enter PIN", dry_run=True) is None
        with patch.object(PinDialog, "exec", return_value=QDialog.DialogCode.Accepted):
            assert PinDialog.ask_pin(parent=None, message="Enter PIN", dry_run=True) == "1234"
