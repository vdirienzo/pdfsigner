"""Tests for the PySide6 settings dialog."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFormLayout,
    QGroupBox,
    QLabel,
    QMessageBox,
    QScrollArea,
    QWidget,
)

from pdfsigner.config.settings import Settings
from pdfsigner.core.remote.qtsp_presets import QTSP_PRESETS
from pdfsigner.core.signature import Layer, Template
from pdfsigner.gui.dialogs import settings_dialog as sd
from pdfsigner.gui.dialogs.settings_dialog import (
    EU_EEA_TERRITORIES,
    SettingsDialog,
)

pytestmark = pytest.mark.gui

REQUIRED_UPDATE_KEYS = {
    "nss_db_path",
    "tsa_url",
    "tsa_username",
    "tsa_password",
    "default_visible",
    "default_page",
    "signature_width_mm",
    "signature_height_mm",
    "signature_image_path",
    "qr_enabled",
    "qr_position",
    "signature_template",
    "output_suffix",
    "output_overwrite",
    "default_signature_reason",
    "default_signature_location",
    "default_signature_contact",
    "pin_cache_enabled",
    "pin_cache_timeout_seconds",
    "log_level",
    "theme",
    "language",
    "recent_files_enabled",
    "recent_files_limit",
    "system_notifications_enabled",
    "validation_use_system_trust_store",
    "validation_allow_network",
    "validation_revocation_mode",
    "validation_network_timeout",
    "ltv_enabled",
    "ltv_fail_open",
    "ltv_ocsp_timeout",
    "ltv_crl_timeout",
    "ltv_prefer_ocsp",
    "archive_ts_enabled",
    "archive_ts_auto",
    "archive_ts_tsa_urls",
    "audit_enabled",
    "audit_retention_days",
    "fips_mode_enabled",
    "fips_strict_mode",
    "healthcare_mode",
    "healthcare_session_timeout_minutes",
    "healthcare_max_sessions",
    "healthcare_emergency_duration_hours",
    "healthcare_emergency_require_approval",
    "encryption_hipaa_mode",
    "encryption_default_strength",
    "encryption_store_in_keyring",
    "encryption_default_allow_print",
    "encryption_default_allow_copy",
    "encryption_output_suffix",
    "argentine_compliance_enabled",
    "argentine_strict_mode",
    "eidas_enabled",
    "eidas_enforce_qualified",
    "eidas_validation_mode",
    "eidas_cache_days",
    "eidas_auto_update",
    "eidas_eutl_territories",
    "remote_signing_enabled",
    "remote_signing_qtsp_preset",
    "remote_signing_service_url",
    "remote_signing_authorize_url",
    "remote_signing_token_url",
    "remote_signing_client_id",
    "remote_signing_timeout",
    "remote_signing_verify_ssl",
    "seal_enabled",
    "seal_default_type",
    "seal_appearance",
    "seal_include_timestamp",
}


def _isolated_settings(**overrides: Any) -> Settings:
    values = sd._default_settings_values()
    values.update(overrides)
    return Settings(**values)


def _row_for(widget: QWidget) -> QWidget | None:
    parent = widget.parentWidget()
    while parent is not None:
        if parent.objectName() == "settingRow":
            return parent
        parent = parent.parentWidget()
    return None


def _make_dialog(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    settings: Settings | None = None,
) -> SettingsDialog:
    monkeypatch.setattr(sd, "get_settings", lambda: settings or _isolated_settings())
    # Avoid touching the real application theme in unrelated dialog tests.
    monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
    return SettingsDialog(config_path=tmp_path / "missing_config.toml")


class TestSettingsDialogStructure:
    def test_navigation_and_buttons(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.isModal()
            assert dialog.width() == 900
            assert dialog.height() == 640
            assert dialog.nav_list.objectName() == "navList"
            assert dialog.nav_list.count() == 5
            labels = [dialog.nav_list.item(index).text() for index in range(5)]
            assert labels == [
                "General",
                "Signature",
                "Security",
                "Healthcare",
                "Compliance",
            ]
            assert dialog.stack.count() == 5
            assert dialog.save_button.objectName() == "primaryButton"
            assert dialog.cancel_button.text() == "Cancel"
            assert dialog.apply_button.text() == "Apply"

            dialog.nav_list.setCurrentRow(2)
            assert dialog.stack.currentIndex() == 2
            dialog.nav_list.setCurrentRow(4)
            assert dialog.stack.currentIndex() == 4
        finally:
            dialog.deleteLater()

    def test_shell_sidebar_footer_and_accessibility(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.sidebar.objectName() == "settingsSidebar"
            assert dialog.sidebar.width() == 190
            assert dialog.brand_tile.objectName() == "brandTile"
            assert not dialog.brand_tile.pixmap().isNull()
            assert dialog.footer.objectName() == "settingsFooter"
            assert dialog.preview_card.objectName() == "previewCard"
            assert dialog.preview_card.isAncestorOf(dialog.template_preview_label)
            assert dialog.template_preview_label.accessibleName()
            assert dialog.nav_list.accessibleName()
            assert dialog.stack.accessibleName()
            assert dialog.save_button.isDefault() is True
            assert dialog.cancel_button.accessibleDescription()
            assert dialog.apply_button.accessibleDescription()
            assert dialog.save_button.accessibleDescription()
            assert dialog.cancel_button.nextInFocusChain() is dialog.apply_button
            assert dialog.apply_button.nextInFocusChain() is dialog.save_button
            for index in range(dialog.stack.count()):
                page_scroll = dialog.stack.widget(index)
                assert isinstance(page_scroll, QScrollArea)
                assert page_scroll.accessibleName()
        finally:
            dialog.deleteLater()

    def test_form_labels_left_aligned(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            nss_group = dialog.findChild(QGroupBox, "nssGroup")
            assert nss_group is not None
            form = nss_group.layout()
            assert isinstance(form, QFormLayout)
            assert bool(form.labelAlignment() & Qt.AlignmentFlag.AlignLeft)
            assert not bool(form.labelAlignment() & Qt.AlignmentFlag.AlignRight)
        finally:
            dialog.deleteLater()

    def test_dry_run_label_and_language_caption(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(dry_run=True)
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert "Dry-run is controlled by PDFSIGNER_DRY_RUN" in dialog.dry_run_label.text()
            assert "enabled" in dialog.dry_run_label.text()
            assert dialog.language_restart_label.text() == "Restart required for language changes"
        finally:
            dialog.deleteLater()

    def test_browse_buttons_update_paths(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            nss_dir = tmp_path / "nss"
            nss_dir.mkdir()
            image = tmp_path / "signature.png"
            image.write_bytes(b"png")
            monkeypatch.setattr(
                sd.QFileDialog,
                "getExistingDirectory",
                lambda *args, **kwargs: str(nss_dir),
            )
            monkeypatch.setattr(
                sd.QFileDialog,
                "getOpenFileName",
                lambda *args, **kwargs: (str(image), "Images (*.png)"),
            )
            dialog.nss_browse_button.click()
            assert dialog.nss_path_edit.text() == str(nss_dir)
            dialog.signature_image_browse_button.click()
            assert dialog.signature_image_edit.text() == str(image)
        finally:
            dialog.deleteLater()


class TestSettingsCollectUpdates:
    def test_required_keys_and_types(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            updates = dialog.collect_updates()
            assert REQUIRED_UPDATE_KEYS.issubset(updates)
            assert set(updates).issubset(Settings.model_fields)
            assert isinstance(updates["nss_db_path"], Path)
            assert isinstance(updates["tsa_url"], str)
            assert updates["tsa_username"] is None
            assert updates["tsa_password"] is None
            assert updates["signature_image_path"] is None
            assert updates["signature_template"] == ""
            assert updates["default_page"] == "last"
            assert updates["qr_position"] == "left"
            assert updates["theme"] == "system"
            assert updates["language"] == ""
            assert updates["log_level"] == "INFO"
            assert updates["eidas_eutl_territories"] == []
            assert updates["seal_default_type"] == "advanced"
            assert updates["seal_appearance"] == "stamp"
            for key in (
                "default_visible",
                "qr_enabled",
                "pin_cache_enabled",
                "recent_files_enabled",
                "system_notifications_enabled",
                "output_overwrite",
                "validation_use_system_trust_store",
                "validation_allow_network",
                "ltv_enabled",
                "ltv_fail_open",
                "ltv_prefer_ocsp",
                "audit_enabled",
                "fips_mode_enabled",
                "fips_strict_mode",
                "healthcare_mode",
                "encryption_store_in_keyring",
                "argentine_compliance_enabled",
                "eidas_enabled",
                "remote_signing_enabled",
                "seal_enabled",
            ):
                assert isinstance(updates[key], bool), key
            for key in (
                "signature_width_mm",
                "signature_height_mm",
                "pin_cache_timeout_seconds",
                "recent_files_limit",
                "validation_network_timeout",
                "ltv_ocsp_timeout",
                "ltv_crl_timeout",
                "audit_retention_days",
                "healthcare_session_timeout_minutes",
                "healthcare_max_sessions",
                "healthcare_emergency_duration_hours",
                "eidas_cache_days",
                "remote_signing_timeout",
            ):
                assert isinstance(updates[key], int), key
        finally:
            dialog.deleteLater()

    def test_widget_values_are_collected_exactly(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            image = tmp_path / "sig.png"
            image.write_bytes(b"123")
            dialog.nss_path_edit.setText(str(tmp_path / "nss"))
            dialog.tsa_url_edit.setText("https://example.test/tsa")
            dialog.tsa_username_edit.setText("alice")
            dialog.tsa_password_edit.setText("s3cret")
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            dialog.language_combo.setCurrentIndex(dialog.language_combo.findData("es"))
            dialog.log_level_combo.setCurrentIndex(dialog.log_level_combo.findData("DEBUG"))
            dialog.recent_files_check.setChecked(False)
            dialog.recent_files_limit_spin.setValue(25)
            dialog.notifications_check.setChecked(False)
            dialog.default_visible_check.setChecked(True)
            dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("all"))
            dialog.signature_width_spin.setValue(72)
            dialog.signature_height_spin.setValue(33)
            dialog.qr_enabled_check.setChecked(True)
            dialog.qr_position_combo.setCurrentIndex(dialog.qr_position_combo.findData("right"))
            dialog.signature_image_edit.setText(str(image))
            dialog.signature_reason_edit.setText("Approved")
            dialog.signature_location_edit.setText("CABA")
            dialog.signature_contact_edit.setText("a@example.test")
            dialog.output_suffix_edit.setText("_ok")
            dialog.output_overwrite_check.setChecked(True)
            dialog.pin_cache_check.setChecked(True)
            dialog.pin_cache_timeout_spin.setValue(600)
            dialog.validation_allow_network_check.setChecked(True)
            dialog.validation_revocation_mode_combo.setCurrentIndex(
                dialog.validation_revocation_mode_combo.findData("hard-fail")
            )
            dialog.validation_network_timeout_spin.setValue(20)
            dialog.ltv_ocsp_timeout_spin.setValue(15)
            dialog.ltv_crl_timeout_spin.setValue(45)
            dialog.audit_retention_spin.setValue(365)
            dialog.fips_mode_check.setChecked(True)
            dialog.healthcare_mode_check.setChecked(True)
            dialog.healthcare_session_timeout_spin.setValue(20)
            dialog.healthcare_max_sessions_spin.setValue(5)
            dialog.healthcare_emergency_duration_spin.setValue(8)
            dialog.healthcare_emergency_approval_check.setChecked(False)
            dialog.encryption_hipaa_check.setChecked(True)
            dialog.encryption_strength_combo.setCurrentIndex(
                dialog.encryption_strength_combo.findData("aes128")
            )
            dialog.encryption_keyring_check.setChecked(False)
            dialog.encryption_allow_print_check.setChecked(False)
            dialog.encryption_allow_copy_check.setChecked(True)
            dialog.encryption_output_suffix_edit.setText("_enc")
            dialog.argentine_enabled_check.setChecked(True)
            dialog.argentine_strict_check.setChecked(True)
            dialog.eidas_enabled_check.setChecked(True)
            dialog.eidas_enforce_qualified_check.setChecked(True)
            dialog.eidas_validation_mode_combo.setCurrentIndex(
                dialog.eidas_validation_mode_combo.findData("offline")
            )
            dialog.eidas_cache_days_spin.setValue(14)
            dialog.eidas_auto_update_check.setChecked(False)
            dialog.remote_signing_enabled_check.setChecked(True)
            dialog.remote_signing_timeout_spin.setValue(45)
            dialog.remote_signing_verify_ssl_check.setChecked(False)
            dialog.seal_enabled_check.setChecked(True)
            dialog.seal_type_combo.setCurrentIndex(dialog.seal_type_combo.findData("qualified"))
            dialog.seal_appearance_combo.setCurrentIndex(
                dialog.seal_appearance_combo.findData("banner")
            )
            dialog.seal_include_timestamp_check.setChecked(False)

            updates = dialog.collect_updates()
            assert updates["nss_db_path"] == tmp_path / "nss"
            assert updates["tsa_url"] == "https://example.test/tsa"
            assert updates["tsa_username"] == "alice"
            assert updates["tsa_password"] == "s3cret"  # noqa: S105
            assert updates["theme"] == "dark"
            assert updates["language"] == "es"
            assert updates["log_level"] == "DEBUG"
            assert updates["recent_files_enabled"] is False
            assert updates["recent_files_limit"] == 25
            assert updates["system_notifications_enabled"] is False
            assert updates["default_visible"] is True
            assert updates["default_page"] == "all"
            assert updates["signature_width_mm"] == 72
            assert updates["signature_height_mm"] == 33
            assert updates["qr_enabled"] is True
            assert updates["qr_position"] == "right"
            assert updates["signature_image_path"] == image
            assert updates["default_signature_reason"] == "Approved"
            assert updates["default_signature_location"] == "CABA"
            assert updates["default_signature_contact"] == "a@example.test"
            assert updates["output_suffix"] == "_ok"
            assert updates["output_overwrite"] is True
            assert updates["pin_cache_enabled"] is True
            assert updates["pin_cache_timeout_seconds"] == 600
            assert updates["validation_allow_network"] is True
            assert updates["validation_revocation_mode"] == "hard-fail"
            assert updates["validation_network_timeout"] == 20
            assert updates["ltv_ocsp_timeout"] == 15
            assert updates["ltv_crl_timeout"] == 45
            assert updates["audit_retention_days"] == 365
            assert updates["fips_mode_enabled"] is True
            assert updates["healthcare_mode"] is True
            assert updates["healthcare_session_timeout_minutes"] == 20
            assert updates["healthcare_max_sessions"] == 5
            assert updates["healthcare_emergency_duration_hours"] == 8
            assert updates["healthcare_emergency_require_approval"] is False
            assert updates["encryption_hipaa_mode"] is True
            assert updates["encryption_default_strength"] == "aes128"
            assert updates["encryption_store_in_keyring"] is False
            assert updates["encryption_default_allow_print"] is False
            assert updates["encryption_default_allow_copy"] is True
            assert updates["encryption_output_suffix"] == "_enc"
            assert updates["argentine_compliance_enabled"] is True
            assert updates["argentine_strict_mode"] is True
            assert updates["eidas_enabled"] is True
            assert updates["eidas_enforce_qualified"] is True
            assert updates["eidas_validation_mode"] == "offline"
            assert updates["eidas_cache_days"] == 14
            assert updates["eidas_auto_update"] is False
            assert updates["remote_signing_enabled"] is True
            assert updates["remote_signing_timeout"] == 45
            assert updates["remote_signing_verify_ssl"] is False
            assert updates["seal_enabled"] is True
            assert updates["seal_default_type"] == "qualified"
            assert updates["seal_appearance"] == "banner"
            assert updates["seal_include_timestamp"] is False

            # Clearing credentials must be persisted as removal (None).
            dialog.tsa_username_edit.setText("")
            dialog.tsa_password_edit.setText("")
            cleared = dialog.collect_updates()
            assert cleared["tsa_username"] is None
            assert cleared["tsa_password"] is None
        finally:
            dialog.deleteLater()


class TestSettingsGeneral:
    def test_tsa_presets_fill_custom_keeps_and_local_clears(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.tsa_preset_combo.setCurrentIndex(1)
            assert dialog.tsa_url_edit.text() == "https://freetsa.org/tsr"

            dialog.tsa_preset_combo.setCurrentIndex(2)
            assert dialog.tsa_url_edit.text() == "http://timestamp.digicert.com"

            custom_index = len(sd.tsa_preset_options()) - 1
            dialog.tsa_preset_combo.setCurrentIndex(custom_index)
            assert dialog.tsa_url_edit.text() == "http://timestamp.digicert.com"
            dialog.tsa_url_edit.setText("https://custom.example/tsa")
            dialog.tsa_preset_combo.setCurrentIndex(custom_index)
            assert dialog.tsa_url_edit.text() == "https://custom.example/tsa"

            dialog.tsa_preset_combo.setCurrentIndex(0)
            assert dialog.tsa_url_edit.text() == ""

            # Selecting a preset from a configured URL on open.
        finally:
            dialog.deleteLater()

        settings = _isolated_settings(tsa_url="http://tsa.izenpe.com")
        dialog2 = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog2.tsa_preset_combo.currentIndex() == 5
            unknown = _isolated_settings(tsa_url="https://unknown.example/tsa")
            dialog3 = _make_dialog(monkeypatch, tmp_path, settings=unknown)
            try:
                assert dialog3.tsa_preset_combo.currentIndex() == custom_index
            finally:
                dialog3.deleteLater()
        finally:
            dialog2.deleteLater()

    def test_password_echo_toggle(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(
            tsa_username="bob",
            tsa_password="hunter2",  # noqa: S106
        )
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog.tsa_username_edit.text() == "bob"
            assert dialog.tsa_password_edit.text() == "hunter2"
            assert dialog.tsa_password_edit.echoMode() == dialog.tsa_password_edit.EchoMode.Password
            dialog.tsa_password_toggle.setChecked(True)
            assert dialog.tsa_password_edit.echoMode() == dialog.tsa_password_edit.EchoMode.Normal
            dialog.tsa_password_toggle.setChecked(False)
            assert dialog.tsa_password_edit.echoMode() == dialog.tsa_password_edit.EchoMode.Password
        finally:
            dialog.deleteLater()


class TestSettingsSignatureTemplates:
    def test_template_preview_and_user_only_actions(self, qapp, monkeypatch, tmp_path):
        monkeypatch.setattr(
            sd,
            "list_all_templates",
            lambda: [("default", "builtin"), ("my_card", "user")],
        )
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            values = [
                dialog.template_combo.itemData(index)
                for index in range(dialog.template_combo.count())
            ]
            assert values == ["", "default", "my_card"]
            assert dialog.template_combo.currentIndex() == 0
            assert dialog.template_preview_label.text() == "Text-only signature stamp"
            assert dialog.edit_template_button.isEnabled() is False
            assert dialog.delete_template_button.isEnabled() is False
            assert dialog.create_template_button.isEnabled() is True

            default_index = dialog.template_combo.findData("default")
            dialog.template_combo.setCurrentIndex(default_index)
            assert dialog.edit_template_button.isEnabled() is False
            assert dialog.delete_template_button.isEnabled() is False
            assert dialog.template_preview_label.text() == ""
            assert not dialog.template_preview_label.pixmap().isNull()

            user_index = dialog.template_combo.findData("my_card")
            dialog.template_combo.setCurrentIndex(user_index)
            assert dialog.edit_template_button.isEnabled() is True
            assert dialog.delete_template_button.isEnabled() is True
            # Missing user template must not crash the preview.
            assert dialog.template_preview_label.text() == "Text-only signature stamp"
        finally:
            dialog.deleteLater()

    def test_import_and_delete_template_actions(self, qapp, monkeypatch, tmp_path):
        available: list[tuple[str, str]] = [("default", "builtin")]
        imported = Template(
            name="imported_card",
            description="Imported",
            layers=[Layer(type="background", color="#ffffff")],
        )
        saved: list[Template] = []
        deleted: list[str] = []

        def fake_list() -> list[tuple[str, str]]:
            return list(available)

        def fake_save(template: Template) -> Path:
            saved.append(template)
            if (template.name, "user") not in available:
                available.append((template.name, "user"))
            return tmp_path / f"{template.name}.json"

        def fake_delete(name: str) -> bool:
            deleted.append(name)
            available[:] = [entry for entry in available if entry[0] != name]
            return True

        monkeypatch.setattr(sd, "list_all_templates", fake_list)
        monkeypatch.setattr(sd, "save_user_template", fake_save)
        monkeypatch.setattr(sd, "delete_user_template", fake_delete)
        template_file = tmp_path / "imported_card.json"
        template_file.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(
            sd.QFileDialog,
            "getOpenFileName",
            lambda *args, **kwargs: (str(template_file), "JSON files (*.json)"),
        )
        monkeypatch.setattr(sd, "validate_template_file", lambda path: [])
        monkeypatch.setattr(sd, "load_template_from_path", lambda path: imported)

        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.import_template_button.click()
            assert [template.name for template in saved] == ["imported_card"]
            assert dialog.template_combo.currentData() == "imported_card"
            assert dialog.edit_template_button.isEnabled() is True
            assert dialog.delete_template_button.isEnabled() is True
            assert "imported successfully" in dialog.template_status_label.text()

            monkeypatch.setattr(
                sd.QMessageBox,
                "question",
                lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
            )
            dialog.delete_template_button.click()
            assert deleted == ["imported_card"]
            assert dialog.template_combo.currentIndex() == 0
            assert dialog.template_combo.currentData() == ""
            assert dialog.edit_template_button.isEnabled() is False
            assert "deleted" in dialog.template_status_label.text()
        finally:
            dialog.deleteLater()

    def test_invalid_import_shows_error_without_saving(self, qapp, monkeypatch, tmp_path):
        saved: list[Template] = []
        monkeypatch.setattr(sd, "list_all_templates", lambda: [("default", "builtin")])
        monkeypatch.setattr(sd, "save_user_template", lambda template: saved.append(template))
        monkeypatch.setattr(
            sd.QFileDialog,
            "getOpenFileName",
            lambda *args, **kwargs: (str(tmp_path / "bad.json"), "JSON"),
        )
        monkeypatch.setattr(sd, "validate_template_file", lambda path: ["name: bad format"])
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.import_template_button.click()
            assert saved == []
            assert "Invalid template" in dialog.template_status_label.text()
            assert "bad format" in dialog.template_status_label.text()
        finally:
            dialog.deleteLater()


class TestSettingsCompliance:
    def test_argentina_preset_updates_widgets_without_saving(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "missing_config.toml"
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.argentine_enabled_check.setChecked(False)
            dialog.argentine_strict_check.setChecked(True)
            dialog.ltv_enabled_check.setChecked(False)
            dialog.ltv_fail_open_check.setChecked(False)
            dialog.ltv_prefer_ocsp_check.setChecked(False)
            dialog.archive_ts_enabled_check.setChecked(False)
            dialog.archive_ts_auto_check.setChecked(True)
            dialog.fips_mode_check.setChecked(False)
            dialog.fips_strict_check.setChecked(True)
            dialog.audit_enabled_check.setChecked(False)
            dialog.audit_retention_spin.setValue(30)

            dialog.argentina_preset_button.click()

            assert dialog.argentine_enabled_check.isChecked() is True
            assert dialog.argentine_strict_check.isChecked() is False
            assert dialog.ltv_enabled_check.isChecked() is True
            assert dialog.ltv_fail_open_check.isChecked() is True
            assert dialog.ltv_prefer_ocsp_check.isChecked() is True
            assert dialog.archive_ts_enabled_check.isChecked() is True
            assert dialog.archive_ts_auto_check.isChecked() is False
            assert dialog.fips_mode_check.isChecked() is True
            assert dialog.fips_strict_check.isChecked() is False
            assert dialog.audit_enabled_check.isChecked() is True
            assert dialog.audit_retention_spin.value() == 365
            assert (
                dialog.argentina_preset_status_label.text()
                == "Preset applied — click Save to persist"
            )
            assert not config_path.exists()
        finally:
            dialog.deleteLater()

    def test_eidas_territories_empty_all_and_partial_semantics(self, qapp, monkeypatch, tmp_path):
        assert len(EU_EEA_TERRITORIES) == 30
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert len(dialog.eidas_territory_checks) == 30
            assert all(check.isChecked() for check in dialog.eidas_territory_checks.values())
            assert dialog.eidas_territories_label.text() == "All territories selected"
            assert dialog.collect_updates()["eidas_eutl_territories"] == []

            dialog.eidas_territory_checks["ES"].setChecked(False)
            assert "29 of 30 selected" in dialog.eidas_territories_label.text()
            partially_selected = dialog.collect_updates()["eidas_eutl_territories"]
            assert len(partially_selected) == 29
            assert "ES" not in partially_selected

            dialog.eidas_territory_checks["ES"].setChecked(True)
            assert dialog.eidas_territories_label.text() == "All territories selected"
            assert dialog.collect_updates()["eidas_eutl_territories"] == []

            for check in dialog.eidas_territory_checks.values():
                check.setChecked(False)
            assert dialog.eidas_territories_label.text() == "All territories selected"
            assert dialog.collect_updates()["eidas_eutl_territories"] == []

            dialog.eidas_territory_checks["ES"].setChecked(True)
            dialog.eidas_territory_checks["DE"].setChecked(True)
            assert "2 of 30 selected" in dialog.eidas_territories_label.text()
            assert dialog.collect_updates()["eidas_eutl_territories"] == ["DE", "ES"]
        finally:
            dialog.deleteLater()

    def test_eidas_loaded_territory_subset(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(eidas_eutl_territories=["DE", "FR"])
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            checked = {
                code for code, check in dialog.eidas_territory_checks.items() if check.isChecked()
            }
            assert checked == {"DE", "FR"}
            assert dialog.eidas_territories_label.text() == "2 of 30 selected"
            assert dialog.collect_updates()["eidas_eutl_territories"] == ["DE", "FR"]
        finally:
            dialog.deleteLater()

    def test_remote_signing_preset_fills_urls(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            swisscom_index = dialog.remote_signing_preset_combo.findData("swisscom")
            assert swisscom_index >= 0
            dialog.remote_signing_preset_combo.setCurrentIndex(swisscom_index)
            preset = QTSP_PRESETS["swisscom"]
            assert dialog.remote_signing_service_edit.text() == preset.service_url
            assert dialog.remote_signing_authorize_edit.text() == preset.authorize_url
            assert dialog.remote_signing_token_edit.text() == preset.token_url

            custom_index = dialog.remote_signing_preset_combo.findData("custom")
            assert custom_index >= 0
            dialog.remote_signing_preset_combo.setCurrentIndex(custom_index)
            dialog.remote_signing_service_edit.setText("https://my.qtsp/api")
            dialog.remote_signing_preset_combo.setCurrentIndex(custom_index)
            assert dialog.remote_signing_service_edit.text() == "https://my.qtsp/api"
            updates = dialog.collect_updates()
            assert updates["remote_signing_qtsp_preset"] == "custom"
            assert updates["remote_signing_service_url"] == "https://my.qtsp/api"
        finally:
            dialog.deleteLater()


class TestSettingsPersistence:
    def test_save_persists_preserves_unrelated_and_applies_theme(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "# user comment\n"
            'unrelated_key = "keep me"\n'
            'theme = "light"\n'
            'tsa_username = "old-user"\n'
            'tsa_password = "old-pass"\n',
            encoding="utf-8",
        )
        dialog = SettingsDialog(config_path=config_path)
        try:
            assert dialog.theme_combo.currentData() == "light"
            assert dialog.tsa_username_edit.text() == "old-user"
            assert dialog.tsa_password_edit.text() == "old-pass"

            dialog.nss_path_edit.setText(str(tmp_path / "nss"))
            dialog.tsa_url_edit.setText("https://example.test/tsa")
            dialog.tsa_username_edit.setText("")
            dialog.tsa_password_edit.setText("")
            theme_calls: list[tuple[object, str]] = []
            monkeypatch.setattr(
                sd,
                "apply_theme",
                lambda app, theme: theme_calls.append((app, theme)),
            )
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            # Live preview applies the new theme immediately.
            assert theme_calls == [(QApplication.instance(), "dark")]
            dialog.language_combo.setCurrentIndex(dialog.language_combo.findData("es"))
            dialog.log_level_combo.setCurrentIndex(dialog.log_level_combo.findData("WARNING"))
            dialog.output_suffix_edit.setText("_signed_ok")

            reloaded = _isolated_settings(theme="dark", language="es", log_level="WARNING")
            reload_calls: list[bool] = []

            def fake_reload() -> Settings:
                reload_calls.append(True)
                return reloaded

            monkeypatch.setattr(sd, "reload_settings", fake_reload)
            emitted: list[object] = []
            dialog.settings_saved.connect(emitted.append)

            assert dialog.save() is True
            assert reload_calls == [True]
            assert emitted == [reloaded]
            assert dialog.status_label.text() == "Settings saved"
            assert theme_calls == [(QApplication.instance(), "dark")]
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True

            content = config_path.read_text(encoding="utf-8")
            assert "# user comment" in content
            assert 'unrelated_key = "keep me"' in content
            assert "tsa_username" not in content
            assert "tsa_password" not in content
            parsed = tomllib.loads(content)
            assert parsed["unrelated_key"] == "keep me"
            assert parsed["nss_db_path"] == str(tmp_path / "nss")
            assert parsed["tsa_url"] == "https://example.test/tsa"
            assert parsed["theme"] == "dark"
            assert parsed["language"] == "es"
            assert parsed["log_level"] == "WARNING"
            assert parsed["output_suffix"] == "_signed_ok"
        finally:
            dialog.deleteLater()

    def test_save_clears_existing_tsa_credentials(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            'tsa_username = "old"\ntsa_password = "secret"\nunrelated_key = "keep"\n',
            encoding="utf-8",
        )
        dialog = SettingsDialog(config_path=config_path)
        try:
            dialog.tsa_username_edit.setText("")
            dialog.tsa_password_edit.setText("")
            monkeypatch.setattr(sd, "reload_settings", lambda: _isolated_settings())
            monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
            assert dialog.save() is True
            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            assert "tsa_username" not in parsed
            assert "tsa_password" not in parsed
            assert parsed["unrelated_key"] == "keep"
        finally:
            dialog.deleteLater()

    def test_save_error_shows_critical_and_keeps_open(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        critical_calls: list[tuple[object, ...]] = []
        try:

            def fail_update(*args: object, **kwargs: object) -> Path:
                raise OSError("read-only filesystem")

            monkeypatch.setattr(sd.settings_store, "update_config_file", fail_update)
            monkeypatch.setattr(
                sd.QMessageBox,
                "critical",
                lambda *args, **kwargs: critical_calls.append(args),
            )
            assert dialog.save() is False
            assert len(critical_calls) == 1
            assert "Failed to save settings" in dialog.status_label.text()
            assert dialog.result() != QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()

    def test_save_button_accepts_apply_stays_and_cancel_does_not_save(
        self, qapp, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(sd, "get_settings", lambda: _isolated_settings())
        monkeypatch.setattr(sd, "reload_settings", lambda: _isolated_settings())
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)

        save_config = tmp_path / "save.toml"
        save_dialog = SettingsDialog(config_path=save_config)
        try:
            save_dialog.save_button.click()
            assert save_dialog.result() == QDialog.DialogCode.Accepted
            assert save_config.exists()
        finally:
            save_dialog.deleteLater()

        apply_config = tmp_path / "apply.toml"
        apply_dialog = SettingsDialog(config_path=apply_config)
        try:
            apply_dialog.apply_button.click()
            assert apply_dialog.result() != QDialog.DialogCode.Accepted
            assert apply_dialog.status_label.text() == "Settings saved"
            assert apply_config.exists()
        finally:
            apply_dialog.deleteLater()

        cancel_config = tmp_path / "cancel.toml"
        cancel_dialog = SettingsDialog(config_path=cancel_config)
        try:
            cancel_dialog.show()
            cancel_dialog.cancel_button.click()
            assert cancel_dialog.result() == QDialog.DialogCode.Rejected
            assert not cancel_config.exists()
        finally:
            cancel_dialog.deleteLater()

    def test_dialog_loads_existing_config_values_without_home_config(
        self, qapp, monkeypatch, tmp_path
    ):
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            'theme = "dark"\n'
            'language = "fr"\n'
            'log_level = "ERROR"\n'
            "pin_cache_enabled = false\n"
            "recent_files_limit = 42\n"
            "healthcare_mode = true\n",
            encoding="utf-8",
        )
        dialog = SettingsDialog(config_path=config_path)
        try:
            assert dialog.theme_combo.currentData() == "dark"
            assert dialog.language_combo.currentData() == "fr"
            assert dialog.log_level_combo.currentData() == "ERROR"
            assert dialog.pin_cache_check.isChecked() is False
            assert dialog.recent_files_limit_spin.value() == 42
            assert dialog.healthcare_mode_check.isChecked() is True
            updates = dialog.collect_updates()
            assert updates["theme"] == "dark"
            assert updates["language"] == "fr"
            assert updates["log_level"] == "ERROR"
            assert updates["healthcare_mode"] is True
            assert updates["recent_files_limit"] == 42
        finally:
            dialog.deleteLater()


class TestSettingsSearchAndCards:
    def test_search_field_cards_nav_icons_and_footer(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.search_edit.objectName() == "settingsSearch"
            assert dialog.search_edit.accessibleName() == "Search settings"
            assert dialog.search_edit.placeholderText() == "Search settings"
            assert dialog.search_edit.isClearButtonEnabled() is True
            assert dialog.search_action is not None
            assert dialog.search_action.icon().isNull() is False

            assert dialog.dirty_label.text() == "Unsaved changes"
            assert dialog.dirty_label.isHidden() is True

            assert dialog.reset_button.text() == "Restore defaults"
            assert dialog.reset_button.objectName() == "ghostButton"
            assert dialog.reset_button.icon().isNull() is False

            assert "No settings match" in dialog.no_results_label.text()
            assert dialog.no_results_label.isVisibleTo(dialog) is False
            assert dialog.stack.count() == 5

            for index in range(dialog.nav_list.count()):
                assert dialog.nav_list.item(index).icon().isNull() is False
            for button in (
                dialog.nss_browse_button,
                dialog.signature_image_browse_button,
                dialog.import_template_button,
                dialog.create_template_button,
                dialog.edit_template_button,
                dialog.delete_template_button,
                dialog.tsa_password_toggle,
                dialog.reset_button,
            ):
                assert button.icon().isNull() is False

            assert dialog.findChildren(QWidget, "settingRow")
            assert dialog.findChildren(QLabel, "settingHelp")
        finally:
            dialog.deleteLater()

    def test_search_filters_rows_groups_and_nav(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.show()
            dialog.search_edit.setText("tsa")
            qapp.processEvents()
            assert dialog.stack.currentIndex() == 0
            assert dialog.tsa_url_edit.isVisible()
            assert dialog.tsa_preset_combo.isVisible()
            assert dialog.tsa_username_edit.isVisible()
            assert dialog.tsa_password_edit.isVisible()
            assert not dialog.nss_path_edit.isVisible()
            assert not dialog.theme_combo.isVisible()
            assert dialog.nav_list.item(0).isHidden() is False
            # Fallback archive TSA URLs are also part of the TSA settings.
            assert dialog.nav_list.item(2).isHidden() is False
            assert dialog.nav_list.item(1).isHidden() is True
            assert dialog.nav_list.item(3).isHidden() is True
            assert dialog.nav_list.item(4).isHidden() is True
            nss_group = dialog.findChild(QGroupBox, "nssGroup")
            appearance_group = dialog.findChild(QGroupBox, "appearanceGroup")
            tsa_group = dialog.findChild(QGroupBox, "tsaGroup")
            assert nss_group is not None and nss_group.isHidden()
            assert appearance_group is not None and appearance_group.isHidden()
            assert tsa_group is not None and not tsa_group.isHidden()
            assert not dialog.no_results_label.isVisible()

            dialog.search_edit.setText("revocation")
            qapp.processEvents()
            assert dialog.stack.currentIndex() == 2
            assert dialog.nav_list.item(2).isHidden() is False
            assert dialog.nav_list.item(0).isHidden() is True
            assert dialog.validation_revocation_mode_combo.isVisible()
            assert not dialog.pin_cache_check.isVisible()

            dialog.search_edit.setText("signature template")
            qapp.processEvents()
            assert dialog.stack.currentIndex() == 1
            template_group = dialog.findChild(QGroupBox, "signatureTemplateGroup")
            metadata_group = dialog.findChild(QGroupBox, "signatureMetadataGroup")
            assert template_group is not None and not template_group.isHidden()
            assert metadata_group is not None and metadata_group.isHidden()
            assert dialog.template_combo.isVisible()

            dialog.search_edit.setText("")
            qapp.processEvents()
            for index in range(5):
                assert dialog.nav_list.item(index).isHidden() is False
            for group_name in (
                "nssGroup",
                "appearanceGroup",
                "tsaGroup",
                "signatureTemplateGroup",
                "signatureMetadataGroup",
            ):
                group = dialog.findChild(QGroupBox, group_name)
                assert group is not None and not group.isHidden()
            dialog.nav_list.setCurrentRow(0)
            qapp.processEvents()
            assert dialog.nss_path_edit.isVisible()
            assert dialog.theme_combo.isVisible()
            dialog.nav_list.setCurrentRow(1)
            qapp.processEvents()
            assert dialog.template_combo.isVisible()
            assert not dialog.no_results_label.isVisible()
            assert dialog.stack.count() == 5
        finally:
            dialog.deleteLater()

    def test_search_is_case_and_diacritic_insensitive(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.show()
            dialog.recent_files_check.setText("Sesión de archivos")
            dialog.search_edit.setText("sesion")
            qapp.processEvents()
            assert dialog.recent_files_check.isVisible()
            assert not dialog.nss_path_edit.isVisible()

            dialog.recent_files_check.setText("Sesion de archivos")
            dialog.search_edit.setText("SESIÓN")
            qapp.processEvents()
            assert dialog.recent_files_check.isVisible()
            assert sd._normalize_search_text("Sesión") == "sesion"
        finally:
            dialog.deleteLater()

    def test_search_no_results_state_and_recovery(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.show()
            dialog.search_edit.setText("zzz-no-such-setting")
            qapp.processEvents()
            assert dialog.no_results_label.isVisible()
            assert "No settings match" in dialog.no_results_label.text()
            assert all(dialog.nav_list.item(i).isHidden() for i in range(5))
            assert dialog.stack.count() == 5
            assert not dialog.nss_path_edit.isVisible()

            dialog.search_edit.setText("")
            qapp.processEvents()
            assert not dialog.no_results_label.isVisible()
            assert all(not dialog.nav_list.item(i).isHidden() for i in range(5))
            assert dialog.nss_path_edit.isVisible()
            assert dialog.stack.count() == 5
        finally:
            dialog.deleteLater()


class TestSettingsDependencies:
    def test_tsa_local_disables_endpoint_rows(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.tsa_preset_combo.currentData() == ""
            assert dialog.tsa_url_edit.isEnabled() is False
            assert dialog.tsa_username_edit.isEnabled() is False
            assert dialog.tsa_password_edit.isEnabled() is False
            assert dialog.tsa_password_toggle.isEnabled() is False
            for widget in (
                dialog.tsa_url_edit,
                dialog.tsa_username_edit,
                dialog.tsa_password_edit,
            ):
                row = _row_for(widget)
                assert row is not None
                assert row.isEnabled() is False

            dialog.tsa_preset_combo.setCurrentIndex(1)
            assert dialog.tsa_url_edit.isEnabled() is True
            assert dialog.tsa_username_edit.isEnabled() is True
            assert dialog.tsa_password_edit.isEnabled() is True
            assert dialog.tsa_password_toggle.isEnabled() is True
            url_row = _row_for(dialog.tsa_url_edit)
            assert url_row is not None and url_row.isEnabled() is True

            dialog.tsa_preset_combo.setCurrentIndex(0)
            assert dialog.tsa_url_edit.isEnabled() is False
            assert dialog.tsa_url_edit.text() == ""
        finally:
            dialog.deleteLater()

    def test_general_signature_and_security_dependencies(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.recent_files_check.setChecked(False)
            assert dialog.recent_files_limit_spin.isEnabled() is False
            dialog.recent_files_check.setChecked(True)
            assert dialog.recent_files_limit_spin.isEnabled() is True

            dialog.qr_enabled_check.setChecked(False)
            assert dialog.qr_position_combo.isEnabled() is False
            dialog.qr_enabled_check.setChecked(True)
            assert dialog.qr_position_combo.isEnabled() is True

            dialog.pin_cache_check.setChecked(False)
            assert dialog.pin_cache_timeout_spin.isEnabled() is False
            dialog.pin_cache_check.setChecked(True)
            assert dialog.pin_cache_timeout_spin.isEnabled() is True

            dialog.validation_allow_network_check.setChecked(False)
            assert dialog.validation_network_timeout_spin.isEnabled() is False
            # Disabled controls still keep and collect their values.
            dialog.validation_network_timeout_spin.setValue(25)
            assert dialog.collect_updates()["validation_network_timeout"] == 25
            dialog.validation_allow_network_check.setChecked(True)
            assert dialog.validation_network_timeout_spin.isEnabled() is True

            dialog.ltv_enabled_check.setChecked(False)
            ltv_controls = (
                dialog.ltv_fail_open_check,
                dialog.ltv_ocsp_timeout_spin,
                dialog.ltv_crl_timeout_spin,
                dialog.ltv_prefer_ocsp_check,
            )
            assert all(not control.isEnabled() for control in ltv_controls)
            dialog.ltv_enabled_check.setChecked(True)
            assert all(control.isEnabled() for control in ltv_controls)

            dialog.archive_ts_enabled_check.setChecked(False)
            assert dialog.archive_ts_auto_check.isEnabled() is False
            dialog.archive_ts_enabled_check.setChecked(True)
            assert dialog.archive_ts_auto_check.isEnabled() is True

            dialog.fips_mode_check.setChecked(False)
            assert dialog.fips_strict_check.isEnabled() is False
            dialog.fips_mode_check.setChecked(True)
            assert dialog.fips_strict_check.isEnabled() is True

            dialog.audit_enabled_check.setChecked(False)
            assert dialog.audit_retention_spin.isEnabled() is False
            dialog.audit_enabled_check.setChecked(True)
            assert dialog.audit_retention_spin.isEnabled() is True
        finally:
            dialog.deleteLater()

    def test_healthcare_and_encryption_dependencies(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.healthcare_mode_check.setChecked(False)
            healthcare_controls = (
                dialog.healthcare_session_timeout_spin,
                dialog.healthcare_max_sessions_spin,
                dialog.healthcare_emergency_duration_spin,
                dialog.healthcare_emergency_approval_check,
            )
            assert all(not control.isEnabled() for control in healthcare_controls)
            dialog.healthcare_mode_check.setChecked(True)
            assert all(control.isEnabled() for control in healthcare_controls)

            dialog.encryption_hipaa_check.setChecked(False)
            encryption_controls = (
                dialog.encryption_strength_combo,
                dialog.encryption_keyring_check,
                dialog.encryption_allow_print_check,
                dialog.encryption_allow_copy_check,
                dialog.encryption_output_suffix_edit,
            )
            assert all(not control.isEnabled() for control in encryption_controls)
            dialog.encryption_hipaa_check.setChecked(True)
            assert all(control.isEnabled() for control in encryption_controls)
        finally:
            dialog.deleteLater()

    def test_compliance_dependencies(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.argentine_enabled_check.setChecked(False)
            assert dialog.argentine_strict_check.isEnabled() is False
            assert dialog.argentina_preset_button.isEnabled() is True
            dialog.argentine_enabled_check.setChecked(True)
            assert dialog.argentine_strict_check.isEnabled() is True

            dialog.eidas_enabled_check.setChecked(False)
            eidas_controls = (
                dialog.eidas_enforce_qualified_check,
                dialog.eidas_validation_mode_combo,
                dialog.eidas_cache_days_spin,
                dialog.eidas_auto_update_check,
            )
            assert all(not control.isEnabled() for control in eidas_controls)
            assert all(not check.isEnabled() for check in dialog.eidas_territory_checks.values())
            dialog.eidas_enabled_check.setChecked(True)
            assert all(control.isEnabled() for control in eidas_controls)
            assert all(check.isEnabled() for check in dialog.eidas_territory_checks.values())

            dialog.remote_signing_enabled_check.setChecked(False)
            remote_controls = (
                dialog.remote_signing_preset_combo,
                dialog.remote_signing_service_edit,
                dialog.remote_signing_authorize_edit,
                dialog.remote_signing_token_edit,
                dialog.remote_signing_client_id_edit,
                dialog.remote_signing_timeout_spin,
                dialog.remote_signing_verify_ssl_check,
            )
            assert all(not control.isEnabled() for control in remote_controls)
            dialog.remote_signing_enabled_check.setChecked(True)
            assert all(control.isEnabled() for control in remote_controls)

            dialog.seal_enabled_check.setChecked(False)
            seal_controls = (
                dialog.seal_type_combo,
                dialog.seal_appearance_combo,
                dialog.seal_include_timestamp_check,
            )
            assert all(not control.isEnabled() for control in seal_controls)
            dialog.seal_enabled_check.setChecked(True)
            assert all(control.isEnabled() for control in seal_controls)
        finally:
            dialog.deleteLater()


class TestSettingsDirtyResetAndTheme:
    def test_dirty_tracking_save_and_apply(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        monkeypatch.setattr(sd, "get_settings", lambda: _isolated_settings())
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
        monkeypatch.setattr(sd, "reload_settings", lambda: _isolated_settings())
        dialog = SettingsDialog(config_path=config_path)
        try:
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True

            original = dialog.output_suffix_edit.text()
            dialog.output_suffix_edit.setText("_changed")
            assert dialog._is_dirty() is True
            assert dialog.dirty_label.isHidden() is False

            dialog.output_suffix_edit.setText(original)
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True

            dialog.output_suffix_edit.setText("_changed")
            assert dialog.save() is True
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True

            dialog.output_suffix_edit.setText("_changed_again")
            assert dialog._is_dirty() is True
            dialog.apply_button.click()
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True
        finally:
            dialog.deleteLater()

    def test_cancel_with_dirty_asks_confirmation(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        monkeypatch.setattr(sd, "get_settings", lambda: _isolated_settings())
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
        questions: list[tuple[tuple[object, ...], dict[str, object]]] = []
        answers = [QMessageBox.StandardButton.No]

        def fake_question(*args: object, **kwargs: object) -> QMessageBox.StandardButton:
            questions.append((args, kwargs))
            return answers[0]

        monkeypatch.setattr(sd.QMessageBox, "question", fake_question)
        dialog = SettingsDialog(config_path=config_path)
        try:
            dialog.show()
            dialog.output_suffix_edit.setText("_dirty")
            dialog.cancel_button.click()
            assert len(questions) == 1
            assert dialog.isVisible()
            assert not config_path.exists()

            answers[0] = QMessageBox.StandardButton.Yes
            dialog.cancel_button.click()
            assert len(questions) == 2
            assert dialog.result() == QDialog.DialogCode.Rejected
            assert not dialog.isVisible()
            assert not config_path.exists()
        finally:
            dialog.deleteLater()

    def test_cancel_clean_does_not_prompt(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        monkeypatch.setattr(sd, "get_settings", lambda: _isolated_settings())
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
        calls: list[object] = []
        monkeypatch.setattr(
            sd.QMessageBox,
            "question",
            lambda *args, **kwargs: calls.append(args),
        )
        dialog = SettingsDialog(config_path=config_path)
        try:
            dialog.cancel_button.click()
            assert calls == []
            assert dialog.result() == QDialog.DialogCode.Rejected
            assert not config_path.exists()
        finally:
            dialog.deleteLater()

    def test_restore_defaults_current_page_and_not_persisted(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "missing_config.toml"
        settings = _isolated_settings(
            theme="dark",
            log_level="DEBUG",
            recent_files_limit=42,
            signature_width_mm=72,
        )
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog.theme_combo.currentData() == "dark"
            assert dialog.log_level_combo.currentData() == "DEBUG"
            assert dialog.recent_files_limit_spin.value() == 42
            assert dialog.signature_width_spin.value() == 72
            assert dialog._is_dirty() is False

            dialog.reset_button.click()
            defaults = sd._default_settings_values()
            assert dialog.theme_combo.currentData() == defaults["theme"] == "system"
            assert dialog.log_level_combo.currentData() == defaults["log_level"] == "INFO"
            assert dialog.recent_files_limit_spin.value() == defaults["recent_files_limit"]
            assert dialog.tsa_url_edit.text() == ""
            assert dialog.tsa_preset_combo.currentIndex() == 0
            assert dialog.language_combo.currentData() == defaults["language"]
            # Other pages are untouched.
            assert dialog.signature_width_spin.value() == 72
            assert dialog._is_dirty() is True
            assert dialog.dirty_label.isHidden() is False
            assert not config_path.exists()

            dialog.nav_list.setCurrentRow(1)
            dialog.reset_button.click()
            assert dialog.signature_width_spin.value() == defaults["signature_width_mm"] == 50
            assert dialog.signature_height_spin.value() == defaults["signature_height_mm"] == 20
            assert dialog.theme_combo.currentData() == "system"
            assert dialog._is_dirty() is True
            assert not config_path.exists()

            monkeypatch.setattr(
                sd,
                "reload_settings",
                lambda: _isolated_settings(theme="system", log_level="INFO"),
            )
            assert dialog.save() is True
            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            assert parsed["theme"] == "system"
            assert parsed["log_level"] == "INFO"
            assert parsed["signature_width_mm"] == 50
            assert parsed["signature_height_mm"] == 20
            assert dialog._is_dirty() is False

            # Resetting values back to the saved defaults clears dirty.
            dialog.signature_width_spin.setValue(75)
            assert dialog._is_dirty() is True
            dialog.reset_button.click()
            assert dialog.signature_width_spin.value() == 50
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True
        finally:
            dialog.deleteLater()

    def test_restore_defaults_on_default_page_leaves_clean(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog.nav_list.setCurrentRow(1)
            assert dialog._is_dirty() is False
            dialog.reset_button.click()
            assert dialog.signature_width_spin.value() == 50
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True
        finally:
            dialog.deleteLater()

    def test_manual_revert_of_theme_preview_clears_dirty(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings(theme="light"))
        calls: list[str] = []
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: calls.append(theme))
        try:
            assert dialog._is_dirty() is False
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            assert dialog._is_dirty() is True
            assert dialog.dirty_label.isHidden() is False

            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("light"))
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True
            assert calls == ["dark", "light"]
        finally:
            dialog.deleteLater()

    def test_theme_preview_refreshes_search_and_nav_icons(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings(theme="light"))
        calls: list[str] = []
        real_icon = sd.icons.icon

        def fake_icon(name: str, tone: str = "ink", size: int = 18):
            calls.append(name)
            return real_icon(name, tone=tone, size=size)

        monkeypatch.setattr(sd.icons, "icon", fake_icon)
        try:
            calls.clear()
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            assert "search" in calls
            for icon_name in sd._NAV_ICONS:
                assert icon_name in calls
            assert not dialog.search_action.icon().isNull()
            for index in range(dialog.nav_list.count()):
                assert not dialog.nav_list.item(index).icon().isNull()

            calls.clear()
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("light"))
            assert "search" in calls
            for icon_name in sd._NAV_ICONS:
                assert icon_name in calls
        finally:
            dialog.deleteLater()

    def test_theme_preview_live_and_cancel_rolls_back(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings(theme="light"))
        calls: list[tuple[object, str]] = []
        monkeypatch.setattr(
            sd,
            "apply_theme",
            lambda app, theme: calls.append((app, theme)),
        )
        monkeypatch.setattr(
            sd.QMessageBox,
            "question",
            lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
        )
        try:
            dialog.show()
            assert calls == []
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            assert calls == [(QApplication.instance(), "dark")]
            assert dialog._is_dirty() is True
            dialog.cancel_button.click()
            assert calls == [
                (QApplication.instance(), "dark"),
                (QApplication.instance(), "light"),
            ]
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            dialog.deleteLater()

    def test_theme_preview_save_does_not_double_apply(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings(theme="light"))
        calls: list[str] = []
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: calls.append(theme))
        monkeypatch.setattr(
            sd,
            "reload_settings",
            lambda: _isolated_settings(theme="dark"),
        )
        try:
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            assert calls == ["dark"]
            assert dialog.save() is True
            assert calls == ["dark"]
            assert dialog._is_dirty() is False
            assert dialog.dirty_label.isHidden() is True
        finally:
            dialog.deleteLater()

    def test_theme_helper_honors_gui_theme_monkeypatch(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings(theme="light"))
        monkeypatch.setattr(sd, "apply_theme", sd._ORIGINAL_APPLY_THEME)
        calls: list[str] = []
        monkeypatch.setattr(
            sd.gui_theme,
            "apply_theme",
            lambda app, theme: calls.append(theme),
        )
        try:
            dialog.theme_combo.setCurrentIndex(dialog.theme_combo.findData("dark"))
            assert calls == ["dark"]
        finally:
            dialog.deleteLater()


def _write_test_cert(path: Path, *, cn: str, ca: bool) -> Path:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=not ca,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


class TestOutputSettings:
    def test_overwrite_checkbox_defaults_false_and_persists(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.output_overwrite_check.text() == "Overwrite existing signed files"
            assert dialog.output_overwrite_check.objectName() == "outputOverwriteCheck"
            assert dialog.output_overwrite_check.isChecked() is False
            assert dialog.output_overwrite_check.accessibleName() == (
                "Overwrite existing signed files"
            )
            assert dialog.collect_updates()["output_overwrite"] is False
            assert dialog._is_dirty() is False

            dialog.output_overwrite_check.setChecked(True)
            assert dialog._is_dirty() is True
            assert dialog.dirty_label.isHidden() is False
            assert dialog.collect_updates()["output_overwrite"] is True

            dialog.output_overwrite_check.setChecked(False)
            assert dialog._is_dirty() is False

            dialog.output_overwrite_check.setChecked(True)
            dialog._config_path = config_path
            monkeypatch.setattr(
                sd,
                "reload_settings",
                lambda: _isolated_settings(output_overwrite=True),
            )
            assert dialog.save() is True
            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            assert parsed["output_overwrite"] is True
            assert dialog._is_dirty() is False
        finally:
            dialog.deleteLater()

    def test_overwrite_checkbox_loads_existing_config_value(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            'output_suffix = "_ok"\noutput_overwrite = true\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
        dialog = SettingsDialog(config_path=config_path)
        try:
            assert dialog.output_suffix_edit.text() == "_ok"
            assert dialog.output_overwrite_check.isChecked() is True
            updates = dialog.collect_updates()
            assert updates["output_suffix"] == "_ok"
            assert updates["output_overwrite"] is True
            assert dialog._is_dirty() is False
        finally:
            dialog.deleteLater()

    def test_empty_output_suffix_is_blocked_on_save(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            dialog._config_path = config_path
            dialog.output_suffix_edit.setText("")
            assert dialog._is_dirty() is True
            assert dialog.save() is False
            assert not config_path.exists()
            assert dialog.status_label.objectName() == "errorText"
            assert dialog.status_label.text() == "Output suffix cannot be empty"

            dialog.output_suffix_edit.setText("   ")
            assert dialog.save() is False
            assert not config_path.exists()
            assert dialog.status_label.objectName() == "errorText"

            dialog.output_suffix_edit.setText("_signed")
            monkeypatch.setattr(sd, "reload_settings", lambda: _isolated_settings())
            assert dialog.save() is True
            assert config_path.exists()
        finally:
            dialog.deleteLater()


class TestValidationTrustSettings:
    def test_no_legacy_revocation_group_and_defaults(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.findChild(QGroupBox, "revocationGroup") is None
            assert dialog.findChild(QGroupBox, "validationTrustGroup") is not None
            assert hasattr(dialog, "revocation_enabled_check") is False
            assert dialog.validation_use_system_trust_check.isChecked() is True
            assert dialog.validation_allow_network_check.isChecked() is False
            assert dialog.validation_revocation_mode_combo.currentData() == "soft-fail"
            assert dialog.validation_network_timeout_spin.value() == 10
            assert dialog.validation_network_timeout_spin.isEnabled() is False
            updates = dialog.collect_updates()
            assert updates["validation_use_system_trust_store"] is True
            assert updates["validation_allow_network"] is False
            assert updates["validation_revocation_mode"] == "soft-fail"
            assert updates["validation_network_timeout"] == 10
        finally:
            dialog.deleteLater()

    def test_import_and_remove_ca(self, qapp, monkeypatch, tmp_path):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            ca_path = _write_test_cert(tmp_path / "test-ca.pem", cn="Imported Root CA", ca=True)
            monkeypatch.setattr(
                sd.QFileDialog,
                "getOpenFileName",
                lambda *args, **kwargs: (str(ca_path), "Certificates"),
            )
            dialog.import_ca_button.click()
            assert dialog.trust_roots_list.count() == 1
            item = dialog.trust_roots_list.item(0)
            assert "Imported Root CA" in item.text()
            assert "imported" in dialog.trust_list_status_label.text().lower()
            assert dialog.remove_ca_button.isEnabled() is False

            dialog.trust_roots_list.setCurrentRow(0)
            assert dialog.remove_ca_button.isEnabled() is True
            dialog.remove_ca_button.click()
            assert dialog.trust_roots_list.count() == 0
            assert "removed" in dialog.trust_list_status_label.text().lower()
            assert dialog.remove_ca_button.isEnabled() is False
            assert list((tmp_path / "config" / "trusted_cas").glob("*.pem")) == []
        finally:
            dialog.deleteLater()

    def test_trust_self_signed_certificate_and_invalid_file_error(
        self, qapp, monkeypatch, tmp_path
    ):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            leaf_path = _write_test_cert(
                tmp_path / "self-signed.pem", cn="Self Signed Leaf", ca=False
            )
            monkeypatch.setattr(
                sd.QFileDialog,
                "getOpenFileName",
                lambda *args, **kwargs: (str(leaf_path), "Certificates"),
            )
            dialog.trust_self_signed_button.click()
            assert dialog.trust_roots_list.count() == 1
            assert "Self Signed Leaf" in dialog.trust_roots_list.item(0).text()
            assert "trusted" in dialog.trust_list_status_label.text().lower()

            # A non-self-signed certificate is rejected by add_trusted_certificate.
            ca_path = _write_test_cert(tmp_path / "ca.pem", cn="Some CA", ca=True)
            monkeypatch.setattr(
                sd.QFileDialog,
                "getOpenFileName",
                lambda *args, **kwargs: (str(ca_path), "Certificates"),
            )
            # CA cert is self-signed too, so use malformed file for error path.
            bad_path = tmp_path / "bad.pem"
            bad_path.write_text("not a certificate", encoding="utf-8")
            monkeypatch.setattr(
                sd.QFileDialog,
                "getOpenFileName",
                lambda *args, **kwargs: (str(bad_path), "Certificates"),
            )
            before = dialog.trust_roots_list.count()
            dialog.import_ca_button.click()
            assert dialog.trust_roots_list.count() == before
            assert "failed" in dialog.trust_list_status_label.text().lower()
            assert dialog.trust_list_status_label.objectName() == "errorText"

            dialog.trust_self_signed_button.click()
            assert dialog.trust_roots_list.count() == before
            assert "failed" in dialog.trust_list_status_label.text().lower()
        finally:
            dialog.deleteLater()

    def test_trust_store_list_loads_from_settings_custom_dir(self, qapp, monkeypatch, tmp_path):
        from pdfsigner.core.certificate.trust_store import TrustStore

        trust_dir = tmp_path / "custom-trust"
        store = TrustStore(custom_ca_dir=trust_dir)
        ca_path = _write_test_cert(tmp_path / "preloaded-ca.pem", cn="Preloaded CA", ca=True)
        store.add_custom_ca(ca_path)
        settings = _isolated_settings(validation_custom_ca_dir=str(trust_dir))
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog.trust_roots_list.count() == 1
            assert "Preloaded CA" in dialog.trust_roots_list.item(0).text()
        finally:
            dialog.deleteLater()

    def test_legacy_revocation_migration_visible_in_dialog(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "revocation_check_enabled = true\nrevocation_check_timeout = 25\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
        dialog = SettingsDialog(config_path=config_path)
        try:
            assert dialog.validation_allow_network_check.isChecked() is True
            assert dialog.validation_revocation_mode_combo.currentData() == "hard-fail"
            assert dialog.validation_network_timeout_spin.value() == 25
            assert dialog.findChild(QGroupBox, "revocationGroup") is None
        finally:
            dialog.deleteLater()

    def test_validation_widgets_dirty_tracking_and_persistence(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog._is_dirty() is False
            dialog.validation_use_system_trust_check.setChecked(False)
            assert dialog._is_dirty() is True
            dialog.validation_use_system_trust_check.setChecked(True)
            assert dialog._is_dirty() is False
            dialog.validation_allow_network_check.setChecked(True)
            assert dialog._is_dirty() is True
            assert dialog.validation_network_timeout_spin.isEnabled() is True
            dialog.validation_revocation_mode_combo.setCurrentIndex(
                dialog.validation_revocation_mode_combo.findData("require")
            )
            dialog.validation_network_timeout_spin.setValue(15)
            monkeypatch.setattr(sd, "reload_settings", lambda: _isolated_settings())
            explicit = _make_dialog(monkeypatch, tmp_path, settings=_isolated_settings())
            explicit._config_path = config_path
            explicit.validation_use_system_trust_check.setChecked(False)
            explicit.validation_allow_network_check.setChecked(True)
            explicit.validation_revocation_mode_combo.setCurrentIndex(
                explicit.validation_revocation_mode_combo.findData("require")
            )
            explicit.validation_network_timeout_spin.setValue(15)
            try:
                assert explicit.save() is True
            finally:
                explicit.deleteLater()
            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            assert parsed["validation_use_system_trust_store"] is False
            assert parsed["validation_allow_network"] is True
            assert parsed["validation_revocation_mode"] == "require"
            assert parsed["validation_network_timeout"] == 15
        finally:
            dialog.deleteLater()


class TestSettingsSignatureVisibilitySync:
    def test_initial_template_and_invisible_helper(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(default_visible=False, signature_template="corporate")
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog.default_visible_check.isChecked() is False
            assert dialog.template_combo.currentData() == "corporate"
            assert "invisible" in dialog.template_hint.text().lower()
        finally:
            dialog.deleteLater()

    def test_selecting_template_enables_visible_and_updates_helper(
        self, qapp, monkeypatch, tmp_path
    ):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            assert dialog.default_visible_check.isChecked() is False
            assert dialog.template_combo.currentData() == ""

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("default"))

            assert dialog.default_visible_check.isChecked() is True
            assert "template" in dialog.template_hint.text().lower()
            assert "qr" in dialog.template_hint.text().lower()
            assert dialog.signature_width_spin.isEnabled() is False
            assert dialog.signature_height_spin.isEnabled() is False
            assert dialog.signature_image_edit.isEnabled() is False
            assert dialog.signature_image_browse_button.isEnabled() is False
            assert dialog.qr_enabled_check.isEnabled() is True
            assert dialog.qr_position_combo.isEnabled() is False
            dialog.qr_enabled_check.setChecked(True)
            assert dialog.qr_position_combo.isEnabled() is True
            updates = dialog.collect_updates()
            assert updates["default_visible"] is True
            assert updates["signature_template"] == "default"
        finally:
            dialog.deleteLater()

    def test_selecting_text_stamp_enables_visible_text_stamp(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(default_visible=True, signature_template="corporate")
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(""))

            assert dialog.default_visible_check.isChecked() is True
            assert dialog.template_combo.currentData() == ""
            assert "text stamp" in dialog.template_hint.text().lower()
            updates = dialog.collect_updates()
            assert updates["default_visible"] is True
            assert updates["signature_template"] == ""
        finally:
            dialog.deleteLater()

    def test_unchecking_visible_keeps_template_and_explains_invisible(
        self, qapp, monkeypatch, tmp_path
    ):
        settings = _isolated_settings(default_visible=True, signature_template="corporate")
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            dialog.default_visible_check.setChecked(False)

            assert dialog.template_combo.currentData() == "corporate"
            assert "invisible" in dialog.template_hint.text().lower()
            updates = dialog.collect_updates()
            assert updates["default_visible"] is False
            assert updates["signature_template"] == "corporate"
        finally:
            dialog.deleteLater()

    def test_reset_signature_page_keeps_default_visible_false(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(default_visible=True, signature_template="corporate")
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            dialog.nav_list.setCurrentRow(1)
            dialog.reset_button.click()

            assert dialog.default_visible_check.isChecked() is False
            assert dialog.template_combo.currentData() == ""
            assert "invisible" in dialog.template_hint.text().lower()
        finally:
            dialog.deleteLater()

    def test_template_with_qr_disables_qr_overlay_and_owns_all_controls(
        self, qapp, monkeypatch, tmp_path
    ):
        dialog = _make_dialog(monkeypatch, tmp_path)
        try:
            template_has_qr = dialog.template_combo.findData("with_qr")
            assert template_has_qr >= 0
            dialog.template_combo.setCurrentIndex(template_has_qr)

            assert dialog.signature_width_spin.isEnabled() is False
            assert dialog.signature_height_spin.isEnabled() is False
            assert dialog.signature_image_edit.isEnabled() is False
            assert dialog.qr_enabled_check.isEnabled() is False
            assert dialog.qr_position_combo.isEnabled() is False
            helper = dialog.template_hint.text().lower()
            assert "template" in helper
            assert "qr code" in helper
        finally:
            dialog.deleteLater()

    def test_switching_back_to_text_stamp_reenables_raw_controls(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(default_visible=True, signature_template="corporate")
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            assert dialog.signature_width_spin.isEnabled() is False
            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(""))
            assert dialog.signature_width_spin.isEnabled() is True
            assert dialog.signature_height_spin.isEnabled() is True
            assert dialog.signature_image_edit.isEnabled() is True
            assert dialog.signature_image_browse_button.isEnabled() is True
            assert dialog.qr_enabled_check.isEnabled() is True
            assert "text stamp" in dialog.template_hint.text().lower()

            dialog.qr_enabled_check.setChecked(True)
            assert dialog.qr_position_combo.isEnabled() is True
            dialog.qr_enabled_check.setChecked(False)
            assert dialog.qr_position_combo.isEnabled() is False
        finally:
            dialog.deleteLater()


class TestArchiveTsaUrlSettings:
    def test_archive_fallback_urls_display_parse_and_dependency(self, qapp, monkeypatch, tmp_path):
        settings = _isolated_settings(
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=[
                "https://archive1.example.test/tsr",
                "https://archive2.example.test/tsr",
            ],
        )
        dialog = _make_dialog(monkeypatch, tmp_path, settings=settings)
        try:
            edit = dialog.archive_ts_tsa_urls_edit
            assert edit.toPlainText().splitlines() == [
                "https://archive1.example.test/tsr",
                "https://archive2.example.test/tsr",
            ]
            assert edit.isEnabled() is True

            dialog.archive_ts_enabled_check.setChecked(False)
            assert edit.isEnabled() is False
            dialog.archive_ts_enabled_check.setChecked(True)
            assert edit.isEnabled() is True

            edit.setPlainText(
                "https://archive3.example.test/tsr\n"
                "https://archive4.example.test/tsr, https://archive3.example.test/tsr"
            )
            assert dialog.collect_updates()["archive_ts_tsa_urls"] == [
                "https://archive3.example.test/tsr",
                "https://archive4.example.test/tsr",
            ]

            settings_blank = _isolated_settings(archive_ts_enabled=False)
            dialog2 = _make_dialog(monkeypatch, tmp_path, settings=settings_blank)
            try:
                assert dialog2.archive_ts_tsa_urls_edit.toPlainText() == ""
                assert dialog2.archive_ts_tsa_urls_edit.isEnabled() is False
                assert dialog2.collect_updates()["archive_ts_tsa_urls"] == []
            finally:
                dialog2.deleteLater()
        finally:
            dialog.deleteLater()

    def test_archive_fallback_urls_persist_to_toml(self, qapp, monkeypatch, tmp_path):
        config_path = tmp_path / "config.toml"
        dialog = SettingsDialog(config_path=config_path)
        try:
            dialog.archive_ts_enabled_check.setChecked(True)
            dialog.archive_ts_auto_check.setChecked(True)
            dialog.archive_ts_tsa_urls_edit.setPlainText(
                "https://archive1.example.test/tsr\nhttps://archive2.example.test/tsr"
            )
            monkeypatch.setattr(
                sd,
                "reload_settings",
                lambda: _isolated_settings(
                    archive_ts_enabled=True,
                    archive_ts_auto=True,
                    archive_ts_tsa_urls=[
                        "https://archive1.example.test/tsr",
                        "https://archive2.example.test/tsr",
                    ],
                ),
            )
            monkeypatch.setattr(sd, "apply_theme", lambda app, theme: None)
            assert dialog.save() is True
            parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
            assert parsed["archive_ts_tsa_urls"] == [
                "https://archive1.example.test/tsr",
                "https://archive2.example.test/tsr",
            ]
        finally:
            dialog.deleteLater()
