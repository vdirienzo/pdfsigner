"""Tests for the API SignRequest schema fields and validators."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from pdfsigner.api.schemas.sign import SignRequest
from pdfsigner.core.signer.appearance_defaults import SUPPORTED_POSITIONS, TEXT_STAMP_VALUE


class TestSignRequestAppearanceFields:
    def test_new_fields_default_to_unset(self):
        request = SignRequest()

        assert request.signature_template is None
        assert request.signature_position is None
        assert request.qr_code is None
        assert request.field_name is None
        assert request.width_mm is None
        assert request.height_mm is None
        assert request.visible_signature is None
        assert request.signature_page is None

    def test_template_and_position_and_qr_are_accepted(self):
        request = SignRequest(
            signature_template="corporate",
            signature_position=" Top_Right ",
            qr_code=True,
            field_name="Sig1",
            width_mm=61.5,
            height_mm=24.5,
        )

        assert request.signature_template == "corporate"
        assert request.signature_position == "top_right"
        assert request.qr_code is True
        assert request.field_name == "Sig1"
        assert request.width_mm == 61.5
        assert request.height_mm == 24.5

    def test_empty_template_is_explicit_no_template_and_text_pseudo_normalizes(self):
        assert SignRequest(signature_template="  ").signature_template == ""
        assert SignRequest(signature_template=TEXT_STAMP_VALUE).signature_template == ""

    @pytest.mark.parametrize("position", SUPPORTED_POSITIONS)
    def test_all_named_positions_validate(self, position):
        assert SignRequest(signature_position=position).signature_position == position

    @pytest.mark.parametrize("position", ["custom", "center", "middle", "bottom"])
    def test_invalid_position_rejected(self, position):
        with pytest.raises(ValidationError, match="signature_position"):
            SignRequest(signature_position=position)

    def test_blank_position_uses_settings_default(self):
        assert SignRequest(signature_position="   ").signature_position is None

    def test_qr_code_with_explicit_invisible_signature_is_rejected(self):
        with pytest.raises(ValidationError, match="qr_code requires visible_signature=true"):
            SignRequest(qr_code=True, visible_signature=False)

        assert SignRequest(qr_code=True).visible_signature is None
        assert SignRequest(qr_code=True, visible_signature=None).qr_code is True
        assert SignRequest(qr_code=False, visible_signature=False).qr_code is False

    def test_template_max_length(self):
        with pytest.raises(ValidationError):
            SignRequest(signature_template="x" * 256)


class TestSignRequestExistingValidators:
    def test_archive_requires_ltv(self):
        with pytest.raises(ValidationError, match="add_archive_ts requires embed_ltv=True"):
            SignRequest(add_archive_ts=True, embed_ltv=False)

    def test_tsa_override_validation_still_rejects_credentials(self):
        with pytest.raises(ValidationError, match="credentials"):
            SignRequest(tsa_url="https://user:secret@tsa.example.test/tsr")

    def test_page_all_and_first_last_still_validate(self):
        for page in ("first", "last", "all", "2"):
            assert SignRequest(signature_page=page).signature_page == page
