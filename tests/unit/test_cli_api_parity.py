"""Guards that keep CLI signing options aligned with the REST API schema."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pydantic import SecretStr

from pdfsigner.api.schemas.sign import SignRequest
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer import lta_handler as lta_handler_module
from pdfsigner.core.signer.appearance_defaults import SUPPORTED_POSITIONS
from pdfsigner.core.signer.lta_handler import LTAHandler, create_lta_handler_from_settings
from pdfsigner.main import main


def _settings(**overrides):
    values = {
        "default_visible": False,
        "default_page": "last",
        "signature_width_mm": 50,
        "signature_height_mm": 20,
        "signature_image_path": None,
        "qr_enabled": False,
        "qr_position": "left",
        "signature_template": "corporate",
        "signature_position": "auto",
        "tsa_url": "https://8.8.8.8/configured",
        "tsa_username": "configured-user",
        "tsa_password": SecretStr("configured-secret"),
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class TestCLIAPIOptionParity:
    def test_cli_parser_flags_map_to_sign_request_fields(self, monkeypatch):
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured["args"] = args
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        argv = [
            "pdfsigner",
            "sign",
            "document.pdf",
            "--visible",
            "--page",
            "all",
            "--field",
            "Sig1",
            "--reason",
            "Approval",
            "--location",
            "CABA",
            "--contact",
            "a@b.c",
            "--qr-code",
            "--template",
            "minimal",
            "--position",
            "top_right",
            "--tsa-url",
            "https://1.1.1.1/tsr",
            "--no-ltv",
            "--receipt",
        ]
        with patch.object(sys, "argv", argv):
            assert main() == 0
        args = captured["args"]

        mapping = {
            "visible": "visible_signature",
            "page": "signature_page",
            "field": "field_name",
            "reason": "reason",
            "location": "location",
            "contact": "contact_info",
            "qr_code": "qr_code",
            "template": "signature_template",
            "position": "signature_position",
            "tsa_url": "tsa_url",
            "receipt": "receipt",
        }
        for cli_dest, api_field in mapping.items():
            assert hasattr(args, cli_dest)
            assert api_field in SignRequest.model_fields
        assert "embed_ltv" in SignRequest.model_fields
        assert args.no_ltv is True
        assert args.receipt is True

        request = SignRequest(
            visible_signature=args.visible,
            signature_page=args.page,
            field_name=args.field,
            reason=args.reason,
            location=args.location,
            contact_info=args.contact,
            qr_code=args.qr_code,
            signature_template=args.template,
            signature_position=args.position,
            tsa_url=args.tsa_url,
            embed_ltv=not args.no_ltv,
            receipt=args.receipt,
        )
        assert request.visible_signature is True
        assert request.signature_page == "all"
        assert request.field_name == "Sig1"
        assert request.reason == "Approval"
        assert request.location == "CABA"
        assert request.contact_info == "a@b.c"
        assert request.qr_code is True
        assert request.signature_template == "minimal"
        assert request.signature_position == "top_right"
        assert request.tsa_url == "https://1.1.1.1/tsr"
        assert request.embed_ltv is False
        assert request.receipt is True

    def test_cli_auto_field_and_skip_blocked_map_to_api_auto_semantics(self, monkeypatch):
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured.update(vars(args))
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "sign", "document.pdf", "--field", "auto", "--skip-blocked"],
        ):
            assert main() == 0
        assert captured["field"] == "auto"
        assert captured["skip_blocked"] is True
        assert SignRequest(field_name=captured["field"]).field_name == "auto"

    def test_cli_accepts_same_named_positions_and_rejects_custom(self, monkeypatch, capsys):
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured["position"] = args.position
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        for position in SUPPORTED_POSITIONS:
            with patch.object(
                sys,
                "argv",
                ["pdfsigner", "sign", "document.pdf", "--position", position],
            ):
                assert main() == 0
            assert captured["position"] == position
            request = SignRequest(signature_position=position)
            assert request.signature_position == position

        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "sign", "document.pdf", "--position", "custom"],
        ):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 2
        assert "custom" not in SUPPORTED_POSITIONS

    def test_cli_and_api_resolve_same_shared_appearance(self, monkeypatch):
        from pdfsigner.api.services.signing_service import resolve_request_appearance
        from pdfsigner.cli.sign import _resolve_cli_appearance

        settings = _settings(
            default_visible=False,
            signature_template="corporate",
            signature_position="bottom_right",
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
        cli_args = SimpleNamespace(
            visible=None,
            page="all",
            qr_code=True,
            template="minimal",
            position="top_left",
        )
        cli_appearance = _resolve_cli_appearance(cli_args)

        request = SignRequest(
            visible_signature=None,
            signature_page="all",
            qr_code=True,
            signature_template="minimal",
            signature_position="top_left",
        )
        api_appearance = resolve_request_appearance(settings, request)

        for field in (
            "visible",
            "template",
            "page",
            "width_mm",
            "height_mm",
            "qr_enabled",
            "qr_position",
            "position_preference",
            "image_path",
        ):
            assert getattr(cli_appearance, field) == getattr(api_appearance, field)
        assert cli_appearance.position_preference is PositionPreference.TOP_LEFT
        assert cli_appearance.width_mm == 60
        assert cli_appearance.height_mm == 12


class TestCreateLTAHandlerOverride:
    def test_override_uses_wrapper_and_withholds_credentials_for_different_host(self, monkeypatch):
        def forbidden(*args, **kwargs):
            raise AssertionError("validate_connection=False must not perform network I/O")

        monkeypatch.setattr(lta_handler_module.requests, "head", forbidden)
        monkeypatch.setattr(lta_handler_module.requests, "post", forbidden)
        settings = _settings()

        override = create_lta_handler_from_settings(
            settings,
            tsa_url_override="https://1.1.1.1/override",
            validate_connection=False,
        )

        assert isinstance(override, LTAHandler)
        assert override.tsa_config.url == "https://1.1.1.1/override"
        assert override.tsa_config.username is None
        assert override.tsa_config.password is None

        same = create_lta_handler_from_settings(
            settings,
            tsa_url_override="https://8.8.8.8/configured",
            validate_connection=False,
        )
        assert same.tsa_config.url == "https://8.8.8.8/configured"
        assert same.tsa_config.username == "configured-user"
        assert same.tsa_config.password == "configured-secret"  # noqa: S105

        configured = create_lta_handler_from_settings(settings, validate_connection=False)
        assert configured.tsa_config.url == "https://8.8.8.8/configured"
        assert configured.tsa_config.password == "configured-secret"  # noqa: S105

    def test_override_rejects_invalid_url(self):
        with pytest.raises(ValueError):
            create_lta_handler_from_settings(
                _settings(),
                tsa_url_override="ftp://bad.example/tsr",
                validate_connection=False,
            )

    def test_wrapper_defaults_to_global_settings_without_override(self, monkeypatch):
        settings = _settings(tsa_url="", tsa_username=None, tsa_password=None)
        monkeypatch.setattr(lta_handler_module, "get_settings", lambda: settings)

        handler = create_lta_handler_from_settings(validate_connection=False)

        assert isinstance(handler, LTAHandler)
        assert handler.tsa_config.url == ""
