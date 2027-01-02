"""Unit tests for pre-signing PAdES level expectation (offline)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest

from pdfsigner.core.validator.pades_expectation import (
    PAdESExpectation,
    predict_pades_level,
)
from pdfsigner.core.validator.validator_types import PAdESLevel


def _settings(**overrides: object) -> SimpleNamespace:
    defaults: dict[str, object] = {
        "tsa_url": "",
        "tsa_username": None,
        "tsa_password": None,
        "ltv_enabled": True,
        "ltv_fail_open": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "archive_ts_tsa_urls": [],
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _joined(values: tuple[str, ...]) -> str:
    return " ".join(values).lower()


class TestPredictPAdESLevelMatrix:
    """Matrix of PAdES expectations derived from signing settings."""

    def test_minimal_settings_expect_b_b(self):
        expectation = predict_pades_level(_settings())

        assert expectation.level is PAdESLevel.B_B
        assert "baseline" in _joined(expectation.reasons)
        caveats = _joined(expectation.caveats)
        assert "no tsa url" in caveats
        assert "b-t" in caveats
        assert "b-lt cannot be expected" in caveats
        assert "pre-signing expectation only" in caveats

    @pytest.mark.parametrize("tsa_url", ["", "   ", None])
    def test_missing_or_blank_tsa_never_promises_timestamp(self, tsa_url):
        expectation = predict_pades_level(
            _settings(
                tsa_url=tsa_url,
                ltv_enabled=True,
                archive_ts_enabled=True,
                archive_ts_auto=True,
                archive_ts_tsa_urls=["https://archive.example.test/tsa"],
            )
        )

        assert expectation.level is PAdESLevel.B_B
        caveats = _joined(expectation.caveats)
        assert "no tsa url" in caveats
        assert "archive timestamp requires b-lt" in caveats

    def test_tsa_only_expects_b_t(self):
        expectation = predict_pades_level(
            _settings(tsa_url="https://tsa.example.test", ltv_enabled=False)
        )

        assert expectation.level is PAdESLevel.B_T
        assert "signature timestamp" in _joined(expectation.reasons)
        caveats = _joined(expectation.caveats)
        assert "ltv embedding is disabled" in caveats
        assert "b-lt will not be attempted" in caveats
        assert "archive timestamps are disabled" not in caveats

    def test_tsa_and_ltv_with_complete_chain_expects_b_lt(self):
        expectation = predict_pades_level(
            _settings(tsa_url="https://tsa.example.test", ltv_enabled=True),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LT
        reasons = _joined(expectation.reasons)
        assert "signature timestamp" in reasons
        assert "ltv embedding is enabled" in reasons
        caveats = _joined(expectation.caveats)
        assert "certificate chain" not in caveats
        assert "archive timestamps are disabled" in caveats
        assert "b-lta will not be added" in caveats

    def test_tsa_and_ltv_with_unknown_chain_expects_b_lt_with_caveat(self):
        expectation = predict_pades_level(
            _settings(tsa_url="https://tsa.example.test", ltv_enabled=True),
            cert_chain_complete=None,
        )

        assert expectation.level is PAdESLevel.B_LT
        caveats = _joined(expectation.caveats)
        assert "chain completeness is unknown" in caveats
        assert "b-lt requires" in caveats

    def test_incomplete_chain_prevents_b_lt_expectation(self):
        expectation = predict_pades_level(
            _settings(tsa_url="https://tsa.example.test", ltv_enabled=True),
            cert_chain_complete=False,
        )

        assert expectation.level is PAdESLevel.B_T
        assert "ltv embedding is enabled" not in _joined(expectation.reasons)
        caveats = _joined(expectation.caveats)
        assert "certificate chain is incomplete" in caveats
        assert "b-lt is not expected" in caveats

    def test_ltv_disabled_prevents_b_lt_even_with_complete_chain(self):
        expectation = predict_pades_level(
            _settings(tsa_url="https://tsa.example.test", ltv_enabled=False),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_T
        assert "ltv embedding is disabled" in _joined(expectation.caveats)

    def test_b_lt_with_archive_enabled_auto_and_primary_archive_url_expects_b_lta(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                archive_ts_enabled=True,
                archive_ts_auto=True,
                ltv_fail_open=False,
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LTA
        reasons = _joined(expectation.reasons)
        assert "signature timestamp" in reasons
        assert "ltv embedding is enabled" in reasons
        assert "archive timestamp is enabled and automatic" in reasons
        caveats = _joined(expectation.caveats)
        assert "ltv_fail_open" not in caveats
        assert "pre-signing expectation only" in caveats

    def test_b_lta_with_configured_archive_fallback_urls(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                archive_ts_enabled=True,
                archive_ts_auto=True,
                archive_ts_tsa_urls=[
                    "https://archive1.example.test",
                    "https://archive2.example.test",
                ],
                ltv_fail_open=False,
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LTA
        assert "archive timestamp is enabled and automatic" in _joined(expectation.reasons)

    def test_archive_enabled_without_auto_stays_b_lt_with_caveat(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                archive_ts_enabled=True,
                archive_ts_auto=False,
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LT
        caveats = _joined(expectation.caveats)
        assert "auto-embedding is disabled" in caveats
        assert "b-lta will not be added automatically" in caveats

    def test_archive_auto_without_enabled_stays_b_lt_with_caveat(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                archive_ts_enabled=False,
                archive_ts_auto=True,
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LT
        caveats = _joined(expectation.caveats)
        assert "archive timestamps are disabled" in caveats
        assert "b-lta will not be added" in caveats

    def test_archive_flags_without_b_lt_do_not_promote_b_t(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=False,
                archive_ts_enabled=True,
                archive_ts_auto=True,
                archive_ts_tsa_urls=["https://archive.example.test"],
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_T
        caveats = _joined(expectation.caveats)
        assert "ltv embedding is disabled" in caveats
        assert "archive timestamp requires b-lt" in caveats
        assert "b-lta cannot be expected" in caveats

    def test_incomplete_chain_with_archive_flags_does_not_promote_to_b_lta(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                archive_ts_enabled=True,
                archive_ts_auto=True,
            ),
            cert_chain_complete=False,
        )

        assert expectation.level is PAdESLevel.B_T
        caveats = _joined(expectation.caveats)
        assert "certificate chain is incomplete" in caveats
        assert "archive timestamp requires b-lt" in caveats

    def test_archive_flags_without_enabled_or_auto_false_handles_missing_attrs(self):
        settings = SimpleNamespace(
            tsa_url="https://tsa.example.test",
            ltv_enabled=True,
            archive_ts_tsa_urls=None,
        )
        expectation = predict_pades_level(settings, cert_chain_complete=True)

        assert expectation.level is PAdESLevel.B_LT
        assert "archive timestamps are disabled" in _joined(expectation.caveats)

    def test_fail_open_is_reported_as_caveat_for_b_lt_and_b_lta(self):
        for archive_enabled in (False, True):
            expectation = predict_pades_level(
                _settings(
                    tsa_url="https://tsa.example.test",
                    ltv_enabled=True,
                    ltv_fail_open=True,
                    archive_ts_enabled=archive_enabled,
                    archive_ts_auto=archive_enabled,
                ),
                cert_chain_complete=True,
            )
            assert expectation.level in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
            assert "ltv_fail_open" in _joined(expectation.caveats)

    def test_fail_closed_does_not_add_fail_open_caveat(self):
        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                ltv_enabled=True,
                ltv_fail_open=False,
            ),
            cert_chain_complete=True,
        )

        assert expectation.level is PAdESLevel.B_LT
        assert "ltv_fail_open" not in _joined(expectation.caveats)


class TestPAdESExpectationProperties:
    """Properties of PAdESExpectation result object."""

    def test_is_frozen_dataclass_with_expected_fields(self):
        expectation = predict_pades_level(_settings())

        assert isinstance(expectation, PAdESExpectation)
        assert isinstance(expectation.reasons, tuple)
        assert isinstance(expectation.caveats, tuple)
        with pytest.raises(FrozenInstanceError):
            expectation.level = PAdESLevel.B_LTA  # type: ignore[misc]

    def test_never_uses_achieved_label(self):
        for overrides in (
            {},
            {"tsa_url": "https://tsa.example.test", "ltv_enabled": False},
            {"tsa_url": "https://tsa.example.test", "ltv_enabled": True},
            {
                "tsa_url": "https://tsa.example.test",
                "ltv_enabled": True,
                "archive_ts_enabled": True,
                "archive_ts_auto": True,
            },
        ):
            expectation = predict_pades_level(_settings(**overrides), cert_chain_complete=True)
            combined = _joined(expectation.reasons + expectation.caveats)
            assert "achieved" not in combined
            assert "expectation only" in combined

    def test_prediction_is_offline_and_does_not_call_requests(self, monkeypatch):
        def fail(*args, **kwargs):
            raise AssertionError("predict_pades_level must not perform network I/O")

        monkeypatch.setattr("requests.Session.request", fail)
        monkeypatch.setattr("requests.head", fail)
        monkeypatch.setattr("requests.post", fail)

        expectation = predict_pades_level(
            _settings(
                tsa_url="https://tsa.example.test",
                archive_ts_enabled=True,
                archive_ts_auto=True,
            ),
            cert_chain_complete=True,
        )
        assert expectation.level is PAdESLevel.B_LTA
