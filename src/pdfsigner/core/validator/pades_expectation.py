"""Pre-signing PAdES level expectation derived from configuration.

This module deliberately separates *prediction* from *assessment*: the helper
here never inspects a PDF and never contacts a TSA/OCSP/CRL endpoint. It only
describes which PAdES level is expected to be attempted based on the current
signing settings. The actual level must always be verified after signing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pdfsigner.core.validator.validator_types import PAdESLevel
from pdfsigner.i18n import _


@dataclass(frozen=True)
class PAdESExpectation:
    """Expected PAdES level before signing.

    Attributes:
        level: Highest PAdES level expected to be attempted from settings.
        reasons: Positive reasons explaining the expected level.
        caveats: Conditions that could prevent reaching the expected level.
    """

    level: PAdESLevel
    reasons: tuple[str, ...] = ()
    caveats: tuple[str, ...] = ()


def _clean_url(value: object) -> str:
    """Return a trimmed URL string, or an empty string for invalid values."""
    if not isinstance(value, str):
        return ""
    return value.strip()


def _archive_urls(settings: Any) -> list[str]:
    """Return normalized archive fallback TSA URLs from settings."""
    raw_urls = getattr(settings, "archive_ts_tsa_urls", None)
    if raw_urls is None:
        return []
    if isinstance(raw_urls, str):
        raw_urls = [raw_urls]

    try:
        values = list(raw_urls)
    except TypeError:
        return []

    urls: list[str] = []
    for value in values:
        cleaned = _clean_url(value)
        if cleaned and cleaned not in urls:
            urls.append(cleaned)
    return urls


def predict_pades_level(
    settings: Any,
    *,
    cert_chain_complete: bool | None = None,
) -> PAdESExpectation:
    """Predict the PAdES level expected from signing settings.

    Rules:
        - Baseline is B-B.
        - B-T is expected when ``tsa_url`` is configured.
        - B-LT is expected when B-T is expected, LTV is enabled, and the
          certificate chain is not known to be incomplete.
        - B-LTA is expected when B-LT is expected, archive timestamps are
          enabled and automatic, and an archive TSA URL is available (the
          primary TSA URL or a configured archive fallback URL).

    This function is pure and offline. It never claims a level was achieved;
    the returned caveats explicitly mark the result as an expectation that must
    be verified after signing.
    """
    tsa_url = _clean_url(getattr(settings, "tsa_url", ""))
    ltv_enabled = bool(getattr(settings, "ltv_enabled", True))
    ltv_fail_open = bool(getattr(settings, "ltv_fail_open", True))
    archive_enabled = bool(getattr(settings, "archive_ts_enabled", False))
    archive_auto = bool(getattr(settings, "archive_ts_auto", False))
    archive_urls = _archive_urls(settings)

    reasons: list[str] = []
    caveats: list[str] = []

    level = PAdESLevel.B_B
    reasons.append(_("Baseline PAdES B-B signature."))

    # B-T: signature timestamp.
    if tsa_url:
        level = PAdESLevel.B_T
        reasons.append(_("Signature timestamp (B-T) will be requested from the configured TSA."))
    else:
        caveats.append(_("No TSA URL configured: B-T signature timestamp will not be requested."))

    # B-LT: embedded LTV/DSS evidence.
    if level is PAdESLevel.B_T and ltv_enabled:
        if cert_chain_complete is False:
            caveats.append(
                _(
                    "Certificate chain is incomplete: B-LT is not expected because complete "
                    "chain evidence cannot be embedded."
                )
            )
        else:
            level = PAdESLevel.B_LT
            reasons.append(
                _("LTV embedding is enabled: B-LT validation evidence will be embedded.")
            )
            if cert_chain_complete is None:
                caveats.append(
                    _(
                        "Certificate chain completeness is unknown before signing; B-LT requires "
                        "a complete chain at signing time."
                    )
                )
    elif tsa_url and not ltv_enabled:
        caveats.append(_("LTV embedding is disabled: B-LT will not be attempted."))

    if not tsa_url and ltv_enabled:
        caveats.append(
            _("LTV embedding requires B-T (configured TSA): B-LT cannot be expected without a TSA.")
        )

    # B-LTA: archive timestamp after DSS.
    archive_has_url = bool(tsa_url or archive_urls)
    if level is PAdESLevel.B_LT:
        if archive_enabled and archive_auto and archive_has_url:
            level = PAdESLevel.B_LTA
            reasons.append(
                _(
                    "Archive timestamp is enabled and automatic: B-LTA archive timestamp "
                    "will be requested."
                )
            )
        elif not archive_enabled:
            caveats.append(_("Archive timestamps are disabled: B-LTA will not be added."))
        elif not archive_auto:
            caveats.append(
                _(
                    "Archive timestamp auto-embedding is disabled: B-LTA will not be added "
                    "automatically."
                )
            )
        else:
            caveats.append(
                _("No archive TSA URL configured: B-LTA archive timestamp will not be attempted.")
            )
    elif archive_enabled or archive_auto:
        caveats.append(
            _("Archive timestamp requires B-LT: B-LTA cannot be expected without B-LT evidence.")
        )

    if level in (PAdESLevel.B_LT, PAdESLevel.B_LTA) and ltv_fail_open:
        caveats.append(
            _(
                "ltv_fail_open is enabled: signing continues if LTV or archive timestamp embedding "
                "fails, so the verified level may be lower than expected."
            )
        )

    caveats.append(_("Pre-signing expectation only; verify the actual PAdES level after signing."))

    return PAdESExpectation(
        level=level,
        reasons=tuple(reasons),
        caveats=tuple(caveats),
    )
