"""Schemas for signing endpoints.

This module contains request/response models for PDF signing operations:
- SignRequest: Parameters for signing a PDF document
- SignResponse: Immediate response after signing job submission
- SignJobStatus: Detailed status of a signing job

All visible signature parameters follow pyHanko conventions.
"""

import re

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from pdfsigner.core.signer.appearance_defaults import (
    SUPPORTED_POSITIONS,
    TEXT_STAMP_VALUE,
)
from pdfsigner.core.signer.lta_handler import validate_tsa_url

_PAGE_KEYWORDS = {"first", "last", "all"}
_PAGE_NUMBER_RE = re.compile(r"^[1-9][0-9]{0,5}$")


class SignRequest(BaseModel):
    """Request to sign a PDF document.

    Attributes:
        reason: Reason for signing (e.g., "Approval", "Review")
        location: Geographic location where signing occurred
        contact_info: Contact information of the signer (email, phone)
        visible_signature: Whether to add a visible signature stamp on the page
        signature_page: Page placement for visible signature:
            - "first": First page
            - "last": Last page (default)
            - "all": All pages
            - "<number>": Specific page number (1-indexed)
        signature_template: Signature template name (empty disables the configured
            template, None uses configured default)
        signature_position: Visible signature position: auto, bottom_right,
            bottom_left, bottom_center, top_right, top_left
        qr_code: Whether to include an offline-verifiable QR code in the stamp.
            QR codes require a visible stamp: qr_code=True with
            visible_signature=False is rejected with 422.
        field_name: Existing signature field to fill instead of creating a new one
        width_mm: Explicit visible signature width override in millimetres
        height_mm: Explicit visible signature height override in millimetres
        tsa_url: URL of Time Stamp Authority for timestamping
            If None, uses default TSA from configuration
        embed_ltv: Whether to embed Long-Term Validation data (DSS):
            - Includes OCSP responses
            - Includes CRL data
            - Required for B-LT level
        add_archive_ts: Whether to add archive timestamp for B-LTA level
            Requires embed_ltv=True
        receipt: Generate a separate verification receipt PDF after a verified signature
        pdf_password: Optional user/owner password for an encrypted input PDF
        pin: Optional per-request token PIN (only when allow_request_pin is enabled)
        p12_password: Optional password for an uploaded per-request PKCS#12 bundle
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    reason: str | None = Field(None, max_length=255, description="Reason for signing")
    location: str | None = Field(None, max_length=255, description="Signing location")
    contact_info: str | None = Field(None, max_length=255, description="Signer contact info")
    visible_signature: bool | None = Field(
        None,
        description="Add visible signature stamp (None uses configured default)",
    )
    signature_page: str | None = Field(
        None,
        max_length=64,
        description=(
            "Page for signature: first, last, all, or number (None uses configured default)"
        ),
    )
    signature_template: str | None = Field(
        None,
        max_length=255,
        description=(
            "Signature template name (None uses configured default; empty disables template)"
        ),
    )
    signature_position: str | None = Field(
        None,
        max_length=64,
        description=(
            "Visible signature position: auto, bottom_right, bottom_left, "
            "bottom_center, top_right, or top_left (None uses configured default)"
        ),
    )
    qr_code: bool | None = Field(
        None,
        description=(
            "Include offline-verifiable QR code in visible stamp (None uses configured default; "
            "rejected with visible_signature=false)"
        ),
    )
    field_name: str | None = Field(
        None,
        max_length=255,
        description=(
            "Existing signature field name to fill, or 'auto' to resolve only when unambiguous"
        ),
    )
    width_mm: float | None = Field(
        None, gt=0, le=500, description="Visible signature width in millimetres"
    )
    height_mm: float | None = Field(
        None, gt=0, le=500, description="Visible signature height in millimetres"
    )
    tsa_url: str | None = Field(
        None, max_length=1024, description="Custom TSA URL (uses default if not set)"
    )
    embed_ltv: bool = Field(True, description="Embed LTV validation info (DSS)")
    add_archive_ts: bool = Field(False, description="Add archive timestamp (B-LTA)")
    receipt: bool = Field(
        False,
        description=(
            "Generate a separate one-page verification receipt PDF after a verified "
            "signature (never modifies the signed PDF)"
        ),
    )
    pdf_password: SecretStr | None = Field(
        None, repr=False, description="Password for an encrypted input PDF (never stored/logged)"
    )
    pin: SecretStr | None = Field(
        None,
        repr=False,
        description="Optional per-request token PIN when allow_request_pin is enabled",
    )
    p12_password: SecretStr | None = Field(
        None,
        repr=False,
        description=(
            "Password for an uploaded per-request PKCS#12 bundle (memory only; "
            "never logged or returned)"
        ),
    )

    @field_validator("tsa_url", mode="after")
    @classmethod
    def validate_tsa_url_field(cls, value: str | None) -> str | None:
        """Accept only public http(s) TSA URLs without embedded credentials."""
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        return validate_tsa_url(stripped)

    @field_validator("signature_template", mode="after")
    @classmethod
    def normalize_signature_template_field(cls, value: str | None) -> str | None:
        """Strip template names; empty/__text__ explicitly disable templating."""
        if value is None:
            return None
        stripped = value.strip()
        if stripped == TEXT_STAMP_VALUE:
            return ""
        return stripped

    @field_validator("signature_position", mode="after")
    @classmethod
    def validate_signature_position_field(cls, value: str | None) -> str | None:
        """Validate the named visible signature position enum."""
        if value is None:
            return None
        normalized = value.strip().lower()
        if not normalized:
            return None
        if normalized in SUPPORTED_POSITIONS:
            return normalized
        allowed = ", ".join(SUPPORTED_POSITIONS)
        raise ValueError(f"signature_position must be one of: {allowed}")

    @field_validator("signature_page", mode="after")
    @classmethod
    def validate_signature_page_field(cls, value: str | None) -> str | None:
        """Validate page selector syntax (bounds are checked against the PDF)."""
        if value is None:
            return None
        normalized = value.strip().lower()
        if not normalized:
            return None
        if normalized in _PAGE_KEYWORDS or _PAGE_NUMBER_RE.match(normalized):
            return normalized
        raise ValueError("signature_page must be 'first', 'last', 'all', or a positive page number")

    @model_validator(mode="after")
    def validate_archive_requires_ltv(self) -> "SignRequest":
        """Archive timestamps require DSS/LTV embedding in the same signature."""
        if self.add_archive_ts and not self.embed_ltv:
            raise ValueError("add_archive_ts requires embed_ltv=True")
        return self

    @model_validator(mode="after")
    def validate_uploaded_p12_conflicts(self) -> "SignRequest":
        """Uploaded PKCS#12 credentials cannot be combined with a token PIN."""
        if self.p12_password is not None and self.pin is not None:
            raise ValueError("p12_password cannot be combined with pin")
        return self

    @model_validator(mode="after")
    def validate_qr_requires_visible(self) -> "SignRequest":
        """QR codes require a visible stamp; reject contradictory requests."""
        if self.qr_code is True and self.visible_signature is False:
            raise ValueError("qr_code requires visible_signature=true")
        return self


class SignResponse(BaseModel):
    """Response from signing operation.

    Attributes:
        job_id: Unique identifier for tracking this signing job
        status: Current job status (usually "pending" on submission)
        message: Optional informational message
        download_url: URL to download signed PDF (available when status="completed")
    """

    job_id: str = Field(..., max_length=64)
    status: str = Field(..., max_length=64)
    message: str | None = Field(None, max_length=4096)
    download_url: str | None = Field(None, max_length=1024)


class SignJobStatus(BaseModel):
    """Detailed status of a signing job.

    Attributes:
        job_id: Unique identifier for this job
        status: Current job status (pending, processing, completed, failed)
        filename: Original PDF filename being signed
        created_at: ISO 8601 timestamp when job was created
        completed_at: ISO 8601 timestamp when job finished (if applicable)
        error: Error message if status is "failed"
        download_url: URL to download signed PDF (available when completed)
        pades_level: Achieved PAdES conformance level (B-B, B-T, B-LT, B-LTA)
    """

    job_id: str = Field(..., max_length=64)
    status: str = Field(..., max_length=64)
    filename: str | None = Field(None, max_length=255)
    created_at: str = Field(..., max_length=64)
    completed_at: str | None = Field(None, max_length=64)
    error: str | None = Field(None, max_length=4096)
    error_code: str | None = Field(None, max_length=128)
    download_url: str | None = Field(None, max_length=1024)
    pades_level: str | None = None
    verified: bool | None = None
    trusted: bool | None = None
    warnings: list[str] = Field(default_factory=list)
    receipt_available: bool = Field(
        False,
        description="True when a separate verification receipt was generated for download",
    )
    receipt_url: str | None = Field(
        None,
        max_length=1024,
        description="Download URL for the verification receipt when receipt_available is true",
    )
