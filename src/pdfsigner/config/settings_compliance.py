"""
settings_compliance.py - Compliance field group mixin (GDPR, LTV, Revocation, Argentina)

Extracted from settings_defaults.py to reduce file size.
Contains ComplianceFieldsMixin with revocation, LTV, GDPR, compliance reporting,
and Argentina compliance fields.

Author: Homero Thompson del Lago del Terror
"""

from typing import Literal

from pydantic import Field

from pdfsigner.core.platform import get_reports_dir


class ComplianceFieldsMixin:
    """GDPR, compliance reporting, revocation, LTV, and Argentina fields."""

    # --- Validation trust & offline revocation ---
    validation_use_system_trust_store: bool = Field(
        default=True,
        description=(
            "Use native OS trust store roots during validation "
            "(Windows certificate stores, macOS keychains, Linux bundles/p11-kit)"
        ),
    )
    validation_allow_network: bool = Field(
        default=False,
        description="Allow network fetching of OCSP/CRL/AIA during validation",
    )
    validation_revocation_mode: Literal["soft-fail", "hard-fail", "require"] = Field(
        default="soft-fail",
        description="Revocation checking mode during validation",
    )
    validation_network_timeout: int = Field(
        default=10,
        ge=1,
        le=60,
        description="Timeout for network revocation fetching in seconds (1-60)",
    )
    validation_custom_ca_dir: str = Field(
        default="",
        description=(
            "Directory with persisted custom trust roots and Trust Issuer anchors "
            "(empty = app config default)"
        ),
    )

    # --- PKCS#12 credentials ---
    remember_pkcs12_profiles: bool = Field(
        default=False,
        description=(
            "Remember recent PKCS#12 profiles (path, label, fingerprint, serial, mtime; "
            "never the password) in a user-only file"
        ),
    )
    p12_password_cache_enabled: bool = Field(
        default=False,
        description=(
            "Reuse a PKCS#12 password within this process for a limited time instead of "
            "prompting once per signing batch (never written to disk or the keyring)"
        ),
    )
    p12_password_cache_timeout_seconds: int = Field(
        default=300,
        ge=1,
        le=86400,
        description="Seconds before an in-memory PKCS#12 password expires (1-86400)",
    )

    # --- Revocation Checking ---
    revocation_check_enabled: bool = Field(
        default=False,
        description="Check certificate revocation status during validation (OCSP/CRL)",
    )
    revocation_check_timeout: int = Field(
        default=10,
        ge=5,
        le=60,
        description="Timeout for revocation checks in seconds",
    )
    revocation_cache_ttl: int = Field(
        default=3600,
        ge=300,
        le=86400,
        description="Cache TTL for revocation results in seconds",
    )
    revocation_prefer_ocsp: bool = Field(
        default=True,
        description="Prefer OCSP over CRL for revocation checks",
    )

    # --- LTV (Long Term Validation) ---
    ltv_enabled: bool = Field(
        default=True,
        description="Enable PAdES-LTV signature with embedded validation info (DSS)",
    )
    ltv_ocsp_timeout: int = Field(
        default=10,
        ge=5,
        le=60,
        description="Timeout for OCSP requests during LTV embedding in seconds",
    )
    ltv_crl_timeout: int = Field(
        default=30,
        ge=10,
        le=120,
        description="Timeout for CRL downloads during LTV embedding in seconds",
    )
    ltv_prefer_ocsp: bool = Field(
        default=True,
        description="Prefer OCSP over CRL for LTV validation info",
    )
    ltv_fail_open: bool = Field(
        default=True,
        description="Continue signing if LTV embedding fails (signature still valid, just not LTV)",
    )
    auto_verify_after_signing: bool = Field(
        default=True,
        description=(
            "Verify the signed output offline after signing and report the "
            "actual signature status and PAdES level"
        ),
    )

    # --- GDPR Compliance (Data Retention & Erasure) ---
    gdpr_enabled: bool = Field(
        default=False,
        description="Enable GDPR compliance features (data retention, erasure, portability)",
    )
    gdpr_retention_days: int = Field(
        default=365,
        ge=30,
        le=3650,
        description="Days to retain user data after deletion request (30-3650)",
    )
    gdpr_deletion_grace_days: int = Field(
        default=30,
        ge=1,
        le=365,
        description="Grace period before actual deletion in days (1-365)",
    )
    gdpr_anonymize_audit_logs: bool = Field(
        default=True,
        description="Anonymize audit log references when user is deleted",
    )

    # --- Compliance Reporting ---
    compliance_report_dir: str = Field(
        default=str(get_reports_dir()),
        description="Directory to store generated compliance reports",
    )
    compliance_auto_check_enabled: bool = Field(
        default=False,
        description="Enable automatic compliance checks at regular intervals",
    )
    compliance_check_interval_hours: int = Field(
        default=24,
        ge=1,
        le=168,
        description="Hours between automatic compliance checks (1-168, i.e., 1 hour to 7 days)",
    )

    # --- Argentina Compliance (Ley 25.506) ---
    argentine_compliance_enabled: bool = Field(
        default=False,
        description="Enable Argentine digital signature law compliance validation (Ley 25.506)",
    )
    argentine_strict_mode: bool = Field(
        default=False,
        description="Only accept certificates from licensed Argentine certifiers "
        "(AFIP, RENAPER, FDR, etc. - requires argentine_compliance_enabled)",
    )
