"""GUI data models shared between services, workers and widgets."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pdfsigner.core.signer.pdf_signer import SignatureAppearance

if TYPE_CHECKING:
    from pdfsigner.core.signer.signing_plan import SigningPlan


class PdfPasswordMap(dict):
    """Mapping of resolved PDF paths to passwords with a secret-free repr."""

    def __repr__(self) -> str:
        return "{...: <redacted>}"

    __str__ = __repr__


def normalize_pdf_path(path: Path | str) -> Path:
    """Return a canonical key for per-file PDF password mappings."""
    candidate = Path(path)
    try:
        return candidate.resolve()
    except OSError:
        return candidate


def normalize_pdf_passwords(
    passwords: Mapping[Path, str] | None,
) -> dict[Path, str]:
    """Copy a password mapping with canonical ``resolve()`` keys."""
    normalized: PdfPasswordMap = PdfPasswordMap()
    if not passwords:
        return normalized
    for path, password in passwords.items():
        normalized[normalize_pdf_path(path)] = password
    return normalized


@dataclass(frozen=True)
class PdfInspection:
    """Normalized preflight result for one selected PDF."""

    path: Path
    state: str
    encrypted: bool = False
    error: str | None = None
    can_fill_existing_field: bool = True
    can_create_new_field: bool = True

    @property
    def needs_password_prompt(self) -> bool:
        """True when the user should be prompted for a password or owner password."""
        return self.state in ("password_required", "password_incorrect", "owner_required")


@dataclass(frozen=True)
class CertificateChoice:
    """Normalized certificate information from a real or simulated token."""

    label: str
    display_name: str
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    pkcs11_id: bytes
    days_until_expiry: int
    is_expiring_soon: bool = False
    can_sign: bool = True
    source: Literal["token", "pkcs12"] = "token"
    p12_path: Path | None = None
    cert_chain_complete: bool | None = None

    @property
    def issuer_name(self) -> str:
        """Best-effort common name of the issuer for compact display."""
        for part in self.issuer.split(","):
            stripped = part.strip()
            if stripped.upper().startswith("CN="):
                return stripped[3:].strip()
        return self.issuer

    @property
    def selection_key(self) -> tuple[str, Path | None, bytes]:
        """Identity tuple used to preserve selection across refreshes."""
        return (self.source, self.p12_path, self.pkcs11_id)


@dataclass(frozen=True)
class ProgressInfo:
    """Normalized progress event for both real and simulated batches."""

    total: int
    completed: int
    failed: int
    current_file: str | None = None
    current_path: Path | None = None
    percentage: float = 0.0
    status: str = ""
    message: str = ""

    @property
    def done(self) -> int:
        """Number of files already completed or failed."""
        return self.completed + self.failed


@dataclass
class SignRequest:
    """Everything needed to sign one or more PDF files."""

    files: list[Path]
    pin: str = field(default="", repr=False)
    dry_run: bool = False
    appearance: SignatureAppearance | None = None
    template: str | None = None
    reason: str | None = None
    location: str | None = None
    contact_info: str | None = None
    cert_id: bytes | None = None
    nss_db_path: Path | None = None
    simulation_delay: float | None = None
    overwrite: bool = False
    certificate_source: Literal["token", "pkcs12"] = "token"
    p12_path: Path | None = None
    p12_password: str = field(default="", repr=False)
    field_name: str | None = None
    pdf_passwords: dict[Path, str] = field(default_factory=dict, repr=False)
    replace_field_appearance: bool = False
    plan: SigningPlan | None = None

    def __post_init__(self) -> None:
        self.pdf_passwords = normalize_pdf_passwords(self.pdf_passwords)


@dataclass(frozen=True)
class SignFileResult:
    """Normalized result for one signed file."""

    success: bool
    input_path: Path
    output_path: Path | None
    error: str | None = None
    signed_at: datetime | None = None
    warnings: list[str] = field(default_factory=list)
    verified: bool | None = None
    pades_level: str | None = None
    verification_message: str | None = None
    trusted: bool | None = None
    verification_skipped_reason: str | None = None
    field_name: str | None = None
    verification: object | None = None


@dataclass(frozen=True)
class SignOutcome:
    """Normalized batch signing outcome."""

    total: int
    successful: int
    failed: int
    results: list[SignFileResult] = field(default_factory=list)
    dry_run: bool = False
    cancelled: bool = False
    skipped: int = 0
    skipped_files: list[tuple[Path, str]] = field(default_factory=list)

    @property
    def all_successful(self) -> bool:
        """True when every file was signed and the batch was not cancelled."""
        return (
            self.failed == 0
            and self.skipped == 0
            and self.successful == self.total
            and not self.cancelled
        )

    @property
    def failed_files(self) -> list[SignFileResult]:
        """Failed results only."""
        return [result for result in self.results if not result.success]

    @property
    def warnings(self) -> list[str]:
        """Unique non-fatal warnings reported by any file in the batch."""
        collected: list[str] = []
        for result in self.results:
            for warning in result.warnings:
                text = str(warning).strip()
                if text and text not in collected:
                    collected.append(text)
        return collected
