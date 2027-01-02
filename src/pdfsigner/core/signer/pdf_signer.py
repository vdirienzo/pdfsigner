"""
pdf_signer.py - PDF signer with PAdES-LTV (orchestrator)

Delegates to stamp_builder and signing_pipeline modules.
"""

import inspect
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from loguru import logger
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers
from pyhanko.sign.timestamps import TimestampRequestError

from pdfsigner.config.settings import get_settings
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.pdf_security import (
    authenticate_reader,
    check_signing_permissions,
    count_regular_signatures,
    is_encrypted_pdf,
)
from pdfsigner.core.signer.appearance_defaults import (
    TEXT_STAMP_VALUE,
    appearance_from_settings,
)
from pdfsigner.core.signer.archive_ts_manager import ArchiveTimestampManager
from pdfsigner.core.signer.dss_manager import DSSManager
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.output_paths import (
    commit_output,
    make_temp_output_path,
    release_output_path,
    reserve_output_path,
    resolve_output_path,
)
from pdfsigner.core.signer.signature_fields import list_signature_fields
from pdfsigner.core.signer.signing_pipeline import (
    embed_ltv_info,
    execute_signing,
    extract_cert_chain,
    is_certificate_chain_complete,
    log_signing_failure,
    log_signing_success,
    preprocess_pdf_with_stamps,
)
from pdfsigner.core.signer.stamp_builder import build_stamp_style, render_template_stamp
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.core.validator import post_sign as _post_sign_module
from pdfsigner.core.validator.post_sign import (
    VERIFICATION_SKIP_DISABLED,
    SignedOutputVerification,
    verify_signed_output,
)
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from pdfsigner.exceptions import (
    CertificateError,
    ConfigurationError,
    PDFCorruptedError,
    PDFProtectedError,
    SigningError,
    TimestampError,
)
from pdfsigner.i18n import _

if TYPE_CHECKING:
    from pdfsigner.core.signer.signing_plan import Placement

_ORIGINAL_VERIFY_SIGNED_OUTPUT = verify_signed_output


def _append_warning(warnings: list[str], message: str) -> None:
    """Append a unique, non-empty warning message."""
    text = str(message).strip()
    if text and text not in warnings:
        warnings.append(text)


class _SignatureTimestampError(SigningError):
    """Structured error raised when the signing timestamp cannot be prepared."""


def _is_timestamp_request_error(exc: BaseException) -> bool:
    """Return True when an exception chain contains a pyHanko timestamp error."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, TimestampRequestError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


def _classify_signing_error(
    exc: BaseException,
    timestamp_monitor: "_TimestampFailureMonitor | None" = None,
) -> str:
    """Map a PDFSigner failure to a stable machine-readable error code."""
    if (
        isinstance(exc, _SignatureTimestampError)
        or (timestamp_monitor is not None and timestamp_monitor.failure is not None)
        or _is_timestamp_request_error(exc)
    ):
        return "tsa_failed"
    if isinstance(exc, CertificateError):
        return "signing_credentials_invalid"
    if isinstance(exc, (PDFCorruptedError, PDFProtectedError)):
        return "pdf_error"
    if isinstance(exc, TimestampError):
        return "tsa_failed"
    message = str(exc).lower()
    if "timestamp" in message or "tsa" in message:
        return "tsa_failed"
    if "password" in message or "encrypt" in message:
        return "pdf_error"
    return "signing_failed"


class _TimestampFailureMonitor:
    """Wrap a signing timestamper and record structured timestamp failures."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.failure: BaseException | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def _guarded(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        method = getattr(self._inner, method_name)
        try:
            result = method(*args, **kwargs)
            if inspect.isawaitable(result):
                return await result
            return result
        except Exception as exc:
            self.failure = exc
            raise

    async def async_timestamp(self, message_digest: Any, md_algorithm: str) -> Any:
        return await self._guarded("async_timestamp", message_digest, md_algorithm)

    async def async_dummy_response(self, md_algorithm: str) -> Any:
        return await self._guarded("async_dummy_response", md_algorithm)

    async def async_request_tsa_response(self, req: Any) -> Any:
        return await self._guarded("async_request_tsa_response", req)

    def validation_paths(self, validation_context: Any) -> Any:
        inner_paths = self._inner.validation_paths(validation_context)

        async def guarded_paths() -> Any:
            try:
                async for path in inner_paths:
                    yield path
            except Exception as exc:
                self.failure = exc
                raise

        return guarded_paths()


@dataclass
class SignatureAppearance:
    """Visible signature appearance configuration."""

    visible: bool = False
    page: int | str = "last"  # Page number or "last", "first", "all"
    width_mm: float = 50
    height_mm: float = 20
    position_preference: PositionPreference = PositionPreference.AUTO
    image_path: Path | None = None
    show_date: bool = True
    show_name: bool = True
    qr_enabled: bool = False
    qr_position: str = "left"
    custom_position: CustomPosition | None = None
    replace_field_appearance: bool = False
    template: str = ""

    def __post_init__(self) -> None:
        if self.template == TEXT_STAMP_VALUE:
            self.template = ""
        if not self.visible:
            self.custom_position = None
            return
        if self.custom_position is not None and not isinstance(
            self.custom_position, CustomPosition
        ):
            raise TypeError("custom_position must be a CustomPosition")
        if self.position_preference is PositionPreference.CUSTOM:
            if self.custom_position is None:
                raise ValueError("CUSTOM position preference requires custom_position")
        elif self.custom_position is not None:
            raise ValueError("custom_position requires PositionPreference.CUSTOM")


@dataclass
class SigningResult:
    """Result of a signing operation."""

    success: bool
    input_path: Path
    output_path: Path | None
    error: str | None = None
    error_code: str | None = None
    signed_at: datetime | None = None
    warnings: list[str] = field(default_factory=list)
    verification: SignedOutputVerification | None = None
    field_name: str | None = None
    pades_level: PAdESLevel | None = None
    verification_skipped_reason: str | None = None
    receipt_path: Path | None = None


class SigningMode(str, Enum):
    """Signing mode for PDFSigner."""

    LOCAL_PKCS11 = "local_pkcs11"  # Default: PKCS#11 hardware token
    REMOTE_CSC = "remote_csc"  # Remote QTSP via CSC API v2


class PDFSigner:
    """
    PDF signer with PAdES-LTV.

    Uses pyHanko to create valid digital signatures
    according to the PAdES-LTV standard.

    Supports two signing modes:
    - LOCAL_PKCS11: Traditional PKCS#11 hardware token (default)
    - REMOTE_CSC: Remote QTSP via CSC API v2
    """

    def __init__(
        self,
        nss_handler: NSSHandler | None = None,
        lta_handler: LTAHandler | None = None,
        signing_mode: SigningMode | None = None,
        signer: signers.Signer | None = None,
    ):
        """Initialize the signer with NSS handler or injected signer."""
        self.signing_mode = signing_mode or SigningMode.LOCAL_PKCS11
        if (
            nss_handler is None
            and signer is None
            and self.signing_mode is not SigningMode.REMOTE_CSC
        ):
            raise ConfigurationError("PDFSigner requires an NSS handler or an injected signer")
        self.nss_handler = nss_handler
        self.lta_handler = lta_handler
        self.signer = signer
        self._signer: signers.Signer | None = None
        self._remote_signer = None  # Set by create_remote()
        self._dss_manager: DSSManager | None = None
        self._settings_lta_handler: LTAHandler | None = None
        self._settings_lta_handler_source: Any = None

    @classmethod
    def create_remote(
        cls,
        service_url: str,
        credential_id: str,
        access_token: str,
        lta_handler: LTAHandler | None = None,
        **kwargs,
    ) -> "PDFSigner":
        """Create a PDFSigner configured for remote signing via CSC API."""
        from pdfsigner.core.remote.remote_signer import (
            RemoteSigningConfig,
            create_remote_signer,
        )

        config = RemoteSigningConfig(
            service_url=service_url,
            credential_id=credential_id,
            access_token=access_token,
            **kwargs,
        )
        remote_signer = create_remote_signer(config)

        instance = cls(
            nss_handler=None,
            lta_handler=lta_handler,
            signing_mode=SigningMode.REMOTE_CSC,
        )
        instance._remote_signer = remote_signer
        return instance

    def _create_signer(self, cert_id: bytes | None = None) -> signers.Signer:
        """Return the injected signer or create one from the PKCS#11 token."""
        if self.signer is not None:
            return self.signer
        if self.nss_handler is None:
            raise ConfigurationError("PDFSigner requires an NSS handler or an injected signer")
        from pyhanko.sign.pkcs11 import PKCS11Signer

        return PKCS11Signer(
            pkcs11_session=self.nss_handler.get_session(),
            cert_id=cert_id,
        )

    def _validate_pdf(
        self,
        pdf_path: Path,
        password: str | None = None,
        *,
        create_new_field: bool = True,
    ) -> None:
        """Validates that the PDF can be signed (including password/permissions)."""
        try:
            with open(pdf_path, "rb") as f:
                reader = PdfFileReader(f, strict=False)

                # Authenticate before touching document objects so unsupported
                # security handlers surface as PDFProtectedError, not a
                # generic corruption error.
                auth_result = authenticate_reader(reader, password)
                check_signing_permissions(auth_result, create_new_field=create_new_field)

                # Verify it's not corrupted
                if reader.root is None:
                    raise PDFCorruptedError(pdf_path.name)

        except PDFCorruptedError:
            raise
        except PDFProtectedError:
            raise
        except Exception as e:
            raise PDFCorruptedError(pdf_path.name) from e

    def _get_output_path(self, input_path: Path, output_dir: Path | None = None) -> Path:
        """Generates a collision-safe output path for the signed PDF."""
        settings = get_settings()
        suffix = getattr(settings, "output_suffix", "_signed")
        if not isinstance(suffix, str) or not suffix:
            suffix = "_signed"
        return resolve_output_path(input_path, suffix, output_dir=output_dir)

    # -- Thin wrappers for backward compatibility with tests --

    def _render_template_stamp(self, *args, **kwargs) -> Path | None:
        """Delegate to stamp_builder.render_template_stamp."""
        return render_template_stamp(*args, **kwargs)

    def _build_stamp_style(self, *args, **kwargs):
        """Delegate to stamp_builder.build_stamp_style."""
        return build_stamp_style(*args, **kwargs)

    def _preprocess_pdf_with_stamps(self, *args, **kwargs) -> tuple[Path, Path | None]:
        """Delegate to signing_pipeline.preprocess_pdf_with_stamps."""
        return preprocess_pdf_with_stamps(*args, **kwargs)

    def _execute_signing(self, *args, **kwargs) -> str:
        """Delegate to signing_pipeline.execute_signing."""
        return execute_signing(*args, **kwargs)

    def _extract_cert_chain(self, signer: signers.Signer) -> list:
        """Delegate to signing_pipeline.extract_cert_chain."""
        return extract_cert_chain(signer)

    def _embed_ltv_info(self, pdf_path: Path, cert_chain: list) -> None:
        """Delegate to signing_pipeline.embed_ltv_info."""
        self._dss_manager = embed_ltv_info(pdf_path, cert_chain, self._dss_manager)

    def _log_signing_success(self, *args, **kwargs) -> None:
        """Delegate to signing_pipeline.log_signing_success."""
        log_signing_success(*args, **kwargs)

    def _log_signing_failure(self, *args, **kwargs) -> None:
        """Delegate to signing_pipeline.log_signing_failure."""
        try:
            log_signing_failure(*args, **kwargs)
        except Exception as exc:
            # Never mask the original signing error with an audit log error.
            logger.warning(f"Could not record signing failure audit event: {exc}")

    @staticmethod
    def _tsa_url_from_handler(handler: LTAHandler | None) -> str:
        """Return the configured primary TSA URL from an LTA handler."""
        if handler is None:
            return ""
        config = getattr(handler, "tsa_config", None)
        url = getattr(config, "url", "") or ""
        if not isinstance(url, str):
            return ""
        return url.strip()

    def _effective_lta_handler(self, settings: Any) -> LTAHandler:
        """Return the explicit handler or one built from settings without network I/O."""
        if self.lta_handler is not None:
            return self.lta_handler
        if self._settings_lta_handler is not None and self._settings_lta_handler_source is settings:
            return self._settings_lta_handler
        handler = LTAHandler.from_settings(settings, validate_connection=False)
        self._settings_lta_handler = handler
        self._settings_lta_handler_source = settings
        return handler

    def _prepare_signing_context(
        self,
        input_path: Path,
        cert_id: bytes | None,
        password: str | None = None,
        *,
        create_new_field: bool = True,
    ) -> tuple[signers.Signer, object | None, str | None, str | None, int]:
        """Prepare signing context: signer, timestamper, and certificate info."""
        self._validate_pdf(input_path, password, create_new_field=create_new_field)

        with open(input_path, "rb") as f:
            reader = PdfFileReader(f, strict=False)
            authenticate_reader(reader, password)
            existing_sig_count = count_regular_signatures(reader)

        signer = self._create_signer(cert_id)

        timestamper = None
        handler = self._effective_lta_handler(get_settings())
        if self._tsa_url_from_handler(handler):
            try:
                timestamper = handler.get_timestamper()
            except Exception as exc:
                raise _SignatureTimestampError(
                    _("Signature timestamp (TSA) failed: {}").format(exc)
                ) from exc

        # Extract signer info from certificate (asn1crypto API)
        signer_name = None
        organization = None
        if signer.signing_cert:
            subject_dict = signer.signing_cert.subject.native
            signer_name = subject_dict.get("common_name")
            organization = subject_dict.get("organization_name")

        return signer, timestamper, signer_name, organization, existing_sig_count

    @staticmethod
    def _archive_ts_requested(
        settings: Any,
        add_archive_ts: bool | None,
        warnings: list[str],
    ) -> bool:
        """Resolve whether an archive timestamp should be attempted."""
        enabled = bool(getattr(settings, "archive_ts_enabled", False))
        auto = bool(getattr(settings, "archive_ts_auto", False))
        if add_archive_ts is not None:
            return bool(add_archive_ts)
        if enabled and auto:
            return True
        if enabled and not auto:
            _append_warning(
                warnings,
                _(
                    "Archive timestamp skipped: automatic archive timestamps "
                    "(archive_ts_auto) are disabled."
                ),
            )
        elif auto and not enabled:
            _append_warning(
                warnings,
                _("Archive timestamp skipped: archive timestamp settings are disabled."),
            )
        return False

    def _add_archive_timestamp(
        self,
        pdf_path: Path,
        settings: Any,
        lta_handler: LTAHandler,
        archive_ts_tsa_urls: list[str] | None,
        *,
        fail_open: bool,
        warnings: list[str],
    ) -> None:
        """Add an archive timestamp using the configured handler timestampers."""
        if archive_ts_tsa_urls is None:
            extra_urls = getattr(settings, "archive_ts_tsa_urls", None)
        else:
            extra_urls = archive_ts_tsa_urls

        try:
            timestampers = lta_handler.get_archive_timestampers(extra_urls)
        except Exception as exc:
            message = _("Archive timestamp failed: {}").format(exc)
            _append_warning(warnings, message)
            logger.warning(message)
            if not fail_open:
                raise SigningError(message) from exc
            return

        if not timestampers:
            message = _("Archive timestamp skipped: no TSA URL configured")
            _append_warning(warnings, message)
            logger.warning(message)
            if not fail_open:
                raise SigningError(message)
            return

        timeout = getattr(settings, "ltv_ocsp_timeout", 30)
        try:
            archive_manager = ArchiveTimestampManager(
                tsa_urls=[],
                timeout=timeout,
                timestampers=timestampers,
            )
            archive_manager.add_archive_timestamp(pdf_path)
            logger.info("Archive timestamp added successfully (PAdES B-LTA)")
        except Exception as exc:
            if fail_open:
                message = _("Archive timestamp failed (continuing): {}").format(exc)
                _append_warning(warnings, message)
                logger.warning(message)
            else:
                message = _("Archive timestamp failed: {}").format(exc)
                _append_warning(warnings, message)
                logger.warning(message)
                raise SigningError(message) from exc

    @staticmethod
    def _record_signature_timestamp_failure(
        exc: BaseException,
        monitor: _TimestampFailureMonitor | None,
        warnings: list[str],
    ) -> None:
        """Attach a signature timestamp warning only for structured timestamp failures."""
        failure: BaseException | None = None
        if monitor is not None and monitor.failure is not None:
            failure = monitor.failure
        elif _is_timestamp_request_error(exc):
            failure = exc
        if failure is not None:
            _append_warning(
                warnings,
                _("Signature timestamp (TSA) failed: {}").format(failure),
            )

    @staticmethod
    def _skipped_verification(
        field_name: str | None,
        reason: str,
        error: str,
    ) -> SignedOutputVerification:
        """Build an explicit unchecked verification result."""
        return SignedOutputVerification(
            checked=False,
            signature_field=field_name,
            valid=False,
            trusted=False,
            pades_level=PAdESLevel.UNKNOWN,
            status=SignatureStatus.UNKNOWN,
            reasons=(reason,),
            error=error,
        )

    def _verify_signed_output_after_signing(
        self,
        *,
        pdf_path: Path,
        field_name: str | None,
        password: str | None,
        settings: Any,
        warnings: list[str],
    ) -> tuple[SignedOutputVerification | None, PAdESLevel | None, str | None]:
        """Auto-verify the committed output offline without raising."""
        enabled = getattr(settings, "auto_verify_after_signing", True)
        if not isinstance(enabled, bool):
            enabled = bool(enabled)
        if not enabled:
            _append_warning(
                warnings,
                _("Verification skipped: automatic post-sign verification is disabled"),
            )
            return None, None, VERIFICATION_SKIP_DISABLED

        try:
            verifier = verify_signed_output
            if verifier is _ORIGINAL_VERIFY_SIGNED_OUTPUT:
                verifier = _post_sign_module.verify_signed_output
            verification = verifier(
                pdf_path,
                signature_field=field_name,
                password=password,
            )
        except Exception as exc:
            message = _("Post-sign verification failed: {}").format(exc)
            _append_warning(warnings, message)
            return (
                self._skipped_verification(
                    field_name,
                    message,
                    str(exc).strip() or type(exc).__name__,
                ),
                None,
                None,
            )

        pades_level = verification.pades_level if verification.checked else None
        if not verification.checked:
            detail = (
                verification.error
                or (verification.reasons[0] if verification.reasons else "")
                or _("unknown reason")
            )
            _append_warning(
                warnings,
                _("Post-sign verification could not be completed: {}").format(detail),
            )
        elif not verification.valid:
            detail = (
                verification.error
                or (verification.reasons[0] if verification.reasons else "")
                or _("invalid signature")
            )
            _append_warning(
                warnings,
                _("Post-sign verification failed: {}").format(detail),
            )
        elif not verification.trusted:
            _append_warning(warnings, _("Signature intact, certificate untrusted"))
        return verification, pades_level, None

    @staticmethod
    def _same_path(first: Path, second: Path) -> bool:
        """Return True when two paths refer to the same file."""
        if os.path.abspath(os.fspath(first)) == os.path.abspath(os.fspath(second)):
            return True
        try:
            if first.resolve(strict=False) == second.resolve(strict=False):
                return True
        except OSError:
            pass
        try:
            if first.exists() and second.exists() and os.path.samefile(first, second):
                return True
        except OSError:
            pass
        return False

    def _validate_existing_signature_field(
        self,
        input_path: Path,
        field_name: str,
        password: str | None = None,
    ) -> None:
        """Validate that an existing signature field exists and is signable."""
        fields = list_signature_fields(input_path, password=password)
        for info in fields:
            if info.name != field_name:
                continue
            if info.rejection_reason:
                raise SigningError(
                    f"Signature field '{field_name}' cannot be signed: {info.rejection_reason}"
                )
            return
        raise SigningError(f"Signature field '{field_name}' not found in PDF")

    def sign_pdf(
        self,
        input_path: Path,
        output_path: Path | None = None,
        appearance: SignatureAppearance | None = None,
        cert_id: bytes | None = None,
        template_override: str | None = None,
        reason: str | None = None,
        location: str | None = None,
        contact_info: str | None = None,
        embed_ltv: bool | None = None,
        field_name: str | None = None,
        password: str | None = None,
        overwrite: bool | None = None,
        reserved: set[str] | None = None,
        add_archive_ts: bool | None = None,
        archive_ts_tsa_urls: list[str] | None = None,
        output_dir: Path | None = None,
        placement: "Placement | None" = None,
        output_suffix: str | None = None,
    ) -> SigningResult:
        """Signs a PDF with PAdES-LTV. Main public API."""
        input_path = Path(input_path)
        settings = get_settings()
        effective_lta_handler = self._effective_lta_handler(settings)
        tsa_configured = bool(self._tsa_url_from_handler(effective_lta_handler))
        if appearance is None:
            appearance = appearance_from_settings(settings)

        if overwrite is None:
            configured_overwrite = getattr(settings, "output_overwrite", False)
            overwrite = configured_overwrite if isinstance(configured_overwrite, bool) else False

        explicit_output = output_path is not None
        final_path: Path | None = None
        if explicit_output:
            final_path = Path(output_path)  # type: ignore[arg-type]
            if self._same_path(final_path, input_path):
                raise ValueError("Output path must be different from input path")
            if not overwrite and (final_path.exists() or final_path.is_symlink()):
                raise FileExistsError(f"Output file already exists: {final_path}")

        logger.info(f"Signing: {input_path.name}")

        signer = None
        signer_name = None
        resolved_field_name: str | None = field_name
        temp_output: Path | None = None
        committed = False
        auto_output = not explicit_output
        warnings: list[str] = []
        applied_visual_stamps = 0
        timestamp_monitor: _TimestampFailureMonitor | None = None
        if not tsa_configured:
            _append_warning(
                warnings,
                _("No TSA URL configured: signature will not include a trusted timestamp (B-T)."),
            )

        try:
            if field_name is not None:
                self._validate_existing_signature_field(input_path, field_name, password)

            if final_path is None:
                suffix = output_suffix if isinstance(output_suffix, str) and output_suffix else None
                if suffix is None:
                    suffix = getattr(settings, "output_suffix", "_signed")
                    if not isinstance(suffix, str) or not suffix:
                        suffix = "_signed"
                final_path = reserve_output_path(
                    input_path,
                    suffix,
                    overwrite=overwrite,
                    reserved=reserved,
                    output_dir=output_dir,
                )
            target_path = final_path

            temp_output = make_temp_output_path(target_path)
            open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            temp_fd = os.open(temp_output, open_flags, 0o600)
            os.close(temp_fd)

            # Phase 1: Prepare signing context
            try:
                if field_name is not None:
                    signer, timestamper, signer_name, organization, existing_sig_count = (
                        self._prepare_signing_context(
                            input_path,
                            cert_id,
                            password=password,
                            create_new_field=False,
                        )
                    )
                else:
                    # New-field mode uses the explicit default create_new_field=True.
                    signer, timestamper, signer_name, organization, existing_sig_count = (
                        self._prepare_signing_context(input_path, cert_id, password=password)
                    )
            except _SignatureTimestampError as exc:
                _append_warning(warnings, str(exc))
                raise

            timestamp_monitor = (
                _TimestampFailureMonitor(timestamper) if timestamper is not None else None
            )

            if field_name is not None:
                # Existing field mode: never create fields or preprocess stamps.
                try:
                    signed_field = self._execute_signing(
                        input_path,
                        temp_output,
                        input_path,
                        None,
                        signer,
                        timestamp_monitor,
                        appearance,
                        signer_name,
                        organization,
                        existing_sig_count,
                        template_override,
                        reason=reason,
                        location=location,
                        contact_info=contact_info,
                        field_name=field_name,
                        password=password,
                    )
                except Exception as exc:
                    self._record_signature_timestamp_failure(exc, timestamp_monitor, warnings)
                    raise
                for warning in getattr(signed_field, "warnings", ()) or ():
                    _append_warning(warnings, warning)
                if isinstance(signed_field, str) and signed_field:
                    resolved_field_name = signed_field
                else:
                    resolved_field_name = field_name
            else:
                # Phase 2: Create signature fields
                from pdfsigner.core.signer.signature_field import (
                    create_signature_field_with_placement,
                    create_signature_field_with_stamps,
                )

                raw_custom_position = getattr(appearance, "custom_position", None)
                custom_position = (
                    raw_custom_position if isinstance(raw_custom_position, CustomPosition) else None
                )
                if placement is not None:
                    from pdfsigner.core.signer.signing_plan import Placement

                    if not isinstance(placement, Placement):
                        raise ValueError("placement must be a Placement instance")
                    field_result = create_signature_field_with_placement(
                        input_path,
                        placement,
                        visible=appearance.visible,
                        page_setting=appearance.page,
                        width_mm=appearance.width_mm,
                        height_mm=appearance.height_mm,
                        position_preference=appearance.position_preference,
                        custom_position=custom_position,
                        password=password,
                    )
                else:
                    field_result = create_signature_field_with_stamps(
                        input_path,
                        appearance.visible,
                        appearance.page,
                        appearance.width_mm,
                        appearance.height_mm,
                        appearance.position_preference,
                        existing_signature_count=existing_sig_count,
                        custom_position=custom_position,
                        password=password,
                    )

                # Phase 3: Execute signing into the sibling temp file. Visual
                # stamps on additional pages are applied incrementally on the
                # same pyHanko writer inside execute_signing; no rewritten PDF.
                try:
                    signed_field = self._execute_signing(
                        input_path,
                        temp_output,
                        input_path,
                        field_result,
                        signer,
                        timestamp_monitor,
                        appearance,
                        signer_name,
                        organization,
                        existing_sig_count,
                        template_override,
                        reason=reason,
                        location=location,
                        contact_info=contact_info,
                        password=password,
                    )
                except Exception as exc:
                    self._record_signature_timestamp_failure(exc, timestamp_monitor, warnings)
                    raise
                for warning in getattr(signed_field, "warnings", ()) or ():
                    _append_warning(warnings, warning)
                applied_visual_stamps = int(getattr(signed_field, "visual_stamp_count", 0) or 0)
                if isinstance(signed_field, str) and signed_field:
                    resolved_field_name = signed_field
                else:
                    field_spec = getattr(field_result, "field_spec", None)
                    fallback_name = getattr(field_spec, "sig_field_name", None)
                    if not isinstance(fallback_name, str) or not fallback_name:
                        fallback_name = None
                    resolved_field_name = fallback_name or resolved_field_name

            # Phase 5: Embed LTV validation info (DSS) on the temp file
            input_is_encrypted = is_encrypted_pdf(input_path)
            should_embed_ltv = embed_ltv if embed_ltv is not None else settings.ltv_enabled
            ltv_fail_open = bool(getattr(settings, "ltv_fail_open", True))
            if should_embed_ltv and input_is_encrypted:
                message = _("LTV skipped: encrypted PDF")
                _append_warning(warnings, message)
                logger.warning(message)
                if not ltv_fail_open:
                    raise SigningError(message)
            elif should_embed_ltv:
                try:
                    cert_chain = self._extract_cert_chain(signer)
                    if not cert_chain:
                        message = _("LTV skipped: no certificate chain available")
                        _append_warning(warnings, message)
                        logger.warning(message)
                        if not ltv_fail_open:
                            raise SigningError(message)
                    else:
                        incomplete_message = None
                        if not is_certificate_chain_complete(cert_chain):
                            incomplete_message = _(
                                "LTV warning: incomplete certificate chain "
                                "(missing issuer or root certificates); "
                                "embedding available certificates"
                            )
                            _append_warning(warnings, incomplete_message)
                            logger.warning(incomplete_message)

                        self._embed_ltv_info(temp_output, cert_chain)
                        logger.info("LTV validation info embedded successfully")

                        if incomplete_message is not None and not ltv_fail_open:
                            raise SigningError(incomplete_message)
                except Exception as e:
                    if ltv_fail_open:
                        message = _("LTV embedding failed (continuing): {}").format(e)
                        _append_warning(warnings, message)
                        logger.warning(message)
                    else:
                        raise

            # Phase 6: Add archive timestamp (PAdES B-LTA) on the temp file
            archive_ts_requested = self._archive_ts_requested(
                settings,
                add_archive_ts,
                warnings,
            )
            if archive_ts_requested and input_is_encrypted:
                message = _("Archive timestamp skipped: encrypted PDF")
                _append_warning(warnings, message)
                logger.warning(message)
                if not ltv_fail_open:
                    raise SigningError(message)
            elif archive_ts_requested:
                self._add_archive_timestamp(
                    temp_output,
                    settings,
                    effective_lta_handler,
                    archive_ts_tsa_urls,
                    fail_open=ltv_fail_open,
                    warnings=warnings,
                )

            # Commit is the only operation that touches the final path.
            if (
                explicit_output
                and not overwrite
                and (target_path.exists() or target_path.is_symlink())
            ):
                raise FileExistsError(f"Output file already exists: {target_path}")
            commit_output(temp_output, target_path)
            committed = True
            temp_output = None

            if applied_visual_stamps > 0:
                _append_warning(
                    warnings,
                    _(
                        "One digital signature is applied; stamps on other pages "
                        "are visual-only copies."
                    ),
                )

            logger.info(f"PDF signed successfully: {target_path.name}")

            try:
                if not getattr(appearance, "visible", False):
                    resolved_template = ""
                elif template_override is not None:
                    resolved_template = template_override
                else:
                    resolved_template = getattr(appearance, "template", "")
                self._log_signing_success(
                    signer,
                    signer_name,
                    input_path,
                    target_path,
                    resolved_template,
                    reason,
                    location,
                )
            except Exception as audit_error:
                logger.warning(f"Could not record signing success audit event: {audit_error}")

            (
                verification,
                pades_level,
                verification_skipped_reason,
            ) = self._verify_signed_output_after_signing(
                pdf_path=target_path,
                field_name=resolved_field_name,
                password=password,
                settings=settings,
                warnings=warnings,
            )

            return SigningResult(
                success=True,
                input_path=input_path,
                output_path=target_path,
                signed_at=datetime.now(UTC),
                warnings=warnings,
                verification=verification,
                field_name=resolved_field_name,
                pades_level=pades_level,
                verification_skipped_reason=verification_skipped_reason,
            )

        except (PDFCorruptedError, PDFProtectedError) as e:
            logger.error(f"PDF error: {e}")

            self._log_signing_failure(input_path, e)

            return SigningResult(
                success=False,
                input_path=input_path,
                output_path=None,
                error=str(e),
                error_code=_classify_signing_error(e, timestamp_monitor),
                warnings=warnings,
            )
        except Exception as e:
            safe_message = str(e)
            secret_candidates = [password]
            handler_config = getattr(effective_lta_handler, "tsa_config", None)
            secret_candidates.append(getattr(handler_config, "password", None))
            for secret in secret_candidates:
                if secret:
                    safe_message = safe_message.replace(str(secret), "[REDACTED]")
            logger.error(f"Error signing PDF: {type(e).__name__}: {safe_message}")

            self._log_signing_failure(input_path, e, signer=signer, signer_name=signer_name)

            return SigningResult(
                success=False,
                input_path=input_path,
                output_path=None,
                error=safe_message,
                error_code=_classify_signing_error(e, timestamp_monitor),
                warnings=warnings,
            )
        finally:
            if temp_output is not None:
                try:
                    temp_output.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    logger.warning(f"Could not remove temporary output: {cleanup_error}")
            if auto_output and not committed and final_path is not None:
                release_output_path(final_path)
