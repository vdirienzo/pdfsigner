"""
pdf_validator.py - PDF digital signature validator

Author: Homero Thompson del Lago del Terror

Verifies existing signatures in PDF documents and extracts
information about signers using offline trust validation with
embedded DSS revocation information and optional point-in-time
validation for trusted timestamps.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from loguru import logger
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature, validate_pdf_timestamp
from pyhanko.sign.validation.settings import KeyUsageConstraints

from pdfsigner.config.settings import get_settings
from pdfsigner.core.certificate import (
    CertificateChainValidator,
    ChainStatus,
    ChainValidationResult,
    TrustStore,
)
from pdfsigner.core.certificate.revocation_checker import (
    RevocationChecker,
    RevocationStatus,
)
from pdfsigner.core.pdf_security import PDFPasswordRequiredError, authenticate_reader
from pdfsigner.core.validator.pades_assessment import assess_pades_level
from pdfsigner.core.validator.signature_validation import (
    check_dss_present,
    check_eidas_qualification,
    create_error_info,
    create_hybrid_pdf_info,
    extract_cn,
    extract_email,
    extract_page_number,
)
from pdfsigner.core.validator.validation_context import (
    DSSParseError,
    RevocationInfoUnavailableError,
    ValidationPolicy,
    build_validation_context,
    classify_document_timestamp_status,
    classify_signature_status,
)

# Re-export types for backward compatibility
from pdfsigner.core.validator.validator_types import (  # noqa: F401
    DocumentTimestampValidation,
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.exceptions import PDFProtectedError

# Argentine compliance validator (optional import)
try:
    from pdfsigner.core.argentina import (
        ArgentineCertificateValidator,
        ArgentineValidationResult,
        get_argentine_validator,
    )

    ARGENTINE_VALIDATOR_AVAILABLE = True
except ImportError:
    ARGENTINE_VALIDATOR_AVAILABLE = False
    ArgentineCertificateValidator = None  # type: ignore
    ArgentineValidationResult = None  # type: ignore

_KEY_USAGE_SETTINGS = KeyUsageConstraints(
    key_usage={"digital_signature", "non_repudiation"},
)


def _timestamp_is_trusted(timestamp_status: object) -> bool:
    if timestamp_status is None:
        return False
    return bool(
        getattr(timestamp_status, "valid", False)
        and getattr(timestamp_status, "intact", False)
        and getattr(timestamp_status, "trusted", False)
    )


def _trust_problem_name(indic: object) -> str | None:
    if indic is None:
        return None
    name = getattr(indic, "name", None)
    return name if isinstance(name, str) else str(indic)


def _integrity_ok(status: object) -> bool:
    return bool(
        getattr(status, "intact", False)
        and getattr(status, "valid", False)
        and getattr(status, "docmdp_ok", None) is not False
        and getattr(status, "seed_value_ok", True)
    )


class PDFValidator:
    """
    PDF digital signature validator.

    Verifies integrity and authenticity of existing signatures in a PDF
    document. Trust roots come from the configured TrustStore and revocation
    information is taken offline from the embedded DSS unless network access
    is explicitly enabled in ValidationPolicy.
    """

    def __init__(
        self,
        trust_store: TrustStore | None = None,
        policy: ValidationPolicy | None = None,
    ):
        """Initialize validator with explicit trust store and validation policy."""
        settings = get_settings()
        if trust_store is None:
            custom_dir = getattr(settings, "validation_custom_ca_dir", "") or ""
            trust_store = TrustStore(
                custom_ca_dir=Path(custom_dir).expanduser() if custom_dir else None
            )
        self.trust_store = trust_store
        self.chain_validator = CertificateChainValidator(self.trust_store)
        if policy is None:
            policy = ValidationPolicy(
                use_system_roots=bool(getattr(settings, "validation_use_system_trust_store", True)),
                allow_network=bool(getattr(settings, "validation_allow_network", False)),
                revocation_mode=getattr(settings, "validation_revocation_mode", "soft-fail"),
                network_timeout=int(getattr(settings, "validation_network_timeout", 10)),
            )
        self.policy = policy
        self._argentine_validator: ArgentineCertificateValidator | None = None

    def _check_revocation_status(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate | None,
    ) -> tuple[str | None, str | None]:
        """Legacy revocation check helper kept for backwards compatibility.

        The default validation path uses pyHanko status + embedded DSS instead
        of this method and never calls it automatically.

        Returns:
            Tuple of (status_string, message) or (None, None) if disabled
        """
        settings = get_settings()
        if not settings.revocation_check_enabled:
            return None, None

        try:
            checker = RevocationChecker(
                prefer_ocsp=settings.revocation_prefer_ocsp,
                ocsp_timeout=settings.revocation_check_timeout,
                crl_timeout=settings.revocation_check_timeout,
                ocsp_cache_ttl=settings.revocation_cache_ttl,
            )
            result = checker.check_revocation(cert, issuer_cert)

            status_map = {
                RevocationStatus.GOOD: "valid",
                RevocationStatus.REVOKED: "revoked",
                RevocationStatus.UNKNOWN: "unknown",
                RevocationStatus.ERROR: "error",
            }

            if result.status == RevocationStatus.REVOKED:
                msg = f"REVOKED on {result.revocation_time}"
                if result.revocation_reason:
                    msg += f" ({result.revocation_reason})"
            elif result.status == RevocationStatus.ERROR:
                msg = result.error_message or "Check failed"
            elif result.status == RevocationStatus.UNKNOWN:
                msg = "No OCSP/CRL endpoints"
            else:
                msg = f"Valid ({result.method})"

            return status_map.get(result.status, "unknown"), msg

        except Exception as e:
            logger.warning(f"Revocation check failed: {e}")
            return "error", str(e)

    def check_argentine_compliance(
        self,
        cert_der: bytes,
        enabled: bool = True,
    ) -> ArgentineValidationResult | None:
        """Check certificate compliance with Argentine Ley 25.506."""
        if not enabled or not ARGENTINE_VALIDATOR_AVAILABLE:
            return None

        try:
            if self._argentine_validator is None:
                self._argentine_validator = get_argentine_validator()
            return self._argentine_validator.validate(cert_der)
        except Exception as e:
            logger.warning(f"Argentine compliance check failed: {e}")
            return None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @staticmethod
    def _failure_result(
        pdf_path: Path,
        *,
        error: str,
        error_code: str,
        encrypted: bool,
    ) -> ValidationResult:
        return ValidationResult(
            file_path=pdf_path,
            is_signed=False,
            signature_count=0,
            all_valid=False,
            all_trusted=False,
            signatures=[],
            error=error,
            error_code=error_code,
            encrypted=encrypted,
        )

    def validate(
        self,
        pdf_path: Path | str,
        password: str | None = None,
        *,
        field_names: set[str] | None = None,
    ) -> ValidationResult:
        """Validate regular signatures and document timestamps in a PDF.

        Encrypted PDFs are authenticated with ``password`` (user or owner;
        signing permissions are not required for read-only validation) before
        touching the document catalog, DSS or document timestamps. ``None``
        and an empty password both try the empty user password.

        When ``field_names`` is provided, only signatures whose field name is
        in the set are validated. This is used by post-sign verification to
        check the signature that was just written without treating unrelated
        signatures as failures.
        """
        pdf_path = Path(pdf_path)
        try:
            stream = open(pdf_path, "rb")  # noqa: SIM115 - closed in finally
        except OSError as exc:
            logger.error(f"Error validating {pdf_path.name}: {exc}")
            return self._failure_result(
                pdf_path,
                error=str(exc),
                error_code="unreadable",
                encrypted=False,
            )

        encrypted = False
        try:
            with stream:
                try:
                    reader = PdfFileReader(stream, strict=False)
                except Exception as exc:
                    logger.error(f"Error validating {pdf_path.name}: {exc}")
                    return self._failure_result(
                        pdf_path,
                        error=str(exc),
                        error_code="unreadable",
                        encrypted=False,
                    )

                encrypted = self._reader_is_encrypted(reader)
                try:
                    authenticate_reader(reader, password)
                except PDFPasswordRequiredError:
                    code = "password_incorrect" if password else "password_required"
                    message = (
                        "PDF password is incorrect"
                        if code == "password_incorrect"
                        else "PDF is encrypted and requires a password"
                    )
                    logger.info(f"Validation blocked for {pdf_path.name}: {code}")
                    return self._failure_result(
                        pdf_path,
                        error=message,
                        error_code=code,
                        encrypted=True,
                    )
                except PDFProtectedError as exc:
                    logger.warning(f"Unsupported encryption in {pdf_path.name}")
                    return self._failure_result(
                        pdf_path,
                        error=str(exc),
                        error_code="unsupported_encryption",
                        encrypted=True,
                    )

                try:
                    return self._validate_loaded_reader(
                        reader,
                        pdf_path,
                        password=password,
                        field_names=field_names,
                        encrypted=encrypted,
                    )
                except Exception as exc:
                    logger.error(f"Error validating {pdf_path.name}: {exc}")
                    return self._failure_result(
                        pdf_path,
                        error=str(exc),
                        error_code="validation_error",
                        encrypted=encrypted,
                    )
        except Exception as exc:
            logger.error(f"Error validating {pdf_path.name}: {exc}")
            return self._failure_result(
                pdf_path,
                error=str(exc),
                error_code="validation_error",
                encrypted=encrypted,
            )

    def _validate_loaded_reader(
        self,
        reader: PdfFileReader,
        pdf_path: Path,
        *,
        password: str | None,
        field_names: set[str] | None,
        encrypted: bool,
    ) -> ValidationResult:
        signatures: list[SignatureInfo] = []
        sig_fields = self._get_signature_fields(reader)
        if field_names is not None:
            selected_fields = set(field_names)
            available_fields = set(sig_fields)
            missing_fields = sorted(selected_fields - available_fields)
            if missing_fields:
                missing_text = ", ".join(missing_fields)
                return self._failure_result(
                    pdf_path,
                    error=f"Signature field(s) not found: {missing_text}",
                    error_code="validation_error",
                    encrypted=encrypted,
                )
            sig_fields = [name for name in sig_fields if name in selected_fields]
        document_timestamps = self._validate_document_timestamps(reader)

        if not sig_fields:
            return ValidationResult(
                file_path=pdf_path,
                is_signed=False,
                signature_count=0,
                all_valid=True,
                all_trusted=False,
                signatures=[],
                document_timestamps=document_timestamps,
                encrypted=encrypted,
            )

        for field_name in sig_fields:
            sig_info = self._validate_signature(
                reader,
                field_name,
                pdf_path,
                doc_timestamps=document_timestamps,
                password=password,
            )
            signatures.append(sig_info)

        all_valid = all(sig.status == SignatureStatus.VALID for sig in signatures)
        all_trusted = bool(signatures) and all(
            sig.status == SignatureStatus.VALID for sig in signatures
        )

        logger.info(
            f"Validation completed: {pdf_path.name} - "
            f"{len(signatures)} signature(s), valid: {all_valid}, "
            f"trusted: {all_trusted}"
        )

        return ValidationResult(
            file_path=pdf_path,
            is_signed=True,
            signature_count=len(signatures),
            all_valid=all_valid,
            all_trusted=all_trusted,
            signatures=signatures,
            document_timestamps=document_timestamps,
            encrypted=encrypted,
        )

    @staticmethod
    def _reader_is_encrypted(reader: PdfFileReader) -> bool:
        """Return True when the reader points at an encrypted PDF."""
        try:
            encrypted = reader.encrypted
            if isinstance(encrypted, bool) and encrypted:
                return True
        except Exception as exc:
            logger.debug(f"Could not read encrypted flag: {exc}")
        try:
            trailer = reader.trailer
            return isinstance(trailer, dict) and "/Encrypt" in trailer
        except Exception:
            return False

    def _get_regular_signatures(self, reader: PdfFileReader) -> list:
        try:
            return list(reader.embedded_regular_signatures)
        except Exception as e:
            logger.warning(f"Error getting signature fields: {e}")
            return []

    def _get_signature_fields(self, reader: PdfFileReader) -> list[str]:
        """Get regular signature field names from PDF (excluding DocTimeStamps)."""
        try:
            sigs = reader.embedded_regular_signatures
        except Exception as e:
            logger.warning(f"Error getting signature fields: {e}")
            return []
        try:
            return [sig.field_name for sig in sigs]
        except Exception as e:
            logger.warning(f"Error getting signature fields: {e}")
            return []

    def _detect_revocation_source(
        self, reader: PdfFileReader, policy: ValidationPolicy
    ) -> str | None:
        try:
            has_dss, has_ocsp, has_crl = check_dss_present(reader)
        except Exception:
            has_dss, has_ocsp, has_crl = False, False, False
        if has_dss:
            if has_crl and has_ocsp:
                return "DSS CRL/OCSP"
            if has_crl:
                return "DSS CRL"
            if has_ocsp:
                return "DSS OCSP"
        if policy.allow_network:
            return "network"
        return None

    @staticmethod
    def _extract_trust_anchor(status: object) -> str | None:
        path = getattr(status, "validation_path", None)
        if path is None:
            return None
        try:
            anchor = path[0]
            subject = getattr(anchor, "subject", None)
            human = getattr(subject, "human_friendly", None)
            if isinstance(human, str) and human:
                return human
        except Exception as exc:
            logger.debug(f"Could not extract trust anchor from path:[{exc}]")
        try:
            authority = getattr(getattr(path, "trust_anchor", None), "authority", None)
            cert = getattr(authority, "certificate", None)
            if cert is not None:
                return cert.subject.human_friendly
        except Exception as exc:
            logger.debug(f"Could not extract trust anchor authority: {exc}")
        return None

    def _chain_result_from_path(
        self, status: object, status_msg: str
    ) -> ChainValidationResult | None:
        path = getattr(status, "validation_path", None)
        if path is None:
            return None
        try:
            asn1_certs = list(path.iter_certs(include_root=True))
            crypto_chain = [
                x509.load_der_x509_certificate(cert.dump()) for cert in reversed(asn1_certs)
            ]
            anchor_cert = x509.load_der_x509_certificate(path[0].dump()) if asn1_certs else None
            trusted = bool(getattr(status, "trusted", False))
            return ChainValidationResult(
                status=ChainStatus.VALID if trusted else ChainStatus.ERROR,
                chain=crypto_chain,
                trust_anchor=anchor_cert if trusted else None,
                errors=[] if trusted else [status_msg],
            )
        except Exception as exc:
            logger.debug(f"Could not derive chain result from validation path: {exc}")
            return None

    def _validate_signature(
        self,
        reader: PdfFileReader,
        field_name: str,
        pdf_path: Path,
        *,
        doc_timestamps: list[DocumentTimestampValidation] | None = None,
        password: str | None = None,
    ) -> SignatureInfo:
        """Validate a specific regular signature field."""
        sig = None
        try:
            sigs = self._get_regular_signatures(reader)
            for candidate in sigs:
                if candidate.field_name == field_name:
                    sig = candidate
                    break

            if sig is None:
                return create_error_info(field_name, "Signature not found")

            policy = self.policy
            try:
                vc_now = build_validation_context(
                    reader,
                    self.trust_store,
                    policy=policy,
                    moment=None,
                )
                status = validate_pdf_signature(
                    embedded_sig=sig,
                    signer_validation_context=vc_now,
                    ts_validation_context=vc_now,
                    key_usage_settings=_KEY_USAGE_SETTINGS,
                )
            except DSSParseError as exc:
                return self._revocation_unavailable_info(
                    field_name,
                    sig,
                    reader,
                    pdf_path,
                    str(exc),
                    status=SignatureStatus.UNKNOWN,
                    trust_problem="DSS_PARSE_ERROR",
                    message_prefix="Embedded DSS could not be parsed",
                    doc_timestamps=doc_timestamps,
                    password=password,
                )
            except RevocationInfoUnavailableError as exc:
                return self._revocation_unavailable_info(
                    field_name,
                    sig,
                    reader,
                    pdf_path,
                    str(exc),
                    doc_timestamps=doc_timestamps,
                    password=password,
                )

            timestamp_trusted = _timestamp_is_trusted(getattr(status, "timestamp_validity", None))
            timestamp_time = None
            validation_time = getattr(status, "validation_time", None)
            if timestamp_trusted:
                timestamp_time = getattr(status.timestamp_validity, "timestamp", None)
                if isinstance(timestamp_time, datetime):
                    hist_policy = replace(policy, allow_network=False)
                    try:
                        vc_hist = build_validation_context(
                            reader,
                            self.trust_store,
                            policy=hist_policy,
                            moment=timestamp_time,
                        )
                        status = validate_pdf_signature(
                            embedded_sig=sig,
                            signer_validation_context=vc_hist,
                            ts_validation_context=vc_hist,
                            key_usage_settings=_KEY_USAGE_SETTINGS,
                        )
                        validation_time = timestamp_time
                    except DSSParseError as exc:
                        return self._revocation_unavailable_info(
                            field_name,
                            sig,
                            reader,
                            pdf_path,
                            str(exc),
                            status=SignatureStatus.UNKNOWN,
                            trust_problem="DSS_PARSE_ERROR",
                            message_prefix="Embedded DSS could not be parsed",
                            doc_timestamps=doc_timestamps,
                            password=password,
                        )
                    except RevocationInfoUnavailableError as exc:
                        return self._revocation_unavailable_info(
                            field_name,
                            sig,
                            reader,
                            pdf_path,
                            str(exc),
                            doc_timestamps=doc_timestamps,
                            password=password,
                        )
            if not isinstance(validation_time, datetime):
                validation_time = datetime.now(UTC)

            return self._build_signature_info(
                reader=reader,
                sig=sig,
                field_name=field_name,
                pdf_path=pdf_path,
                status=status,
                timestamp_trusted=timestamp_trusted,
                timestamp_time=timestamp_time,
                validation_time=validation_time,
                doc_timestamps=doc_timestamps,
                password=password,
            )

        except Exception as e:
            error_str = str(e)
            logger.warning(f"Error validating signature {field_name}: {error_str}")

            if "hybrid-reference" in error_str.lower():
                return create_hybrid_pdf_info(field_name, sig)

            return create_error_info(field_name, error_str)

    def _build_signature_info(
        self,
        *,
        reader: PdfFileReader,
        sig: object,
        field_name: str,
        pdf_path: Path,
        status: object,
        timestamp_trusted: bool,
        timestamp_time: datetime | None,
        validation_time: datetime,
        doc_timestamps: list[DocumentTimestampValidation] | None = None,
        password: str | None = None,
    ) -> SignatureInfo:
        cert = sig.signer_cert
        signer_name = extract_cn(cert.subject.human_friendly)
        signer_email = extract_email(cert)
        issuer = extract_cn(cert.issuer.human_friendly)
        cert_bytes = cert.dump()

        sig_status, status_msg = classify_signature_status(status)
        trusted = bool(getattr(status, "trusted", False))
        integrity_ok = _integrity_ok(status)
        trust_anchor = self._extract_trust_anchor(status)
        trust_problem = _trust_problem_name(getattr(status, "trust_problem_indic", None))
        revocation_source = self._detect_revocation_source(reader, self.policy)

        revocation_details = getattr(status, "revocation_details", None)
        if revocation_details is not None:
            revocation_status = "revoked"
            revocation_message = status_msg
        elif revocation_source:
            revocation_status = "valid" if trusted else "unknown"
            revocation_message = f"Revocation information from {revocation_source}"
        elif trust_problem and "REVOK" in trust_problem:
            revocation_status = "revoked"
            revocation_message = trust_problem
        else:
            revocation_status = None
            revocation_message = None

        chain_result = self._chain_result_from_path(status, status_msg)
        if chain_result is None:
            try:
                crypto_cert = x509.load_der_x509_certificate(cert_bytes)
                chain_result = self.chain_validator.validate_chain(crypto_cert)
            except Exception as chain_err:
                logger.debug(f"Chain info unavailable for {field_name}: {chain_err}")

        settings = get_settings()
        eidas_level, eidas_tsp_name = None, None
        if getattr(settings, "eidas_enabled", False):
            eidas_level, eidas_tsp_name = check_eidas_qualification(cert_bytes)

        argentine_result = None
        if hasattr(settings, "argentine_compliance_enabled"):
            argentine_result = self.check_argentine_compliance(
                cert_bytes, enabled=bool(settings.argentine_compliance_enabled)
            )

        signing_time = (
            timestamp_time
            if timestamp_trusted and timestamp_time is not None
            else getattr(status, "signer_reported_dt", None)
        )
        coverage = getattr(status, "coverage", None)
        coverage_value = getattr(coverage, "value", 0) if coverage is not None else 0
        page_number = extract_page_number(reader, sig)
        ltv_info = assess_pades_level(
            pdf_path,
            reader,
            sig,
            status=status,
            doc_timestamps=doc_timestamps,
            password=password,
        )

        return SignatureInfo(
            signer_name=signer_name,
            signer_email=signer_email,
            signing_time=signing_time,
            is_timestamp_valid=timestamp_trusted,
            certificate_issuer=issuer,
            certificate_serial=format(cert.serial_number, "x"),
            certificate_valid_from=getattr(cert, "not_valid_before", None),
            certificate_valid_to=getattr(cert, "not_valid_after", None),
            status=sig_status,
            status_message=status_msg,
            field_name=field_name,
            covers_whole_document=coverage_value >= 2,
            is_modification_allowed=getattr(status, "modification_level", None) is not None,
            page_number=page_number,
            certificate_bytes=cert_bytes,
            chain_validation_result=chain_result,
            revocation_status=revocation_status,
            revocation_message=revocation_message,
            ltv_info=ltv_info,
            argentine_compliance_result=argentine_result,
            eidas_level=eidas_level,
            eidas_tsp_name=eidas_tsp_name,
            trusted=trusted,
            integrity_ok=integrity_ok,
            trust_anchor=trust_anchor,
            trust_problem=trust_problem,
            revocation_source=revocation_source,
            timestamp_trusted=timestamp_trusted,
            validation_time=validation_time,
        )

    def _revocation_unavailable_info(
        self,
        field_name: str,
        sig: object,
        reader: PdfFileReader,
        pdf_path: Path,
        error: str,
        *,
        status: SignatureStatus = SignatureStatus.INDETERMINATE,
        trust_problem: str | None = None,
        message_prefix: str = "Revocation information unavailable",
        doc_timestamps: list[DocumentTimestampValidation] | None = None,
        password: str | None = None,
    ) -> SignatureInfo:
        cert = getattr(sig, "signer_cert", None)
        signer_name = "Unknown"
        signer_email = None
        issuer = "Unknown"
        serial = ""
        valid_from = None
        valid_to = None
        cert_bytes = None
        if cert is not None:
            try:
                signer_name = extract_cn(cert.subject.human_friendly)
                signer_email = extract_email(cert)
                issuer = extract_cn(cert.issuer.human_friendly)
                serial = format(cert.serial_number, "x")
                valid_from = getattr(cert, "not_valid_before", None)
                valid_to = getattr(cert, "not_valid_after", None)
                cert_bytes = cert.dump()
            except Exception as exc:
                logger.debug(f"Could not extract certificate details: {exc}")

        message = f"{message_prefix}: {error}"
        signing_time = getattr(sig, "self_reported_timestamp", None)
        page_number = None
        ltv_info = None
        try:
            page_number = extract_page_number(reader, sig)
            ltv_info = assess_pades_level(
                pdf_path,
                reader,
                sig,
                status=status,
                doc_timestamps=doc_timestamps,
                password=password,
            )
        except Exception as exc:
            logger.debug(f"Could not extract additional information for {field_name}: {exc}")
        return SignatureInfo(
            signer_name=signer_name,
            signer_email=signer_email,
            signing_time=signing_time if isinstance(signing_time, datetime) else None,
            is_timestamp_valid=False,
            certificate_issuer=issuer,
            certificate_serial=serial,
            certificate_valid_from=valid_from,
            certificate_valid_to=valid_to,
            status=status,
            status_message=message,
            field_name=field_name,
            covers_whole_document=False,
            is_modification_allowed=False,
            page_number=page_number,
            certificate_bytes=cert_bytes,
            chain_validation_result=None,
            revocation_status=None,
            revocation_message=message,
            ltv_info=ltv_info,
            trusted=False,
            integrity_ok=False,
            trust_anchor=None,
            trust_problem=trust_problem,
            revocation_source=None,
            timestamp_trusted=False,
            validation_time=datetime.now(UTC),
        )

    def _validate_document_timestamps(
        self, reader: PdfFileReader
    ) -> list[DocumentTimestampValidation]:
        try:
            timestamp_sigs = list(reader.embedded_timestamp_signatures)
        except Exception as exc:
            logger.warning(f"Error getting document timestamps: {exc}")
            return []

        results: list[DocumentTimestampValidation] = []
        for ts_sig in timestamp_sigs:
            field_name = getattr(ts_sig, "field_name", "") or "DocTimeStamp"
            now = datetime.now(UTC)
            try:
                vc = build_validation_context(
                    reader,
                    self.trust_store,
                    policy=self.policy,
                    moment=None,
                )
                ts_status = validate_pdf_timestamp(
                    embedded_sig=ts_sig,
                    validation_context=vc,
                )
                status, message = classify_document_timestamp_status(ts_status)
                validation_time = getattr(ts_status, "validation_time", None)
                if not isinstance(validation_time, datetime):
                    validation_time = now
                signing_time = getattr(ts_status, "timestamp", None)
                if not isinstance(signing_time, datetime):
                    signing_time = getattr(ts_sig, "self_reported_timestamp", None)
                results.append(
                    DocumentTimestampValidation(
                        field_name=field_name,
                        signing_time=signing_time if isinstance(signing_time, datetime) else None,
                        valid=bool(getattr(ts_status, "valid", False)),
                        intact=bool(getattr(ts_status, "intact", False)),
                        trusted=bool(getattr(ts_status, "trusted", False)),
                        status=status,
                        message=message,
                        validation_time=validation_time,
                    )
                )
            except DSSParseError as exc:
                results.append(
                    DocumentTimestampValidation(
                        field_name=field_name,
                        signing_time=getattr(ts_sig, "self_reported_timestamp", None)
                        if isinstance(getattr(ts_sig, "self_reported_timestamp", None), datetime)
                        else None,
                        valid=False,
                        intact=False,
                        trusted=False,
                        status=SignatureStatus.UNKNOWN,
                        message=f"Embedded DSS could not be parsed: {exc}",
                        validation_time=now,
                    )
                )
            except RevocationInfoUnavailableError as exc:
                results.append(
                    DocumentTimestampValidation(
                        field_name=field_name,
                        signing_time=getattr(ts_sig, "self_reported_timestamp", None)
                        if isinstance(getattr(ts_sig, "self_reported_timestamp", None), datetime)
                        else None,
                        valid=False,
                        intact=False,
                        trusted=False,
                        status=SignatureStatus.INDETERMINATE,
                        message=f"Revocation information unavailable: {exc}",
                        validation_time=now,
                    )
                )
            except Exception as exc:
                logger.warning(f"Error validating document timestamp {field_name}: {exc}")
                results.append(
                    DocumentTimestampValidation(
                        field_name=field_name,
                        signing_time=None,
                        valid=False,
                        intact=False,
                        trusted=False,
                        status=SignatureStatus.INVALID,
                        message=f"Document timestamp validation error: {exc}",
                        validation_time=now,
                    )
                )
        return results

    # Thin wrappers for backward compatibility with tests
    def _extract_cn(self, subject: str) -> str:
        """Extract Common Name (CN) from subject."""
        return extract_cn(subject)

    def _extract_email(self, cert) -> str | None:
        """Extract email from certificate if exists."""
        return extract_email(cert)

    def _create_error_info(self, field_name: str, error: str) -> SignatureInfo:
        """Create SignatureInfo for errors."""
        return create_error_info(field_name, error)

    def _create_hybrid_pdf_info(self, field_name: str, sig) -> SignatureInfo:
        """Create SignatureInfo for hybrid-reference PDFs."""
        return create_hybrid_pdf_info(field_name, sig)

    def get_signature_count(self, pdf_path: Path | str) -> int:
        """Quickly count regular signatures in a PDF (excluding DocTimeStamps)."""
        try:
            with open(pdf_path, "rb") as f:
                reader = PdfFileReader(f, strict=False)
                try:
                    return len(list(reader.embedded_regular_signatures))
                except Exception:
                    return 0
        except Exception:
            return 0

    def is_signed(self, pdf_path: Path | str) -> bool:
        """Quickly check if a PDF has at least one regular signature."""
        return self.get_signature_count(pdf_path) > 0
