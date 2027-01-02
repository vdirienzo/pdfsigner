"""
mock_batch.py - Mock batch signing manager for dry-run mode

Author: Homero Thompson del Lago del Terror

Simulates batch signing with visual stamp simulation.
Uses stamp_simulator for visual stamp generation.
"""

import math
import shutil
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from loguru import logger

from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.pdf_security import is_encrypted_pdf
from pdfsigner.core.signer.output_paths import (
    commit_output,
    make_temp_output_path,
    release_output_path,
    reserve_output_path,
)
from pdfsigner.core.validator.post_sign import VERIFICATION_SKIP_DRY_RUN
from pdfsigner.i18n import _ as translate

MM_TO_PT = 72 / 25.4


def _positive_float(value: object) -> float | None:
    """Return a finite positive float for int/float values (excluding bool)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        numeric = float(value)
        if math.isfinite(numeric) and numeric > 0:
            return numeric
    return None


def _output_naming_settings() -> tuple[str, bool]:
    """Return (output_suffix, output_overwrite) safely for mock parities."""
    try:
        from pdfsigner.config.settings import get_settings

        settings = get_settings()
    except Exception:
        return "_signed", False
    suffix = getattr(settings, "output_suffix", "_signed")
    if not isinstance(suffix, str) or not suffix:
        suffix = "_signed"
    overwrite = getattr(settings, "output_overwrite", False)
    if not isinstance(overwrite, bool):
        overwrite = False
    return suffix, overwrite


def _resolve_template_name(template_override: str | None) -> str | None:
    """Resolve the template name from override or settings.

    An explicit empty override disables templating, matching the real signer.
    """
    if template_override is not None:
        if isinstance(template_override, str) and template_override:
            return template_override
        return None
    try:
        from pdfsigner.config.settings import get_settings

        settings = get_settings()
    except Exception:
        return None
    value = getattr(settings, "signature_template", None)
    if isinstance(value, str) and value:
        return value
    return None


@dataclass
class MockBatchProgress:
    """Simulated batch signing progress (compatible with BatchProgress)."""

    current: int
    total: int
    current_file: str
    status: str
    message: str = ""

    @property
    def completed(self) -> int:
        """Successfully completed files (for BatchProgress compatibility)."""
        return self.current if self.status == "success" else max(0, self.current - 1)

    @property
    def failed(self) -> int:
        """Failed files (for BatchProgress compatibility)."""
        return 0  # In dry-run there are no failures during progress

    @property
    def percentage(self) -> float:
        """Completion percentage (for BatchProgress compatibility)."""
        if self.total == 0:
            return 100.0
        done = self.current if self.status in ("success", "error") else max(0, self.current - 1)
        return done / self.total * 100


@dataclass
class MockSigningResult:
    """Simulated signing result (compatible with SigningResult)."""

    success: bool
    input_path: Path
    output_path: Path | None
    error: str | None = None
    signed_at: datetime | None = None
    warnings: list[str] = field(default_factory=list)
    verification: object | None = None
    field_name: str | None = None
    pades_level: object | None = None
    verification_skipped_reason: str | None = None
    receipt_path: Path | None = None


@dataclass
class MockBatchResult:
    """Simulated batch signing result (compatible with BatchResult)."""

    successful: int
    failed: int
    all_successful: bool
    errors: dict[Path, str]
    results: list[MockSigningResult] = field(default_factory=list)
    total: int = 0
    skipped: int = 0
    skipped_files: list[tuple[Path, str]] = field(default_factory=list)

    def get_failed_files(self):
        """Returns failed files."""
        return list(self.errors.items())

    def get_skipped_files(self) -> list[tuple[Path, str]]:
        """Returns blocked/skipped plan entries with their reasons."""
        return list(self.skipped_files)

    @property
    def warnings(self) -> list[str]:
        """Unique non-fatal warnings reported by any simulated result."""
        collected: list[str] = []
        for result in self.results:
            for warning in result.warnings:
                text = str(warning).strip()
                if text and text not in collected:
                    collected.append(text)
        return collected


class MockBatchManager:
    """
    Simulated batch signing manager.

    Simulates the signing process by adding visual stamps
    to PDFs when visible=True, or just copying them when visible=False.
    """

    def __init__(self, nss_handler=None, lta_handler=None, *, delay: float = 0.5):
        """Initializes the mock manager.

        Args:
            nss_handler: Ignored, kept for interface compatibility.
            lta_handler: Ignored, kept for interface compatibility.
            delay: Per-file simulated signing delay in seconds (default 0.5).
        """
        self.nss_handler = nss_handler
        self.lta_handler = lta_handler
        self.delay = delay
        logger.info("[DRY-RUN] MockBatchManager created")

    def sign_batch(
        self,
        files: list[Path] | None = None,
        pdf_files: list[Path] | None = None,
        pin: str | None = None,
        visible: bool = False,
        page: str | int = "last",
        position: str = "bottom_right",
        appearance=None,
        cert_id: bytes | None = None,
        progress_callback=None,
        qr_enabled: bool = False,
        template_override: str | None = None,
        reason: str | None = None,
        location: str | None = None,
        contact_info: str | None = None,
        field_name: str | None = None,
        passwords: dict[Path, str] | None = None,
        overwrite: bool | None = None,
        output_dir: Path | None = None,
        embed_ltv: bool | None = None,
        add_archive_ts: bool | None = None,
        output_suffix: str | None = None,
        *,
        delay: float | None = None,
        **kwargs: object,
    ) -> MockBatchResult:
        """
        Simulates batch file signing.

        Adds visual stamps to PDFs when visible=True, simulating real signatures.

        Args:
            files: List of files (alias)
            pdf_files: List of files
            pin: PIN (ignored in mock)
            visible: Visible signature
            page: Page for visible signature
            position: Position preference (bottom_right, top_left, etc.)
            appearance: Appearance configuration (overrides visible/page/position)
            cert_id: Certificate ID
            progress_callback: Progress callback
            qr_enabled: Include QR verification code in stamp
            template_override: Template name to use instead of settings default
            field_name: Existing field name (ignored in mock)
            passwords: PDF passwords mapping (ignored in mock)
            overwrite: Whether to replace existing outputs (None = setting default)
            output_dir: Optional directory for simulated outputs (created if missing)
            embed_ltv: Real-signing option accepted for CLI/API parity (ignored)
            add_archive_ts: Real-signing option accepted for parity (ignored)
            delay: Optional override for the simulated per-file delay in seconds
            **kwargs: Future real-signing options accepted for dry-run parity

        Returns:
            Simulated signing result
        """
        # Support both parameter names
        file_list = files or pdf_files or []

        if not file_list:
            return MockBatchResult(successful=0, failed=0, all_successful=True, errors={})

        _ = (field_name, passwords, embed_ltv, add_archive_ts, kwargs)
        suffix, default_overwrite = _output_naming_settings()
        if isinstance(output_suffix, str) and output_suffix:
            suffix = output_suffix
        effective_overwrite = default_overwrite if overwrite is None else bool(overwrite)
        reserved: set[str] = set()

        custom_position: CustomPosition | None = None
        width_mm: float | None = None
        height_mm: float | None = None
        qr_position = "left"

        # Extract settings from appearance if provided. New attributes are only
        # accepted when they have the expected runtime shape so MagicMock
        # appearances in existing tests are ignored rather than truthy.
        if appearance is not None:
            appearance_visible = getattr(appearance, "visible", None)
            if isinstance(appearance_visible, bool):
                visible = appearance_visible

            appearance_page = getattr(appearance, "page", None)
            if isinstance(appearance_page, (str, int)) and not isinstance(appearance_page, bool):
                page = appearance_page

            pos_pref = getattr(appearance, "position_preference", None)
            if isinstance(pos_pref, PositionPreference):
                position = pos_pref.value
            elif isinstance(pos_pref, str) and pos_pref:
                position = pos_pref
            else:
                pos_pref_value = getattr(pos_pref, "value", None)
                if isinstance(pos_pref_value, str) and pos_pref_value:
                    position = pos_pref_value

            appearance_qr = getattr(appearance, "qr_enabled", None)
            if isinstance(appearance_qr, bool):
                qr_enabled = appearance_qr

            appearance_qr_position = getattr(appearance, "qr_position", None)
            if appearance_qr_position in ("left", "right"):
                qr_position = appearance_qr_position

            appearance_custom = getattr(appearance, "custom_position", None)
            if isinstance(appearance_custom, CustomPosition):
                custom_position = appearance_custom

            width_mm = _positive_float(getattr(appearance, "width_mm", None))
            height_mm = _positive_float(getattr(appearance, "height_mm", None))

        stamp_width_pt = width_mm * MM_TO_PT if width_mm is not None else None
        stamp_height_pt = height_mm * MM_TO_PT if height_mm is not None else None
        template_name = _resolve_template_name(template_override) if visible else None
        effective_delay = self.delay if delay is None else delay

        total = len(file_list)
        successful = 0
        failed = 0
        errors = {}
        results: list[MockSigningResult] = []

        logger.info(f"[DRY-RUN] Simulating signing of {total} file(s)...")
        if visible:
            qr_info = " with QR code" if qr_enabled else ""
            logger.info(
                f"[DRY-RUN] Visible signatures on page: {page}, position: {position}{qr_info}"
            )

        for i, pdf_path in enumerate(file_list):
            current_file = str(pdf_path)

            # Notify start
            if progress_callback:
                progress = MockBatchProgress(
                    current=i + 1,
                    total=total,
                    current_file=current_file,
                    status="processing",
                    message="Signing...",
                )
                progress_callback(progress)

            # Simulate signing time
            if effective_delay > 0:
                time.sleep(effective_delay)

            try:
                # Create "signed" file with stamp via sibling temp + commit
                output_path = reserve_output_path(
                    pdf_path,
                    suffix,
                    overwrite=effective_overwrite,
                    reserved=reserved,
                    output_dir=output_dir,
                )
                temp_output = make_temp_output_path(output_path)
                warnings: list[str] = []
                try:
                    if is_encrypted_pdf(pdf_path):
                        # Never prompt for, open, decrypt or rewrite encrypted
                        # input in dry-run: copy the bytes as-is (no stamp).
                        shutil.copy2(pdf_path, temp_output)
                        message = "Dry-run: encrypted PDF simulated without password"
                        warnings.append(message)
                        logger.warning(f"[DRY-RUN] {pdf_path.name}: {message}")
                    else:
                        add_stamp_to_pdf(
                            pdf_path,
                            temp_output,
                            page_spec=page,
                            visible=visible,
                            position=position,
                            qr_enabled=qr_enabled,
                            custom_position=custom_position,
                            stamp_width_pt=stamp_width_pt,
                            stamp_height_pt=stamp_height_pt,
                            template_name=template_name,
                            qr_position=qr_position,
                        )
                    commit_output(temp_output, output_path)
                except BaseException:
                    try:
                        temp_output.unlink(missing_ok=True)
                    except OSError:
                        logger.warning(f"[DRY-RUN] Could not remove temp file: {temp_output}")
                    release_output_path(output_path)
                    raise

                logger.info(f"[DRY-RUN] Signed: {pdf_path.name} → {output_path.name}")
                successful += 1

                verification_warning = translate("Verification skipped: dry-run mode")
                if verification_warning not in warnings:
                    warnings.append(verification_warning)

                # Add result
                results.append(
                    MockSigningResult(
                        success=True,
                        input_path=pdf_path,
                        output_path=output_path,
                        signed_at=datetime.now(UTC),
                        warnings=warnings,
                        field_name=field_name,
                        verification_skipped_reason=VERIFICATION_SKIP_DRY_RUN,
                    )
                )

                # Notify success
                if progress_callback:
                    progress = MockBatchProgress(
                        current=i + 1,
                        total=total,
                        current_file=current_file,
                        status="success",
                        message="Signed (simulated)",
                    )
                    progress_callback(progress)

            except Exception as e:
                logger.error(f"[DRY-RUN] Error processing {pdf_path}: {e}")
                failed += 1
                errors[pdf_path] = str(e)

                # Add failed result
                results.append(
                    MockSigningResult(
                        success=False,
                        input_path=pdf_path,
                        output_path=None,
                        error=str(e),
                    )
                )

                if progress_callback:
                    progress = MockBatchProgress(
                        current=i + 1,
                        total=total,
                        current_file=current_file,
                        status="error",
                        message=str(e),
                    )
                    progress_callback(progress)

        logger.info(f"[DRY-RUN] Signing completed: {successful} success, {failed} failed")

        return MockBatchResult(
            successful=successful,
            failed=failed,
            all_successful=(failed == 0),
            errors=errors,
            results=results,
            total=total,
        )

    def sign_plan(
        self,
        plan,
        auth=None,
        progress_callback=None,
        *,
        overwrite: bool | None = None,
    ) -> MockBatchResult:
        """Simulate signing a per-file :class:`SigningPlan`.

        Blocked, skipped and ``needs_choice`` entries are reported separately
        and never simulated as signed. Passwords are ignored in dry-run.
        """
        _ = auth
        entries = list(getattr(plan, "entries", ()) or ())
        total = len(entries)
        if not total:
            return MockBatchResult(
                successful=0,
                failed=0,
                all_successful=True,
                errors={},
                results=[],
                total=0,
            )
        defaults = plan.defaults
        effective_overwrite = bool(overwrite) if overwrite is not None else bool(defaults.overwrite)
        successful = 0
        failed = 0
        skipped = 0
        errors: dict[Path, str] = {}
        results: list[MockSigningResult] = []
        skipped_files: list[tuple[Path, str]] = []
        for index, entry in enumerate(entries):
            if progress_callback:
                progress_callback(
                    MockBatchProgress(
                        current=index + 1,
                        total=total,
                        current_file=str(entry.input_path),
                        status="processing",
                        message="Signing...",
                    )
                )
            if entry.status != "ready":
                reason = "; ".join(getattr(entry, "blockers", ()) or ())
                if not reason:
                    if entry.status == "needs_choice":
                        reason = translate("Multiple usable signature fields require a choice")
                    elif entry.status == "skipped":
                        reason = translate("Skipped")
                    else:
                        reason = translate("Blocked")
                skipped += 1
                skipped_files.append((Path(entry.input_path), reason))
                continue
            appearance = entry.appearance or defaults.appearance
            entry_template_override = defaults.template_override
            if entry.appearance is not None and entry.appearance is not defaults.appearance:
                raw_template = getattr(entry.appearance, "template", "")
                entry_template_override = raw_template if isinstance(raw_template, str) else ""
            single = self.sign_batch(
                files=[Path(entry.input_path)],
                pin=None,
                appearance=appearance,
                cert_id=defaults.cert_id,
                template_override=entry_template_override,
                reason=defaults.reason,
                location=defaults.location,
                contact_info=defaults.contact_info,
                field_name=entry.field_name if entry.target == "field" else None,
                passwords={},
                overwrite=effective_overwrite,
                output_dir=defaults.output_dir,
                embed_ltv=defaults.embed_ltv,
                add_archive_ts=defaults.add_archive_ts,
                output_suffix=defaults.output_suffix,
                delay=self.delay,
            )
            successful += single.successful
            failed += single.failed
            errors.update(single.errors)
            results.extend(single.results)
            if progress_callback and single.results:
                progress_callback(
                    MockBatchProgress(
                        current=index + 1,
                        total=total,
                        current_file=str(entry.input_path),
                        status="success" if single.results[-1].success else "error",
                        message="",
                    )
                )
        if progress_callback:
            progress_callback(
                MockBatchProgress(
                    current=total,
                    total=total,
                    current_file="",
                    status="success" if failed == 0 else "error",
                    message="",
                )
            )
        return MockBatchResult(
            successful=successful,
            failed=failed,
            all_successful=(failed == 0 and skipped == 0),
            errors=errors,
            results=results,
            total=total,
            skipped=skipped,
            skipped_files=skipped_files,
        )


def enable_dry_run_mode():
    """
    Enables dry-run mode globally.

    Modifies the setting so that components
    use mock implementations automatically.
    """
    import os

    # Settings is immutable, use environment variable
    os.environ["PDFSIGNER_DRY_RUN"] = "true"
    logger.warning("⚠️  DRY-RUN MODE ACTIVATED - No real signing")
