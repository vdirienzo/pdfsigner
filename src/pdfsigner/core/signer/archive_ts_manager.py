"""Archive Timestamp manager for PAdES-LTA signatures."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from loguru import logger
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import PdfTimeStamper
from pyhanko.sign.timestamps import HTTPTimeStamper

from pdfsigner.core.pdf_security import authenticate_reader
from pdfsigner.core.signer.lta_handler import create_http_timestamper
from pdfsigner.exceptions import TSAConnectionError


@dataclass
class ArchiveTimestampInfo:
    """Information about an archive timestamp in a PDF."""

    timestamp: datetime
    tsa_url: str | None
    hash_algorithm: str
    covers_dss: bool  # True if timestamp covers DSS dictionary


class ArchiveTimestampManager:
    """Manages archive timestamps for PAdES-LTA compliance."""

    def __init__(
        self,
        tsa_urls: list[str] | None = None,
        timeout: int = 30,
        timestampers: list[HTTPTimeStamper] | None = None,
    ):
        """
        Initialize with TSA URLs (fallback order) or preconfigured timestampers.

        Args:
            tsa_urls: List of TSA URLs to try in order
            timeout: Timeout per TSA request in seconds
            timestampers: Optional already-configured timestampers to use
                instead of building fresh HTTP clients from ``tsa_urls``.
                This preserves configured TSA authentication on the primary
                server without forwarding credentials to fallback URLs.
        """
        if timestampers is not None:
            self.timestampers = list(timestampers)
        else:
            self.timestampers = [
                create_http_timestamper(url=url, timeout=timeout) for url in (tsa_urls or []) if url
            ]
        self.timeout = timeout

        if not self.timestampers:
            logger.warning("ArchiveTimestampManager initialized without TSA URLs")

    def add_archive_timestamp(
        self,
        pdf_path: Path,
        output_path: Path | None = None,
    ) -> Path:
        """
        Add an archive timestamp to a signed PDF.

        The archive timestamp covers the entire document including
        previous signatures and the DSS dictionary.

        Args:
            pdf_path: Path to signed PDF
            output_path: Output path (defaults to overwrite input)

        Returns:
            Path to timestamped PDF

        Raises:
            TSAConnectionError: If all TSA servers fail
        """
        if not self.timestampers:
            raise TSAConnectionError("No TSA URLs configured")

        if not pdf_path.exists():
            raise FileNotFoundError(f"PDF not found: {pdf_path}")

        output = output_path or pdf_path

        import os
        import stat
        import tempfile

        existing_mode: int | None = None
        try:
            existing_mode = stat.S_IMODE(os.stat(output).st_mode)
        except OSError:
            existing_mode = None

        # Try each TSA in order until one succeeds
        last_error: Exception | None = None

        for timestamper in self.timestampers:
            temp_path: Path | None = None
            timestamper_label = getattr(timestamper, "url", None) or type(timestamper).__name__
            try:
                logger.debug(f"Attempting archive timestamp with {timestamper_label}")

                # Write to a sibling temporary file; never truncate the
                # destination before the timestamped PDF is complete.
                try:
                    temp_fd, temp_name = tempfile.mkstemp(
                        dir=output.parent,
                        prefix=f".{output.name}.tmp.",
                    )
                    os.close(temp_fd)
                except OSError:
                    logger.error(
                        f"Could not create temporary file for archive timestamp in {output.parent}"
                    )
                    raise
                temp_path = Path(temp_name)

                # Local I/O errors opening the files propagate as OSError; TSA
                # failures (including network OSError subclasses) are retried.
                with open(pdf_path, "rb") as inf:
                    with open(temp_path, "wb") as outf:
                        try:
                            pdf_timestamper = PdfTimeStamper(timestamper)
                            reader = PdfFileReader(inf, strict=False)
                            writer = IncrementalPdfFileWriter(inf, reader, strict=False)
                            pdf_timestamper.timestamp_pdf(
                                writer,
                                md_algorithm="sha256",
                                output=outf,
                            )
                        except Exception as e:
                            logger.warning(f"TSA {timestamper_label} failed: {e}")
                            last_error = e
                            continue

                if existing_mode is not None:
                    os.chmod(temp_path, existing_mode)
                os.replace(temp_path, output)
                temp_path = None
                logger.info(f"Archive timestamp added using {timestamper_label}")
                return output

            finally:
                if temp_path is not None:
                    try:
                        temp_path.unlink(missing_ok=True)
                    except OSError:
                        logger.warning(f"Could not remove temp file: {temp_path}")

        # All TSAs failed
        error_msg = "All TSA servers failed"
        if last_error:
            error_msg = f"{error_msg}: {last_error}"

        raise TSAConnectionError(error_msg)

    def get_archive_timestamps(
        self,
        pdf_path: Path,
        password: str | None = None,
    ) -> list[ArchiveTimestampInfo]:
        """
        Get list of archive timestamps in a PDF.

        Args:
            pdf_path: Path to PDF
            password: Optional user or owner password for encrypted PDFs.
                Passwords are never logged or stored.

        Returns:
            List of ArchiveTimestampInfo for each archive TS found

        Raises:
            PDFPasswordRequiredError: Encrypted PDF requires a different password
            PDFProtectedError: Unsupported encryption handler
        """
        if not pdf_path.exists():
            raise FileNotFoundError(f"PDF not found: {pdf_path}")

        timestamps: list[ArchiveTimestampInfo] = []

        with open(pdf_path, "rb") as f:
            reader = PdfFileReader(f, strict=False)
            try:
                encrypted = reader.encrypted
            except Exception:
                encrypted = True
            if encrypted is True:
                authenticate_reader(reader, password)

            # Check for DSS dictionary (indicates LTV)
            dss_dict = reader.root.get("/DSS")
            has_dss = dss_dict is not None

            # Real pyHanko readers (including authenticated encrypted PDFs)
            # expose document timestamps with their decrypted CMS contents.
            try:
                embedded_timestamps = list(reader.embedded_timestamp_signatures)
            except Exception:
                embedded_timestamps = []
            if embedded_timestamps:
                for ts_sig in embedded_timestamps:
                    try:
                        content = getattr(ts_sig, "pkcs7_content", None)
                        if not content:
                            continue
                        ts_info = self._parse_timestamp_token(bytes(content))
                        timestamps.append(
                            ArchiveTimestampInfo(
                                timestamp=ts_info.timestamp,
                                tsa_url=ts_info.tsa_url,
                                hash_algorithm=ts_info.hash_algorithm,
                                covers_dss=has_dss,
                            )
                        )
                    except Exception as e:
                        logger.warning(f"Failed to parse timestamp: {e}")
                return timestamps

            # Fallback for mocked/legacy readers: iterate through signature
            # fields to find document timestamps.
            if "/AcroForm" not in reader.root:
                return timestamps

            acro_form = reader.root["/AcroForm"]
            if "/Fields" not in acro_form:
                return timestamps

            fields = acro_form["/Fields"]

            for field_ref in fields:
                field = field_ref.get_object()

                # Check if it's a signature field
                if field.get("/FT") != "/Sig":
                    continue

                sig_value = field.get("/V")
                if sig_value is None:
                    continue

                sig_dict = sig_value.get_object() if hasattr(sig_value, "get_object") else sig_value

                # Check if it's a document timestamp (not a signature)
                subfilter = sig_dict.get("/SubFilter")
                if subfilter not in ("/ETSI.RFC3161", "/adbe.x509.rfc3161"):
                    continue

                # Extract timestamp info
                try:
                    # Get timestamp token
                    contents = sig_dict.get("/Contents")
                    if contents:
                        ts_info = self._parse_timestamp_token(contents)
                        ts_info = ArchiveTimestampInfo(
                            timestamp=ts_info.timestamp,
                            tsa_url=ts_info.tsa_url,
                            hash_algorithm=ts_info.hash_algorithm,
                            covers_dss=has_dss,
                        )
                        timestamps.append(ts_info)

                except Exception as e:
                    logger.warning(f"Failed to parse timestamp: {e}")
                    continue

        return timestamps

    def needs_archive_timestamp(
        self,
        pdf_path: Path,
        algorithm_threshold_years: int = 10,
        password: str | None = None,
    ) -> bool:
        """
        Check if PDF needs a new archive timestamp.

        Returns True if:
        - No archive timestamps exist
        - Last archive TS is older than threshold
        - Signature algorithms are near end-of-life

        Args:
            pdf_path: Path to PDF
            algorithm_threshold_years: Years before algorithm renewal needed

        Returns:
            True if a new archive timestamp is needed
        """
        if not pdf_path.exists():
            raise FileNotFoundError(f"PDF not found: {pdf_path}")

        try:
            # Get existing archive timestamps
            if password is None:
                timestamps = self.get_archive_timestamps(pdf_path)
            else:
                timestamps = self.get_archive_timestamps(pdf_path, password=password)

            # If no archive timestamps exist, one is needed
            if not timestamps:
                logger.debug(f"No archive timestamps found in {pdf_path.name}")
                return True

            # Check if the last timestamp is too old
            latest_timestamp = max(ts.timestamp for ts in timestamps)
            # Ensure both are aware for comparison (pyHanko may return naive)
            now = datetime.now(UTC)
            if latest_timestamp.tzinfo is None:
                latest_timestamp = latest_timestamp.replace(tzinfo=UTC)
            age = now - latest_timestamp

            threshold = timedelta(days=algorithm_threshold_years * 365)

            if age > threshold:
                logger.info(
                    f"Last archive timestamp is {age.days} days old, "
                    f"threshold is {threshold.days} days"
                )
                return True

            # Check for weak algorithms (SHA-1, MD5)
            weak_algorithms = {"sha1", "md5", "md2"}
            for ts in timestamps:
                if ts.hash_algorithm.lower() in weak_algorithms:
                    logger.warning(f"Weak hash algorithm detected: {ts.hash_algorithm}")
                    return True

            logger.debug(f"Archive timestamp in {pdf_path.name} is still valid")
            return False

        except Exception as e:
            logger.error(f"Error checking archive timestamp status: {e}")
            # Conservative: assume timestamp is needed if we can't determine status
            return True

    def _parse_timestamp_token(self, token_bytes: bytes) -> ArchiveTimestampInfo:
        """Parse RFC 3161 timestamp token from DER bytes.

        Extracts timestamp, hash algorithm, and TSA name from a
        TimeStampToken per RFC 3161 / IETF RFC 5652 (CMS).

        Uses ``asn1crypto`` for inner ASN.1 parsing of the TSTInfo
        structure, since the ``cryptography`` library does not expose
        TSTInfo fields directly.

        Args:
            token_bytes: Raw DER-encoded timestamp token bytes.

        Returns:
            ArchiveTimestampInfo with parsed data.
        """
        from datetime import UTC

        from asn1crypto import cms, tsp

        try:
            # The token is a CMS ContentInfo wrapping a SignedData
            content_info = cms.ContentInfo.load(token_bytes)
            signed_data = content_info["content"]

            # The TSTInfo is inside the encapsulated content
            encap_content = signed_data["encap_content_info"]
            content = encap_content["content"]
            parsed = getattr(content, "parsed", None)
            if isinstance(parsed, tsp.TSTInfo):
                tst_info = parsed
            else:
                tst_info = tsp.TSTInfo.load(content.contents)

            # Extract generation time
            gen_time: datetime = tst_info["gen_time"].native
            if gen_time.tzinfo is None:
                gen_time = gen_time.replace(tzinfo=UTC)

            # Extract hash algorithm from MessageImprint
            msg_imprint = tst_info["message_imprint"]
            hash_oid = msg_imprint["hash_algorithm"]["algorithm"].native
            # asn1crypto returns human-readable names like 'sha256'
            hash_algorithm = str(hash_oid) if hash_oid else "unknown"

            # Try to extract TSA name from signer certificate
            tsa_name: str | None = None
            try:
                signer_infos = signed_data["signer_infos"]
                if signer_infos and len(signer_infos) > 0:
                    # Try to get TSA name from the signer's issuer
                    sid = signer_infos[0]["sid"]
                    if sid.name == "issuer_and_serial_number":
                        issuer = sid.chosen["issuer"]
                        tsa_name = issuer.human_friendly
            except Exception as e:
                # TSA name extraction is best-effort
                logger.debug(f"TSA name extraction failed: {e}")

            return ArchiveTimestampInfo(
                timestamp=gen_time,
                tsa_url=tsa_name,
                hash_algorithm=hash_algorithm,
                covers_dss=False,
            )

        except Exception as e:
            logger.warning(f"Failed to parse timestamp token: {e}")
            return ArchiveTimestampInfo(
                timestamp=datetime.now(UTC),
                hash_algorithm="unknown",
                tsa_url="",
                covers_dss=False,
            )
