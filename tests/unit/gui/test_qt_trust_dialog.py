"""Tests for the Trust Issuer dialog and validation dialog integration."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fitz
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QDialog, QLabel

from pdfsigner.config.settings import Settings
from pdfsigner.core.certificate.chain_validator import ChainValidationResult
from pdfsigner.core.certificate.trust_actions import (
    format_certificate_fingerprint,
    issuer_candidate_for_signature,
)
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui.dialogs import trust_issuer_dialog as tid_module
from pdfsigner.gui.dialogs import validation_dialog as validation_module
from pdfsigner.gui.dialogs.trust_issuer_dialog import TrustIssuerDialog
from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog
from pdfsigner.gui.recent_files import RecentFilesStore

pytestmark = pytest.mark.gui


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _make_cert(
    cn: str,
    *,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    leaf_key=None,
) -> tuple[x509.Certificate, object]:
    key = leaf_key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = _name(cn)
    signing_key = issuer_key if issuer is not None and issuer_key is not None else key
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=not ca,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    if issuer is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),
            critical=False,
        )
    cert = builder.sign(signing_key, hashes.SHA256())
    return cert, key


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _signature(
    cert: x509.Certificate,
    *,
    status: SignatureStatus = SignatureStatus.INTACT_UNTRUSTED,
    chain: ChainValidationResult | None = None,
) -> SignatureInfo:
    return SignatureInfo(
        signer_name="Untrusted Signer",
        signer_email="signer@example.com",
        signing_time=datetime(2025, 5, 6, 14, 30),
        is_timestamp_valid=False,
        certificate_issuer=cert.issuer.rfc4514_string(),
        certificate_serial="ABC123",
        certificate_valid_from=datetime(2024, 1, 1),
        certificate_valid_to=datetime(2027, 1, 1),
        status=status,
        status_message="Signature is intact but signer certificate is not trusted",
        field_name="Signature1",
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        certificate_bytes=_der(cert),
        chain_validation_result=chain,
        trusted=status == SignatureStatus.VALID,
        integrity_ok=status != SignatureStatus.INVALID,
        trust_anchor=None,
        trust_problem="NO_CERTIFICATE_CHAIN_FOUND",
        timestamp_trusted=False,
        validation_time=datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
    )


def _result(pdf: Path, signature: SignatureInfo, *, trusted: bool = False) -> ValidationResult:
    return ValidationResult(
        file_path=pdf,
        is_signed=True,
        signature_count=1,
        all_valid=trusted,
        all_trusted=trusted,
        signatures=[signature],
        error=None,
    )


ENCRYPTED_PDF_PASSWORD = "encrypted-pdf-secret"  # noqa: S105


def _encrypted_page() -> generic.DictionaryObject:
    return generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )


def _make_encrypted_signed_pdf(tmp_path: Path):
    password = ENCRYPTED_PDF_PASSWORD
    root, root_key = _make_cert("Encrypted Root CA", ca=True)
    leaf, leaf_key = _make_cert("Encrypted Signer", issuer=root, issuer_key=root_key, ca=False)
    key_path = tmp_path / "encrypted-signer-key.pem"
    cert_path = tmp_path / "encrypted-signer-cert.pem"
    chain_path = tmp_path / "encrypted-signer-chain.pem"
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    chain_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        ca_chain_files=(str(chain_path),),
        key_passphrase=None,
    )
    source = tmp_path / "encrypted-source.pdf"
    writer = PdfFileWriter()
    writer.insert_page(_encrypted_page())
    writer.encrypt(
        password,
        password,
        perms=StandardPermissions.allow_everything(),
    )
    with source.open("wb") as handle:
        writer.write(handle)
    output = tmp_path / "encrypted-signed.pdf"
    with source.open("rb") as inf:
        reader = PdfFileReader(inf, strict=False)
        reader.decrypt(password)
        inf.seek(0)
        encrypted_writer = IncrementalPdfFileWriter(inf, strict=False)
        encrypted_writer.encrypt(password)
        signed = signers.sign_pdf(
            encrypted_writer,
            signers.PdfSignatureMetadata(field_name="Signature1"),
            signer=signer,
            new_field_spec=SigFieldSpec(sig_field_name="Signature1"),
        )
        output.write_bytes(signed.getbuffer())
    store = TrustStore(custom_ca_dir=tmp_path / "encrypted-cas", system_ca_paths=[])
    result = PDFValidator(
        trust_store=store,
        policy=ValidationPolicy(use_system_roots=False, allow_network=False),
    ).validate(output, password=password)
    assert result.error is None
    assert result.encrypted is True
    assert result.signatures[0].status == SignatureStatus.INTACT_UNTRUSTED
    return output, result, store, root, password


@pytest.fixture
def root_cert() -> x509.Certificate:
    cert, _ = _make_cert("Trusted Test Root CA", ca=True)
    return cert


@pytest.fixture
def self_signed_leaf() -> tuple[x509.Certificate, object]:
    return _make_cert("Self Signed Signer", ca=False)


class TestTrustIssuerDialog:
    def test_shows_dn_validity_fingerprint_warning_and_requires_checkbox(
        self, qapp, tmp_path: Path, root_cert: x509.Certificate
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        dialog = TrustIssuerDialog(certificate=root_cert, trust_store=store)
        try:
            assert dialog.windowTitle() == "Trust Issuer"
            assert dialog.isModal()
            texts = "\n".join(label.text() for label in dialog.findChildren(QLabel))
            assert root_cert.subject.rfc4514_string() in texts
            assert root_cert.issuer.rfc4514_string() in texts
            assert "Valid from" in texts and "to" in texts
            assert format_certificate_fingerprint(root_cert) in texts
            assert dialog.fingerprint.count(":") == 31
            assert dialog.fingerprint_label.text().endswith(dialog.fingerprint)
            warning = dialog.warning_label.text()
            assert "PDFSigner" in warning
            assert "not to the operating system keychain" in warning
            assert "Every certificate issued by this issuer will be trusted." in warning
            assert dialog.confirm_checkbox.text() == "I verified this fingerprint"
            assert dialog.confirm_checkbox.isChecked() is False
            assert dialog.trust_button.isEnabled() is False
            assert dialog.trust_button.accessibleName() == "Trust certificate"
            assert dialog.cancel_button.accessibleName() == "Cancel"
            assert dialog.confirm_checkbox.accessibleName() == "I verified this fingerprint"

            # Unchecked confirmation blocks both the button and accept().
            dialog.trust_button.click()
            assert dialog.result() != QDialog.DialogCode.Accepted
            dialog.accept()
            assert dialog.result() != QDialog.DialogCode.Accepted
            assert dialog.error_label.isHidden() is False
            assert store.custom_count == 0

            dialog.confirm_checkbox.setChecked(True)
            assert dialog.trust_button.isEnabled() is True
        finally:
            dialog.deleteLater()

    def test_accept_persists_via_bytes_method_and_emits_signals(
        self,
        qapp,
        tmp_path: Path,
        root_cert: x509.Certificate,
        monkeypatch: pytest.MonkeyPatch,
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        calls: list[tuple[str, bytes]] = []
        original_ca = store.add_custom_ca_bytes
        original_leaf = store.add_trusted_certificate_bytes

        def record_ca(data: bytes):
            calls.append(("ca", bytes(data)))
            return original_ca(data)

        def record_leaf(data: bytes):
            calls.append(("leaf", bytes(data)))
            return original_leaf(data)

        monkeypatch.setattr(store, "add_custom_ca_bytes", record_ca)
        monkeypatch.setattr(store, "add_trusted_certificate_bytes", record_leaf)
        dialog = TrustIssuerDialog(root_cert, trust_store=store)
        added: list[object] = []
        updated: list[object] = []
        dialog.trust_added.connect(added.append)
        dialog.trust_updated.connect(updated.append)
        try:
            dialog.confirm_checkbox.setChecked(True)
            dialog.trust_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert calls == [("ca", _der(root_cert))]
            assert store.custom_count == 1
            assert store.is_trusted(root_cert)
            assert len(added) == 1 and added[0].serial_number == root_cert.serial_number
            assert len(updated) == 1 and updated[0].serial_number == root_cert.serial_number
            assert dialog.trusted_certificate is not None
            assert dialog.trusted_certificate.serial_number == root_cert.serial_number
        finally:
            dialog.deleteLater()

    def test_self_signed_leaf_uses_trusted_certificate_path(
        self, qapp, tmp_path: Path, self_signed_leaf: tuple[x509.Certificate, object]
    ):
        leaf, _ = self_signed_leaf
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
        dialog = TrustIssuerDialog(certificate=leaf, trust_store=store)
        try:
            dialog.confirm_checkbox.setChecked(True)
            dialog.trust_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert store.custom_count == 1
            assert store.is_trusted(leaf)
            assert (tmp_path / "cas" / f"{leaf.fingerprint(hashes.SHA256()).hex()}.pem").exists()
        finally:
            dialog.deleteLater()

    def test_default_store_honors_settings_resolver(
        self, qapp, tmp_path: Path, root_cert: x509.Certificate, monkeypatch: pytest.MonkeyPatch
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "configured-cas", system_ca_paths=[])
        calls: list[int] = []

        def resolver():
            calls.append(1)
            return store

        monkeypatch.setattr(tid_module, "default_trust_store", resolver)
        dialog = TrustIssuerDialog(certificate=root_cert)
        try:
            assert calls == [1]
            assert dialog.trust_store is store
            dialog.confirm_checkbox.setChecked(True)
            dialog.trust_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert store.custom_count == 1
        finally:
            dialog.deleteLater()

    def test_persistence_failure_shows_error_without_accepting(
        self,
        qapp,
        tmp_path: Path,
        root_cert: x509.Certificate,
        monkeypatch: pytest.MonkeyPatch,
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])

        def failing(*args, **kwargs):
            raise ValueError("disk full")

        monkeypatch.setattr(tid_module, "trust_issuer", failing)
        dialog = TrustIssuerDialog(certificate=root_cert, trust_store=store)
        try:
            dialog.confirm_checkbox.setChecked(True)
            dialog.trust_button.click()
            assert dialog.result() != QDialog.DialogCode.Accepted
            assert dialog.error_label.isHidden() is False
            assert "disk full" in dialog.error_label.text()
            assert store.custom_count == 0
        finally:
            dialog.deleteLater()


class TestValidationDialogTrustAction:
    def test_trust_button_only_for_intact_untrusted_with_candidate(
        self, qapp, tmp_path: Path, root_cert: x509.Certificate
    ):
        pdf = tmp_path / "sample.pdf"
        untrusted = ValidationDialog(
            result=_result(pdf, _signature(root_cert)),
            trust_store=TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[]),
        )
        try:
            assert len(untrusted.trust_issuer_buttons) == 1
            button = untrusted.trust_issuer_buttons[0]
            assert button.text() == "Trust Issuer…"
            assert button.accessibleName() != ""
            assert not button.icon().isNull()
        finally:
            untrusted.deleteLater()

        # Valid and invalid signatures never offer the trust action.
        for status in (SignatureStatus.VALID, SignatureStatus.INVALID, SignatureStatus.EXPIRED):
            dialog = ValidationDialog(result=_result(pdf, _signature(root_cert, status=status)))
            try:
                assert dialog.trust_issuer_buttons == []
            finally:
                dialog.deleteLater()

        # Untrusted certificate without a self-signed candidate/chain gets no button.
        root, root_key = _make_cert("Issued Root CA", ca=True)
        leaf, _ = _make_cert("Issued Leaf", issuer=root, issuer_key=root_key, ca=False)
        no_candidate = ValidationDialog(result=_result(pdf, _signature(leaf)))
        try:
            assert no_candidate.trust_issuer_buttons == []
        finally:
            no_candidate.deleteLater()

    def test_trust_button_accept_persists_and_emits_trust_updated(
        self,
        qapp,
        tmp_path: Path,
        root_cert: x509.Certificate,
        monkeypatch: pytest.MonkeyPatch,
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])

        class AutoTrustDialog(TrustIssuerDialog):
            def exec(self):
                self.confirm_checkbox.setChecked(True)
                self.accept()
                return int(self.result())

        monkeypatch.setattr(validation_module, "TrustIssuerDialog", AutoTrustDialog)
        dialog = ValidationDialog(
            result=_result(tmp_path / "untrusted.pdf", _signature(root_cert)),
            trust_store=store,
        )
        updated: list[object] = []
        dialog.trust_updated.connect(updated.append)
        try:
            dialog.trust_issuer_buttons[0].click()
            assert store.custom_count == 1
            assert store.is_trusted(root_cert)
            assert len(updated) == 1
            assert updated[0].serial_number == root_cert.serial_number
            assert dialog.last_trusted_certificate is not None
            assert dialog.last_trusted_certificate.serial_number == root_cert.serial_number
        finally:
            dialog.deleteLater()

    def test_trust_action_cancelled_does_not_persist_or_emit(
        self,
        qapp,
        tmp_path: Path,
        root_cert: x509.Certificate,
        monkeypatch: pytest.MonkeyPatch,
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])

        class CancelledDialog:
            def __init__(self, *args, **kwargs):
                self.trusted_certificate = None

            def exec(self):
                return QDialog.DialogCode.Rejected

        monkeypatch.setattr(validation_module, "TrustIssuerDialog", CancelledDialog)
        dialog = ValidationDialog(
            result=_result(tmp_path / "untrusted.pdf", _signature(root_cert)),
            trust_store=store,
        )
        updated: list[object] = []
        dialog.trust_updated.connect(updated.append)
        try:
            dialog.trust_issuer_buttons[0].click()
            assert store.custom_count == 0
            assert updated == []
        finally:
            dialog.deleteLater()


class TestValidationDialogEncryptedTrustCandidate:
    def test_candidate_requires_password_and_setter_rebuilds(self, qapp, tmp_path: Path):
        pdf, result, store, root, password = _make_encrypted_signed_pdf(tmp_path)
        signature = result.signatures[0]
        assert issuer_candidate_for_signature(signature, pdf_path=pdf, password=None) is None
        candidate = issuer_candidate_for_signature(signature, pdf_path=pdf, password=password)
        assert candidate is not None
        assert candidate.serial_number == root.serial_number

        no_password = ValidationDialog(result=result, trust_store=store)
        try:
            assert no_password.trust_issuer_buttons == []
            no_password.set_validation_password(password)
            assert len(no_password.trust_issuer_buttons) == 1
        finally:
            no_password.deleteLater()

        with_password = ValidationDialog(result=result, trust_store=store, password=password)
        try:
            assert len(with_password.trust_issuer_buttons) == 1
        finally:
            with_password.deleteLater()


# ---------------------------------------------------------------------------
# Main window revalidation / refresh wiring
# ---------------------------------------------------------------------------
@pytest.fixture
def window_env(qapp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    nss_dir = tmp_path / ".nss"
    nss_dir.mkdir()
    settings = Settings(
        nss_db_path=nss_dir,
        dry_run=True,
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme="light",
        signature_template="default",
    )
    monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
    monkeypatch.setattr("pdfsigner.gui.workers.load_certificates", lambda **kwargs: [])
    recent_store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: recent_store)
    return settings, recent_store, qapp


def _wait_until(qapp, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    qapp.processEvents()
    return bool(predicate())


def _make_window(window_env):
    from pdfsigner.gui.main_window import MainWindow

    _settings, _store, qapp = window_env
    window = MainWindow()
    _wait_until(qapp, lambda: not window._cert_loading)
    return window


def _close_window(window, qapp) -> None:
    window.close()
    window.deleteLater()
    _wait_until(
        qapp,
        lambda: not any(thread.isRunning() for thread in list(window._threads)),
    )


class TestMainWindowTrustRevalidation:
    def test_validation_dialog_trust_signal_triggers_revalidation(
        self, window_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        _settings, _store, qapp = window_env
        from pdfsigner.gui import main_window as main_module

        window = _make_window(window_env)
        try:
            pdf = tmp_path / "signed.pdf"
            result = _result(pdf, _signature(_make_cert("Root")[0]))

            class FakeDialog(QObject):
                trust_updated = Signal(object)

                def __init__(self, parent=None, result=None):
                    super().__init__(parent)
                    self.result = result

                def exec(self):
                    self.trust_updated.emit(b"cert")
                    return 0

            calls: list[Path] = []
            monkeypatch.setattr(main_module, "ValidationDialog", FakeDialog)
            monkeypatch.setattr(window, "_on_trust_updated", calls.append)
            window._show_validation_dialog(result)
            assert calls == [pdf]
        finally:
            _close_window(window, qapp)

    def test_on_trust_updated_clears_cache_and_starts_validation_worker(
        self, window_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        _settings, _store, qapp = window_env
        from pdfsigner.gui import main_window as main_module

        window = _make_window(window_env)
        try:
            pdf = tmp_path / "signed.pdf"
            pdf.write_bytes(b"%PDF-1.4\n")
            old = _result(pdf, _signature(_make_cert("Root")[0]))
            window._validation_cache[pdf] = old
            created: dict[str, object] = {}

            class FakeWorker:
                def __init__(self, files, passwords=None):
                    created["files"] = list(files)
                    created["passwords"] = dict(passwords or {})
                    self.finished = _DummySignal()
                    self.failed = _DummySignal()

            started: list[object] = []
            monkeypatch.setattr(main_module, "ValidateWorker", FakeWorker)
            monkeypatch.setattr(
                main_module,
                "start_worker",
                lambda worker, parent, registry: started.append(worker),
            )
            window._on_trust_updated(pdf)
            assert pdf not in window._validation_cache
            assert created["files"] == [pdf]
            assert len(started) == 1
        finally:
            _close_window(window, qapp)

    def test_revalidation_finished_refreshes_cache_row_and_status(
        self, window_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        _settings, _store, qapp = window_env
        window = _make_window(window_env)
        try:
            pdf = tmp_path / "refreshed.pdf"
            doc = fitz.open()
            try:
                doc.new_page(width=300, height=400)
                doc.save(pdf)
            finally:
                doc.close()
            window.file_list.add_file(pdf)
            root, _ = _make_cert("Refreshed Root", ca=True)
            valid_result = _result(
                pdf,
                _signature(root, status=SignatureStatus.VALID),
                trusted=True,
            )
            window._on_trust_revalidation_finished([valid_result])
            assert window._validation_cache[pdf] is valid_result
            assert window.file_list.get_status(pdf) == "signed"
            assert "Certificate trusted" in window.statusBar().currentMessage()
            assert window.toast.property("tone") == "success"
        finally:
            _close_window(window, qapp)


class TestMainWindowTrustRefreshEdgeCases:
    def test_show_validation_dialog_passes_cached_encrypted_password(
        self, window_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        _settings, _store, qapp = window_env
        from pdfsigner.gui import main_window as main_module
        from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog as RealDialog

        pdf, result, _store_obj, root, password = _make_encrypted_signed_pdf(tmp_path)
        window = _make_window(window_env)
        instances: list[RealDialog] = []

        class RecordingValidationDialog(RealDialog):
            def __init__(
                self,
                parent=None,
                result=None,
                trust_store=None,
                password=None,
            ):
                super().__init__(
                    parent,
                    result=result,
                    trust_store=trust_store,
                    password=password,
                )
                instances.append(self)

            def exec(self):
                return 0

        try:
            window._pdf_passwords[pdf.resolve()] = password
            monkeypatch.setattr(main_module, "ValidationDialog", RecordingValidationDialog)
            window._show_validation_dialog(result)
            assert len(instances) == 1
            assert len(instances[0].trust_issuer_buttons) == 1
            assert result.signatures[0].certificate_bytes is not None
        finally:
            _close_window(window, qapp)

    def test_revalidation_updates_open_dialog_and_removes_stale_trust_button(
        self, window_env, tmp_path: Path
    ):
        _settings, _store, qapp = window_env
        window = _make_window(window_env)
        try:
            pdf = tmp_path / "stale.pdf"
            root, _ = _make_cert("Stale Root CA", ca=True)
            untrusted = _result(pdf, _signature(root), trusted=False)
            valid = _result(pdf, _signature(root, status=SignatureStatus.VALID), trusted=True)
            window.file_list.add_file(pdf)
            dialog = ValidationDialog(
                result=untrusted,
                trust_store=TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[]),
            )
            window._validation_dialog = dialog
            window._validation_dialog_path = pdf
            try:
                assert len(dialog.trust_issuer_buttons) == 1
                window._on_trust_revalidation_finished([valid])
                assert dialog.validation_result is valid
                assert dialog.summary_label is not None
                assert dialog.summary_label.text() == "All signatures are valid and trusted (1)"
                assert dialog.trust_issuer_buttons == []
                assert dialog.summary_chip is not None
                assert dialog.summary_chip.text() == "Valid"
                assert window.toast.property("tone") == "success"
            finally:
                dialog.deleteLater()
        finally:
            _close_window(window, qapp)

    def test_still_untrusted_and_error_revalidation_never_show_success(
        self, window_env, tmp_path: Path
    ):
        _settings, _store, qapp = window_env
        window = _make_window(window_env)
        try:
            pdf = tmp_path / "still-untrusted.pdf"
            root, _ = _make_cert("Still Untrusted Root", ca=True)
            untrusted = _result(pdf, _signature(root), trusted=False)
            window.file_list.add_file(pdf)

            window._on_trust_revalidation_finished([untrusted])
            message = window.toast.message_label.text()
            assert "Certificate trusted — validation refreshed" not in message
            assert "still not valid and trusted" in message
            assert window.toast.property("tone") == "warning"
            assert "refreshed" not in window.statusBar().currentMessage().lower()

            error_result = ValidationResult(
                file_path=pdf,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                all_trusted=False,
                signatures=[],
                error="Corrupt PDF structure",
            )
            window._on_trust_revalidation_finished([error_result])
            error_message = window.toast.message_label.text()
            assert "validation failed" in error_message
            assert "Corrupt PDF structure" in error_message
            assert window.toast.property("tone") == "error"

            # A signed but still untrusted result must update an open dialog too.
            dialog = ValidationDialog(
                result=untrusted,
                trust_store=TrustStore(custom_ca_dir=tmp_path / "cas2", system_ca_paths=[]),
            )
            window._validation_dialog = dialog
            window._validation_dialog_path = pdf
            try:
                window._on_trust_revalidation_finished([untrusted])
                assert dialog.validation_result is untrusted
                assert dialog.summary_chip is not None
                assert dialog.summary_chip.text() == "Untrusted"
            finally:
                window._validation_dialog = None
                window._validation_dialog_path = None
                dialog.deleteLater()
        finally:
            _close_window(window, qapp)


class _DummySignal:
    def connect(self, *args, **kwargs):
        return None
