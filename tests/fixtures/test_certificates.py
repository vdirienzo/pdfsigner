"""
test_certificates.py - Shared test certificate fixtures

Provides session-scoped P12 certificate for CLI and integration tests.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

UTF8_P12_PASSWORD = "contraseña-ñ-🔐"  # noqa: S105
DEFAULT_P12_PASSWORD = "test123"  # noqa: S105


def create_test_certificate():
    """Create a self-signed test certificate for signing."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "New York"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "New York"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test Signing Certificate"),
        ]
    )

    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )

    certificate = cert_builder.sign(private_key, hashes.SHA256())
    return private_key, certificate


@pytest.fixture(scope="session")
def test_cert_p12(tmp_path_factory) -> tuple[Path, str]:
    """
    Session-scoped fixture providing a P12 certificate file.

    Returns:
        Tuple of (p12_path, password)
    """
    cert_dir = tmp_path_factory.mktemp("certs")
    p12_path = cert_dir / "test_signer.p12"
    password = "test123"  # noqa: S105

    private_key, certificate = create_test_certificate()

    # Create P12/PKCS12 bundle
    p12_data = pkcs12.serialize_key_and_certificates(
        name=b"Test Signer",
        key=private_key,
        cert=certificate,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
    )

    p12_path.write_bytes(p12_data)

    return p12_path, password


@pytest.fixture(scope="session")
def test_cert_pem(tmp_path_factory) -> tuple[Path, Path]:
    """
    Session-scoped fixture providing PEM certificate and key files.

    Returns:
        Tuple of (cert_path, key_path)
    """
    cert_dir = tmp_path_factory.mktemp("certs_pem")
    cert_path = cert_dir / "test_cert.pem"
    key_path = cert_dir / "test_key.pem"

    private_key, certificate = create_test_certificate()

    # Write certificate
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    # Write private key (unencrypted for testing)
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    return cert_path, key_path


def create_rsa_key(key_size: int = 2048):
    """Generate an RSA private key for PKCS#12 fixtures."""
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def create_ec_key(curve=None):
    """Generate an EC private key on the requested curve (default P-256)."""
    return ec.generate_private_key(curve or ec.SECP256R1())


def create_ed25519_key():
    """Generate an Ed25519 private key for unsupported-algorithm tests."""
    return ed25519.Ed25519PrivateKey.generate()


def create_x509_certificate(
    private_key,
    *,
    common_name: str = "Test Signer",
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    is_ca: bool = False,
    key_usage: str = "signing",
    extended_key_usage: list[x509.ObjectIdentifier] | None = None,
):
    """Build and sign a test certificate.

    ``key_usage`` accepts ``"signing"`` (digitalSignature/contentCommitment),
    ``"invalid"`` (no signing key usage), ``"ca"`` (keyCertSign/crlSign) or
    ``"none"`` (omit the KeyUsage extension entirely).
    """
    now = datetime.now(UTC)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    signing_key = issuer_key if issuer_key is not None else private_key

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or (now - timedelta(days=1)))
        .not_valid_after(not_after or (now + timedelta(days=365)))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
    )

    if issuer_cert is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()),
            critical=False,
        )

    if key_usage == "signing":
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    elif key_usage == "invalid":
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    elif key_usage == "ca":
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    elif key_usage != "none":
        raise ValueError(f"Unknown key_usage mode: {key_usage}")

    if extended_key_usage is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(extended_key_usage),
            critical=False,
        )

    if isinstance(signing_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return builder.sign(signing_key, None)
    return builder.sign(signing_key, hashes.SHA256())


def create_certificate_chain(
    *,
    root_cn: str = "Test Root CA",
    intermediate_cn: str = "Test Intermediate CA",
    leaf_cn: str = "Test Signer",
):
    """Create a root -> intermediate -> leaf certificate chain with RSA keys."""
    root_key = create_rsa_key()
    root_cert = create_x509_certificate(
        root_key,
        common_name=root_cn,
        is_ca=True,
        key_usage="ca",
    )

    intermediate_key = create_rsa_key()
    intermediate_cert = create_x509_certificate(
        intermediate_key,
        common_name=intermediate_cn,
        issuer_cert=root_cert,
        issuer_key=root_key,
        is_ca=True,
        key_usage="ca",
    )

    leaf_key = create_rsa_key()
    leaf_cert = create_x509_certificate(
        leaf_key,
        common_name=leaf_cn,
        issuer_cert=intermediate_cert,
        issuer_key=intermediate_key,
    )

    return {
        "leaf_key": leaf_key,
        "leaf_cert": leaf_cert,
        "intermediate_key": intermediate_key,
        "intermediate_cert": intermediate_cert,
        "root_key": root_key,
        "root_cert": root_cert,
    }


def create_pkcs12_file(
    path: Path,
    private_key,
    certificate: x509.Certificate,
    *,
    cas: list[x509.Certificate] | None = None,
    password: str = DEFAULT_P12_PASSWORD,
    encrypted: bool = True,
    name: bytes = b"Test Signer",
) -> Path:
    """Serialize a PKCS#12 file for tests and return its path."""
    encryption: serialization.KeySerializationEncryption
    if encrypted:
        if not password:
            raise ValueError("Encrypted PKCS#12 test fixtures require a non-empty password")
        encryption = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    data = pkcs12.serialize_key_and_certificates(
        name=name,
        key=private_key,
        cert=certificate,
        cas=cas,
        encryption_algorithm=encryption,
    )
    path.write_bytes(data)
    return path


def create_basic_pkcs12(
    path: Path,
    *,
    password: str = DEFAULT_P12_PASSWORD,
    common_name: str = "Test Signer",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    key_usage: str = "signing",
) -> tuple[Path, str]:
    """Create a self-signed RSA 2048 PKCS#12 file in one step."""
    key = create_rsa_key()
    cert = create_x509_certificate(
        key,
        common_name=common_name,
        not_before=not_before,
        not_after=not_after,
        key_usage=key_usage,
    )
    create_pkcs12_file(path, key, cert, password=password)
    return path, password


@pytest.fixture(scope="session")
def test_cert_p12_chain(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with leaf + intermediate + root and UTF-8 password."""
    cert_dir = tmp_path_factory.mktemp("certs_chain")
    p12_path = cert_dir / "chain.p12"
    chain = create_certificate_chain()
    create_pkcs12_file(
        p12_path,
        chain["leaf_key"],
        chain["leaf_cert"],
        cas=[chain["intermediate_cert"], chain["root_cert"]],
        password=UTF8_P12_PASSWORD,
    )
    return p12_path, UTF8_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_leaf_only(tmp_path_factory) -> tuple[Path, str]:
    """Self-signed leaf-only PKCS#12 bundle (no chain)."""
    cert_dir = tmp_path_factory.mktemp("certs_leaf")
    return create_basic_pkcs12(cert_dir / "leaf.p12")


@pytest.fixture(scope="session")
def test_cert_p12_expired(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle whose certificate is already expired."""
    now = datetime.now(UTC)
    cert_dir = tmp_path_factory.mktemp("certs_expired")
    return create_basic_pkcs12(
        cert_dir / "expired.p12",
        common_name="Expired Signer",
        not_before=now - timedelta(days=30),
        not_after=now - timedelta(days=1),
    )


@pytest.fixture(scope="session")
def test_cert_p12_future(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle whose certificate is not yet valid."""
    now = datetime.now(UTC)
    cert_dir = tmp_path_factory.mktemp("certs_future")
    return create_basic_pkcs12(
        cert_dir / "future.p12",
        common_name="Future Signer",
        not_before=now + timedelta(days=2),
        not_after=now + timedelta(days=365),
    )


@pytest.fixture(scope="session")
def test_cert_p12_bad_key_usage(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle whose certificate cannot sign."""
    cert_dir = tmp_path_factory.mktemp("certs_bad_ku")
    return create_basic_pkcs12(
        cert_dir / "bad_key_usage.p12",
        common_name="No Signing Usage",
        key_usage="invalid",
    )


@pytest.fixture(scope="session")
def test_cert_p12_ec_p256(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with an EC P-256 key."""
    cert_dir = tmp_path_factory.mktemp("certs_ec256")
    key = create_ec_key(ec.SECP256R1())
    cert = create_x509_certificate(key, common_name="EC P-256 Signer")
    path = cert_dir / "ec256.p12"
    create_pkcs12_file(path, key, cert)
    return path, DEFAULT_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_ec_p384(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with an EC P-384 key."""
    cert_dir = tmp_path_factory.mktemp("certs_ec384")
    key = create_ec_key(ec.SECP384R1())
    cert = create_x509_certificate(key, common_name="EC P-384 Signer")
    path = cert_dir / "ec384.p12"
    create_pkcs12_file(path, key, cert)
    return path, DEFAULT_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_ec_p521(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with an unsupported EC P-521 key."""
    cert_dir = tmp_path_factory.mktemp("certs_ec521")
    key = create_ec_key(ec.SECP521R1())
    cert = create_x509_certificate(key, common_name="EC P-521 Signer")
    path = cert_dir / "ec521.p12"
    create_pkcs12_file(path, key, cert)
    return path, DEFAULT_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_ed25519(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with an unsupported Ed25519 key."""
    cert_dir = tmp_path_factory.mktemp("certs_ed25519")
    key = create_ed25519_key()
    cert = create_x509_certificate(key, common_name="Ed25519 Signer")
    path = cert_dir / "ed25519.p12"
    create_pkcs12_file(path, key, cert)
    return path, DEFAULT_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_rsa1024(tmp_path_factory) -> tuple[Path, str]:
    """PKCS#12 bundle with an unsupported 1024-bit RSA key."""
    cert_dir = tmp_path_factory.mktemp("certs_rsa1024")
    key = create_rsa_key(1024)
    cert = create_x509_certificate(key, common_name="Weak RSA Signer")
    path = cert_dir / "rsa1024.p12"
    create_pkcs12_file(path, key, cert)
    return path, DEFAULT_P12_PASSWORD


@pytest.fixture(scope="session")
def test_cert_p12_unencrypted(tmp_path_factory) -> tuple[Path, str]:
    """Unencrypted PKCS#12 bundle used with an empty password."""
    cert_dir = tmp_path_factory.mktemp("certs_unencrypted")
    key = create_rsa_key()
    cert = create_x509_certificate(key, common_name="Unencrypted Signer")
    path = cert_dir / "unencrypted.p12"
    create_pkcs12_file(path, key, cert, password="", encrypted=False)
    return path, ""
