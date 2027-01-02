"""Tests for the versioned offline QR payload encoder/parser."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest

from pdfsigner.core.stamp.qr_payload import (
    LegacyQR,
    QRPayload,
    QRPayloadError,
    build_file_payload,
    build_file_payload_from_file,
    build_prefix_payload,
    build_prefix_payload_from_file,
    certificate_fingerprint,
    decode_b64url_digest,
    encode_b64url_digest,
    encode_qr_payload,
    hash_file_prefix,
    hash_full_file,
    parse_qr_payload,
)


def _b64(digest: bytes) -> str:
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


CERT_DER = b"test-certificate-der-bytes"
PREFIX = b"%PDF-1.7\nprefix bytes before signing\n%%EOF\n"
PREFIX_FP = certificate_fingerprint(CERT_DER)
PREFIX_HASH = encode_b64url_digest(hashlib.sha256(PREFIX).digest())


def test_encode_prefix_payload_exact_format() -> None:
    payload = encode_qr_payload(
        field_name="Signature1",
        cert_der=CERT_DER,
        scope="prefix",
        prefix=PREFIX,
    )

    assert payload == (
        "pdfsigner://verify/1?"
        f"f=Signature1&fp={PREFIX_FP}&n={len(PREFIX)}&h={PREFIX_HASH}&scope=prefix"
    )
    assert PREFIX_FP == _b64(hashlib.sha256(CERT_DER).digest())
    assert len(PREFIX_FP) == 43
    assert "=" not in PREFIX_FP


def test_prefix_payload_roundtrip_and_properties() -> None:
    encoded = build_prefix_payload("Signature1", CERT_DER, PREFIX)
    parsed = parse_qr_payload(encoded)

    assert isinstance(parsed, QRPayload)
    assert not isinstance(parsed, LegacyQR)
    assert parsed.version == 1
    assert parsed.scope == "prefix"
    assert parsed.is_prefix and not parsed.is_file and not parsed.is_legacy
    assert parsed.field_name == parsed.field == parsed.f == "Signature1"
    assert parsed.cert_fingerprint == parsed.fp == PREFIX_FP
    assert parsed.cert_fingerprint_bytes == hashlib.sha256(CERT_DER).digest()
    assert parsed.prefix_len == parsed.n == len(PREFIX)
    assert parsed.hash_value == parsed.h == parsed.digest == PREFIX_HASH
    assert parsed.digest_bytes == hashlib.sha256(PREFIX).digest()
    assert parsed.to_uri() == encoded == parsed.encode() == str(parsed)


def test_file_payload_roundtrip_omits_n() -> None:
    data = PREFIX + b"signed revision bytes"
    encoded = build_file_payload("Signature1", CERT_DER, data)
    digest = encode_b64url_digest(hashlib.sha256(data).digest())

    assert encoded == (f"pdfsigner://verify/1?f=Signature1&fp={PREFIX_FP}&h={digest}&scope=file")
    assert "&n=" not in encoded
    parsed = parse_qr_payload(encoded)
    assert isinstance(parsed, QRPayload)
    assert parsed.scope == "file"
    assert parsed.is_file and not parsed.is_prefix
    assert parsed.prefix_len is None
    assert parsed.hash_value == digest


def test_file_payload_accepts_optional_n() -> None:
    data = b"full pdf bytes"
    encoded = encode_qr_payload(
        field_name="Signature1",
        cert_der=CERT_DER,
        scope="file",
        full_pdf=data,
        prefix_len=12,
    )
    parsed = parse_qr_payload(encoded)
    assert isinstance(parsed, QRPayload)
    assert parsed.scope == "file"
    assert parsed.prefix_len == 12
    assert parsed.digest_bytes == hashlib.sha256(data).digest()


def test_field_name_is_url_encoded_and_roundtrips() -> None:
    field = "Firma & Sello = 1 / ñandú"
    encoded = encode_qr_payload(field_name=field, cert_der=CERT_DER, prefix=PREFIX)
    assert "Firma%20%26%20Sello%20%3D%201%20%2F%20%C3%B1and%C3%BA" in encoded
    assert " " not in encoded
    parsed = parse_qr_payload(encoded)
    assert isinstance(parsed, QRPayload)
    assert parsed.field_name == field


def test_parser_accepts_plus_percent_encoding_for_spaces() -> None:
    encoded = encode_qr_payload(
        field_name="Signature 1",
        cert_der=CERT_DER,
        prefix=PREFIX,
    ).replace("f=Signature%201", "f=Signature+1")
    parsed = parse_qr_payload(encoded)
    assert isinstance(parsed, QRPayload)
    assert parsed.field_name == "Signature 1"


def test_encoder_accepts_hex_and_base64_digests_and_cert_fingerprint() -> None:
    prefix_digest = hashlib.sha256(PREFIX).digest()
    cert_digest = hashlib.sha256(CERT_DER).digest()
    hex_payload = encode_qr_payload(
        field_name="Signature1",
        cert_fingerprint=cert_digest.hex(),
        prefix_len=len(PREFIX),
        prefix_hash=prefix_digest.hex(),
    )
    b64_payload = encode_qr_payload(
        field_name="Signature1",
        cert_fingerprint=encode_b64url_digest(cert_digest),
        prefix_len=len(PREFIX),
        prefix_hash=encode_b64url_digest(prefix_digest),
    )
    expected = build_prefix_payload("Signature1", CERT_DER, PREFIX)
    assert hex_payload == b64_payload == expected


def test_encoder_positional_bytes_and_alias_kwargs() -> None:
    assert encode_qr_payload("Signature1", CERT_DER, PREFIX) == build_prefix_payload(
        "Signature1", CERT_DER, PREFIX
    )
    assert encode_qr_payload(
        field="Signature1",
        cert_der=CERT_DER,
        prefix_data=PREFIX,
        n=len(PREFIX),
    ) == build_prefix_payload("Signature1", CERT_DER, PREFIX)
    data = b"full"
    assert encode_qr_payload(
        field_name="Signature1",
        cert_der=CERT_DER,
        scope="file",
        pdf_bytes=data,
    ) == build_file_payload("Signature1", CERT_DER, data)


def test_encoder_rejects_mismatched_or_missing_inputs() -> None:
    with pytest.raises(QRPayloadError):
        encode_qr_payload(cert_der=CERT_DER, prefix=PREFIX)
    with pytest.raises(QRPayloadError):
        encode_qr_payload(field_name="Signature1", prefix=PREFIX)
    with pytest.raises(QRPayloadError):
        encode_qr_payload(field_name="Signature1", cert_der=CERT_DER, scope="prefix")
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            prefix=PREFIX,
            prefix_len=len(PREFIX) + 1,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            prefix=PREFIX,
            prefix_hash=b"\x00" * 32,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            cert_fingerprint=b"\x00" * 32,
            prefix=PREFIX,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            prefix_len=-1,
            prefix_hash=PREFIX_HASH,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            prefix_len=True,
            prefix_hash=PREFIX_HASH,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="",
            cert_der=CERT_DER,
            prefix=PREFIX,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            scope="other",
            prefix=PREFIX,
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=CERT_DER,
            scope="file",
            file_hash=b"short",
        )
    with pytest.raises(QRPayloadError):
        encode_qr_payload(
            field_name="Signature1",
            cert_der=b"",
            prefix=PREFIX,
        )


def test_file_helpers_from_path_match_bytes(tmp_path: Path) -> None:
    path = tmp_path / "document.pdf"
    path.write_bytes(PREFIX)

    assert hash_full_file(path) == (len(PREFIX), hashlib.sha256(PREFIX).digest())
    assert hash_file_prefix(path, 10) == hashlib.sha256(PREFIX[:10]).digest()
    with pytest.raises(QRPayloadError):
        hash_file_prefix(path, len(PREFIX) + 1)

    prefix_payload = build_prefix_payload_from_file("Signature1", CERT_DER, path)
    file_payload = build_file_payload_from_file("Signature1", CERT_DER, path)
    assert prefix_payload == build_prefix_payload("Signature1", CERT_DER, PREFIX)
    assert file_payload == build_file_payload("Signature1", CERT_DER, PREFIX)


@pytest.mark.parametrize(
    "legacy",
    [
        '{"hash":"0123456789abcdef...","signer":"Alice","ts":"2027-01-01T00:00:00Z"}',
        '{"hash":"0123456789abcdef...","signer":"Alice","ts":"2027-01-01T00:00:00Z"',
        '{"hash":"0123456789abcdef...","signer":"Ali',
        '{"hash":"abc"',
    ],
)
def test_legacy_json_is_detected_and_marked_unverifiable(legacy: str) -> None:
    parsed = parse_qr_payload(legacy)
    assert isinstance(parsed, LegacyQR)
    assert parsed.raw == legacy
    assert parsed.is_legacy is True
    assert parsed.unverifiable is True
    assert parsed.field_name is None
    assert parsed.reason == "legacy_json_payload_unverifiable"
    with pytest.raises(QRPayloadError):
        parsed.to_uri()


def test_legacy_valid_json_keeps_parsed_data() -> None:
    raw = '{"hash":"0123456789abcdef...","signer":"Alice","ts":"2027-01-01T00:00:00Z"}'
    parsed = parse_qr_payload(raw)
    assert isinstance(parsed, LegacyQR)
    assert parsed.truncated is False
    assert parsed.data == {
        "hash": "0123456789abcdef...",
        "signer": "Alice",
        "ts": "2027-01-01T00:00:00Z",
    }


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not a payload",
        "https://example.com/verify?f=Sig1",
        "pdfsigner://verify/2?f=Sig1&fp=x&n=1&h=y&scope=prefix",
        "pdfsigner://verify/1",
        "pdfsigner://verify/1?",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}&scope=prefix&extra=1",
        "pdfsigner://verify/1?f=Sig1&f=Sig1&fp={fp}&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}&scope=other",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=-1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=01&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=abc&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=&fp={fp}&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}=&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}=&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp=invalid&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h=invalid&scope=prefix",
        "pdfsigner://verify/1?f=%FF&fp={fp}&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=%ZZ&fp={fp}&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}&scope=prefix#frag",
        "pdfsigner://verify/1?f=Sig1&&fp={fp}&n=1&h={h}&scope=prefix",
        "pdfsigner://verify/1?f=Sig1&fp={fp}&n=1&h={h}&scope=prefix&",
    ],
)
def test_invalid_payloads_are_rejected_strictly(raw: str) -> None:
    formatted = raw.format(fp=PREFIX_FP, h=PREFIX_HASH)
    with pytest.raises(QRPayloadError):
        parse_qr_payload(formatted)


def test_control_characters_in_field_are_rejected() -> None:
    with pytest.raises(QRPayloadError):
        encode_qr_payload(field_name="Sig\n1", cert_der=CERT_DER, prefix=PREFIX)
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            prefix_len=1,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint="short",
            hash_value=PREFIX_HASH,
            prefix_len=1,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            scope="prefix",
            prefix_len=None,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            prefix_len=1,
            version=2,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            scope="other",
            prefix_len=1,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            prefix_len=-1,
        )
    with pytest.raises(QRPayloadError):
        QRPayload(
            field_name="Sig1",
            cert_fingerprint=PREFIX_FP,
            hash_value=PREFIX_HASH,
            prefix_len=True,
        )


def test_parse_non_string_and_digest_helpers() -> None:
    with pytest.raises(QRPayloadError):
        parse_qr_payload(None)  # type: ignore[arg-type]
    with pytest.raises(QRPayloadError):
        encode_b64url_digest(b"short")
    with pytest.raises(QRPayloadError):
        decode_b64url_digest("short")
    digest = hashlib.sha256(b"data").digest()
    assert decode_b64url_digest(encode_b64url_digest(digest)) == digest
