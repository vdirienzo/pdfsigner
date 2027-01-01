"""
Signer - Módulo de firma de PDFs

Autor: Homero Thompson del Lago del Terror
"""

from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.multi_signer import MultiSignatureHandler
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.signature_fields import (
    SignatureFieldInfo,
    list_signature_fields,
    next_free_signature_field_name,
)

__all__ = [
    "PDFSigner",
    "SignatureAppearance",
    "BatchManager",
    "LTAHandler",
    "MultiSignatureHandler",
    "SignatureFieldInfo",
    "list_signature_fields",
    "next_free_signature_field_name",
]
