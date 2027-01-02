"""
Validator - Módulo de validación de firmas PDF

Autor: Homero Thompson del Lago del Terror
"""

from pdfsigner.core.validator.pades_assessment import assess_pades_level
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.validator_types import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)

__all__ = [
    "PDFValidator",
    "assess_pades_level",
    "SignatureInfo",
    "SignatureStatus",
    "PAdESLevel",
    "LTVInfo",
    "ValidationResult",
]
