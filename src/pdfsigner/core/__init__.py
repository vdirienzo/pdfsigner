"""
Core - Módulos principales de PDFSigner

Autor: Homero Thompson del Lago del Terror
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
    from pdfsigner.core.token.nss_handler import NSSHandler

__all__ = ["PDFSigner", "SignatureAppearance", "NSSHandler"]


def __getattr__(name: str) -> Any:
    """Lazily import heavy core symbols to avoid circular imports at startup."""
    if name in ("PDFSigner", "SignatureAppearance"):
        from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance

        return {
            "PDFSigner": PDFSigner,
            "SignatureAppearance": SignatureAppearance,
        }[name]
    if name == "NSSHandler":
        from pdfsigner.core.token.nss_handler import NSSHandler

        return NSSHandler
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(__all__)
