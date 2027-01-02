"""
PDFSigner - Digital PDF signing application

Author: Homero Thompson del Lago del Terror

PAdES-LTV digital signatures with PKCS#11/NSS tokens or PKCS#12 certificates.
"""

__version__ = "1.2.1"
__author__ = "Homero Thompson del Lago del Terror"

from pdfsigner.exceptions import PDFSignerError

__all__ = ["PDFSignerError", "__version__"]
