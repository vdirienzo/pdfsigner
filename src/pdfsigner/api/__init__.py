"""PDFSigner REST API."""

from typing import Any

__all__ = ["app"]


def __getattr__(name: str) -> Any:
    """Build the FastAPI application lazily on first ``api.app`` access."""
    if name == "app":
        from pdfsigner.api.main import app

        return app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
