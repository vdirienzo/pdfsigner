"""Entry point for the packaged macOS PDFSigner application."""

from __future__ import annotations

from pdfsigner.gui.app import run_gui

if __name__ == "__main__":
    raise SystemExit(run_gui())
