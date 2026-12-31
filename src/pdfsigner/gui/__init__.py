"""PDFSigner desktop GUI (PySide6, cross-platform).

The GUI is a thin presentation layer over the existing PDFSigner core.
It never imports GTK/libadwaita and runs on Linux, macOS and Windows.
"""

__all__ = ["run_gui"]


def run_gui() -> int:
    """Launch the PySide6 application (lazy import keeps package imports light)."""
    from pdfsigner.gui.app import run_gui as _run_gui

    return _run_gui()
