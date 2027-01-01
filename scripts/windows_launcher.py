"""Entry point for the packaged Windows PDFSigner application.

Dispatches to the GUI, CLI or REST API depending on the
``PDFSIGNER_LAUNCH_MODE`` environment variable (or the executable name for
``PDFSignerCLI.exe``), mirroring the Linux launcher contract.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _ensure_stdio_streams() -> None:
    """Replace missing stdio streams in windowed Windows executables.

    A GUI-subsystem PyInstaller executable has no console: ``sys.stdout`` and
    friends can be ``None``, which breaks logging setup.
    """
    if sys.stdin is not None and sys.stdout is not None and sys.stderr is not None:
        return
    if sys.stdin is None:
        sys.stdin = open(os.devnull, encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def main() -> int:
    _ensure_stdio_streams()
    mode = os.environ.get("PDFSIGNER_LAUNCH_MODE", "").strip().lower()
    if not mode:
        exe_name = Path(sys.argv[0]).stem.lower() if sys.argv else ""
        mode = "cli" if exe_name.endswith("cli") else "gui"

    if mode == "cli":
        from pdfsigner.main import main as cli_main

        return cli_main()

    if mode == "api":
        from pdfsigner.api.main import run_server

        result = run_server()
        return result if isinstance(result, int) else 0

    from pdfsigner.gui.app import run_gui

    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
