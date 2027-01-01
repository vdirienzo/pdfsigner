"""Entry point for the packaged Linux PDFSigner application.

The bundled executable dispatches to the GUI, CLI or REST API depending on the
``PDFSIGNER_LAUNCH_MODE`` environment variable set by the launcher scripts in
``/usr/bin``. Without it, the desktop GUI starts.
"""

from __future__ import annotations

import os


def main() -> int:
    mode = os.environ.get("PDFSIGNER_LAUNCH_MODE", "gui").strip().lower()

    if mode == "cli":
        from pdfsigner.main import main as cli_main

        return cli_main()

    if mode == "api":
        from pdfsigner.api.main import run_server

        return run_server()

    from pdfsigner.gui.app import run_gui

    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
