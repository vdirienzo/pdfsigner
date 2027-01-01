"""Shared Qt test fixtures for the PySide6 GUI suite.

Tests run headless with Qt's offscreen platform plugin, so no X/Wayland
display is required in CI.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.*=false")

# Allow importing the source tree when pytest is run without installing.
_SRC = Path(__file__).resolve().parents[3] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import pytest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402


@pytest.fixture(scope="session")
def qapp():
    """Session-scoped QApplication shared by all Qt tests."""
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture(autouse=True)
def _isolate_trust_store_config(tmp_path, monkeypatch):
    """Keep GUI tests from reading or writing the real user trust store."""
    monkeypatch.setattr(
        "pdfsigner.core.certificate.trust_store.get_app_config_dir",
        lambda: tmp_path / "config",
    )
