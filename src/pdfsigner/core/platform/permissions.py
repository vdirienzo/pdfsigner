"""
Platform-aware filesystem permission helpers.

On POSIX systems ``chmod`` restricts access to secrets and private data. On
Windows ``chmod`` only toggles the read-only attribute and does not enforce
ACLs, so the call is skipped instead of pretending to secure the file.
"""

import os
from pathlib import Path

from pdfsigner.core.platform.detector import Platform, get_platform


def set_secure_permissions(path: Path, mode: int) -> None:
    """
    Apply restrictive POSIX permissions to a file or directory.

    Args:
        path: File or directory to restrict.
        mode: POSIX mode bits (e.g. ``0o600`` for files, ``0o700`` for dirs).

    Note:
        No-op on Windows. Protection there relies on the user profile ACLs;
        this helper does not claim to change Windows ACLs.
    """
    if get_platform() == Platform.WINDOWS:
        return
    os.chmod(path, mode)
