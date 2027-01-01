"""
External tool discovery across platforms.

Provides safe lookup of NSS command-line tools (``certutil``) without picking
up unrelated executables such as the Windows built-in ``certutil.exe``.
"""

import os
import shutil
import subprocess  # nosec B404 - fixed probe command for tool validation
from pathlib import Path

from pdfsigner.core.platform.detector import Platform, get_platform

# Common install locations for NSS tools on macOS.
_MACOS_CERTUTIL_PATHS = (
    "/opt/homebrew/opt/nss/bin/certutil",
    "/usr/local/opt/nss/bin/certutil",
    "/opt/local/bin/certutil",
)


def _windows_path_key(path: str | Path) -> str:
    """Normalize a Windows path string for case-insensitive prefix checks."""
    return str(path).replace("\\", "/").lower().rstrip("/")


def _is_windows_system_certutil(path: str | Path) -> bool:
    """Return True when ``path`` points to Windows' built-in certutil.exe."""
    candidate = _windows_path_key(path)
    if candidate.rsplit("/", 1)[-1] != "certutil.exe":
        return False
    system_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or "C:/Windows"
    base = _windows_path_key(system_root)
    protected = (
        f"{base}/system32/",
        f"{base}/syswow64/",
        "c:/windows/system32/",
        "c:/windows/syswow64/",
    )
    return candidate.startswith(protected)


def _no_window_creationflags() -> int:
    """Return CREATE_NO_WINDOW on Windows so probes don't flash a console."""
    if get_platform() != Platform.WINDOWS:
        return 0
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0))


def is_nss_certutil(path: str | Path) -> bool:
    """Check that ``path`` is the NSS certutil binary, not another certutil."""
    try:
        completed = subprocess.run(  # nosec B603  # noqa: S603 - fixed argument probe
            [str(path), "-H"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            creationflags=_no_window_creationflags(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    output = f"{completed.stdout or ''}\n{completed.stderr or ''}".lower()
    # NSS certutil's help for -N documents the NSS-only --empty-password flag.
    return "--empty-password" in output


def _windows_nss_certutil_candidates() -> list[Path]:
    """Return candidate NSS certutil.exe locations on Windows."""
    bases: list[Path] = []
    for env_var in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        value = os.environ.get(env_var)
        if value:
            bases.append(Path(value))
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        local_path = Path(local_appdata)
        bases.extend((local_path / "Programs", local_path))

    candidates: list[Path] = []
    for base in bases:
        for subdir in (Path("NSS") / "bin", Path("nss") / "bin", Path("Mozilla NSS") / "bin"):
            candidate = base / subdir / "certutil.exe"
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def find_certutil() -> str | None:
    """
    Locate the NSS ``certutil`` executable for the current platform.

    Resolution order:
    1. ``PDFSIGNER_CERTUTIL_PATH`` environment override (if it is a file).
    2. ``certutil`` on ``PATH``. On Windows the built-in System32
       ``certutil.exe`` is rejected and candidates are validated by running
       ``certutil -H`` and checking for NSS output.
    3. Known NSS install locations (macOS Homebrew/MacPorts, Windows NSS dirs).

    Returns:
        Absolute path to an NSS certutil executable, or ``None``.
    """
    platform = get_platform()
    override = os.environ.get("PDFSIGNER_CERTUTIL_PATH")
    if override:
        override_path = Path(override).expanduser()
        if override_path.is_file():
            if platform == Platform.WINDOWS and _is_windows_system_certutil(override_path):
                pass  # Reject the Windows built-in certutil override.
            elif platform == Platform.WINDOWS and not is_nss_certutil(override_path):
                pass
            else:
                return str(override_path)

    which = shutil.which("certutil")

    if platform == Platform.WINDOWS:
        if which and not _is_windows_system_certutil(which) and is_nss_certutil(which):
            return which
        for candidate in _windows_nss_certutil_candidates():
            if candidate.is_file() and is_nss_certutil(candidate):
                return str(candidate)
        return None

    if which:
        return which

    if platform == Platform.MACOS:
        for candidate in _MACOS_CERTUTIL_PATHS:
            if Path(candidate).is_file():
                return candidate

    return None
