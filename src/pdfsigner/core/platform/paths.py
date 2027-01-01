"""
Platform-specific path configurations.

Provides paths for certificates, PKCS#11 libraries, and configuration
directories across Linux, macOS, and Windows.
"""

import os
from pathlib import Path

from pdfsigner.core.platform.detector import Platform, get_platform


def get_pkcs11_extension() -> str:
    """
    Get the shared library extension for the current platform.

    Returns:
        ".so" for Linux, ".dylib" for macOS, ".dll" for Windows.
    """
    extensions = {
        Platform.LINUX: ".so",
        Platform.MACOS: ".dylib",
        Platform.WINDOWS: ".dll",
    }
    return extensions.get(get_platform(), ".so")


def get_config_dir() -> Path:
    """
    Get the user configuration directory for PDFSigner.

    Returns:
        Platform-appropriate config directory path.
    """
    platform = get_platform()

    if platform == Platform.WINDOWS:
        # %APPDATA%/pdfsigner or fallback
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "pdfsigner"
        return Path.home() / "AppData" / "Roaming" / "pdfsigner"

    elif platform == Platform.MACOS:
        # ~/Library/Application Support/pdfsigner
        return Path.home() / "Library" / "Application Support" / "pdfsigner"

    else:
        # Linux: ~/.config/pdfsigner (XDG standard)
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if xdg_config:
            return Path(xdg_config) / "pdfsigner"
        return Path.home() / ".config" / "pdfsigner"


def get_nss_db_path() -> Path:
    """
    Get the default NSS database path for the current platform.

    Returns:
        Platform-appropriate NSS database directory.
    """
    platform = get_platform()

    if platform == Platform.WINDOWS:
        # Windows: use config dir
        return get_config_dir() / "nssdb"

    elif platform == Platform.MACOS:
        # macOS: ~/.nss (same as Linux for consistency)
        return Path.home() / ".nss"

    else:
        # Linux: ~/.nss
        return Path.home() / ".nss"


def get_legacy_config_dir() -> Path:
    """Get the historical POSIX configuration directory."""
    return Path.home() / ".config" / "pdfsigner"


def get_legacy_data_dir() -> Path:
    """Get the historical POSIX application data directory."""
    return Path.home() / ".local" / "share" / "pdfsigner"


def get_legacy_nss_db_path() -> Path:
    """Get the historical NSS database directory (~/.nss)."""
    return Path.home() / ".nss"


def get_app_config_dir() -> Path:
    """
    Get the directory used for PDFSigner configuration and local databases.

    Linux and macOS keep the historical ``~/.config/pdfsigner`` location so
    existing installations are not moved. Windows uses ``%APPDATA%\\pdfsigner``,
    falling back to a populated legacy directory so existing data is not lost.
    """
    if get_platform() == Platform.WINDOWS:
        canonical = get_config_dir()
        legacy = get_legacy_config_dir()
        if not canonical.exists() and legacy.exists():
            return legacy
        return canonical
    return get_legacy_config_dir()


def get_app_data_dir() -> Path:
    """
    Get the directory used for PDFSigner runtime data (audit, logs, backups).

    Linux and macOS keep the historical ``~/.local/share/pdfsigner`` location.
    Windows uses ``%LOCALAPPDATA%\\pdfsigner`` with legacy fallback.
    """
    if get_platform() == Platform.WINDOWS:
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            canonical = Path(local_appdata) / "pdfsigner"
        else:
            canonical = Path.home() / "AppData" / "Local" / "pdfsigner"
        legacy = get_legacy_data_dir()
        if not canonical.exists() and legacy.exists():
            return legacy
        return canonical
    return get_legacy_data_dir()


def get_audit_dir() -> Path:
    """Get the default audit log directory."""
    return get_app_data_dir() / "audit"


def get_log_dir() -> Path:
    """Get the default application log directory."""
    return get_app_data_dir() / "logs"


def get_backup_dir() -> Path:
    """Get the default backup directory."""
    return get_app_data_dir() / "backups"


def get_reports_dir() -> Path:
    """Get the default reports directory."""
    return get_app_data_dir() / "reports"


def get_eidas_cache_dir() -> Path:
    """Get the default eIDAS trust-list cache directory."""
    if get_platform() == Platform.WINDOWS:
        return get_app_data_dir() / "eidas_cache"
    return Path.home() / ".pdfsigner" / "eidas_cache"


def _is_nss_db_initialized(path: Path) -> bool:
    """Return True if ``path`` contains an initialized NSS database."""
    modern = (path / "cert9.db").exists() and (path / "key4.db").exists()
    legacy = all((path / name).exists() for name in ("cert8.db", "key3.db", "secmod.db"))
    return modern or legacy


def resolve_nss_db_path(configured: Path | None = None) -> Path:
    """
    Resolve the active NSS database directory.

    An explicitly configured path always wins. Otherwise Linux and macOS keep
    ``~/.nss``. On Windows the canonical ``%APPDATA%\\pdfsigner\\nssdb`` is used,
    unless only a pre-existing legacy ``~/.nss`` database is initialized.
    """
    if configured is not None:
        return Path(configured).expanduser()

    if get_platform() == Platform.WINDOWS:
        canonical = get_nss_db_path()
        legacy = get_legacy_nss_db_path()
        if _is_nss_db_initialized(canonical):
            return canonical
        if _is_nss_db_initialized(legacy):
            return legacy
        return canonical

    return get_nss_db_path()


def get_trust_store_paths() -> list[Path]:
    """
    Get system CA certificate trust store paths.

    Returns:
        List of paths to check for CA certificates, in priority order.
    """
    platform = get_platform()

    if platform == Platform.WINDOWS:
        # Windows uses the certificate store, but OpenSSL might need these
        return [
            Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
            / "ssl"
            / "certs"
            / "ca-bundle.crt",
            Path(os.environ.get("PROGRAMFILES", "C:/Program Files"))
            / "Git"
            / "mingw64"
            / "ssl"
            / "certs"
            / "ca-bundle.crt",
            Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
            / "mkcert"
            / "rootCA.pem",
        ]

    elif platform == Platform.MACOS:
        return [
            # Homebrew OpenSSL
            Path("/usr/local/etc/openssl@3/cert.pem"),
            Path("/usr/local/etc/openssl/cert.pem"),
            Path("/opt/homebrew/etc/openssl@3/cert.pem"),
            Path("/opt/homebrew/etc/openssl/cert.pem"),
            # System (extracted from Keychain)
            Path("/etc/ssl/cert.pem"),
            # MacPorts
            Path("/opt/local/etc/openssl/cert.pem"),
        ]

    else:
        # Linux distributions
        return [
            Path("/etc/ssl/certs/ca-certificates.crt"),  # Debian/Ubuntu
            Path("/etc/pki/tls/certs/ca-bundle.crt"),  # RedHat/Fedora
            Path("/etc/ssl/ca-bundle.pem"),  # OpenSUSE
            Path("/etc/ssl/cert.pem"),  # Alpine/OpenBSD
            Path("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),  # CentOS
        ]


def get_program_files_path() -> Path | None:
    """
    Get the Program Files directory on Windows.

    Returns:
        Path to Program Files, or None if not on Windows.
    """
    if get_platform() != Platform.WINDOWS:
        return None

    return Path(os.environ.get("PROGRAMFILES", "C:/Program Files"))


def get_program_files_x86_path() -> Path | None:
    """
    Get the Program Files (x86) directory on Windows.

    Returns:
        Path to Program Files (x86), or None if not on Windows.
    """
    if get_platform() != Platform.WINDOWS:
        return None

    return Path(os.environ.get("PROGRAMFILES(X86)", "C:/Program Files (x86)"))
