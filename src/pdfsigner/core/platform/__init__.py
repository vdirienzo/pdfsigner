"""
Platform detection and cross-platform path configuration.

This module provides OS detection and platform-specific paths for:
- PKCS#11 libraries (tokens, HSMs)
- Certificate trust stores
- NSS database locations
- Configuration directories

Supported platforms:
- Linux (primary)
- macOS (Darwin)
- Windows

Author: PDFSigner Team
"""

from pdfsigner.core.platform.detector import (
    Platform,
    get_platform,
    is_linux,
    is_macos,
    is_windows,
)
from pdfsigner.core.platform.paths import (
    get_app_config_dir,
    get_app_data_dir,
    get_audit_dir,
    get_backup_dir,
    get_config_dir,
    get_eidas_cache_dir,
    get_legacy_config_dir,
    get_legacy_data_dir,
    get_legacy_nss_db_path,
    get_log_dir,
    get_nss_db_path,
    get_pkcs11_extension,
    get_reports_dir,
    get_trust_store_paths,
    resolve_nss_db_path,
)
from pdfsigner.core.platform.permissions import set_secure_permissions
from pdfsigner.core.platform.pkcs11_paths import (
    find_pkcs11_library,
    get_all_pkcs11_paths,
    get_pkcs11_lib_groups,
    get_pkcs11_paths_for_vendor,
)
from pdfsigner.core.platform.tools import find_certutil, is_nss_certutil
from pdfsigner.core.platform.trust_sources import (
    load_linux_system_certificates,
    load_macos_system_certificates,
    load_platform_system_certificates,
    load_windows_system_certificates,
)

__all__ = [
    # Platform detection
    "Platform",
    "get_platform",
    "is_linux",
    "is_macos",
    "is_windows",
    # Paths
    "get_app_config_dir",
    "get_app_data_dir",
    "get_audit_dir",
    "get_backup_dir",
    "get_config_dir",
    "get_eidas_cache_dir",
    "get_legacy_config_dir",
    "get_legacy_data_dir",
    "get_legacy_nss_db_path",
    "get_log_dir",
    "get_nss_db_path",
    "get_pkcs11_extension",
    "get_reports_dir",
    "get_trust_store_paths",
    "load_linux_system_certificates",
    "load_macos_system_certificates",
    "load_platform_system_certificates",
    "load_windows_system_certificates",
    "resolve_nss_db_path",
    # Permissions and tools
    "set_secure_permissions",
    "find_certutil",
    "is_nss_certutil",
    # PKCS#11
    "find_pkcs11_library",
    "get_all_pkcs11_paths",
    "get_pkcs11_lib_groups",
    "get_pkcs11_paths_for_vendor",
]
