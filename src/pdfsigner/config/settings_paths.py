"""
Resolve the active TOML configuration file path.

Precedence:
1. ``PDFSIGNER_CONFIG_PATH`` environment variable (explicit override).
2. Default configuration path if the file exists.
3. On Windows only: legacy ``~/.config/pdfsigner/config.toml`` if it exists.
4. Default configuration path.
"""

import os
from pathlib import Path

from pdfsigner.core.platform import (
    Platform,
    get_app_config_dir,
    get_legacy_config_dir,
    get_platform,
)


def resolve_config_file_path(default_path: Path | None = None) -> Path:
    """Resolve which config.toml file should be read and written."""
    override = os.environ.get("PDFSIGNER_CONFIG_PATH")
    if override:
        return Path(override).expanduser()

    if default_path is None:
        default = get_app_config_dir() / "config.toml"
    else:
        default = Path(default_path).expanduser()

    if default.exists():
        return default

    if get_platform() == Platform.WINDOWS:
        legacy = get_legacy_config_dir() / "config.toml"
        if legacy != default and legacy.exists():
            return legacy

    return default
