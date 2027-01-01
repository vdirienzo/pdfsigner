"""Safe TOML config persistence for the Settings dialog.

The legacy GUI rewrote config.toml from scratch and dropped any keys not
represented in the dialog. This module updates only the keys edited by the
user, preserving comments and unrelated settings, then reloads the pydantic
settings singleton.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from pdfsigner.config import settings as settings_module
from pdfsigner.config.settings import reload_settings
from pdfsigner.config.settings_paths import resolve_config_file_path
from pdfsigner.core.platform import set_secure_permissions


def format_toml_value(value: Any) -> str:
    """Serialize a Python settings value to a TOML scalar or array literal."""
    if isinstance(value, SecretStr):
        value = value.get_secret_value()
    if isinstance(value, Path):
        return json.dumps(str(value), ensure_ascii=False)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(format_toml_value(item) for item in value) + "]"
    return json.dumps(str(value), ensure_ascii=False)


def update_config_file(
    updates: Mapping[str, Any],
    path: Path | None = None,
) -> Path:
    """Update or append key/value pairs in the TOML config file.

    Keys whose value is ``None`` are removed from the file so pydantic
    falls back to the field default. Unknown lines and comments are kept.
    """
    config_path = (
        Path(path)
        if path is not None
        else resolve_config_file_path(settings_module.TOML_CONFIG_PATH)
    )
    config_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    if config_path.exists():
        lines = config_path.read_text(encoding="utf-8").splitlines()

    def _first_table_index() -> int:
        for index, line in enumerate(lines):
            if line.lstrip().startswith("["):
                return index
        return len(lines)

    for key, value in updates.items():
        pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
        first_table = _first_table_index()
        match_index: int | None = None
        # Only update root-level keys (before any [table] header).
        for index in range(first_table):
            if pattern.match(lines[index]):
                match_index = index
                break

        if value is None:
            if match_index is not None:
                lines.pop(match_index)
            continue

        rendered = f"{key} = {format_toml_value(value)}"
        if match_index is not None:
            lines[match_index] = rendered
        else:
            # Keep new root keys before the first table so pydantic still
            # reads them as top-level settings.
            lines.insert(_first_table_index(), rendered)

    text = "\n".join(lines) + ("\n" if lines else "")
    tmp_path = config_path.with_name(f".{config_path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    try:
        set_secure_permissions(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, config_path)
    return config_path


def save_settings(updates: Mapping[str, Any], path: Path | None = None) -> Any:
    """Persist updates and return the freshly reloaded Settings instance."""
    update_config_file(updates, path)
    return reload_settings()
