#!/usr/bin/env python3
"""Generate Windows build assets (.ico icon and PyInstaller version files)."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from PIL import Image

ICON_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
DEFAULT_ICON_SOURCE = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "pdfsigner"
    / "gui"
    / "resources"
    / "icon512.png"
)

VERSION_TEMPLATE = """# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={version_tuple},
    prodvers={version_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          '040904B0',
          [
            StringStruct('CompanyName', 'PDFSigner'),
            StringStruct('FileDescription', '{description}'),
            StringStruct('FileVersion', '{version}'),
            StringStruct('InternalName', '{internal_name}'),
            StringStruct('LegalCopyright', 'MIT License'),
            StringStruct('OriginalFilename', '{executable}'),
            StringStruct('ProductName', 'PDFSigner'),
            StringStruct('ProductVersion', '{version}')
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def _version_tuple(version: str) -> tuple[int, int, int, int]:
    numbers = [int(part) for part in re.findall(r"\d+", version)[:4]]
    while len(numbers) < 4:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2], numbers[3])


def generate_icon(source: Path, output: Path) -> None:
    """Convert the square PNG application icon into a multi-size .ico file."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with Image.open(source) as image:
        image.convert("RGBA").save(output, format="ICO", sizes=ICON_SIZES)


def generate_version_file(
    output: Path,
    *,
    version: str,
    executable: str,
    description: str,
    internal_name: str,
) -> None:
    """Write a PyInstaller ``--version-file`` resource for Windows."""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        VERSION_TEMPLATE.format(
            version=version,
            version_tuple=_version_tuple(version),
            executable=executable,
            description=description,
            internal_name=internal_name,
        ),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--icon-source",
        type=Path,
        default=DEFAULT_ICON_SOURCE,
        help="Source PNG icon (default: bundled icon512.png)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Directory to write PDFSigner.ico and version resource files",
    )
    parser.add_argument("--version", required=True, help="Application version (e.g. 1.2.1)")
    args = parser.parse_args(argv)

    output_dir: Path = args.output_dir
    icon_path = output_dir / "PDFSigner.ico"
    generate_icon(args.icon_source, icon_path)
    generate_version_file(
        output_dir / "PDFSigner.version.txt",
        version=args.version,
        executable="PDFSigner.exe",
        description="PDFSigner digital PDF signer",
        internal_name="PDFSigner",
    )
    generate_version_file(
        output_dir / "PDFSignerCLI.version.txt",
        version=args.version,
        executable="PDFSignerCLI.exe",
        description="PDFSigner command-line interface",
        internal_name="PDFSignerCLI",
    )
    print(f"Generated {icon_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
