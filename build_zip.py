#!/usr/bin/env python3
"""Build the reproducible source download and its SHA-256 sidecar."""

import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
FILES = ("CHANGELOG.md", "LICENSE", "README.md", "build_zip.py", "pyproject.toml",
         "snarebot_lite/__init__.py", "snarebot_lite/__main__.py",
         "snarebot_lite/rules.py", "snarebot_lite/scan.py", "snarebot_lite/unicode_joining.py")


def build(out):
    from snarebot_lite import __version__

    name = f"snarebot-lite-{__version__}"
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{name}.zip"
    with ZipFile(target, "w", compression=ZIP_STORED) as archive:
        for relative in FILES:
            entry = ZipInfo(f"{name}/{relative}", date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, (ROOT / relative).read_bytes())
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, metavar="DIR",
                        help="directory for the ZIP and its SHA-256 sidecar")
    print(build(parser.parse_args().output))
