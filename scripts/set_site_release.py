#!/usr/bin/env python3
"""Point the website's download links at a published release (NK-1162).

Usage: set_site_release.py <tag> <file with one asset name per line>

Refuses an older version, and a release that lacks a file the downloads page links to.
Python standard library only (NK-962).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_site  # noqa: E402


def parse_version(text: str) -> tuple[int, ...]:
    if not build_site.VERSION_PATTERN.fullmatch(text):
        raise ValueError(f"not a version like 1.2.3: {text!r}")
    return tuple(int(part) for part in text.split("."))


def linked_assets(version: str) -> set[str]:
    """Names of the release files that the downloads page links to."""
    page = build_site.page_downloads(version)
    return set(re.findall(rf"/releases/download/v{re.escape(version)}/([^\"]+)\"", page))


def check_release(tag: str, assets: set[str], current: str) -> str:
    """Return the version to show, or raise ValueError if it must not be shown."""
    version = tag.removeprefix("v")
    if parse_version(version) < parse_version(current):
        raise ValueError(f"{version} is older than {current}, which the site shows now")
    missing = linked_assets(version) - assets
    if missing:
        raise ValueError(f"release {tag} has no {', '.join(sorted(missing))}")
    return version


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    assets = set(Path(sys.argv[2]).read_text(encoding="utf-8").split())
    try:
        version = check_release(sys.argv[1], assets, build_site.load_release_version())
    except ValueError as err:
        print(f"::error::{err}", file=sys.stderr)
        return 1
    build_site.RELEASE_PATH.write_text(
        json.dumps({"version": version}, indent=2) + "\n", encoding="utf-8"
    )
    print(f"The website will link to {version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
