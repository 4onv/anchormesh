#!/usr/bin/env python3
"""Check local file links through the quick starts, offline.

    python3 tests/quick-start-links-test.py
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
GUIDES = {
    "README.md": None,  # Check the whole landing page.
    "README.en.md": "## Quick start",
    "README.ru.md": "## Быстрый старт",
}
LINK = re.compile(r"\]\((?:<([^>]+)>|([^\s)]+))(?:\s+\"[^\"]*\")?\)")


def links(document, heading):
    """Yield line numbers and local targets of inline Markdown links."""
    fence = None
    in_quick_start = False
    for number, line in enumerate(document.read_text(encoding="utf-8").splitlines(), 1):
        if fence:
            if re.fullmatch(r" {0,3}" + fence + r"+\s*", line):
                fence = None
            continue
        marker = re.match(r"^ {0,3}(```+|~~~+)", line)
        if marker:
            fence = marker[1]
            continue
        if in_quick_start and line.startswith("## "):
            break
        if heading and line.startswith(heading):
            in_quick_start = True
        for match in LINK.finditer(line):
            url = urlsplit(match[1] or match[2])
            if url.path and not url.scheme and not url.netloc:
                yield number, unquote(url.path)


def main():
    missing = 0
    checked = 0
    for name, heading in GUIDES.items():
        document = ROOT / name
        for number, target in links(document, heading):
            checked += 1
            if not (document.parent / target).is_file():
                print(f"{name}:{number}: missing file {target}", file=sys.stderr)
                missing += 1
    print(f"Checked {checked} local links, {missing} missing")
    return int(missing != 0)


if __name__ == "__main__":
    sys.exit(main())
