#!/usr/bin/env python3
"""Print one version's section of CHANGELOG.md, for the GitHub release notes.

Run from the repo root:  python tests/release_notes.py v2.3
Exit code 1 when CHANGELOG.md has no section for that version.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def section(text, version):
    version = version if version.startswith("v") else "v" + version
    head = re.compile(r"^## " + re.escape(version) + r"(\s|$)")
    out, inside = [], False
    for line in text.splitlines():
        if line.startswith("## "):
            if inside:
                break
            inside = bool(head.match(line))
            continue
        if inside:
            out.append(line)
    return "\n".join(out).strip()


def main():
    if len(sys.argv) != 2:
        print("usage: python tests/release_notes.py v2.3")
        return 2
    notes = section((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), sys.argv[1])
    if not notes:
        print("CHANGELOG.md has no section for %s" % sys.argv[1], file=sys.stderr)
        return 1
    print(notes)
    print("\nInstall: download `aegis.zip` (claude.ai) or `aegis.skill`, or see the README.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
