#!/usr/bin/env python3
"""Build dist/aegis.skill: a zip with aegis/ as the top folder, holding only the runtime files.

Run from the repo root:  python tests/package.py
"""
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCLUDE = ["SKILL.md", "LICENSE", "references", "scripts", "assets"]


def main():
    out = ROOT / "dist" / "aegis.skill"
    out.parent.mkdir(exist_ok=True)
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for item in INCLUDE:
            path = ROOT / item
            files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
            for f in files:
                if "__pycache__" in f.parts:
                    continue
                z.write(f, Path("aegis") / f.relative_to(ROOT))
                count += 1
    print("Wrote %s (%d files)" % (out, count))


if __name__ == "__main__":
    main()
