#!/usr/bin/env python3
"""Aegis repo checks: frontmatter, links, reference map, em dashes, and token sizes.

Run from the repo root:  python tests/check_skill.py
Exit code 1 when a problem is found.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_EXT = {".md", ".py", ".php", ".ts", ".mjs", ".yml", ".yaml", ".sql", ".conf", ".txt"}
SKIP_PARTS = {".git", "fixtures", "__pycache__", "dist", "eval-results"}
EM_DASH = chr(0x2014)


def tokens(text):
    return round(len(text) / 4)


def main():
    problems = []
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n(.*)$", skill, re.S)
    front, body = (m.group(1), m.group(2)) if m else ("", skill)
    if not m:
        problems.append("SKILL.md: missing frontmatter")
    name = re.search(r"^name:\s*(.+)$", front, re.M)
    desc = re.search(r"^description:\s*(.+)$", front, re.M)
    if not name or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name.group(1).strip()):
        problems.append("SKILL.md: name must be lowercase kebab-case")
    if not desc:
        problems.append("SKILL.md: missing description")
    else:
        d = desc.group(1).strip()
        if len(d) > 1024:
            problems.append("SKILL.md: description is %d characters (max 1024)" % len(d))
        if "<" in d or ">" in d:
            problems.append("SKILL.md: description must not contain angle brackets")

    refs = sorted((ROOT / "references").glob("*.md"))
    for path in [ROOT / "SKILL.md"] + refs:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT).as_posix()
        for target in sorted(set(re.findall(r"`((?:references|assets|scripts)/[A-Za-z0-9_./-]+)`", text))):
            if not (ROOT / target).exists():
                problems.append(rel + ": points to missing " + target)
        for target in sorted(set(re.findall(r"`([a-z0-9-]+\.md)`", text))):
            if not ((ROOT / "references" / target).exists() or (ROOT / "assets" / target).exists()):
                problems.append(rel + ": points to missing " + target)
    for path in refs:
        if "references/" + path.name not in skill:
            problems.append("SKILL.md: reference map does not list references/" + path.name)

    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in TEXT_EXT:
            continue
        if set(path.relative_to(ROOT).parts) & SKIP_PARTS:
            continue
        for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if EM_DASH in line:
                problems.append("%s:%d: em dash" % (path.relative_to(ROOT).as_posix(), i))

    # Lesson 69: unverified legal facts say "(not verified, please double check)". "(confirm)" read like "confirmed".
    for path in [ROOT / "SKILL.md"] + sorted((ROOT / "references").rglob("*.md")) + sorted((ROOT / "assets").rglob("*.md")):
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\(confirm\b|\bconfirm\)", line):
                problems.append('%s:%d: use "(not verified, please double check)", not "(confirm)"'
                                % (path.relative_to(ROOT).as_posix(), i))

    print("Token estimate (about 4 characters per token)")
    print("  description, always loaded: %d" % (tokens(desc.group(1)) if desc else 0))
    print("  SKILL.md body, when triggered: %d" % tokens(body))
    for path in sorted(refs, key=lambda p: -len(p.read_text(encoding="utf-8"))):
        print("  references/%s: %d" % (path.name, tokens(path.read_text(encoding="utf-8"))))
    print()
    if problems:
        print("Problems:")
        for p in problems:
            print("  - " + p)
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
