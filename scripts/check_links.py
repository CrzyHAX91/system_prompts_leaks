#!/usr/bin/env python3
"""Check README links and that every prompt file is reachable from the index.

Run from the repository root:

    python3 scripts/check_links.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Prompt trees linked as a folder, or archival copies that are not separate
# catalog entries. A file under one of these directory names is not required
# to have its own row in the root README.
SKIP_DIR_NAMES = {
    ".git",
    ".github",
    "agents",
    "commands",
    "deprecated",
    "official",
    "old",
    "Old",
    "raw",
    "scripts",
    "skills",
    "starter-components",
}

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
SRC_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

INDEX_FILES = [
    ROOT / "README.md",
    ROOT / ".github" / "CONTRIBUTING.md",
    *sorted(ROOT.glob("*/README.md")),
    *sorted(ROOT.glob("*/*/README.md")),
]


def iter_targets(text: str):
    for match in LINK_RE.finditer(text):
        yield match.group(1).strip()
    for match in SRC_RE.finditer(text):
        yield match.group(1).strip()


def local_target(raw: str) -> str | None:
    if not raw or raw.startswith(("#", "mailto:", "http://", "https://")):
        return None
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1]
    path = raw.split("#", 1)[0].split("?", 1)[0].strip()
    if not path:
        return None
    return path


def resolve(base: Path, target: str) -> Path:
    return (base.parent / target).resolve()


def check_index_links() -> list[str]:
    errors = []
    for page in INDEX_FILES:
        if not page.is_file():
            continue
        text = page.read_text(encoding="utf-8")
        for raw in iter_targets(text):
            target = local_target(raw)
            if target is None:
                continue
            dest = resolve(page, target)
            if not dest.exists():
                rel = page.relative_to(ROOT)
                errors.append(f"{rel}: missing {target}")
    return errors


def linked_directories(readme: str) -> list[Path]:
    dirs = []
    for raw in iter_targets(readme):
        target = local_target(raw)
        if target is None:
            continue
        dest = (ROOT / target).resolve()
        if dest.is_dir():
            dirs.append(dest)
    return dirs


def covered_by_directory(path: Path, directories: list[Path]) -> bool:
    for directory in directories:
        try:
            path.resolve().relative_to(directory)
        except ValueError:
            continue
        return True
    return False


def skipped(path: Path) -> bool:
    return any(part in SKIP_DIR_NAMES for part in path.parts)


def check_catalog(readme: str) -> list[str]:
    errors = []
    directories = linked_directories(readme)
    for path in sorted(ROOT.rglob("*.md")):
        rel = path.relative_to(ROOT)
        if path.name == "README.md" or skipped(rel):
            continue
        posix = rel.as_posix()
        if posix in readme or covered_by_directory(path, directories):
            continue
        errors.append(f"README.md does not link {posix}")
    return errors


def main() -> int:
    readme_path = ROOT / "README.md"
    readme = readme_path.read_text(encoding="utf-8")
    errors = check_index_links() + check_catalog(readme)
    if errors:
        print(f"{len(errors)} index problem(s):")
        for error in errors:
            print(f"  {error}")
        return 1
    print("Index links resolve, and every prompt file is linked from README.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
