#!/usr/bin/env python3
"""Audit a prompt corpus for inventory, duplicates, and credential leaks.

The report lists paths, sizes, hashes, and rule ids. It never prints file bodies
or the text that matched a credential rule.

Run from the repository root:

    python tools/corpus_audit.py --repo .
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

SKIP_DIR_NAMES = {
    ".git",
    ".github",
    "__pycache__",
    "assets",
    "scripts",
    "tests",
    "tools",
}

# Captures that are the same bytes on purpose. An identical pair that is not
# listed here fails the audit. Paths are repository-relative and sorted.
KNOWN_DUPLICATE_GROUPS: tuple[dict, ...] = (
    {
        "paths": (
            "Anthropic/official/2025-07-31-claude-opus-4.md",
            "Anthropic/official/2025-08-05-claude-opus-4.md",
        ),
        "reason": (
            "Anthropic republished the July 31, 2025 Opus 4 prompt unchanged "
            "on August 5, 2025. The May 22, 2025 text is different."
        ),
    },
    {
        "paths": (
            "Anthropic/official/2025-07-31-claude-sonnet-4.md",
            "Anthropic/official/2025-08-05-claude-sonnet-4.md",
        ),
        "reason": (
            "Anthropic republished the July 31, 2025 Sonnet 4 prompt unchanged "
            "on August 5, 2025. The May 22, 2025 text is different."
        ),
    },
    {
        "paths": (
            "OpenAI/API/o3-high-api.md",
            "OpenAI/API/o4-mini-high.md",
        ),
        "reason": "Both captures set Juice to 512, so the injected API message is the same text.",
    },
    {
        "paths": (
            "OpenAI/API/o3-medium-api.md",
            "OpenAI/API/o4-mini-medium-api.md",
        ),
        "reason": "Both captures set Juice to 64, so the injected API message is the same text.",
    },
    {
        "paths": (
            "OpenAI/Codex/codex-auto-review.md",
            "OpenAI/Codex/gpt-5.4.md",
        ),
        "reason": (
            "Same instructions_template. The 2026-04-26 model cards differed: "
            "auto-review was hidden, priority 29, and described as the automatic "
            "approval review model."
        ),
    },
)

# High-confidence credential shapes. A match is recorded as a path and rule id.
SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("github_token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
)


def iter_markdown(root: Path):
    """Yield markdown files inside vendor trees, skipping tooling and VCS."""
    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIR_NAMES for part in rel.parts):
            continue
        if len(rel.parts) < 2:
            continue
        yield path


def classify(path: Path) -> str:
    return "index" if path.name == "README.md" else "prompt"


def scan_secrets(rel: str, text: str) -> list[dict]:
    findings = []
    lines = text.splitlines()
    for rule, pattern in SECRET_RULES:
        for line_number, line in enumerate(lines, start=1):
            if pattern.search(line):
                findings.append(
                    {
                        "severity": "error",
                        "rule": rule,
                        "path": rel,
                        "line": line_number,
                        "detail": "credential pattern matched; value redacted",
                    }
                )
                break
    return findings


def audit(
    root: Path,
    *,
    strict: bool = False,
    known_groups: tuple[dict, ...] | None = None,
) -> dict:
    """Build a corpus report. `root` must be a directory.

    Identical bodies fail the audit unless their path set is one of
    `known_groups`. With `strict`, a known identical set fails too.
    """
    if known_groups is None:
        known_groups = KNOWN_DUPLICATE_GROUPS
    files = []
    findings = []
    by_hash: dict[str, list[str]] = defaultdict(list)
    digest_by_path: dict[str, str] = {}

    for path in iter_markdown(root):
        rel = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            findings.append(
                {
                    "severity": "error",
                    "rule": "undecodable",
                    "path": rel,
                    "line": None,
                    "detail": "file is not valid UTF-8",
                }
            )
            continue

        digest = hashlib.sha256(raw).hexdigest()
        digest_by_path[rel] = digest
        kind = classify(path)
        record = {
            "path": rel,
            "vendor": rel.split("/", 1)[0],
            "kind": kind,
            "bytes": len(raw),
            "sha256": digest,
        }
        files.append(record)
        by_hash[digest].append(rel)

        if kind == "prompt" and not text.strip():
            findings.append(
                {
                    "severity": "error",
                    "rule": "empty_prompt",
                    "path": rel,
                    "line": None,
                    "detail": "prompt file has no text",
                }
            )
        findings.extend(scan_secrets(rel, text))

    known_sets = {frozenset(group["paths"]): group for group in known_groups}
    known_duplicates = []
    for path_set, group in sorted(known_sets.items(), key=lambda item: sorted(item[0])):
        paths = tuple(sorted(path_set))
        present = [rel for rel in paths if rel in digest_by_path]
        if not present:
            continue
        missing = [rel for rel in paths if rel not in digest_by_path]
        if missing:
            findings.append(
                {
                    "severity": "error",
                    "rule": "known_duplicate_missing",
                    "path": paths[0],
                    "line": None,
                    "detail": "listed identical capture is missing: " + ", ".join(missing),
                }
            )
            continue
        digests = {digest_by_path[rel] for rel in paths}
        if len(digests) != 1:
            findings.append(
                {
                    "severity": "error",
                    "rule": "known_duplicate_diverged",
                    "path": paths[0],
                    "line": None,
                    "detail": "listed identical capture no longer matches: " + ", ".join(paths),
                }
            )
            continue
        known_duplicates.append(
            {
                "sha256": next(iter(digests)),
                "paths": list(paths),
                "reason": group["reason"],
            }
        )

    duplicates = []
    for digest, paths in sorted(by_hash.items()):
        if len(paths) < 2:
            continue
        path_set = frozenset(paths)
        duplicates.append({"sha256": digest, "paths": paths})
        if path_set in known_sets and not strict:
            continue
        detail = f"same sha256 as {len(paths) - 1} other file(s)"
        if path_set in known_sets:
            detail += " (--strict)"
        for rel in paths:
            findings.append(
                {
                    "severity": "error",
                    "rule": "duplicate_body",
                    "path": rel,
                    "line": None,
                    "detail": detail,
                }
            )

    vendors: dict[str, int] = defaultdict(int)
    for record in files:
        if record["kind"] == "prompt":
            vendors[record["vendor"]] += 1

    prompt_count = sum(1 for record in files if record["kind"] == "prompt")
    index_count = sum(1 for record in files if record["kind"] == "index")
    return {
        "repo": str(root),
        "prompt_count": prompt_count,
        "index_count": index_count,
        "bytes": sum(record["bytes"] for record in files),
        "vendors": [
            {"name": name, "prompts": vendors[name]} for name in sorted(vendors)
        ],
        "duplicates": duplicates,
        "known_duplicates": known_duplicates,
        "findings": findings,
        "files": files,
    }


def render_text(report: dict) -> str:
    lines = [
        f"Corpus: {report['repo']}",
        (
            f"Prompt files: {report['prompt_count']}  "
            f"Index files: {report['index_count']}  "
            f"Bytes: {report['bytes']}"
        ),
        "Vendors:",
    ]
    if report["vendors"]:
        for vendor in report["vendors"]:
            lines.append(f"  {vendor['name']}: {vendor['prompts']}")
    else:
        lines.append("  (none)")

    lines.append(f"Known identical captures: {len(report['known_duplicates'])}")
    for group in report["known_duplicates"]:
        short = group["sha256"][:12]
        joined = ", ".join(group["paths"])
        lines.append(f"  {short}  {joined}")
        lines.append(f"    {group['reason']}")

    unexpected = [
        group
        for group in report["duplicates"]
        if frozenset(group["paths"])
        not in {frozenset(item["paths"]) for item in report["known_duplicates"]}
    ]
    lines.append(f"Unexpected duplicate groups: {len(unexpected)}")
    for group in unexpected:
        short = group["sha256"][:12]
        joined = ", ".join(group["paths"])
        lines.append(f"  {short}  {joined}")

    errors = [item for item in report["findings"] if item["severity"] == "error"]
    warnings = [item for item in report["findings"] if item["severity"] == "warning"]
    lines.append(f"Errors: {len(errors)}  Warnings: {len(warnings)}")
    for item in report["findings"]:
        location = f":{item['line']}" if item["line"] else ""
        lines.append(
            f"  {item['severity']} {item['rule']} {item['path']}{location} {item['detail']}"
        )
    if errors:
        lines.append("Audit failed.")
    elif report["known_duplicates"]:
        lines.append(
            "Audit passed. Known identical captures are listed above; "
            "an unlisted duplicate body fails the audit."
        )
    else:
        lines.append("Audit passed.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="repository root")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="also fail when a listed identical capture is still identical",
    )
    args = parser.parse_args(argv)
    root = args.repo.expanduser().resolve()
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    report = audit(root, strict=args.strict)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
    errors = [item for item in report["findings"] if item["severity"] == "error"]
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
