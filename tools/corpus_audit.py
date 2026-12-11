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


def audit(root: Path, *, strict: bool = False) -> dict:
    """Build a corpus report. `root` must be a directory."""
    files = []
    findings = []
    by_hash: dict[str, list[str]] = defaultdict(list)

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

    duplicates = []
    duplicate_severity = "error" if strict else "warning"
    for digest, paths in sorted(by_hash.items()):
        if len(paths) < 2:
            continue
        duplicates.append({"sha256": digest, "paths": paths})
        for rel in paths:
            findings.append(
                {
                    "severity": duplicate_severity,
                    "rule": "duplicate_body",
                    "path": rel,
                    "line": None,
                    "detail": f"same sha256 as {len(paths) - 1} other file(s)",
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

    duplicate_findings = [
        item for item in report["findings"] if item["rule"] == "duplicate_body"
    ]
    duplicate_label = f"Duplicate groups: {len(report['duplicates'])}"
    if duplicate_findings:
        duplicate_label += f" ({duplicate_findings[0]['severity']})"
    lines.append(duplicate_label)
    for group in report["duplicates"]:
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
    elif duplicate_findings:
        lines.append(
            "Audit passed. Duplicate bodies are warnings; use --strict to fail on them."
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
        help="treat duplicate prompt bodies as errors",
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
