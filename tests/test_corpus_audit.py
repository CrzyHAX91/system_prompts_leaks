"""Unit tests for tools/corpus_audit.py. Run from the repository root."""

from __future__ import annotations

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.corpus_audit import audit, main, render_text

SECRET_MARKER = "FAKESECRETFORTESTONLY"
PRIVATE_KEY = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    f"{SECRET_MARKER}\n"
    "-----END OPENSSH PRIVATE KEY-----\n"
)


def run_main(argv: list[str]) -> int:
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        return main(argv)


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class CorpusAuditTests(unittest.TestCase):
    def test_clean_repo_passes_and_skips_tooling(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "README.md", "# catalog\n")
            write(root, "Vendor/model.md", "A captured instruction.\n")
            write(root, "Vendor/README.md", "Folder guide.\n")
            write(root, "tools/notes.md", "not a prompt\n")
            write(root, "tests/fixture.md", "not a prompt\n")

            report = audit(root)
            code = run_main(["--repo", tmp])

        self.assertEqual(code, 0)
        self.assertEqual(report["prompt_count"], 1)
        self.assertEqual(report["index_count"], 1)
        self.assertEqual(report["vendors"], [{"name": "Vendor", "prompts": 1}])
        self.assertEqual(report["findings"], [])
        self.assertEqual(
            {record["path"] for record in report["files"]},
            {"Vendor/model.md", "Vendor/README.md"},
        )
        self.assertNotIn("A captured instruction.", json.dumps(report["files"]))

    def test_private_key_is_an_error_and_is_not_echoed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/leaked.md", "intro\n" + PRIVATE_KEY)
            report = audit(root)
            rendered = json.dumps(report)
            code = run_main(["--repo", tmp])

        self.assertEqual(code, 1)
        self.assertNotIn(SECRET_MARKER, rendered)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", rendered)
        kinds = [item["rule"] for item in report["findings"]]
        self.assertEqual(kinds, ["private_key"])
        self.assertEqual(report["findings"][0]["line"], 2)

    def test_empty_prompt_is_an_error(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/blank.md", "   \n")
            report = audit(root)

        self.assertEqual(report["findings"][0]["rule"], "empty_prompt")
        self.assertEqual(report["findings"][0]["severity"], "error")

    def test_unexpected_duplicate_is_an_error(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/a.md", "same body\n")
            write(root, "Vendor/b.md", "same body\n")
            report = audit(root)
            code = run_main(["--repo", tmp])

        self.assertEqual(code, 1)
        self.assertEqual({item["severity"] for item in report["findings"]}, {"error"})
        self.assertEqual({item["rule"] for item in report["findings"]}, {"duplicate_body"})
        self.assertEqual(report["known_duplicates"], [])
        text = render_text(report)
        self.assertIn("Unexpected duplicate groups: 1", text)
        self.assertIn("error duplicate_body Vendor/a.md", text)
        self.assertIn("Audit failed.", text)

    def test_known_duplicate_passes_until_strict(self) -> None:
        known = (
            {
                "paths": ("Vendor/a.md", "Vendor/b.md"),
                "reason": "shared template",
            },
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/a.md", "same body\n")
            write(root, "Vendor/b.md", "same body\n")
            relaxed = audit(root, known_groups=known)
            strict = audit(root, strict=True, known_groups=known)

        self.assertEqual(relaxed["findings"], [])
        self.assertEqual(len(relaxed["known_duplicates"]), 1)
        self.assertEqual(relaxed["known_duplicates"][0]["reason"], "shared template")
        self.assertEqual(
            {item["rule"] for item in strict["findings"]},
            {"duplicate_body"},
        )
        text = render_text(relaxed)
        self.assertIn("Known identical captures: 1", text)
        self.assertIn("shared template", text)
        self.assertIn("an unlisted duplicate body fails the audit.", text)
        self.assertIn("Audit failed.", render_text(strict))

    def test_known_duplicate_must_stay_identical(self) -> None:
        known = (
            {
                "paths": ("Vendor/a.md", "Vendor/b.md"),
                "reason": "shared template",
            },
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/a.md", "one body\n")
            write(root, "Vendor/b.md", "other body\n")
            diverged = audit(root, known_groups=known)
            write(root, "Vendor/b.md", "")
            # remove the sibling entirely
            (root / "Vendor/b.md").unlink()
            missing = audit(root, known_groups=known)

        self.assertEqual(diverged["findings"][0]["rule"], "known_duplicate_diverged")
        self.assertEqual(missing["findings"][0]["rule"], "known_duplicate_missing")

    def test_this_repository_lists_its_identical_captures(self) -> None:
        root = Path(__file__).resolve().parents[1]
        report = audit(root)
        errors = [item for item in report["findings"] if item["severity"] == "error"]
        self.assertEqual(errors, [])
        listed = {tuple(group["paths"]) for group in report["known_duplicates"]}
        self.assertIn(
            ("OpenAI/Codex/codex-auto-review.md", "OpenAI/Codex/gpt-5.4.md"),
            listed,
        )
        self.assertEqual(len(listed), 5)

    def test_missing_repo_exits_2(self) -> None:
        with TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "nope")
        self.assertEqual(run_main(["--repo", missing]), 2)

    def test_json_output_omits_prompt_text(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = "unique prompt sentence for the json test\n"
            write(root, "Vendor/model.md", body)
            buffer = StringIO()
            with redirect_stdout(buffer):
                code = main(["--repo", tmp, "--json"])
            payload = json.loads(buffer.getvalue())

        self.assertEqual(code, 0)
        self.assertNotIn(body.strip(), buffer.getvalue())
        self.assertEqual(payload["prompt_count"], 1)


if __name__ == "__main__":
    unittest.main()
