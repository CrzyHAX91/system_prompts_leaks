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

    def test_duplicates_warn_unless_strict(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "Vendor/a.md", "same body\n")
            write(root, "Vendor/b.md", "same body\n")
            relaxed = audit(root)
            strict = audit(root, strict=True)
            relaxed_code = run_main(["--repo", tmp])
            strict_code = run_main(["--repo", tmp, "--strict"])

        relaxed_rules = {item["severity"] for item in relaxed["findings"]}
        strict_rules = {item["severity"] for item in strict["findings"]}
        self.assertEqual(relaxed_rules, {"warning"})
        self.assertEqual(strict_rules, {"error"})
        self.assertEqual(len(relaxed["duplicates"]), 1)
        self.assertEqual(relaxed_code, 0)
        self.assertEqual(strict_code, 1)
        relaxed_text = render_text(relaxed)
        strict_text = render_text(strict)
        self.assertIn("Duplicate groups: 1 (warning)", relaxed_text)
        self.assertIn("Warnings: 2", relaxed_text)
        self.assertIn("warning duplicate_body Vendor/a.md", relaxed_text)
        self.assertIn("warning duplicate_body Vendor/b.md", relaxed_text)
        self.assertIn("use --strict to fail on them.", relaxed_text)
        self.assertIn("Duplicate groups: 1 (error)", strict_text)
        self.assertIn("error duplicate_body Vendor/a.md", strict_text)
        self.assertIn("Audit failed.", strict_text)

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
