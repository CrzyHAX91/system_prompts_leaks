# Security governance

This repository is an archive of captured system prompts. `tools/corpus_audit.py` checks the archive without printing prompt text or credential values.

## Rules

The audit exits with status 1 when any of these are true:

- A markdown file under a vendor directory contains a private-key block, an AWS access key id (`AKIA…`), a GitHub token (`ghp_…` or `github_pat_…`), a Slack token (`xox…`), or a Google API key (`AIza…`).
- A prompt file (any vendor markdown file other than `README.md`) is empty.
- A vendor markdown file is not valid UTF-8.
- Two or more vendor markdown files have the same bytes and that set of paths is not one of the known identical captures in `tools/corpus_audit.py`.

Known identical captures stay in the archive because the filename is the record of which product or publication date the text came from. The audit lists them and does not fail. Pass `--strict` to fail on those listed captures too. If a listed set stops matching, or one of its files disappears while another remains, the audit fails.

The tool skips `.git`, `.github`, `assets`, `scripts`, `tools`, and `tests`. The root `README.md` is the catalog and is not counted as a prompt.

## Credentials found in a capture

Delete or redact the credential before merging. Do not paste the secret into an issue, pull request, or commit message. A documentation example that matches a rule above is still reported, so a reviewer can confirm it is not a live key.

## Continuous integration

`.github/workflows/corpus.yml` runs the unit tests and `python3 tools/corpus_audit.py --repo .` on push and pull request. `.github/workflows/links.yml` still checks that the catalog links resolve.
