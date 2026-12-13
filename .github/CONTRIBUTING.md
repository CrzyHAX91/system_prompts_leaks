# Contributing

Thanks for helping grow this collection! Here's how to contribute.

## Adding a system prompt

1. Fork this repo on GitHub.

2. Clone your fork locally.

3. Pick the right folder:
   - `Anthropic/` — Claude models, Claude Code, Cowork, Design
   - `OpenAI/` — ChatGPT, GPT, o-series, Codex (`OpenAI/Codex/`)
   - `Google/` — Gemini models
   - `xAI/` — Grok models
   - `Perplexity/` — Perplexity models
   - `Microsoft/` — Copilot
   - `Cursor/`, `Meta/`, `Mistral/`, `Kimi/`, `DeepSeek/`, `GLM/`, `OpenCode/`, `Pi/`, `Notion/`, `Qwen/` — that vendor's prompts
   - `Misc/` — everything else

4. Create a `.md` file with a descriptive name matching the model or product.

5. Paste the raw system prompt as-is. Don't summarize or paraphrase — the full, unedited text is the point.

6. Link the new file from the root `README.md` (the matching vendor table, and the "Most recent additions" table when it is a new capture). A prompt that is not linked from the README is invisible.

7. Check the index before opening a PR:

   ```bash
   python3 scripts/check_links.py
   ```

8. Run the corpus audit. It must exit 0. It reports credential-shaped strings, empty files, and an unexpected duplicate body without printing prompt text. A duplicate that is already listed as a known identical capture does not fail the audit. See [GOVERNANCE.md](../GOVERNANCE.md).

   ```bash
   python3 tools/corpus_audit.py --repo .
   ```

9. Commit, push to your fork, and open a PR back to this repo.

## Requesting a prompt

Don't have the prompt yourself? [Open an issue](https://github.com/asgeirtj/system_prompts_leaks/issues) with the model or product name and we'll try to track it down.
