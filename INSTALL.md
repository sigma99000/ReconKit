# Install Notes

The skills are plain folders. There is no build step. You upload them to whichever Claude surface you use.

## Prerequisites

- Python 3.9+ for the included `secret_scanner.py` (pure stdlib — no `pip install` needed).
- No other dependencies are required for the skills themselves.

## Option 1 — Claude.ai (web)

Per Anthropic's documentation on uploading custom skills:

1. Zip each skill folder so the `SKILL.md` is at the top level inside the archive:
   ```bash
   cd skills
   zip -r recon-strategist.zip recon-strategist
   zip -r recon-playbook.zip   recon-playbook
   ```
2. In Claude.ai → Settings → Capabilities → **Skills** → **Upload skill**.
3. Upload `recon-strategist.zip`. When it's ready, upload `recon-playbook.zip`.
4. In a new conversation, enable both skills for the chat.

Claude will auto-load a skill when it judges the user's request matches the `description` in the skill's YAML frontmatter. The descriptions in this pack are written to trigger on phrases like "recon plan", "OSINT plan", "bug bounty scope", "playbook for cloud exposure", "DMARC check", etc.

## Option 2 — Claude Code

Claude Code reads skills from a local directory.

1. Copy the two skill folders into your Claude Code skills directory (commonly `~/.claude/skills/` or your project's `.claude/skills/` — see Claude Code docs for the current path).
2. Restart Claude Code (or run `/plugin reload` / equivalent).
3. From any session, type the activation phrase, e.g. *"use the recon-strategist skill to plan recon on this scope: ..."*.

## Option 3 — Claude API (Skills API)

Per Anthropic's API skills guide:

1. Each skill is uploaded as its own skill resource. The `SKILL.md` plus the `references/`, `scripts/`, and `assets/` folders are bundled together.
2. Attach the skill IDs to your `messages.create` call's `skills` parameter.
3. Make sure the runtime environment that will execute `secret_scanner.py` has Python 3.9+ available, since it is a local helper script (Claude does not execute it on Anthropic's servers; the skill instructs the user — or an agent with code execution — to run it locally).

## Running the secret scanner

The scanner is stdlib-only:

```bash
python3 recon-playbook/scripts/secret_scanner.py --path ./collected_artifacts
python3 recon-playbook/scripts/secret_scanner.py --path ./bundle.js --format json --output findings.json
python3 recon-playbook/scripts/secret_scanner.py --path ./repo --mode providers --fail-on-finding
```

Flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `--path` | required | File or directory to scan (read-only). |
| `--mode` | `providers,entropy` | Comma list: `providers`, `entropy`, or both. |
| `--min-entropy` | `4.0` | Shannon bits/char threshold for entropy mode. |
| `--format` | `text` | `text` or `json`. |
| `--output` | stdout | Write to file instead. |
| `--max-file-bytes` | `5242880` | Skip files larger than this. |
| `--no-redact` | off | **Dangerous.** Disables value redaction. |
| `--fail-on-finding` | off | Exit code 2 if any finding (useful in CI). |

The scanner never makes network requests, never writes anywhere except the optional output file, and skips noisy directories (`.git`, `node_modules`, `vendor`, `dist`, …) and binary file extensions by default.

## Verifying the install

Run the smoke tests:

```bash
cd skills
bash tests/run_smoke_tests.sh
```

The script runs `pytest` against `tests/test_secret_scanner.py`, which scans fixtures under `tests/fixtures/` and asserts the scanner finds known plants and ignores known clean code.

If you don't have `pytest`, the test script falls back to running the test file directly with `python3`.

See `SMOKE_TESTS.md` for the prompt-level smoke tests you can run against Claude after the skills are uploaded.
