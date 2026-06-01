# Leaked Secrets & Breach Clues

## Goal
Find secrets and breach signals the target has *already published* publicly. Never validate found secrets against the live target.

## Mode
Passive. All scanning is done against material you have legitimately downloaded (public repos, public archives, JS bundles).

## Inputs
- The org name, package namespaces, employee handle patterns from public data.
- The fetched JS bundles, public repos, public Docker images, public archive snapshots.

## Tools

- The included `scripts/secret_scanner.py` (lives in this skill's `scripts/` folder). It supports two modes:
  - **Provider mode** — high-precision regexes for AWS, GCP, Azure, GitHub, GitLab, Slack, Stripe, Twilio, SendGrid, OpenAI, Anthropic, Mailgun, Datadog, NPM, PyPI, Hugging Face, JWTs, private keys, generic `key=value` patterns.
  - **Entropy mode** — Shannon-entropy detection over substrings to catch high-entropy strings the regex layer missed.
  - Findings are emitted as JSON or pretty text, with values redacted after the first 4 characters.
- Optional: `trufflehog filesystem <path>`, `gitleaks detect --source <path>`. Use locally only.

## Where to look

### GitHub / GitLab / Bitbucket
- Org-owned public repos.
- **Forks** and **gists** by employees (treat employees as adjacent — flag findings to the program, do not target the employee).
- Code search: `org:<org> AKIA`, `org:<org> "BEGIN PRIVATE KEY"`, `org:<org> .env`.
- Commits — secrets often live in deleted lines. Use the search engine's commit search.

### Other public surfaces
- npm package `*.tgz` contents (often ship `.env` files by accident).
- PyPI wheels and sdists.
- Docker Hub image layers (inspect manifests; download a layer only if essential).
- Public CI logs (Travis, CircleCI, GitHub Actions) on public repos.
- Pastebin archives, gist mirrors.
- Public CodePen, JSFiddle, Glitch projects mentioning the org.
- Wayback machine archives of pages that *used* to be public.
- Public Slack/Discord exports indexed by search engines.

### JavaScript bundles you already fetched (offline)
Run `secret_scanner.py` against the local `.js` files.

## Running the scanner

```
python3 scripts/secret_scanner.py \
  --path ./collected_artifacts \
  --mode providers,entropy \
  --min-entropy 4.0 \
  --output findings.json \
  --redact
```

Outputs JSON with one finding per match:
```
{
  "provider": "aws_access_key_id",
  "file": "collected_artifacts/dist/main.js",
  "line": 1422,
  "match_redacted": "AKIA****************",
  "entropy": 4.91,
  "context": "...REDACTED CONTEXT..."
}
```

## Validation policy (critical)

- **Do not** run the found key against the live cloud account to "see if it works."
- For AWS keys, you can passively decode the account ID from `AKIA*` using the public algorithm if you have written authorization to confirm ownership; otherwise just report the prefix.
- For OAuth tokens, JWTs: decode the unsigned header/payload offline to confirm issuer and audience; do **not** call any API with the token.

## Breach clues

- HIBP-style domain queries: confirm the domain appears in known public breach corpora. **Do not** purchase or download breach dumps. **Do not** test reused credentials against the target.
- Combolists circulating in public forums: never download. Reference only that they exist if the user has a lawful basis.
- Stealer logs: same rule — never download, never use.

The deliverable is the **observation** that the target has exposure, plus remediation guidance (rotate, enforce MFA, monitor). Not the credentials.

## Outputs

```
finding_type: secret | breach_clue
provider: aws | gcp | github | slack | jwt | private_key | breach_corpus | ...
source: <repo url / file path / archive url>
match_redacted: <first 4 chars + ****>
context_redacted: <line of surrounding code, secret redacted>
severity_guess: critical | high | medium | low
recommended_action: rotate immediately | audit usage | monitor
```

## Refusals

- No live use of found credentials, including "just one read-only call."
- No purchase of breach data.
- No targeted credential stuffing against the target's login.
- No social-engineering pretexts built from leaked PII.
- No publication of unredacted secrets, even in private reporting drafts.
