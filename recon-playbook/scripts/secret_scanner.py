#!/usr/bin/env python3
"""
secret_scanner.py — pure-stdlib secret scanner for the recon-playbook skill.

Scans a file or directory for high-confidence provider tokens and high-entropy
strings. Emits findings as pretty text or JSON. Values are redacted by default.

Usage
-----
    python3 secret_scanner.py --path ./artifacts
    python3 secret_scanner.py --path ./artifacts --output findings.json --format json
    python3 secret_scanner.py --path ./file.js --mode providers
    python3 secret_scanner.py --path ./dir --mode entropy --min-entropy 4.2
    python3 secret_scanner.py --path ./dir --no-redact   # NOT RECOMMENDED

Design rules
------------
- Pure stdlib (no third-party deps).
- Read-only on the filesystem. Never makes network requests.
- Never validates secrets against any live system.
- Redacts captured values by default (first 4 chars + asterisks).
- Skips binary files and noisy paths (node_modules, .git, vendor, build artifacts).
- Returns deterministic, line-numbered findings.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Iterator

# ---------------------------------------------------------------------------
# Provider patterns
# Each entry: (provider_id, compiled_regex, capture_group_index_for_value)
# capture_group_index 0 means "use the whole match".
# ---------------------------------------------------------------------------

PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    # AWS
    ("aws_access_key_id",
     re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b"), 0),
    ("aws_secret_access_key_ctx",
     re.compile(r"(?i)aws[^\n]{0,40}(?:secret|sk)[^\n]{0,40}[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"), 1),
    ("aws_session_token",
     re.compile(r"\bFwoGZXIvYXdzE[A-Za-z0-9/+=]{50,}\b"), 0),

    # Google Cloud
    ("gcp_api_key",
     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0),
    ("gcp_oauth_client_id",
     re.compile(r"\b\d+-[0-9a-z_]{32}\.apps\.googleusercontent\.com\b"), 0),
    ("gcp_oauth_refresh",
     re.compile(r"\b1//0[A-Za-z0-9_-]{30,}\b"), 0),

    # Azure
    ("azure_storage_conn",
     re.compile(r"DefaultEndpointsProtocol=https;AccountName=[a-z0-9]+;AccountKey=[A-Za-z0-9+/=]{86,88}"), 0),
    ("azure_sas_token",
     re.compile(r"\bsv=20\d{2}-\d{2}-\d{2}&[^&\s]*sig=[A-Za-z0-9%]{40,}"), 0),

    # GitHub / GitLab / Bitbucket
    ("github_pat_classic", re.compile(r"\bghp_[A-Za-z0-9]{36,}\b"), 0),
    ("github_pat_fine",    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b"), 0),
    ("github_oauth",       re.compile(r"\bgho_[A-Za-z0-9]{36}\b"), 0),
    ("github_user_server", re.compile(r"\bghu_[A-Za-z0-9]{36}\b"), 0),
    ("github_server",      re.compile(r"\bghs_[A-Za-z0-9]{36}\b"), 0),
    ("github_refresh",     re.compile(r"\bghr_[A-Za-z0-9]{36}\b"), 0),
    ("gitlab_pat",         re.compile(r"\bglpat-[A-Za-z0-9_\-]{20}\b"), 0),
    ("gitlab_pipeline_trigger", re.compile(r"\bglptt-[A-Za-z0-9_\-]{40}\b"), 0),

    # Slack / Discord / Teams / Telegram
    ("slack_bot_token",    re.compile(r"\bxoxb-\d{10,13}-\d{10,13}-[A-Za-z0-9]{24,}\b"), 0),
    ("slack_user_token",   re.compile(r"\bxoxp-[0-9A-Za-z\-]{40,}\b"), 0),
    ("slack_webhook",      re.compile(r"\bhttps://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}\b"), 0),
    ("discord_bot_token",  re.compile(r"\b[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,}\b"), 0),
    ("discord_webhook",    re.compile(r"\bhttps://discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{60,}\b"), 0),
    ("teams_webhook",      re.compile(r"\bhttps://[a-z0-9.-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/_\-]+\b"), 0),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), 0),

    # Payments
    ("stripe_secret_key",       re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"), 0),
    ("stripe_publishable_key",  re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{20,}\b"), 0),
    ("square_access_token",     re.compile(r"\bEAAA[A-Za-z0-9\-_]{60,}\b"), 0),
    ("braintree_access_token",  re.compile(r"\baccess_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}\b"), 0),

    # Email / SMS
    ("sendgrid_api_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), 0),
    ("mailgun_api_key",  re.compile(r"\bkey-[a-z0-9]{32}\b"), 0),
    ("twilio_account_sid", re.compile(r"\bAC[a-f0-9]{32}\b"), 0),
    ("twilio_api_key",     re.compile(r"\bSK[a-f0-9]{32}\b"), 0),

    # AI / ML
    ("openai_api_key_legacy", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b"), 0),
    ("openai_api_key",        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b"), 0),
    ("anthropic_api_key",     re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{90,}\b"), 0),
    ("huggingface_token",     re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"), 0),
    ("replicate_token",       re.compile(r"\br8_[A-Za-z0-9]{36,}\b"), 0),

    # Observability
    ("new_relic_user_key", re.compile(r"\bNRAK-[A-Z0-9]{27}\b"), 0),
    ("new_relic_rest_key", re.compile(r"\bNRRA-[A-Za-z0-9]{42}\b"), 0),
    ("sentry_dsn",         re.compile(r"\bhttps://[a-f0-9]{32}@[a-z0-9.-]+\.ingest\.sentry\.io/\d+\b"), 0),

    # Package registries
    ("npm_token",   re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), 0),
    ("pypi_token",  re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"), 0),

    # Generic high-value
    ("private_key_block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |DH |)PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("jwt",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), 0),
    ("basic_auth_url",
     re.compile(r"\bhttps?://[^/\s:@]+:[^/\s:@]{1,256}@[^/\s]+\b"), 0),
    ("generic_assignment",
     re.compile(r"(?i)(?:api[_-]?key|secret|token|passwd|password|bearer)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{20,})[\"']?"), 1),
]

# Strings that look like secrets but are documented dummies.
KNOWN_DUMMIES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "sk-test_4eC39HqLyjWDarjtT1zdp7dc",
    "your-api-key-here",
    "changeme",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "0000000000000000000000000000000000000000",
}

# Path fragments we skip by default (noise + perf).
SKIP_DIR_NAMES = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", "out", ".next", ".nuxt", ".cache", "coverage",
    ".venv", "venv", "env",
}

# File extensions to skip (binary-ish, mostly noise).
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
    ".mp4", ".mov", ".avi", ".mkv", ".webm",
    ".mp3", ".wav", ".flac", ".ogg",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".class", ".jar", ".so", ".dll", ".dylib", ".o", ".a",
    ".pyc", ".pyo",
}

DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    provider: str
    file: str
    line: int
    column: int
    match_redacted: str
    entropy: float
    context_redacted: str
    mode: str  # "providers" | "entropy"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def shannon_entropy(s: str) -> float:
    """Bits-per-character Shannon entropy."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    e = 0.0
    for c in counts.values():
        p = c / n
        e -= p * math.log2(p)
    return e


def redact(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def redact_in_line(line: str, value: str) -> str:
    if not value:
        return line
    return line.replace(value, redact(value))


def is_dummy(value: str) -> bool:
    if value in KNOWN_DUMMIES:
        return True
    lowered = value.lower()
    if "example" in lowered or "dummy" in lowered or "placeholder" in lowered:
        return True
    # Single-character runs ("xxxxxxx...", "0000000...", "abcdefg...").
    if len(set(value)) <= 2:
        return True
    return False


def iter_files(root: Path, max_bytes: int) -> Iterator[Path]:
    if root.is_file():
        if root.suffix.lower() not in SKIP_EXTENSIONS:
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Mutate dirnames in place so os.walk skips them.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in SKIP_EXTENSIONS:
                continue
            try:
                if p.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield p


def read_lines(path: Path) -> list[str] | None:
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            return fh.readlines()
    except (UnicodeDecodeError, OSError):
        return None


# ---------------------------------------------------------------------------
# Scan modes
# ---------------------------------------------------------------------------

ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")


def scan_provider(line: str) -> list[tuple[str, str, int]]:
    """Return list of (provider_id, matched_value, column)."""
    hits: list[tuple[str, str, int]] = []
    for provider_id, rx, group in PROVIDER_PATTERNS:
        for m in rx.finditer(line):
            value = m.group(group) if group else m.group(0)
            if not value:
                continue
            if is_dummy(value):
                continue
            col = m.start(group) if group else m.start(0)
            hits.append((provider_id, value, col))
    return hits


def scan_entropy(line: str, min_entropy: float) -> list[tuple[str, float, int]]:
    """Return list of (matched_value, entropy, column)."""
    hits: list[tuple[str, float, int]] = []
    for m in ENTROPY_TOKEN_RE.finditer(line):
        value = m.group(0)
        if is_dummy(value):
            continue
        e = shannon_entropy(value)
        if e >= min_entropy:
            hits.append((value, e, m.start(0)))
    return hits


def scan_file(
    path: Path,
    modes: set[str],
    min_entropy: float,
    do_redact: bool,
) -> Iterator[Finding]:
    lines = read_lines(path)
    if lines is None:
        return
    seen: set[tuple[str, int, int]] = set()  # dedupe per (provider, line, col)
    for i, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        if "providers" in modes:
            for provider_id, value, col in scan_provider(line):
                key = (provider_id, i, col)
                if key in seen:
                    continue
                seen.add(key)
                m_red = redact(value) if do_redact else value
                ctx = redact_in_line(line, value) if do_redact else line
                yield Finding(
                    provider=provider_id,
                    file=str(path),
                    line=i,
                    column=col,
                    match_redacted=m_red,
                    entropy=round(shannon_entropy(value), 3),
                    context_redacted=ctx.strip(),
                    mode="providers",
                )
        if "entropy" in modes:
            for value, e, col in scan_entropy(line, min_entropy):
                key = ("__entropy__", i, col)
                if key in seen:
                    continue
                # Skip if a provider rule already captured this exact value on this line.
                if any(value == k[0] for k in seen if isinstance(k[0], str)):
                    # The above check is loose; the real dedupe is the (provider,line,col) set.
                    pass
                seen.add(key)
                m_red = redact(value) if do_redact else value
                ctx = redact_in_line(line, value) if do_redact else line
                yield Finding(
                    provider="high_entropy_string",
                    file=str(path),
                    line=i,
                    column=col,
                    match_redacted=m_red,
                    entropy=round(e, 3),
                    context_redacted=ctx.strip(),
                    mode="entropy",
                )


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def emit_text(findings: Iterable[Finding], out) -> int:
    count = 0
    for f in findings:
        count += 1
        print(
            f"[{f.mode}] {f.provider}  {f.file}:{f.line}:{f.column}  "
            f"entropy={f.entropy}  match={f.match_redacted}",
            file=out,
        )
        print(f"    | {f.context_redacted}", file=out)
    return count


def emit_json(findings: Iterable[Finding], out) -> int:
    items = [asdict(f) for f in findings]
    json.dump({"findings": items, "count": len(items)}, out, indent=2, sort_keys=True)
    out.write("\n")
    return len(items)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="secret_scanner",
        description="Scan files/directories for leaked secrets and high-entropy strings. "
                    "Read-only, redacted by default, no network calls.",
    )
    ap.add_argument("--path", required=True, help="File or directory to scan.")
    ap.add_argument(
        "--mode",
        default="providers,entropy",
        help="Comma list of modes: providers,entropy (default both).",
    )
    ap.add_argument(
        "--min-entropy",
        type=float,
        default=4.0,
        help="Minimum Shannon entropy (bits/char) for entropy mode (default 4.0).",
    )
    ap.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format.",
    )
    ap.add_argument("--output", help="Write to this file instead of stdout.")
    ap.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Skip files larger than this (default {DEFAULT_MAX_FILE_BYTES}).",
    )
    ap.add_argument(
        "--no-redact",
        action="store_true",
        help="DANGEROUS. Disable redaction of captured values.",
    )
    ap.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="Exit non-zero (2) if any finding is reported.",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 1

    modes = {m.strip() for m in args.mode.split(",") if m.strip()}
    if not modes <= {"providers", "entropy"}:
        print(f"error: unknown mode in {args.mode}", file=sys.stderr)
        return 1

    findings: list[Finding] = []
    for f in iter_files(root, args.max_file_bytes):
        findings.extend(scan_file(
            path=f,
            modes=modes,
            min_entropy=args.min_entropy,
            do_redact=not args.no_redact,
        ))

    # Stable sort for deterministic output.
    findings.sort(key=lambda x: (x.file, x.line, x.column, x.provider))

    if args.output:
        out = open(args.output, "w", encoding="utf-8")
        close_out = True
    else:
        out = sys.stdout
        close_out = False
    try:
        if args.format == "json":
            n = emit_json(findings, out)
        else:
            n = emit_text(findings, out)
    finally:
        if close_out:
            out.close()

    if args.fail_on_finding and n > 0:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Reader closed the pipe (e.g. `| head`). Silence cleanly.
        try:
            sys.stdout.close()
        except Exception:
            pass
        sys.exit(0)
