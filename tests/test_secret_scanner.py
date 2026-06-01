"""Smoke tests for recon-playbook/scripts/secret_scanner.py.

Run via:
    pytest -q tests/test_secret_scanner.py
or as a plain script (no deps):
    python3 tests/test_secret_scanner.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "recon-playbook" / "scripts" / "secret_scanner.py"
FIXTURES = ROOT / "tests" / "fixtures"


def run_scanner(*args: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, str(SCANNER), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_json(*args: str) -> tuple[int, dict, str]:
    code, out, err = run_scanner(*args, "--format", "json")
    data = json.loads(out) if out.strip() else {"findings": [], "count": 0}
    return code, data, err


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_scanner_exists():
    assert SCANNER.exists(), f"scanner not found at {SCANNER}"


def test_leaked_keys_fixture_finds_many_providers():
    code, data, err = run_json("--path", str(FIXTURES / "leaked_keys.txt"))
    assert code == 0, f"stderr={err}"
    providers = {f["provider"] for f in data["findings"]}
    # Spot-check: these provider IDs should all fire on the fixture.
    expected = {
        "aws_access_key_id",
        "aws_secret_access_key_ctx",
        "gcp_api_key",
        "azure_storage_conn",
        "github_pat_fine",
        "slack_bot_token",
        "stripe_secret_key",
        "sendgrid_api_key",
        "anthropic_api_key",
        "jwt",
        "private_key_block",
        "basic_auth_url",
    }
    missing = expected - providers
    assert not missing, f"scanner missed providers: {missing}; got: {providers}"


def test_clean_code_fixture_has_no_findings():
    code, data, err = run_json(
        "--path", str(FIXTURES / "clean_code.py"),
        "--mode", "providers",
    )
    assert code == 0, f"stderr={err}"
    assert data["count"] == 0, f"unexpected findings: {data['findings']}"


def test_clean_code_entropy_mode_is_tolerant():
    # Entropy mode may pick a few tokens; that's OK, but we want NO provider hits
    # on placeholders/dummies.
    code, data, err = run_json(
        "--path", str(FIXTURES / "clean_code.py"),
        "--mode", "providers,entropy",
        "--min-entropy", "4.5",
    )
    assert code == 0, f"stderr={err}"
    provider_hits = [
        f for f in data["findings"]
        if f["provider"] != "high_entropy_string"
    ]
    assert provider_hits == [], f"provider rules fired on clean code: {provider_hits}"


def test_mixed_env_fixture_finds_known_providers():
    code, data, err = run_json("--path", str(FIXTURES / "mixed.env"))
    assert code == 0, f"stderr={err}"
    providers = {f["provider"] for f in data["findings"]}
    expected = {
        "stripe_publishable_key",
        "twilio_account_sid",
        "twilio_api_key",
        "sentry_dsn",
        "npm_token",
        "discord_webhook",
        "telegram_bot_token",
        "generic_assignment",
    }
    missing = expected - providers
    assert not missing, f"scanner missed providers: {missing}; got: {providers}"


def test_redaction_is_default():
    code, data, err = run_json("--path", str(FIXTURES / "leaked_keys.txt"))
    assert code == 0, f"stderr={err}"
    for f in data["findings"]:
        v = f["match_redacted"]
        # After first 4 chars, everything must be '*' (or value short enough).
        if len(v) > 4:
            tail = v[4:]
            assert set(tail) == {"*"}, f"value not redacted: {v} (provider={f['provider']})"


def test_fail_on_finding_exits_2():
    code, _, _ = run_scanner(
        "--path", str(FIXTURES / "leaked_keys.txt"),
        "--fail-on-finding",
    )
    assert code == 2, f"expected exit 2, got {code}"


def test_fail_on_finding_clean_exits_0():
    code, _, _ = run_scanner(
        "--path", str(FIXTURES / "clean_code.py"),
        "--mode", "providers",
        "--fail-on-finding",
    )
    assert code == 0, f"expected exit 0 on clean fixture, got {code}"


def test_directory_scan_walks_fixtures_dir():
    code, data, err = run_json("--path", str(FIXTURES))
    assert code == 0, f"stderr={err}"
    files = {f["file"] for f in data["findings"]}
    # leaked_keys + mixed.env should contribute; clean_code shouldn't.
    assert any("leaked_keys.txt" in f for f in files), files
    assert any("mixed.env" in f for f in files), files
    assert not any(f.endswith("clean_code.py") for f in files), files


def test_known_dummy_aws_key_is_ignored():
    # AWS's documented example key must not be reported.
    code, data, err = run_json("--path", str(FIXTURES / "clean_code.py"))
    assert code == 0, f"stderr={err}"
    for f in data["findings"]:
        assert "AKIAIOSFODNN7EXAMPLE" not in f["context_redacted"], \
            f"known dummy reported: {f}"


# ---------------------------------------------------------------------------
# Plain-python runner
# ---------------------------------------------------------------------------

def _run_all() -> int:
    failures: list[str] = []
    test_fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in test_fns:
        try:
            fn()
            print(f"OK  {fn.__name__}")
        except AssertionError as e:
            failures.append(f"{fn.__name__}: {e}")
            print(f"FAIL {fn.__name__}: {e}")
    if failures:
        print(f"\n{len(failures)} failure(s)")
        return 1
    print(f"\n{len(test_fns)} test(s) OK")
    return 0


if __name__ == "__main__":
    sys.exit(_run_all())
