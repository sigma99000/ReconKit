#!/usr/bin/env bash
# Smoke test runner for the recon skills pack.
# Runs the secret scanner tests with pytest if available, else with plain python.

set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> Scanner self-check (--help)"
python3 recon-playbook/scripts/secret_scanner.py --help > /dev/null

echo "==> Tests"
if command -v pytest >/dev/null 2>&1; then
  pytest -q tests/test_secret_scanner.py
else
  python3 tests/test_secret_scanner.py
fi

echo "==> Demo run (text format, redacted)"
python3 recon-playbook/scripts/secret_scanner.py --path tests/fixtures/leaked_keys.txt | head -n 20

echo "==> Done."
