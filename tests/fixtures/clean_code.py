"""Clean code fixture. The scanner should produce zero findings here."""

import os
import math


def add(a: int, b: int) -> int:
    """Return a + b."""
    return a + b


def fib(n: int) -> int:
    if n < 2:
        return n
    return fib(n - 1) + fib(n - 2)


# Reads a key name from env (no value baked in).
API_KEY_NAME = "ACME_API_KEY"


def get_token() -> str:
    return os.environ.get(API_KEY_NAME, "")


# Known dummy placeholders — must be ignored by scanner.
PLACEHOLDER_1 = "your-api-key-here"
PLACEHOLDER_2 = "changeme"
PLACEHOLDER_3 = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
DOCS_AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's own example key — known dummy.


def perimeter(r: float) -> float:
    return 2 * math.pi * r
