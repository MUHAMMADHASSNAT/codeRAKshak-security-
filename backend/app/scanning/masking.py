"""Mask secrets before anything is stored or shown.

Secrets found by Gitleaks are replaced everywhere they appear in stored code snippets. For
findings in the hardcoded_secret category, every string literal on the reported lines is masked
too, because the scanner may not tell us exactly which part of the line is the secret.
Later, the same function is used before any code is sent to an AI model.
"""
from __future__ import annotations

import re

MASK = "[MASKED SECRET]"
MIN_SECRET_LEN = 4

_STRING_LITERAL = re.compile(r"""(["'`])((?:\\.|(?!\1).){4,})\1""")


def mask_known(text: str, secrets: set[str]) -> str:
    # Longest first, so a secret that contains another is masked whole.
    for s in sorted((s for s in secrets if len(s) >= MIN_SECRET_LEN), key=len, reverse=True):
        text = text.replace(s, MASK)
    return text


def mask_string_literals(text: str) -> str:
    return _STRING_LITERAL.sub(lambda m: f"{m.group(1)}{MASK}{m.group(1)}", text)
