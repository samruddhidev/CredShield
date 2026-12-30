"""Entropy helpers used to flag high-entropy string literals."""

from __future__ import annotations

import math
from collections import Counter
import re


_COMMON_HASH_LENGTHS = {32, 40, 64, 96, 128}
_SECRET_CONTEXT = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|"
    r"secret|private[_-]?key|token|credential|authorization|bearer)\b"
)


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character (0 for empty input)."""
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in Counter(value).values())


def looks_like_secret(
    value: str,
    *,
    min_length: int = 20,
    min_entropy: float = 4.0,
    context: str | None = None,
) -> bool:
    """Return whether a string is a high-entropy secret candidate.

    Entropy is supporting evidence, not proof that a value is a credential.
    Common hexadecimal digest lengths are ignored without credential context,
    since hashes and identifiers are frequent in ordinary source code.
    """
    candidate = value.strip()
    if len(candidate) < min_length or shannon_entropy(candidate) < min_entropy:
        return False
    if _is_common_hex_digest(candidate) and not _has_secret_context(context):
        return False
    return True


def _is_common_hex_digest(value: str) -> bool:
    return len(value) in _COMMON_HASH_LENGTHS and re.fullmatch(r"[0-9a-fA-F]+", value) is not None


def _has_secret_context(context: str | None) -> bool:
    return bool(context and _SECRET_CONTEXT.search(context))
