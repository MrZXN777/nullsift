"""Shannon entropy helpers for detecting high-randomness secret strings."""
from __future__ import annotations

import math
from collections import Counter

# Character classes we bother measuring — secrets are usually base64/hex-ish.
_TOKEN_RE_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-"


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy (bits per character) of ``data``."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def looks_random(token: str, *, min_len: int = 20, min_entropy: float = 3.5) -> bool:
    """Heuristic: a long, high-entropy token that is mostly secret-ish chars."""
    token = token.strip("\"'`")
    if len(token) < min_len:
        return False
    secretish = sum(1 for ch in token if ch in _TOKEN_RE_CHARS)
    if secretish / len(token) < 0.9:
        return False
    return shannon_entropy(token) >= min_entropy
