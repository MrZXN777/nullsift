"""Core scanning engine: walk files, apply rules + entropy, yield findings."""
from __future__ import annotations

import os
from dataclasses import dataclass, asdict
from fnmatch import fnmatch
from typing import Iterable, Iterator

from .rules import RULES
from .entropy import looks_random, shannon_entropy

DEFAULT_EXCLUDES = (
    "*/.git/*", "*/node_modules/*", "*/.venv/*", "*/venv/*", "*/dist/*",
    "*/build/*", "*/__pycache__/*", "*.min.js", "*.lock", "*.map",
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.pdf", "*.zip", "*.gz",
)
MAX_FILE_BYTES = 2_000_000
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    path: str
    line: int
    match: str
    entropy: float

    def redacted(self) -> "Finding":
        """Return a copy with the secret masked (safe for logs / JSON output)."""
        m = self.match
        shown = m[:4] + "…" + m[-2:] if len(m) > 8 else "***"
        return Finding(self.rule_id, self.description, self.severity,
                       self.path, self.line, shown, self.entropy)

    def to_dict(self) -> dict:
        return asdict(self)


def _is_probably_binary(chunk: bytes) -> bool:
    if b"\x00" in chunk:
        return True
    # crude: too many non-text bytes
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b"
    nontext = sum(1 for b in chunk if b not in text_chars)
    return len(chunk) > 0 and nontext / len(chunk) > 0.30


def scan_text(text: str, path: str = "<string>", *, min_entropy: float = 3.5) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:  # skip absurd minified lines
            continue
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                secret = m.group(len(m.groups())) if m.groups() else m.group(0)
                if rule.id == "generic-assignment" and not looks_random(
                        secret, min_len=12, min_entropy=min_entropy):
                    continue
                findings.append(Finding(
                    rule.id, rule.description, rule.severity, path, lineno,
                    secret, round(shannon_entropy(secret), 2)))
    # dedupe identical (rule, line, match)
    seen, unique = set(), []
    for f in findings:
        key = (f.rule_id, f.line, f.match)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9), f.line))
    return unique


def _iter_files(root: str, excludes: Iterable[str]) -> Iterator[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if not any(fnmatch(os.path.join(dirpath, d).replace(os.sep, "/") + "/*", e)
                                  for e in excludes)]
        for name in filenames:
            full = os.path.join(dirpath, name)
            norm = full.replace(os.sep, "/")
            if any(fnmatch(norm, e) for e in excludes):
                continue
            yield full


def scan_path(root: str, *, excludes: Iterable[str] | None = None,
              min_entropy: float = 3.5) -> list[Finding]:
    excludes = tuple(excludes) if excludes is not None else DEFAULT_EXCLUDES
    out: list[Finding] = []
    for path in _iter_files(root, excludes):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            if _is_probably_binary(raw[:1024]):
                continue
            text = raw.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            continue
        for f in scan_text(text, path, min_entropy=min_entropy):
            out.append(f)
    return out
