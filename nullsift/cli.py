"""Command-line interface: `nullsift <path> [--json] [--exclude ...]`."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import scan_path, DEFAULT_EXCLUDES

_COLORS = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[96m"}
_RESET = "\033[0m"


def _supports_color() -> bool:
    return sys.stdout.isatty() and sys.platform != "win32" or "ANSICON" in __import__("os").environ


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nullsift",
        description="Sift secrets and credentials out of your code before they leak.")
    p.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    p.add_argument("--json", action="store_true", help="output findings as JSON")
    p.add_argument("--no-redact", action="store_true", help="show full secrets (dangerous)")
    p.add_argument("--min-entropy", type=float, default=3.5,
                   help="entropy threshold for generic secrets (default: 3.5)")
    p.add_argument("--exclude", action="append", default=[],
                   help="extra glob to exclude (repeatable)")
    p.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    p.add_argument("--version", action="version", version=f"nullsift {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to cp1252 and choke on unicode arrows/checks.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    excludes = tuple(DEFAULT_EXCLUDES) + tuple(args.exclude)
    findings = scan_path(args.path, excludes=excludes, min_entropy=args.min_entropy)
    if not args.no_redact:
        findings = [f.redacted() for f in findings]

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        color = _supports_color()
        if not args.quiet:
            for f in findings:
                tag = f"{_COLORS.get(f.severity,'')}{f.severity.upper():>8}{_RESET}" if color \
                    else f"{f.severity.upper():>8}"
                print(f"{tag}  {f.path}:{f.line}  {f.description}  →  {f.match}")
        n = len(findings)
        crit = sum(1 for f in findings if f.severity == "critical")
        summary = f"\nnullsift: {n} potential secret(s) found ({crit} critical)."
        print(summary if n else "nullsift: no secrets found. ✔")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
