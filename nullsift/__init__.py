"""Nullsift — sift secrets out of your code before they leak."""
__version__ = "0.1.0"

from .scanner import scan_path, scan_text, Finding  # noqa: F401
