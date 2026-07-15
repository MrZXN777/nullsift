"""Unit tests — run with `python -m unittest` (no third-party deps needed)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nullsift.scanner import scan_text, scan_path  # noqa: E402
from nullsift.entropy import shannon_entropy, looks_random  # noqa: E402


class TestEntropy(unittest.TestCase):
    def test_entropy_low_for_repeats(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), 1.0)

    def test_entropy_high_for_random(self):
        self.assertGreater(shannon_entropy("aZ3kQ9x7Lm2Pd8Rf4Tg"), 3.0)

    def test_looks_random(self):
        self.assertTrue(looks_random("dGhpcyBpcyBhIHZlcnkgc2VjcmV0IHRva2Vu"))
        self.assertFalse(looks_random("hello"))


class TestScanner(unittest.TestCase):
    def test_detects_aws_key(self):
        findings = scan_text('aws_key = "AKIAIOSFODNN7EXAMPLE"')
        self.assertTrue(any(f.rule_id == "aws-access-key-id" for f in findings))

    def test_detects_github_pat(self):
        tok = "ghp_" + "a" * 36
        findings = scan_text(f"token: {tok}")
        self.assertTrue(any(f.rule_id == "github-pat" for f in findings))

    def test_detects_private_key(self):
        findings = scan_text("-----BEGIN RSA PRIVATE KEY-----")
        self.assertTrue(any(f.rule_id == "private-key" for f in findings))

    def test_generic_assignment_needs_entropy(self):
        # low-entropy value should NOT trip the generic rule
        findings = scan_text('password = "password1234"')
        self.assertFalse(any(f.rule_id == "generic-assignment" for f in findings))
        # high-entropy value should
        findings = scan_text('api_key = "aZ3kQ9x7Lm2Pd8Rf4TgWq1Zx"')
        self.assertTrue(any(f.rule_id == "generic-assignment" for f in findings))

    def test_clean_text_has_no_findings(self):
        self.assertEqual(scan_text("def add(a, b):\n    return a + b\n"), [])

    def test_redaction_masks_secret(self):
        f = scan_text('aws_key = "AKIAIOSFODNN7EXAMPLE"')[0].redacted()
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f.match)

    def test_scan_path_on_dir(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "config.py"), "w") as fh:
                fh.write('SECRET = "sk_live_" + "a"*24\nAKIAIOSFODNN7EXAMPLE\n')
            findings = scan_path(d)
            self.assertTrue(findings)


if __name__ == "__main__":
    unittest.main()
