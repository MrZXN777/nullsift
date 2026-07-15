"""Curated detection rules. Each rule is a named, severity-tagged regex.

Kept deliberately small and high-signal — false positives are the enemy of a
secrets scanner. Patterns match the *provider-issued* shapes, not generic words.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    severity: str  # critical | high | medium
    pattern: "re.Pattern[str]"


def _c(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern)


RULES: list[Rule] = [
    Rule("aws-access-key-id", "AWS Access Key ID", "critical",
         _c(r"\b(?:AKIA|ASIA|AGPA|AIDA)[A-Z0-9]{16}\b")),
    Rule("aws-secret-key", "AWS Secret Access Key", "critical",
         _c(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]")),
    Rule("github-pat", "GitHub Personal Access Token", "critical",
         _c(r"\bghp_[A-Za-z0-9]{36}\b")),
    Rule("github-oauth", "GitHub OAuth / App token", "critical",
         _c(r"\bgh[ousr]_[A-Za-z0-9]{36}\b")),
    Rule("slack-token", "Slack token", "high",
         _c(r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b")),
    Rule("slack-webhook", "Slack incoming webhook", "high",
         _c(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{40,}")),
    Rule("google-api-key", "Google API key", "high",
         _c(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    Rule("stripe-secret", "Stripe secret key", "critical",
         _c(r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    Rule("private-key", "Private key block", "critical",
         _c(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    Rule("jwt", "JSON Web Token", "medium",
         _c(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    Rule("telegram-bot-token", "Telegram bot token", "high",
         _c(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    Rule("generic-assignment", "High-entropy secret assignment", "medium",
         _c(r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)"
            r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]")),
]
