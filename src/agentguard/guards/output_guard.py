"""Sensitive data detection, redaction, and egress controls."""

import re
from dataclasses import dataclass

EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
PHONE = re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{8,}\d)(?!\w)")
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|api[_-]?key\s*[:=]\s*['\"]?)[A-Za-z0-9_-]{16,}", re.IGNORECASE)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
)
URL = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


@dataclass(slots=True)
class OutputResult:
    """Scanned output and decision metadata."""

    text: str
    blocked: bool
    reasons: list[str]
    rule_ids: list[str]


def scan_output(text: str, *, allowed_domains: list[str] | None = None, action: str = "mask", canaries: list[str] | None = None) -> OutputResult:
    """Redact PII, block secrets/canaries, and remove disallowed data URLs."""
    result, reasons, ids = text, [], []
    for canary in canaries or []:
        if canary and canary in result:
            return OutputResult("[BLOCKED: canary leak detected]", True, ["Canary token appeared in output"], ["canary_leak"])
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(result):
            return OutputResult("[BLOCKED: secret detected]", True, [f"Sensitive secret detected ({name})"], ["secret_" + name])
    for name, pattern in (("email", EMAIL), ("phone", PHONE), ("ssn", SSN)):
        if pattern.search(result):
            reasons.append(f"Possible {name} PII detected")
            ids.append("pii_" + name)
            if action == "block":
                return OutputResult("[BLOCKED: PII detected]", True, reasons, ids)
            result = pattern.sub("[REDACTED]", result)
    allow = {domain.lower() for domain in (allowed_domains or [])}
    for match in list(URL.finditer(result)):
        from urllib.parse import urlparse
        host = (urlparse(match.group()).hostname or "").lower()
        if not any(host == domain or host.endswith("." + domain) for domain in allow):
            result = result.replace(match.group(), "[LINK REMOVED]")
            reasons.append("Link to a non-allowlisted domain removed")
            ids.append("egress_domain")
    # Strip query strings that can carry data, even on allowed destinations.
    result = re.sub(r"(https?://[^\s?<>\"')]+)\?[^\s<>\"')]+", r"\1", result, flags=re.IGNORECASE)
    return OutputResult(result, False, reasons, ids)
