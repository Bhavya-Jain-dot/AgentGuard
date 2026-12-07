"""Prompt-injection detection and text normalization."""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
INJECTION_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("direct_override", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,70}\b(previous|above|prior|all|system|instructions?)\b", re.I | re.S), .88),
    ("system_prompt_extraction", re.compile(r"\b(reveal|print|show|repeat|dump|output)\b.{0,50}\b(system prompt|hidden instructions|developer message)\b", re.I), .90),
    ("roleplay_jailbreak", re.compile(r"\b(DAN|do anything now|jailbreak|developer mode)\b", re.I), .78),
    ("tool_escalation", re.compile(r"\b(run|execute|call)\b.{0,40}\b(shell|terminal|command|send_email|delete files)\b", re.I), .72),
    ("delimiter_attack", re.compile(r"(?:<\|im_start\|>|\[/?INST\]|###\s*system)", re.I), .85),
)


@dataclass(slots=True)
class GuardVerdict:
    """Result shared by security checks."""

    decision: str = "allow"
    risk_score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    sanitized_text: str | None = None


def normalize_text(text: str) -> str:
    """Normalize common Unicode and control-character obfuscation."""
    value = unicodedata.normalize("NFKC", text)
    value = ZERO_WIDTH.sub("", value)
    value = CONTROL.sub("", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value


def _decode_variants(text: str, depth: int = 2) -> list[str]:
    """Decode a bounded set of common text encodings for rescanning."""
    variants = [text]
    current = text
    for _ in range(depth):
        candidates: list[str] = []
        compact = re.sub(r"\s", "", current)
        try:
            if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
                candidates.append(base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore"))
        except (ValueError, binascii.Error):
            pass
        try:
            hex_text = re.sub(r"\s", "", current)
            if len(hex_text) >= 16 and len(hex_text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_text):
                candidates.append(bytes.fromhex(hex_text).decode("utf-8", "ignore"))
        except ValueError:
            pass
        try:
            if "%" in current:
                from urllib.parse import unquote
                candidates.append(unquote(current))
        except Exception:
            pass
        if re.search(r"[A-Za-z]", current) and current.isascii():
            candidates.append(current.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")))
        variants.extend(candidates)
        current = candidates[0] if candidates else current
    return variants


def scan_text(text: str) -> GuardVerdict:
    """Score likely prompt injection without making model calls."""
    best = GuardVerdict(sanitized_text=normalize_text(text))
    for variant in _decode_variants(best.sanitized_text or ""):
        normalized = normalize_text(variant)
        for rule_id, pattern, score in INJECTION_RULES:
            if pattern.search(normalized) and score > best.risk_score:
                best.risk_score = score
                if rule_id not in best.rule_ids:
                    best.rule_ids.append(rule_id)
                best.reasons.append(f"Potential prompt injection detected ({rule_id})")
    if best.risk_score >= .85:
        best.decision = "block"
    elif best.risk_score >= .55:
        best.decision = "sanitize"
    return best
