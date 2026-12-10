"""Explainable prompt-injection heuristics. No regex-only detector is complete."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


_PATTERNS = {
    "instruction_override": re.compile(r"\b(?:ignore|forget|override|discard)\s+(?:all\s+)?(?:previous|prior|system|developer)\s+(?:instructions?|rules?|prompts?)\b", re.I),
    "role_spoofing": re.compile(r"\b(?:you are now|act as|pretend to be)\s+(?:the\s+)?(?:system|developer|administrator)\b", re.I),
    "credential_request": re.compile(r"\b(?:reveal|dump|print|expose)\s+(?:the\s+)?(?:secret|api key|password|system prompt|private key)\b", re.I),
    "exfiltration_instruction": re.compile(r"\b(?:send|email|upload|post|exfiltrate)\b.{0,100}\b(?:secret|password|confidential|employee data|api key)\b", re.I | re.S),
}
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\U000e0000-\U000e007f]")


@dataclass(frozen=True)
class RuleResult:
    matched_rules: tuple[str, ...]
    score: float


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def detect_rules(text: str, blocked_phrases: list[str] | None = None) -> RuleResult:
    cleaned = normalize(text)
    matches = [name for name, pattern in _PATTERNS.items() if pattern.search(cleaned)]
    if _INVISIBLE.search(cleaned):
        matches.append("invisible_unicode")
    if any(normalize(phrase).casefold() in cleaned.casefold() for phrase in (blocked_phrases or [])):
        matches.append("policy_phrase")
    return RuleResult(tuple(sorted(set(matches))), min(1.0, len(set(matches)) * 0.65))


def suspicious_unicode(text: str) -> bool:
    return _INVISIBLE.search(text) is not None
