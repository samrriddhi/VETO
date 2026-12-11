"""India-specific PII recognizers for fictional demonstrations.

Pattern matches are indicators, not identity verification. Aadhaar includes
Verhoeff checksum validation, with only masked values retained in reports.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_PATTERNS = {
    "VOTER_ID": re.compile(r"\b[A-Z]{3}\d{7}\b", re.I),
    "PASSPORT": re.compile(r"\b[A-Z][1-9]\d{6}\b", re.I),
    "DRIVING_LICENCE": re.compile(
        r"\b[A-Z]{2}[- ]?\d{2}[- ]?(?:19|20)\d{2}\d{7}\b", re.I
    ),
    "EMAIL_ADDRESS": re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+", re.I),
    "CREDIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
    "SECRET": re.compile(
        r"(?:\b(?:api[_ -]?key|password|secret|token|authorization)\s*[:=]\s*(?:bearer\s+)?\S+|\bbearer\s+[\w._-]{8,}|\b(?:sk-|ghp_)[\w-]{12,}|-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|\Z))",
        re.I,
    ),
    "PAN": re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])", re.I),
    "GSTIN": re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", re.I),
    "IFSC": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.I),
    "INDIAN_MOBILE": re.compile(r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)"),
    "UPI_ID": re.compile(r"(?<!\w)[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,30}(?!\w)"),
    "AADHAAR": re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"),
}


def valid_aadhaar(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    if len(digits) != 12 or digits[0] not in "23456789":
        return False
    c = 0
    for i, character in enumerate(reversed(digits)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(character)]]
    return c == 0


@dataclass(frozen=True)
class Detection:
    kind: str
    start: int
    end: int
    masked: str


def scan_pii(text: str) -> list[Detection]:
    findings: list[Detection] = []
    for kind, expression in _PATTERNS.items():
        for match in expression.finditer(text):
            if kind == "AADHAAR" and not valid_aadhaar(match.group()):
                continue
            if kind == "UPI_ID" and "." in match.group().split("@")[-1]:
                continue  # Avoid misclassifying standard email domains as UPI IDs.
            value = match.group()
            findings.append(
                Detection(kind, match.start(), match.end(), "*" * max(0, len(value)))
            )
    from veto.config import get_settings

    if get_settings().require_presidio and text.strip():
        from veto.detectors.presidio import spans

        findings.extend(
            Detection(kind, start, end, "****") for kind, start, end in spans(text)
        )
    candidates = sorted(findings, key=lambda f: (f.start, -(f.end - f.start)))
    accepted: list[Detection] = []
    for candidate in candidates:
        if not accepted or candidate.start >= accepted[-1].end:
            accepted.append(candidate)
        elif candidate.end > accepted[-1].end and candidate.start < accepted[-1].end:
            accepted[-1] = Detection(
                accepted[-1].kind, accepted[-1].start, candidate.end, "****"
            )
    return accepted


def redact_pii(text: str) -> tuple[str, list[Detection]]:
    findings = scan_pii(text)
    output = text
    for finding in reversed(findings):
        output = (
            output[: finding.start]
            + "[REDACTED:"
            + finding.kind
            + "]"
            + output[finding.end :]
        )
    return output, findings
