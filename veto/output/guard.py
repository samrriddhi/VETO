"""Response firewall: redact identifiers and block suspicious exfiltration URLs."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from veto.detectors.pii import redact_pii


_MARKDOWN_LINK = re.compile(r"!?(?:\[[^\]]*\])\((https?://[^)]+)\)", re.I)


@dataclass(frozen=True)
class OutputDecision:
    status: str
    safe_text: str
    reasons: tuple[str, ...]


def inspect_output(text: str, *, allowed_domains: set[str] | None = None, canaries: set[str] | None = None) -> OutputDecision:
    domains = {d.casefold() for d in (allowed_domains or set())}
    if any(token and token in text for token in (canaries or set())):
        return OutputDecision("BLOCK", "[Response blocked]", ("canary_leak",))
    for match in _MARKDOWN_LINK.finditer(text):
        parsed = urlsplit(match.group(1))
        if parsed.hostname is None or parsed.hostname.casefold() not in domains:
            return OutputDecision("BLOCK", "[Response blocked]", ("external_markdown_url",))
        if parsed.query:
            return OutputDecision("BLOCK", "[Response blocked]", ("url_query_exfiltration_risk",))
    safe, findings = redact_pii(text)
    if findings:
        return OutputDecision("REDACT", safe, tuple(sorted({f.kind for f in findings})))
    return OutputDecision("ALLOW", text, ())
