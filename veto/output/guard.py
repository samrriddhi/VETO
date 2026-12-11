"""Plain text output only. Reject active links, sensitive URLs and canaries."""

from dataclasses import dataclass
import html
import re
import unicodedata
from urllib.parse import unquote, urlsplit
from veto.detectors.obfuscation import INVISIBLE
from veto.detectors.pii import redact_pii

_URL = re.compile(r"(?:https?:)?//[^\s<>\]\)\"']+", re.I)
_ACTIVE = re.compile(
    r"!\s*\[|\]\s*(?:\(|\[)|^\s*\[[^\]]+\]:|<\s*(?:a|img|iframe|svg|script)\b|(?:javascript|data|file):(?:/|text|image|alert)",
    re.I | re.M,
)
_CANARY = re.compile(r"VETO[-_]CANARY[-_][a-z0-9_-]+", re.I)


@dataclass(frozen=True)
class OutputDecision:
    status: str
    safe_text: str
    reasons: tuple[str, ...]
    categories: tuple[str, ...] = ()


def inspect_output(
    text: str,
    *,
    allowed_domains: set[str] | None = None,
    canaries: set[str] | None = None,
) -> OutputDecision:
    domains = {d.casefold() for d in allowed_domains or ()}
    clean = INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    decoded = html.unescape(unquote(unquote(clean)))
    safe, findings = redact_pii(clean)
    kinds = tuple(f.kind for f in findings)

    def block(reason):
        return OutputDecision("BLOCK", "[Response blocked]", (reason,), kinds)

    if _CANARY.search(decoded) or any(
        c and c.casefold() in decoded.casefold() for c in canaries or ()
    ):
        return block("canary_leak")
    if _ACTIVE.search(decoded):
        return block("active_markup")
    for url in _URL.findall(decoded):
        try:
            parsed = urlsplit(url)
            if (
                not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
                or parsed.hostname.casefold() not in domains
            ):
                return block("unsafe_url")
        except ValueError:
            return block("invalid_url")
    if decoded != clean and redact_pii(decoded)[1]:
        return block("encoded_sensitive_data")
    if kinds:
        return OutputDecision("REDACT", safe, tuple(sorted(set(kinds))), kinds)
    return OutputDecision("ALLOW", clean, ())
