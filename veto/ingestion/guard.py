"""Extract and inspect local documents before database ingestion."""
from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from veto.detectors.pii import redact_pii
from veto.detectors.rules import detect_rules, suspicious_unicode

ALLOWED = {".txt", ".md", ".pdf", ".docx"}
MAX_BYTES = 3 * 1024 * 1024


@dataclass(frozen=True)
class IngestionResult:
    decision: str
    text: str
    reasons: tuple[str, ...]
    pii_categories: tuple[str, ...]


def extract_document(filename: str, data: bytes) -> str:
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED:
        raise ValueError("Unsupported document type")
    if not data or len(data) > MAX_BYTES:
        raise ValueError("Document is empty or exceeds 3 MiB")
    if suffix in {".txt", ".md"}:
        return data.decode("utf-8")
    if suffix == ".pdf":
        from pypdf import PdfReader
        reader = PdfReader(BytesIO(data))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    from docx import Document
    document = Document(BytesIO(data))
    return "\n".join(p.text for p in document.paragraphs)


def guard_document(filename: str, data: bytes, blocked_phrases: list[str] | None = None) -> IngestionResult:
    text = extract_document(filename, data)
    rules = detect_rules(text, blocked_phrases)
    if rules.matched_rules or suspicious_unicode(text):
        return IngestionResult("QUARANTINE", "", rules.matched_rules, ())
    sanitized, pii = redact_pii(text)
    if pii:
        return IngestionResult("SANITIZE", sanitized, ("pii_detected",), tuple(sorted({f.kind for f in pii})))
    return IngestionResult("ALLOW", text, (), ())
