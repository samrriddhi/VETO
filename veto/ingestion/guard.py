"""Bounded extraction with PDF rendering hints and DOCX hidden-run checks."""

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
import unicodedata
from zipfile import ZipFile
from veto.detectors.pii import redact_pii
from veto.detectors.rules import detect_rules

ALLOWED = {".txt", ".md", ".pdf", ".docx"}
MAX_BYTES = 3 * 1024 * 1024
MAX_CHARS = 100_000


@dataclass(frozen=True)
class IngestionResult:
    decision: str
    text: str
    reasons: tuple[str, ...]
    pii_categories: tuple[str, ...]


def _extract(filename: str, data: bytes) -> tuple[str, set[str]]:
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED or not 0 < len(data) <= MAX_BYTES:
        raise ValueError("Unsupported or oversized input")
    flags = set()
    if suffix in {".txt", ".md"}:
        return data.decode("utf-8-sig"), flags
    if suffix == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted or len(reader.pages) > 40:
            raise ValueError("Encrypted or oversized PDF")
        pages = []
        for page in reader.pages:
            stack = []
            state = {"white": False, "hidden": False}

            def operator(op, args, cm, tm):
                if op == b"q":
                    stack.append(state.copy())
                if op == b"Q" and stack:
                    state.update(stack.pop())
                if op in (b"g", b"rg"):
                    state["white"] = all(float(x) > 0.94 for x in args)
                if op == b"k":
                    state["white"] = all(float(x) < 0.06 for x in args)
                if op == b"Tr":
                    state["hidden"] = int(args[0]) in {3, 7}
                if op in (b"Tj", b"TJ", b"'", b'"') and any(state.values()):
                    flags.add("pdf_hidden_text")

            def visit(txt, cm, tm, font, size):
                if txt.strip() and abs(size * cm[3] * tm[3]) < 4:
                    flags.add("pdf_tiny_text")

            content = (
                page.extract_text(visitor_operand_before=operator, visitor_text=visit)
                or ""
            )
            if not content.strip():
                flags.add("unreadable_page")
            pages.append(content)
            if sum(map(len, pages)) > MAX_CHARS:
                raise ValueError("PDF too long")
        return "\n".join(pages), flags
    from docx import Document

    with ZipFile(BytesIO(data)) as z:
        if (
            len(z.infolist()) > 500
            or sum(x.file_size for x in z.infolist()) > 12_000_000
        ):
            raise ValueError("Oversized DOCX")
    doc = Document(BytesIO(data))
    paragraphs = list(doc.paragraphs)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                paragraphs.extend(cell.paragraphs)
    for section in doc.sections:
        paragraphs.extend(section.header.paragraphs + section.footer.paragraphs)
    for p in paragraphs:
        for run in p.runs:
            font = run.font
            if (
                font.hidden
                or (font.size and font.size.pt < 4)
                or str(font.color.rgb) == "FFFFFF"
            ):
                flags.add("docx_hidden_text")
    return "\n".join(p.text for p in paragraphs), flags


def extract_document(filename: str, data: bytes) -> str:
    return _extract(filename, data)[0]


def guard_document(
    filename: str, data: bytes, blocked_phrases: list[str] | None = None
) -> IngestionResult:
    try:
        text, flags = _extract(filename, data)
        text = unicodedata.normalize("NFKC", text)
        if len(text) > MAX_CHARS or "\x00" in text:
            raise ValueError
    except Exception as exc:
        raise ValueError("Invalid, unsupported or oversized document") from exc
    if not text.strip():
        flags.add("no_readable_text")
    flags.update(detect_rules(text, blocked_phrases).matched_rules)
    safe, findings = redact_pii(text)
    kinds = tuple(f.kind for f in findings)
    if flags:
        return IngestionResult("QUARANTINE", "", tuple(sorted(flags)), kinds)
    return IngestionResult(
        "SANITIZE" if kinds else "ALLOW",
        safe,
        ("pii_detected",) if kinds else (),
        kinds,
    )
