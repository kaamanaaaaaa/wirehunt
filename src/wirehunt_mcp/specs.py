"""The specification library - the "R" in the proposal's spec-linked decoding.

A datasheet is hundreds of pages and the answer to "what is 0xFF in byte 3" is
one paragraph of it. This module ingests PDF and Markdown, splits it into
citable chunks, and retrieves the handful of chunks that bear on a query using
BM25. No embedding model, no vector database, no network call: retrieval has to
work on a maintenance laptop on a factory floor with no internet, and lexical
search over a single datasheet is genuinely competitive there - the query terms
(``0x21``, ``CRC``, ``sensor fault``) are the document's own vocabulary.

Japanese datasheets are a first-class case. The tokenizer emits character
bigrams for CJK runs, so a query in Japanese matches Japanese text without a
morphological analyser.
"""

from __future__ import annotations

import math
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wirehunt_mcp.config import Settings, get_settings
from wirehunt_mcp.models import SpecChunk

TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".rst", ".text"}
PDF_SUFFIXES = {".pdf"}
SUPPORTED_SUFFIXES = TEXT_SUFFIXES | PDF_SUFFIXES

#: Runs of hiragana, katakana, CJK ideographs (plus extension A) and
#: compatibility ideographs - the scripts a Japanese datasheet is written in.
_CJK_RUN = re.compile("[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+")
_WORD = re.compile(r"[a-z0-9_]+")
_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_BM25_K1 = 1.5
_BM25_B = 0.75


class SpecError(RuntimeError):
    """Anything the caller can fix: bad path, unsupported format, too large."""


# --------------------------------------------------------------------------
# tokenisation
# --------------------------------------------------------------------------
def tokenize(text: str) -> list[str]:
    """Split text into search terms, handling hex, English and CJK.

    Hex is normalised so that ``0x21``, ``21h`` and ``0X21`` all become the
    single term ``21`` - otherwise a query written the way the engineer types it
    would miss the datasheet that writes it the other way.
    """
    lowered = text.lower()
    tokens: list[str] = []

    for match in _WORD.finditer(lowered):
        token = match.group(0)
        if token.startswith("0x") and len(token) > 2:
            token = token[2:]
        elif len(token) > 2 and token.endswith("h") and _is_hexish(token[:-1]):
            token = token[:-1]
        if _is_hexish(token):
            # 0x02, 02 and 2 all have to land on the same term.
            token = token.lstrip("0") or "0"
        tokens.append(token)

    # CJK has no spaces. Character bigrams are the standard cheap substitute
    # for morphological segmentation and are what lexical search engines fall
    # back to; they let a Japanese query match a Japanese datasheet with no
    # extra dependency.
    for run in _CJK_RUN.findall(lowered):
        if len(run) == 1:
            tokens.append(run)
        else:
            tokens.extend(run[i : i + 2] for i in range(len(run) - 1))
    return tokens


def _is_hexish(token: str) -> bool:
    return len(token) <= 8 and all(character in "0123456789abcdef" for character in token)


# --------------------------------------------------------------------------
# loading
# --------------------------------------------------------------------------
def _read_pdf(path: Path) -> list[tuple[int, str]]:
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - import shim
        raise SpecError(
            "reading PDF specifications needs pypdf: pip install 'wirehunt-mcp[pdf]'"
        ) from exc

    try:
        reader = PdfReader(str(path))
    except Exception as exc:
        raise SpecError(f"cannot open {path.name} as a PDF: {exc}") from exc

    pages: list[tuple[int, str]] = []
    for number, page in enumerate(reader.pages, start=1):
        try:
            text = page.extract_text() or ""
        except Exception:
            text = ""
        if text.strip():
            pages.append((number, text))

    if not pages:
        raise SpecError(
            f"{path.name} yielded no extractable text. It is probably a scanned document; "
            "run OCR over it first, or convert the relevant pages to Markdown."
        )
    return pages


def _chunk_text(text: str, *, chunk_chars: int, page: int | None = None) -> list[tuple[str, str, int | None]]:
    """Split into ``(heading, body, page)``, respecting Markdown headings."""
    sections: list[tuple[str, list[str]]] = [("", [])]
    for line in text.splitlines():
        heading = _HEADING.match(line)
        if heading:
            sections.append((heading.group(2).strip(), []))
        else:
            sections[-1][1].append(line)

    chunks: list[tuple[str, str, int | None]] = []
    for heading, lines in sections:
        body = "\n".join(lines).strip()
        if not body:
            if heading:
                chunks.append((heading, heading, page))
            continue
        if len(body) <= chunk_chars:
            chunks.append((heading, body, page))
            continue
        # Long section: split on blank lines, packing paragraphs up to the limit
        # so a table or a register description is not cut in half.
        buffer: list[str] = []
        size = 0
        for paragraph in re.split(r"\n\s*\n", body):
            if size + len(paragraph) > chunk_chars and buffer:
                chunks.append((heading, "\n\n".join(buffer).strip(), page))
                buffer, size = [], 0
            buffer.append(paragraph)
            size += len(paragraph)
        if buffer:
            chunks.append((heading, "\n\n".join(buffer).strip(), page))
    return [chunk for chunk in chunks if chunk[1].strip()]


# --------------------------------------------------------------------------
# library
# --------------------------------------------------------------------------
@dataclass
class SpecDocument:
    name: str
    source: str
    chunks: list[SpecChunk] = field(default_factory=list)
    pages: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source": self.source,
            "chunks": len(self.chunks),
            "characters": sum(len(chunk.text) for chunk in self.chunks),
            **({"pages": self.pages} if self.pages else {}),
        }


class SpecLibrary:
    """In-memory, BM25-searchable collection of device specifications."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._documents: dict[str, SpecDocument] = {}
        self._lock = threading.Lock()
        # BM25 state, rebuilt whenever a document is added or removed.
        self._postings: list[tuple[SpecChunk, Counter[str], int]] = []
        self._document_frequency: Counter[str] = Counter()
        self._average_length = 0.0

    # -- ingestion ------------------------------------------------------
    def add_file(self, path: str | Path, name: str | None = None) -> SpecDocument:
        resolved = Path(path).expanduser().resolve()
        if not resolved.exists() or not resolved.is_file():
            raise SpecError(f"no such file: {resolved}")

        suffix = resolved.suffix.lower()
        if suffix not in SUPPORTED_SUFFIXES:
            raise SpecError(
                f"{resolved.name} has an unsupported extension. Specifications must be "
                f"one of: {', '.join(sorted(SUPPORTED_SUFFIXES))}."
            )

        # When the operator pins a spec directory, nothing outside it can be
        # indexed - that is the difference between a document tool and an
        # arbitrary file reader an agent could aim anywhere.
        spec_dir = self._settings.spec_dir
        if spec_dir is not None:
            root = spec_dir.expanduser().resolve()
            if not resolved.is_relative_to(root):
                raise SpecError(
                    f"{resolved} is outside the configured WIREHUNT_SPEC_DIR ({root}). "
                    "Copy the specification into that directory to index it."
                )

        size = resolved.stat().st_size
        if size > self._settings.max_spec_bytes:
            raise SpecError(
                f"{resolved.name} is {size / 1e6:.1f} MB, over the "
                f"{self._settings.max_spec_bytes / 1e6:.1f} MB limit "
                "(raise WIREHUNT_MAX_SPEC_BYTES, or extract the relevant chapter)."
            )

        document_name = name or resolved.stem
        chunk_chars = self._settings.spec_chunk_chars
        chunks: list[SpecChunk] = []
        pages: int | None = None

        if suffix in PDF_SUFFIXES:
            page_texts = _read_pdf(resolved)
            pages = len(page_texts)
            for page_number, text in page_texts:
                for heading, body, _ in _chunk_text(text, chunk_chars=chunk_chars, page=page_number):
                    chunks.append(
                        SpecChunk(document_name, len(chunks), heading, body, page=page_number)
                    )
        else:
            text = resolved.read_text(encoding="utf-8", errors="replace")
            for heading, body, _ in _chunk_text(text, chunk_chars=chunk_chars):
                chunks.append(SpecChunk(document_name, len(chunks), heading, body))

        if not chunks:
            raise SpecError(f"{resolved.name} contained no indexable text")

        document = SpecDocument(document_name, str(resolved), chunks, pages)
        self._install(document)
        return document

    def add_text(self, name: str, text: str) -> SpecDocument:
        """Index a specification the user pasted rather than saved to disk."""
        if not text.strip():
            raise SpecError("the specification text is empty")
        chunks = [
            SpecChunk(name, index, heading, body)
            for index, (heading, body, _) in enumerate(
                _chunk_text(text, chunk_chars=self._settings.spec_chunk_chars)
            )
        ]
        if not chunks:
            raise SpecError("the specification text produced no indexable chunks")
        document = SpecDocument(name, "inline text", chunks)
        self._install(document)
        return document

    def load_spec_dir(self) -> list[SpecDocument]:
        """Index everything in ``WIREHUNT_SPEC_DIR`` at startup."""
        spec_dir = self._settings.spec_dir
        if spec_dir is None or not spec_dir.exists():
            return []
        loaded: list[SpecDocument] = []
        for path in sorted(spec_dir.rglob("*")):
            if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES:
                try:
                    loaded.append(self.add_file(path))
                except SpecError:
                    continue  # a broken file must not stop the server booting
        return loaded

    def remove(self, name: str) -> bool:
        with self._lock:
            existed = self._documents.pop(name, None) is not None
        if existed:
            self._reindex()
        return existed

    def _install(self, document: SpecDocument) -> None:
        with self._lock:
            self._documents[document.name] = document
        self._reindex()

    def _reindex(self) -> None:
        with self._lock:
            postings: list[tuple[SpecChunk, Counter[str], int]] = []
            document_frequency: Counter[str] = Counter()
            for document in self._documents.values():
                for chunk in document.chunks:
                    terms = tokenize(f"{chunk.heading}\n{chunk.text}")
                    counts = Counter(terms)
                    postings.append((chunk, counts, len(terms)))
                    document_frequency.update(counts.keys())
            self._postings = postings
            self._document_frequency = document_frequency
            self._average_length = (
                sum(length for _, _, length in postings) / len(postings) if postings else 0.0
            )

    # -- retrieval ------------------------------------------------------
    def search(self, query: str, *, top_k: int = 5, spec: str | None = None) -> list[tuple[SpecChunk, float]]:
        """BM25 search. Returns ``(chunk, score)`` best first."""
        with self._lock:
            postings = list(self._postings)
            document_frequency = self._document_frequency
            average_length = self._average_length
            total = len(postings)

        terms = tokenize(query)
        if not terms or total == 0:
            return []

        scored: list[tuple[SpecChunk, float]] = []
        for chunk, counts, length in postings:
            if spec is not None and chunk.spec_name != spec:
                continue
            score = 0.0
            for term in set(terms):
                frequency = counts.get(term, 0)
                if not frequency:
                    continue
                appearances = document_frequency.get(term, 0)
                idf = math.log(1 + (total - appearances + 0.5) / (appearances + 0.5))
                denominator = frequency + _BM25_K1 * (
                    1 - _BM25_B + _BM25_B * (length / average_length if average_length else 1)
                )
                score += idf * (frequency * (_BM25_K1 + 1)) / denominator
            if score > 0:
                scored.append((chunk, round(score, 4)))

        scored.sort(key=lambda item: -item[1])
        return scored[:top_k]

    # -- introspection --------------------------------------------------
    def documents(self) -> list[SpecDocument]:
        with self._lock:
            return list(self._documents.values())

    def get(self, name: str) -> SpecDocument | None:
        with self._lock:
            return self._documents.get(name)

    def is_empty(self) -> bool:
        with self._lock:
            return not self._documents


def hex_query_terms(payload: bytes, *, limit: int = 8) -> list[str]:
    """Search terms worth trying for a frame, in the notation datasheets use.

    A datasheet writes the same byte as ``0x21``, ``21H`` or ``33`` depending on
    the vendor, so a frame lookup should ask for all of them.
    """
    terms: list[str] = []
    for byte in payload[:limit]:
        terms.extend([f"0x{byte:02X}", f"{byte:02X}H", str(byte)])
    return terms
