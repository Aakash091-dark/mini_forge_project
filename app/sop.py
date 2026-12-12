import asyncio
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import aiofiles


@dataclass(frozen=True)
class SOP:
    sop_id: str
    title: str
    text: str


class SOPLibrary:
    def __init__(self, documents: list[SOP]):
        self.documents = documents
        self._terms = [
            Counter(re.findall(r"[a-z0-9]+", f"{sop.title} {sop.text}".lower()))
            for sop in self.documents
        ]
        self._document_frequency: Counter[str] = Counter(
            term for terms in self._terms for term in terms
        )
        self._vectors = [self._tfidf(terms) for terms in self._terms]
        self._norms = [
            math.sqrt(sum(weight * weight for weight in vector.values()))
            for vector in self._vectors
        ]

    @classmethod
    async def from_directory(cls, directory: Path) -> "SOPLibrary":
        paths = await asyncio.to_thread(lambda: sorted(directory.glob("*.md")))
        contents = await asyncio.gather(
            *(cls._read_sop(path) for path in paths)
        )
        documents = [document for document in contents if document is not None]
        return cls(documents)

    @staticmethod
    async def _read_sop(path: Path) -> SOP | None:
        async with aiofiles.open(path, encoding="utf-8") as stream:
            text = await stream.read()
            status_match = re.search(r"(?m)^status:\s*(\w+)\s*$", text)
            if not status_match or status_match.group(1).lower() != "approved":
                return None
            body = re.sub(r"\A---\s*\n.*?\n---\s*\n", "", text, count=1, flags=re.S)
            header = re.search(r"(?m)^#\s*(SOP-\d+):?\s*(.*)$", body)
            if not header:
                return None
            return SOP(header.group(1), header.group(2).strip(), body)

    def search(self, query: str, limit: int = 3) -> list[SOP]:
        query_terms = Counter(
            term for term in re.findall(r"[a-z0-9]+", query.lower()) if len(term) > 2
        )
        query_vector = self._tfidf(query_terms)
        query_norm = math.sqrt(sum(weight * weight for weight in query_vector.values()))
        ranked: list[tuple[float, SOP]] = []
        for index, sop in enumerate(self.documents):
            dot = sum(
                weight * self._vectors[index].get(term, 0.0)
                for term, weight in query_vector.items()
            )
            norm = query_norm * self._norms[index]
            score = dot / norm if norm else 0.0
            if score:
                ranked.append((score, sop))
        ranked.sort(key=lambda item: (-item[0], item[1].sop_id))
        return [sop for _, sop in ranked[:limit]]

    def _tfidf(self, terms: Counter[str]) -> dict[str, float]:
        document_count = len(self.documents)
        return {
            term: (1 + math.log(count))
            * (math.log((document_count + 1) / (self._document_frequency[term] + 1)) + 1)
            for term, count in terms.items()
        }

    def by_category(self, category: str) -> SOP | None:
        expected = CATEGORY_SOP.get(category)
        return next((sop for sop in self.documents if sop.sop_id == expected), None)


CATEGORY_SOP = {
    "missing_or_invalid_info": "SOP-101",
    "authorization_missing": "SOP-102",
    "timely_filing": "SOP-103",
    "medical_necessity": "SOP-104",
    "duplicate_claim": "SOP-105",
    "coverage_terminated": "SOP-106",
}
CATEGORY_CARC = {
    "16": "missing_or_invalid_info",
    "197": "authorization_missing",
    "29": "timely_filing",
    "50": "medical_necessity",
    "18": "duplicate_claim",
    "27": "coverage_terminated",
}
VALID_CATEGORIES = set(CATEGORY_SOP) | {"unreadable"}
