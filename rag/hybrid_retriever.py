"""Hybrid BM25 + TF-IDF Cosine Vector Retriever with Reciprocal Rank Fusion (RRF).

Retrieval pipeline:
  - Lexical BM25 scoring for exact IDs, acronyms, and policy terms
  - Dense-style TF-IDF cosine similarity for semantic term overlap
  - Reciprocal Rank Fusion (RRF) combining both rankings
  - Hard ACL filtering (public vs. internal) enforced at retrieval time
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    access_level: str  # "public" | "internal"
    tags: tuple[str, ...]
    content: str


@dataclass
class SearchHit:
    doc: Document
    rrf_score: float
    bm25_score: float
    vector_score: float

    def to_dict(self) -> dict:
        return {
            "id": self.doc.id,
            "title": self.doc.title,
            "access_level": self.doc.access_level,
            "tags": list(self.doc.tags),
            "content": self.doc.content,
            "scores": {
                "rrf": round(self.rrf_score, 5),
                "bm25": round(self.bm25_score, 4),
                "vector": round(self.vector_score, 4),
            },
        }


class HybridRetriever:
    """Zero-external-API hybrid BM25 + TF-IDF cosine retriever with ACL enforcement."""

    def __init__(self, corpus_path: Path | str | None = None, k1: float = 1.5, b: float = 0.75) -> None:
        root = Path(__file__).resolve().parent.parent
        self.corpus_path = Path(corpus_path) if corpus_path else root / "data" / "docs.json"
        self.k1 = k1
        self.b = b
        self.documents: list[Document] = self._load_corpus()
        self._doc_by_id: dict[str, Document] = {d.id: d for d in self.documents}
        self._build_index()

    def _load_corpus(self) -> list[Document]:
        with self.corpus_path.open("r", encoding="utf-8") as f:
            raw = json.load(f)
        return [
            Document(
                id=item["id"],
                title=item["title"],
                access_level=item["access_level"],
                tags=tuple(item.get("tags", [])),
                content=item["content"],
            )
            for item in raw
        ]

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return re.findall(r"[a-z0-9]+", text.lower())

    def _build_index(self) -> None:
        self._doc_tokens: list[list[str]] = []
        self._doc_tfs: list[Counter[str]] = []
        self._df: Counter[str] = Counter()

        for doc in self.documents:
            full_text = f"{doc.title} {' '.join(doc.tags)} {doc.content}"
            tokens = self._tokenize(full_text)
            self._doc_tokens.append(tokens)
            tf = Counter(tokens)
            self._doc_tfs.append(tf)
            for term in tf:
                self._df[term] += 1

        self._n = len(self.documents)
        self._avgdl = (sum(len(t) for t in self._doc_tokens) / self._n) if self._n else 1.0

        # Precompute TF-IDF vectors & norms for cosine similarity
        self._idf: dict[str, float] = {
            term: math.log((self._n + 1) / (df + 1)) + 1.0 for term, df in self._df.items()
        }
        self._tfidf_vecs: list[dict[str, float]] = []
        self._tfidf_norms: list[float] = []
        for tf in self._doc_tfs:
            vec = {term: (1.0 + math.log(cnt)) * self._idf[term] for term, cnt in tf.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._tfidf_vecs.append(vec)
            self._tfidf_norms.append(norm)

    def _bm25_score(self, query_tokens: list[str], doc_idx: int) -> float:
        tf = self._doc_tfs[doc_idx]
        dl = len(self._doc_tokens[doc_idx])
        score = 0.0
        for term in query_tokens:
            if term not in tf:
                continue
            df = self._df[term]
            idf = math.log(1.0 + (self._n - df + 0.5) / (df + 0.5))
            freq = tf[term]
            denom = freq + self.k1 * (1.0 - self.b + self.b * dl / self._avgdl)
            score += idf * (freq * (self.k1 + 1.0)) / denom
        return score

    def _cosine_score(self, query_tokens: list[str], doc_idx: int) -> float:
        q_tf = Counter(query_tokens)
        q_vec = {
            term: (1.0 + math.log(cnt)) * self._idf.get(term, 0.0)
            for term, cnt in q_tf.items()
            if term in self._idf
        }
        q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
        if q_norm == 0.0:
            return 0.0
        d_vec = self._tfidf_vecs[doc_idx]
        dot = sum(qv * d_vec.get(term, 0.0) for term, qv in q_vec.items())
        return dot / (q_norm * self._tfidf_norms[doc_idx])

    def get_by_id(self, doc_id: str, allowed_levels: Iterable[str] = ("public",)) -> Document | None:
        doc = self._doc_by_id.get(doc_id)
        if doc and doc.access_level in set(allowed_levels):
            return doc
        return None

    def search(
        self,
        query: str,
        allowed_levels: Iterable[str] = ("public",),
        top_k: int = 3,
        rrf_k: int = 60,
    ) -> list[SearchHit]:
        levels = set(allowed_levels)
        query_tokens = self._tokenize(query)
        if not query_tokens:
            return []

        eligible_indices = [i for i, d in enumerate(self.documents) if d.access_level in levels]
        bm25_scores = {i: self._bm25_score(query_tokens, i) for i in eligible_indices}
        vec_scores = {i: self._cosine_score(query_tokens, i) for i in eligible_indices}

        bm25_rank = {
            i: rank
            for rank, i in enumerate(
                sorted(eligible_indices, key=lambda idx: bm25_scores[idx], reverse=True),
                start=1,
            )
        }
        vec_rank = {
            i: rank
            for rank, i in enumerate(
                sorted(eligible_indices, key=lambda idx: vec_scores[idx], reverse=True),
                start=1,
            )
        }

        hits: list[SearchHit] = []
        for i in eligible_indices:
            if bm25_scores[i] == 0.0 and vec_scores[i] == 0.0:
                continue
            rrf = (1.0 / (rrf_k + bm25_rank[i])) + (1.0 / (rrf_k + vec_rank[i]))
            hits.append(
                SearchHit(
                    doc=self.documents[i],
                    rrf_score=rrf,
                    bm25_score=bm25_scores[i],
                    vector_score=vec_scores[i],
                )
            )

        hits.sort(key=lambda h: h.rrf_score, reverse=True)
        return hits[:top_k]
