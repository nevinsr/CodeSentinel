"""CPU FAISS index builder and retriever for OWASP Top 10 and MITRE CWE guides."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

from src.config_loader import PROJECT_ROOT, load_config

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _chunk_markdown(
    text: str,
    source_file: str,
    chunk_words: int = 300,
    overlap_words: int = 40,
) -> list[dict[str, Any]]:
    """Split markdown text into ~400-token word-bounded chunks preserving CWE header."""
    lines = text.splitlines()
    title = lines[0].lstrip("#").strip() if lines else source_file
    cwe_match = _CWE_RE.search(title) or _CWE_RE.search(source_file)
    cwe_tag = cwe_match.group(0).upper() if cwe_match else "GENERAL"

    words = text.split()
    if len(words) <= chunk_words:
        return [
            {
                "chunk_id": f"{source_file}::0",
                "source_file": source_file,
                "cwe": cwe_tag,
                "title": title,
                "text": text.strip(),
            }
        ]

    chunks: list[dict[str, Any]] = []
    step = max(50, chunk_words - overlap_words)
    idx = 0
    for start in range(0, len(words), step):
        slice_words = words[start : start + chunk_words]
        chunk_body = " ".join(slice_words).strip()
        if start > 0 and title not in chunk_body:
            chunk_body = f"# {title}\n{chunk_body}"
        chunks.append(
            {
                "chunk_id": f"{source_file}::{idx}",
                "source_file": source_file,
                "cwe": cwe_tag,
                "title": title,
                "text": chunk_body,
            }
        )
        idx += 1
        if start + chunk_words >= len(words):
            break
    return chunks


class SecurityKnowledgeIndex:
    """Builds and queries a CPU-only FAISS index over OWASP/CWE Python mitigation docs."""

    def __init__(
        self,
        guides_dir: str | Path | None = None,
        index_dir: str | Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        cfg = config or load_config()
        paths_cfg = cfg.get("paths", {})
        rag_cfg = cfg.get("rag_patcher", {})

        kb_root = PROJECT_ROOT / paths_cfg.get("knowledge_base_dir", "data/knowledge_base")
        self.guides_dir = Path(guides_dir) if guides_dir else kb_root / "owasp_cwe_guides"
        self.index_dir = (
            Path(index_dir)
            if index_dir
            else PROJECT_ROOT / paths_cfg.get("rag_index_dir", "models/rag_index")
        )
        self.embedding_model_name = str(
            rag_cfg.get("embedding_model", "sentence-transformers/all-MiniLM-L6-v2")
        )
        self.default_top_k = int(rag_cfg.get("top_k_docs", 3))
        self.chunk_words = max(120, int(rag_cfg.get("chunk_size_tokens", 400) * 0.75))

        self.index_path = self.index_dir / "owasp_cwe.faiss"
        self.meta_path = self.index_dir / "chunks_meta.json"

        self._embedder: SentenceTransformer | None = None
        self._index: faiss.Index | None = None
        self._chunks: list[dict[str, Any]] = []

    def _get_embedder(self) -> SentenceTransformer:
        if self._embedder is None:
            # Force CPU so GTX 1650 VRAM stays untouched for UniXcoder / Ollama.
            self._embedder = SentenceTransformer(self.embedding_model_name, device="cpu")
        return self._embedder

    def build_index(self) -> dict[str, Any]:
        """Chunk OWASP/CWE markdown guides, embed on CPU, and persist FAISS index."""
        self.index_dir.mkdir(parents=True, exist_ok=True)
        md_files = sorted(self.guides_dir.glob("*.md"))
        if not md_files:
            raise FileNotFoundError(f"No OWASP/CWE markdown guides found in {self.guides_dir}")

        chunks: list[dict[str, Any]] = []
        for md_path in md_files:
            text = md_path.read_text(encoding="utf-8")
            chunks.extend(
                _chunk_markdown(text, md_path.name, chunk_words=self.chunk_words)
            )

        embedder = self._get_embedder()
        texts = [c["text"] for c in chunks]
        embeddings = embedder.encode(
            texts,
            batch_size=16,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        ).astype(np.float32)

        dim = int(embeddings.shape[1])
        index = faiss.IndexFlatIP(dim)
        index.add(embeddings)

        faiss.write_index(index, str(self.index_path))
        self.meta_path.write_text(json.dumps(chunks, indent=2), encoding="utf-8")

        self._index = index
        self._chunks = chunks
        return {
            "guide_files": len(md_files),
            "total_chunks": len(chunks),
            "embedding_dim": dim,
            "index_path": str(self.index_path),
        }

    def load(self) -> None:
        """Load persisted FAISS index and chunk metadata (building if absent)."""
        if not self.index_path.exists() or not self.meta_path.exists():
            self.build_index()
            return
        self._index = faiss.read_index(str(self.index_path))
        self._chunks = json.loads(self.meta_path.read_text(encoding="utf-8"))

    def retrieve(
        self,
        query: str,
        cwe_hint: str | None = None,
        top_k: int | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve top-k OWASP/CWE mitigation chunks with optional CWE boost."""
        if self._index is None or not self._chunks:
            self.load()

        k = top_k or self.default_top_k
        embedder = self._get_embedder()
        q_vec = embedder.encode(
            [query],
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        ).astype(np.float32)

        search_k = min(len(self._chunks), max(k * 3, 6))
        scores, indices = self._index.search(q_vec, search_k)

        norm_hint = None
        if cwe_hint:
            m = _CWE_RE.search(str(cwe_hint))
            norm_hint = m.group(0).upper() if m else None

        candidates: list[dict[str, Any]] = []
        for score, idx in zip(scores[0], indices[0]):
            if idx < 0 or idx >= len(self._chunks):
                continue
            chunk = dict(self._chunks[idx])
            base_score = float(score)
            bonus = 0.20 if (norm_hint and chunk.get("cwe") == norm_hint) else 0.0
            chunk["score"] = round(base_score + bonus, 4)
            candidates.append(chunk)

        candidates.sort(key=lambda item: item["score"], reverse=True)
        return candidates[:k]

