"""Memory-safe streaming dataset builder for Python vulnerability-fix pairs."""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sqlite3
import textwrap
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

import pandas as pd

from src.analysis.ast_parser import PythonASTParser
from src.config_loader import PROJECT_ROOT, load_config

os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_GENERIC_CWES = {"UNKNOWN", "NVD-CWE-NOINFO", "NVD-CWE-OTHER", "NONE", ""}


def normalize_cwe(raw_cwe: Any) -> str:
    """Extract canonical CWE-XXX identifier or return UNKNOWN."""
    if raw_cwe is None:
        return "UNKNOWN"
    text = str(raw_cwe).strip()
    if not text or text.lower() == "nan":
        return "UNKNOWN"
    match = _CWE_RE.search(text)
    if match:
        return match.group(0).upper()
    upper = text.upper()
    if upper in {"NVD-CWE-NOINFO", "NVD-CWE-OTHER"}:
        return upper
    return "UNKNOWN"


def normalize_repo_id(repo_hint: Any, fallback_prefix: str = "misc") -> str:
    """Normalize a GitHub URL or dataset group ID into a clean repository identifier."""
    text = str(repo_hint or "").strip()
    if not text or text.lower() == "nan":
        return f"{fallback_prefix}::unknown"
    cleaned = text.rstrip("/").removesuffix(".git")
    if "github.com/" in cleaned:
        parts = cleaned.split("github.com/", 1)[1].split("/")
        if len(parts) >= 2:
            return f"{parts[0].lower()}/{parts[1].lower()}"
    if "_" in cleaned and fallback_prefix == "crossvul":
        return f"crossvul::{cleaned.split('_', 1)[0]}"
    return f"{fallback_prefix}::{cleaned.lower()}"


def _is_python_record(row: dict[str, Any]) -> bool:
    for key in ("language", "lang", "programming_language"):
        val = row.get(key)
        if val is not None and "python" in str(val).lower():
            return True
    for key in ("file_paths", "file_path", "filename", "path"):
        val = row.get(key)
        if val is not None and ".py" in str(val).lower():
            return True
    return False


class StreamingDatasetBuilder:
    """Streams Python CVE/CrossVul/GHSA records, strips comments, and enforces repo splits."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.cfg = config or load_config()
        paths_cfg = self.cfg.get("paths", {})
        dl_cfg = self.cfg.get("dl_engine", {})
        cwe_cfg = dl_cfg.get("cwe_head", {})

        self.raw_dir = PROJECT_ROOT / paths_cfg.get("raw_data_dir", "data/raw")
        self.processed_dir = PROJECT_ROOT / paths_cfg.get("processed_data_dir", "data/processed")
        self.dl_model_dir = PROJECT_ROOT / paths_cfg.get("dl_model_dir", "models/dl_detector")

        self.top_k_cwes = int(cwe_cfg.get("top_k_python_cwes", 5))
        self.other_label = str(cwe_cfg.get("other_label", "Other-CWE"))
        self.seed = int(self.cfg.get("project", {}).get("seed", 42))
        self.split_ratios = dl_cfg.get(
            "split_ratios", {"train": 0.70, "val": 0.15, "test": 0.15}
        )
        self.parser = PythonASTParser()

    def _extract_clean_pairs(
        self,
        vuln_code: str,
        fixed_code: str,
        repo_id: str,
        source: str,
        cwe_raw: str,
        cve_id: str | None = None,
        cvss_score: float | None = None,
        repo_url: str | None = None,
        commit_hash: str | None = None,
        max_unchanged_siblings: int = 2,
    ) -> list[dict[str, Any]]:
        """Extract AST-cleaned vulnerable/safe Python function or snippet pairs."""
        results: list[dict[str, Any]] = []
        if not vuln_code or not fixed_code:
            return results

        before_parsed = self.parser.parse_source(vuln_code, "before.py")
        after_parsed = self.parser.parse_source(fixed_code, "after.py")

        before_funcs = {fn.node_id: fn for fn in before_parsed.functions}
        after_funcs = {fn.node_id: fn for fn in after_parsed.functions}

        if before_funcs and after_funcs:
            unchanged_count = 0
            for nid, b_fn in before_funcs.items():
                a_fn = after_funcs.get(nid)
                if a_fn is None:
                    continue
                b_clean = b_fn.clean_code.strip()
                a_clean = a_fn.clean_code.strip()
                if not b_clean or not a_clean:
                    continue
                if b_clean != a_clean:
                    results.append(
                        self._make_record(
                            b_clean, 1, cwe_raw, repo_id, source, cve_id, cvss_score, repo_url, commit_hash
                        )
                    )
                    results.append(
                        self._make_record(
                            a_clean, 0, "SAFE", repo_id, source, cve_id, cvss_score, repo_url, commit_hash
                        )
                    )
                elif unchanged_count < max_unchanged_siblings and len(a_clean.splitlines()) >= 3:
                    unchanged_count += 1
                    results.append(
                        self._make_record(
                            a_clean, 0, "SAFE", repo_id, source, cve_id, cvss_score, repo_url, commit_hash
                        )
                    )
            if results:
                return results

        # Fallback for snippet-level commits (e.g., cvefixes hunk snippets without outer `def`).
        v_clean = self._clean_snippet_if_valid(vuln_code)
        f_clean = self._clean_snippet_if_valid(fixed_code)
        if v_clean and f_clean and v_clean != f_clean:
            results.append(
                self._make_record(
                    v_clean, 1, cwe_raw, repo_id, source, cve_id, cvss_score, repo_url, commit_hash
                )
            )
            results.append(
                self._make_record(
                    f_clean, 0, "SAFE", repo_id, source, cve_id, cvss_score, repo_url, commit_hash
                )
            )
        return results

    def _clean_snippet_if_valid(self, code: str) -> str | None:
        dedented = textwrap.dedent(code).strip()
        if len(dedented.splitlines()) < 3:
            return None
        parsed = self.parser.parse_source(dedented, "snippet.py")
        if parsed.has_syntax_errors:
            return None
        stripped = self.parser.strip_function_code(dedented).strip()
        if len(stripped.splitlines()) < 3:
            return None
        return stripped

    @staticmethod
    def _make_record(
        clean_code: str,
        label: int,
        cwe_raw: str,
        repo_id: str,
        source: str,
        cve_id: str | None,
        cvss_score: float | None,
        repo_url: str | None,
        commit_hash: str | None,
    ) -> dict[str, Any]:
        digest = hashlib.sha256(f"{label}::{clean_code}".encode("utf-8")).hexdigest()[:16]
        return {
            "sample_id": f"{source}_{digest}",
            "code_hash": hashlib.sha256(clean_code.encode("utf-8")).hexdigest(),
            "repo_id": repo_id,
            "source": source,
            "cve_id": cve_id,
            "cwe_raw": cwe_raw if label == 1 else "SAFE",
            "label": int(label),
            "clean_code": clean_code,
            "cvss_score": float(cvss_score) if cvss_score is not None else None,
            "repo_url": repo_url,
            "commit_hash": commit_hash,
        }

    def iter_local_raw_records(self) -> Iterator[dict[str, Any]]:
        """Stream Python vulnerability-fix pairs from local files in data/raw/ if present."""
        if not self.raw_dir.exists():
            return

        for db_path in sorted(self.raw_dir.glob("*.db")) + sorted(self.raw_dir.glob("*.sqlite")):
            yield from self._stream_cvefixes_sqlite(db_path)

        for jsonl_path in sorted(self.raw_dir.glob("*.jsonl")):
            with jsonl_path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict) and _is_python_record(row):
                        yield from self._records_from_generic_dict(row, source="local_jsonl")

        for json_path in sorted(self.raw_dir.glob("*.json")):
            try:
                payload = json.loads(json_path.read_text(encoding="utf-8", errors="ignore"))
            except json.JSONDecodeError:
                continue
            rows = payload if isinstance(payload, list) else payload.get("records", [])
            for row in rows:
                if isinstance(row, dict) and _is_python_record(row):
                    yield from self._records_from_generic_dict(row, source="local_json")

        for csv_path in sorted(self.raw_dir.glob("*.csv")):
            for chunk in pd.read_csv(csv_path, chunksize=500):
                for row in chunk.to_dict(orient="records"):
                    if _is_python_record(row):
                        yield from self._records_from_generic_dict(row, source="local_csv")

    def _stream_cvefixes_sqlite(self, db_path: Path) -> Iterator[dict[str, Any]]:
        conn = sqlite3.connect(str(db_path))
        try:
            cur = conn.cursor()
            tables = {
                r[0]
                for r in cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if not {"file_change", "commits", "fixes"}.issubset(tables):
                return
            query = """
                SELECT f.cve_id, c.repo_url, c.hash, fc.code_before, fc.code_after,
                       cc.cwe_id, cv.cvss3_base_score
                FROM file_change fc
                JOIN commits c ON fc.hash = c.hash
                JOIN fixes f ON c.hash = f.hash
                LEFT JOIN cwe_classification cc ON f.cve_id = cc.cve_id
                LEFT JOIN cve cv ON f.cve_id = cv.cve_id
                WHERE LOWER(COALESCE(fc.programming_language, '')) = 'python'
            """
            cur.execute(query)
            while True:
                batch = cur.fetchmany(250)
                if not batch:
                    break
                for cve_id, repo_url, commit_hash, before, after, cwe_id, cvss3 in batch:
                    cvss_val = None
                    try:
                        cvss_val = float(cvss3) if cvss3 not in (None, "", "nan") else None
                    except (TypeError, ValueError):
                        cvss_val = None
                    yield from self._extract_clean_pairs(
                        vuln_code=str(before or ""),
                        fixed_code=str(after or ""),
                        repo_id=normalize_repo_id(repo_url, "cvefixes"),
                        source="local_sqlite",
                        cwe_raw=normalize_cwe(cwe_id),
                        cve_id=cve_id,
                        cvss_score=cvss_val,
                        repo_url=repo_url,
                        commit_hash=commit_hash,
                    )
        finally:
            conn.close()

    def _records_from_generic_dict(
        self, row: dict[str, Any], source: str
    ) -> Iterator[dict[str, Any]]:
        vuln_code = str(row.get("vulnerable_code") or row.get("code_before") or "")
        fixed_code = str(
            row.get("fixed_code") or row.get("secure_code") or row.get("code_after") or ""
        )
        repo_hint = row.get("repo_url") or row.get("repository") or row.get("repo_id") or row.get("file_pair_id")
        cwe_raw = normalize_cwe(row.get("cwe_id") or row.get("cwe"))
        cvss_raw = row.get("cvss3_base_score") or row.get("cvss_score") or row.get("cvss2_base_score")
        cvss_val = None
        if cvss_raw not in (None, "", "nan"):
            try:
                cvss_val = float(cvss_raw)
            except (TypeError, ValueError):
                cvss_val = None
        yield from self._extract_clean_pairs(
            vuln_code=vuln_code,
            fixed_code=fixed_code,
            repo_id=normalize_repo_id(repo_hint, source),
            source=source,
            cwe_raw=cwe_raw,
            cve_id=row.get("cve_id"),
            cvss_score=cvss_val,
            repo_url=row.get("repo_url"),
            commit_hash=row.get("hash") or row.get("commit_hash"),
        )

    def iter_huggingface_records(
        self, max_per_source: int | None = None
    ) -> Iterator[dict[str, Any]]:
        """Stream Python vulnerability-fix pairs from public HuggingFace mirrors."""
        from datasets import load_dataset

        # 1. CrossVul full Python files (cleanest function-level before/after extraction).
        crossvul_count = 0
        ds_cross = load_dataset("hitoshura25/crossvul", split="train", streaming=True)
        for row in ds_cross:
            if str(row.get("language", "")).lower() != "python":
                continue
            pairs = self._extract_clean_pairs(
                vuln_code=str(row.get("vulnerable_code") or ""),
                fixed_code=str(row.get("fixed_code") or ""),
                repo_id=normalize_repo_id(row.get("file_pair_id"), "crossvul"),
                source="crossvul_hf",
                cwe_raw=normalize_cwe(row.get("cwe_id")),
            )
            for item in pairs:
                yield item
                crossvul_count += 1
                if max_per_source and crossvul_count >= max_per_source:
                    break
            if max_per_source and crossvul_count >= max_per_source:
                break

        # 2. CVEfixes Python commits (includes repo_url, commit hash, CVE & CVSS metadata).
        cvefixes_count = 0
        ds_cve = load_dataset("hitoshura25/cvefixes", split="train", streaming=True)
        for row in ds_cve:
            if str(row.get("language", "")).lower() != "python":
                continue
            cvss_raw = row.get("cvss3_base_score") or row.get("cvss2_base_score")
            cvss_val = float(cvss_raw) if cvss_raw not in (None, "", "nan") else None
            pairs = self._extract_clean_pairs(
                vuln_code=str(row.get("vulnerable_code") or ""),
                fixed_code=str(row.get("fixed_code") or ""),
                repo_id=normalize_repo_id(row.get("repo_url"), "cvefixes"),
                source="cvefixes_hf",
                cwe_raw=normalize_cwe(row.get("cwe_id")),
                cve_id=row.get("cve_id"),
                cvss_score=cvss_val,
                repo_url=row.get("repo_url"),
                commit_hash=row.get("hash"),
            )
            for item in pairs:
                yield item
                cvefixes_count += 1
                if max_per_source and cvefixes_count >= max_per_source:
                    break
            if max_per_source and cvefixes_count >= max_per_source:
                break

    @staticmethod
    def assign_repo_splits(
        records: list[dict[str, Any]],
        train_ratio: float = 0.70,
        val_ratio: float = 0.15,
        seed: int = 42,
    ) -> dict[str, list[dict[str, Any]]]:
        """Split records strictly at the repository level so zero repos cross split boundaries."""
        by_repo: dict[str, list[dict[str, Any]]] = {}
        for rec in records:
            by_repo.setdefault(rec["repo_id"], []).append(rec)

        repo_ids = sorted(by_repo.keys())
        rng = random.Random(seed)
        rng.shuffle(repo_ids)

        if len(repo_ids) < 3:
            raise ValueError(
                f"Need at least 3 distinct repositories for train/val/test split, found {len(repo_ids)}."
            )

        total_samples = len(records)
        target_train = total_samples * train_ratio
        target_val = total_samples * val_ratio

        # Reserve 1 repo each for val and test first (preferring repos with vulnerable samples)
        # to guarantee non-empty validation/test splits with valid PR-AUC evaluation.
        vuln_repos = [rid for rid in repo_ids if any(r["label"] == 1 for r in by_repo[rid])]
        if len(vuln_repos) >= 2:
            val_seed = vuln_repos[-1]
            test_seed = vuln_repos[-2]
            repo_ids.remove(val_seed)
            repo_ids.remove(test_seed)
            val_repos = [val_seed]
            test_repos = [test_seed]
        else:
            val_repos = [repo_ids.pop()]
            test_repos = [repo_ids.pop()]
        train_repos: list[str] = []

        train_cnt = 0
        val_cnt = len(by_repo[val_repos[0]])

        for rid in repo_ids:
            sz = len(by_repo[rid])
            if train_cnt < target_train or not train_repos:
                train_repos.append(rid)
                train_cnt += sz
            elif val_cnt < target_val:
                val_repos.append(rid)
                val_cnt += sz
            else:
                test_repos.append(rid)

        splits = {
            "train": [rec for rid in train_repos for rec in by_repo[rid]],
            "val": [rec for rid in val_repos for rec in by_repo[rid]],
            "test": [rec for rid in test_repos for rec in by_repo[rid]],
        }
        return splits

    def build_cwe_label_map(
        self, train_records: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Identify Top-5 specific Python CWEs in train split and map remaining to Other-CWE."""
        counts = Counter(
            rec["cwe_raw"]
            for rec in train_records
            if rec["label"] == 1 and rec["cwe_raw"] not in _GENERIC_CWES
        )
        top_5 = [cwe for cwe, _ in counts.most_common(self.top_k_cwes)]
        # Pad deterministically from config seed list only if smoke test has <5 unique CWEs.
        seed_cwes = self.cfg.get("dl_engine", {}).get(
            "cwe_head", {}
        ).get("seed_top_cwes", ["CWE-89", "CWE-78", "CWE-22", "CWE-502", "CWE-79"])
        for fallback_cwe in seed_cwes:
            if len(top_5) >= self.top_k_cwes:
                break
            if fallback_cwe not in top_5:
                top_5.append(fallback_cwe)

        id_to_label = {idx: cwe for idx, cwe in enumerate(top_5)}
        id_to_label[self.top_k_cwes] = self.other_label
        label_to_id = {label: idx for idx, label in id_to_label.items()}

        return {
            "top_5_cwes": top_5,
            "other_label": self.other_label,
            "id_to_label": {str(k): v for k, v in id_to_label.items()},
            "label_to_id": label_to_id,
            "train_cwe_counts": dict(counts.most_common()),
        }

    @staticmethod
    def apply_cwe_labels(
        records: list[dict[str, Any]], cwe_map: dict[str, Any]
    ) -> list[dict[str, Any]]:
        label_to_id: dict[str, int] = cwe_map["label_to_id"]
        other_label: str = cwe_map["other_label"]
        other_id = label_to_id[other_label]

        updated: list[dict[str, Any]] = []
        for rec in records:
            item = dict(rec)
            if item["label"] == 0:
                item["cwe_class"] = "SAFE"
                item["cwe_label"] = -100
            else:
                raw = item["cwe_raw"]
                if raw in label_to_id:
                    item["cwe_class"] = raw
                    item["cwe_label"] = label_to_id[raw]
                else:
                    item["cwe_class"] = other_label
                    item["cwe_label"] = other_id
            updated.append(item)
        return updated

    def build_and_save(
        self,
        max_samples: int | None = None,
        use_hf_streaming: bool = True,
    ) -> dict[str, Any]:
        """Run full streaming ingestion, deduplication, repo split, CWE mapping, and persistence."""
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        self.dl_model_dir.mkdir(parents=True, exist_ok=True)

        seen_code_hashes: set[str] = set()
        records: list[dict[str, Any]] = []

        def collect(stream: Iterator[dict[str, Any]]) -> None:
            for rec in stream:
                ch = rec["code_hash"]
                if ch in seen_code_hashes:
                    continue
                seen_code_hashes.add(ch)
                records.append(rec)
                if max_samples and len(records) >= max_samples:
                    break

        collect(self.iter_local_raw_records())
        if use_hf_streaming and (max_samples is None or len(records) < max_samples):
            per_source = (max_samples // 2 + 20) if max_samples else None
            collect(self.iter_huggingface_records(max_per_source=per_source))

        if not records:
            raise RuntimeError("No Python vulnerability-fix records were collected.")

        splits = self.assign_repo_splits(
            records,
            train_ratio=float(self.split_ratios.get("train", 0.70)),
            val_ratio=float(self.split_ratios.get("val", 0.15)),
            seed=self.seed,
        )

        cwe_map = self.build_cwe_label_map(splits["train"])
        label_map_path = self.dl_model_dir / "cwe_label_map.json"
        label_map_path.write_text(json.dumps(cwe_map, indent=2), encoding="utf-8")

        stats: dict[str, Any] = {
            "total_records": len(records),
            "cwe_label_map": cwe_map,
            "splits": {},
        }

        for split_name, split_rows in splits.items():
            labeled = self.apply_cwe_labels(split_rows, cwe_map)
            df = pd.DataFrame(labeled)
            parquet_path = self.processed_dir / f"{split_name}.parquet"
            jsonl_path = self.processed_dir / f"{split_name}.jsonl"
            df.to_parquet(parquet_path, index=False)
            df.to_json(jsonl_path, orient="records", lines=True)

            vuln_cnt = sum(1 for r in labeled if r["label"] == 1)
            safe_cnt = sum(1 for r in labeled if r["label"] == 0)
            unique_repos = len({r["repo_id"] for r in labeled})
            stats["splits"][split_name] = {
                "count": len(labeled),
                "vulnerable": vuln_cnt,
                "safe": safe_cnt,
                "unique_repos": unique_repos,
                "parquet": str(parquet_path),
            }

        return stats
