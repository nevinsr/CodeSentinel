"""Module 4 feature fusion builder over real Python CVE repositories."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import pandas as pd

from src.analysis.ast_parser import PythonASTParser
from src.analysis.call_graph import ScopedCallGraphBuilder
from src.config_loader import PROJECT_ROOT, load_config
from src.dl_engine.dataset_builder import normalize_cwe, normalize_repo_id
from src.dl_engine.predictor import VulnerabilityPredictor
from src.ingestion.git_forensics import FileGitMetrics, GitForensicsAnalyzer
from src.ingestion.repo_loader import RepoLoader, safe_rmtree
from src.ml_engine.threat_intel import OfflineThreatIntel

FEATURE_COLUMNS = [
    "dl_vuln_prob",
    "dl_cwe_id",
    "dl_cwe_conf",
    "is_reachable_from_entry",
    "shortest_entry_hops",
    "has_sensitive_sink",
    "ast_cyclomatic_complexity",
    "commits_30d",
    "churn_intensity",
    "unique_authors",
    "off_hours_ratio",
    "fix_keyword_ratio",
    "cwe_avg_cvss",
    "cwe_avg_epss",
    "in_cisa_kev_flag",
]

_HUNK_BEFORE_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+\d+(?:,\d+)?\s+@@")


def compute_deterministic_target(
    is_vulnerable: int,
    cvss: float,
    epss: float,
    is_reachable_from_entry: bool,
    shortest_entry_hops: int,
    commits_30d: int,
    off_hours_ratio: float,
    fix_keyword_ratio: float,
    config: dict[str, Any] | None = None,
) -> float:
    """Compute reproducible composite target Y in [0, 100] from threat, reachability, and churn."""
    if int(is_vulnerable) <= 0:
        return 0.0

    cfg = config or load_config()
    tf_cfg = cfg.get("ml_engine", {}).get("target_formula", {})
    weights = tf_cfg.get("weights", {"threat": 0.45, "reachability": 0.35, "churn": 0.20})
    t_weights = tf_cfg.get("threat_weights", {"epss": 0.60, "cvss_norm": 0.40})
    c_weights = tf_cfg.get(
        "churn_weights",
        {"commits_30d_norm": 0.40, "off_hours_ratio": 0.30, "fix_keyword_ratio": 0.30},
    )
    unreachable_floor = float(tf_cfg.get("unreachable_reach_score", 0.15))

    cvss_norm = min(1.0, max(0.0, float(cvss) / 10.0))
    epss_clamped = min(1.0, max(0.0, float(epss)))
    s_threat = min(
        1.0,
        max(0.0, float(t_weights["epss"]) * epss_clamped + float(t_weights["cvss_norm"]) * cvss_norm),
    )

    if is_reachable_from_entry and int(shortest_entry_hops) >= 0:
        s_reach = 1.0 / (1.0 + int(shortest_entry_hops))
    else:
        s_reach = unreachable_floor

    norm_commits_30d = min(1.0, max(0.0, float(commits_30d) / 10.0))
    s_churn = min(
        1.0,
        max(
            0.0,
            float(c_weights["commits_30d_norm"]) * norm_commits_30d
            + float(c_weights["off_hours_ratio"]) * float(off_hours_ratio)
            + float(c_weights["fix_keyword_ratio"]) * float(fix_keyword_ratio),
        ),
    )

    raw_score = 100.0 * (
        float(weights["threat"]) * s_threat
        + float(weights["reachability"]) * s_reach
        + float(weights["churn"]) * s_churn
    )
    return round(min(100.0, max(0.0, raw_score)), 4)


def _load_cwe_label_to_id(config: dict[str, Any]) -> dict[str, int]:
    dl_dir = PROJECT_ROOT / config.get("paths", {}).get("dl_model_dir", "models/dl_detector")
    map_path = dl_dir / "cwe_label_map.json"
    if map_path.exists():
        payload = json.loads(map_path.read_text(encoding="utf-8"))
        return {str(k): int(v) for k, v in payload.get("label_to_id", {}).items()}
    return {
        "CWE-89": 0,
        "CWE-78": 1,
        "CWE-22": 2,
        "CWE-502": 3,
        "CWE-79": 4,
        "Other-CWE": 5,
    }


def extract_fusion_rows(
    nodes: dict[str, dict[str, Any]],
    git_per_file: dict[str, FileGitMetrics],
    dl_predictions: dict[str, dict[str, Any]],
    threat_intel: OfflineThreatIntel,
    cwe_label_to_id: dict[str, int],
    repo_id: str = "unknown",
    split_tag: str = "live",
    ground_truth_by_node: dict[str, dict[str, Any]] | None = None,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Fuse AST call-graph, UniXcoder DL, Git churn, and offline threat intel per function."""
    cfg = config or load_config()
    rows: list[dict[str, Any]] = []
    gt_map = ground_truth_by_node or {}

    for node_id, node in nodes.items():
        file_path = str(node["file_path"])
        git_m = git_per_file.get(file_path)
        commits_30d = int(git_m.commits_30d) if git_m else 0
        churn_intensity = float(git_m.churn_intensity) if git_m else 0.0
        unique_authors = int(git_m.unique_authors) if git_m else 0
        off_hours_ratio = float(git_m.off_hours_commit_ratio) if git_m else 0.0
        fix_keyword_ratio = float(git_m.fix_keyword_ratio) if git_m else 0.0

        dl_pred = dl_predictions.get(node_id, {})
        dl_vuln_prob = float(dl_pred.get("vuln_prob", 0.0))
        pred_cwe = str(dl_pred.get("predicted_cwe", "Other-CWE"))
        dl_cwe_conf = float(dl_pred.get("cwe_confidence", 0.0))
        dl_cwe_id = int(cwe_label_to_id.get(pred_cwe, cwe_label_to_id.get("Other-CWE", 5)))

        is_reachable = bool(node.get("is_reachable_from_entry", False))
        hops = int(node.get("shortest_entry_hops", -1))
        has_sink = bool(node.get("has_sensitive_sink", False))
        complexity = int(node.get("cyclomatic_complexity", 1))

        # Use predicted CWE for feature lookup (so inference and training match distribution),
        # while target Y uses ground-truth CWE/CVSS when available.
        feat_cvss, feat_epss, feat_kev = threat_intel.lookup(pred_cwe)

        gt = gt_map.get(node_id, {})
        is_vuln = int(gt.get("is_vulnerable", 0))
        gt_cwe = str(gt.get("cwe_raw") or pred_cwe)
        gt_cvss_default, gt_epss, _ = threat_intel.lookup(gt_cwe)
        gt_cvss = float(gt.get("cvss_score")) if gt.get("cvss_score") is not None else gt_cvss_default

        target_y = compute_deterministic_target(
            is_vulnerable=is_vuln,
            cvss=gt_cvss,
            epss=gt_epss,
            is_reachable_from_entry=is_reachable,
            shortest_entry_hops=hops,
            commits_30d=commits_30d,
            off_hours_ratio=off_hours_ratio,
            fix_keyword_ratio=fix_keyword_ratio,
            config=cfg,
        )

        rows.append(
            {
                "repo_id": repo_id,
                "split": split_tag,
                "node_id": node_id,
                "file_path": file_path,
                "function_name": node.get("function_name"),
                "start_line": int(node.get("start_line", 0)),
                "end_line": int(node.get("end_line", 0)),
                "exact_attack_path": node.get("exact_attack_path", []),
                "matched_sinks": node.get("matched_sinks", []),
                "clean_code": node.get("clean_code", ""),
                "source_code": node.get("source_code", ""),
                "dl_vuln_prob": dl_vuln_prob,
                "dl_cwe_id": dl_cwe_id,
                "predicted_cwe": pred_cwe,
                "dl_cwe_conf": dl_cwe_conf,
                "is_reachable_from_entry": int(is_reachable),
                "shortest_entry_hops": hops,
                "has_sensitive_sink": int(has_sink),
                "ast_cyclomatic_complexity": complexity,
                "commits_30d": commits_30d,
                "churn_intensity": churn_intensity,
                "unique_authors": unique_authors,
                "off_hours_ratio": off_hours_ratio,
                "fix_keyword_ratio": fix_keyword_ratio,
                "cwe_avg_cvss": feat_cvss,
                "cwe_avg_epss": feat_epss,
                "in_cisa_kev_flag": feat_kev,
                "is_vulnerable": is_vuln,
                "gt_cwe": gt_cwe if is_vuln else "SAFE",
                "target_score": target_y,
            }
        )
    return rows


def _run_git_cmd(args: list[str], cwd: Path, timeout_sec: float) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GCM_INTERACTIVE": "never",
    }
    return subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        timeout=max(1.0, timeout_sec),
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def clone_parent_commit_with_timeout(
    repo_url: str,
    commit_hash: str,
    timeout_sec: float = 45.0,
) -> tuple[Path | None, dict[str, set[int]]]:
    """Clone repo at pre-fix parent commit~1 with strict timeout and return changed line map."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_m4_repo_"))
    deadline = time.monotonic() + timeout_sec

    try:
        _run_git_cmd(["git", "init"], tmp_dir, deadline - time.monotonic())
        _run_git_cmd(["git", "remote", "add", "origin", repo_url], tmp_dir, deadline - time.monotonic())
        _run_git_cmd(
            ["git", "fetch", "--depth", "60", "origin", commit_hash],
            tmp_dir,
            deadline - time.monotonic(),
        )
        parent_ref = f"{commit_hash}~1"
        _run_git_cmd(["git", "rev-parse", "--verify", parent_ref], tmp_dir, deadline - time.monotonic())

        diff_proc = _run_git_cmd(
            ["git", "diff", "-U0", parent_ref, commit_hash, "--", "*.py"],
            tmp_dir,
            deadline - time.monotonic(),
        )
        changed_lines_by_file = _parse_before_hunk_lines(diff_proc.stdout)

        _run_git_cmd(["git", "checkout", "-f", parent_ref], tmp_dir, deadline - time.monotonic())
        return tmp_dir, changed_lines_by_file
    except (subprocess.SubprocessError, OSError):
        safe_rmtree(tmp_dir)
        return None, {}


def _parse_before_hunk_lines(diff_text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("--- a/"):
            candidate = line[6:].strip()
            current_file = candidate if candidate.endswith(".py") else None
            if current_file:
                changed.setdefault(current_file, set())
        elif line.startswith("--- /dev/null"):
            current_file = None
        elif current_file and line.startswith("@@ "):
            match = _HUNK_BEFORE_RE.match(line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2) or "1")
                if count == 0:
                    changed[current_file].add(start)
                else:
                    changed[current_file].update(range(start, start + count))
    return changed


class RealRepoFusionBuilder:
    """Builds out-of-sample multi-file fusion features across 100-150 real Python CVE repos."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.cfg = config or load_config()
        paths_cfg = self.cfg.get("paths", {})
        ml_cfg = self.cfg.get("ml_engine", {})

        self.processed_dir = PROJECT_ROOT / paths_cfg.get("processed_data_dir", "data/processed")
        self.out_parquet = self.processed_dir / "ml_fusion_features.parquet"
        self.progress_json = self.processed_dir / "ml_fusion_progress.json"

        repo_range = ml_cfg.get("training_repo_subset_range", {})
        self.min_repos = int(repo_range.get("min_repos", 100))
        self.max_repos = int(repo_range.get("max_repos", 150))

        self.loader = RepoLoader(self.cfg)
        self.forensics = GitForensicsAnalyzer(self.cfg)
        self.parser = PythonASTParser()
        self.cg_builder = ScopedCallGraphBuilder(self.cfg)
        self.threat_intel = OfflineThreatIntel(config=self.cfg)
        self.cwe_label_to_id = _load_cwe_label_to_id(self.cfg)

    def gather_candidate_repos(self, target_repos: int = 125) -> list[dict[str, Any]]:
        """Collect out-of-sample Python CVE repos from val/test and held-out CVEfixes."""
        train_repos: set[str] = set()
        train_path = self.processed_dir / "train.parquet"
        if train_path.exists():
            train_df = pd.read_parquet(train_path, columns=["repo_id"])
            train_repos = set(train_df["repo_id"].astype(str).unique())

        candidates: dict[str, dict[str, Any]] = {}

        for split_name in ("val", "test"):
            sp_path = self.processed_dir / f"{split_name}.parquet"
            if not sp_path.exists():
                continue
            df = pd.read_parquet(sp_path)
            for row in df.to_dict(orient="records"):
                repo_url = row.get("repo_url")
                commit_hash = row.get("commit_hash")
                repo_id = str(row.get("repo_id", ""))
                if pd.isna(repo_url) or pd.isna(commit_hash) or not repo_url or not commit_hash or repo_id in train_repos:
                    continue
                if repo_id not in candidates:
                    candidates[repo_id] = {
                        "repo_id": repo_id,
                        "repo_url": str(repo_url),
                        "commit_hash": str(commit_hash),
                        "cve_id": row.get("cve_id"),
                        "cwe_raw": normalize_cwe(row.get("cwe_raw")),
                        "cvss_score": row.get("cvss_score"),
                        "split": "train_ml" if split_name == "val" else "test_ml",
                        "vuln_code_hashes": set(),
                    }
                if int(row.get("label", 0)) == 1 and row.get("code_hash"):
                    candidates[repo_id]["vuln_code_hashes"].add(str(row["code_hash"]))

        # Top up cleanly from hitoshura25/cvefixes excluding UniXcoder train repos.
        if len(candidates) < target_repos:
            from datasets import load_dataset

            ds = load_dataset("hitoshura25/cvefixes", split="train", streaming=True)
            for row in ds:
                if str(row.get("language", "")).lower() != "python":
                    continue
                repo_url = row.get("repo_url")
                commit_hash = row.get("hash")
                if not repo_url or not commit_hash:
                    continue
                repo_id = normalize_repo_id(repo_url, "cvefixes")
                if repo_id in train_repos or repo_id in candidates:
                    continue

                cvss_raw = row.get("cvss3_base_score") or row.get("cvss2_base_score")
                cvss_val = float(cvss_raw) if cvss_raw not in (None, "", "nan") else None
                split_tag = "train_ml" if len(candidates) % 5 != 0 else "test_ml"
                candidates[repo_id] = {
                    "repo_id": repo_id,
                    "repo_url": str(repo_url),
                    "commit_hash": str(commit_hash),
                    "cve_id": row.get("cve_id"),
                    "cwe_raw": normalize_cwe(row.get("cwe_id")),
                    "cvss_score": cvss_val,
                    "split": split_tag,
                    "vuln_code_hashes": set(),
                }
                if len(candidates) >= target_repos:
                    break

        return list(candidates.values())[:target_repos]

    def build_dataset(
        self,
        target_repos: int = 115,
        max_candidates: int = 340,
        timeout_per_repo: float = 45.0,
        max_safe_per_repo: int = 20,
    ) -> dict[str, Any]:
        """Clone candidate CVE repos, extract fusion features, and checkpoint incrementally."""
        self.processed_dir.mkdir(parents=True, exist_ok=True)

        existing_rows: list[dict[str, Any]] = []
        if self.out_parquet.exists():
            existing_rows = pd.read_parquet(self.out_parquet).to_dict(orient="records")

        progress = {"completed_repos": [], "skipped_repos": []}
        if self.progress_json.exists():
            progress = json.loads(self.progress_json.read_text(encoding="utf-8"))

        attempted = set(progress["completed_repos"]) | set(progress["skipped_repos"])
        candidates = self.gather_candidate_repos(target_repos=max_candidates)

        predictor = VulnerabilityPredictor(config=self.cfg)
        try:
            for idx, cand in enumerate(candidates, start=1):
                if len(progress["completed_repos"]) >= target_repos:
                    break
                rid = cand["repo_id"]
                if rid in attempted:
                    continue

                repo_dir, changed_lines = clone_parent_commit_with_timeout(
                    cand["repo_url"], cand["commit_hash"], timeout_sec=timeout_per_repo
                )
                if repo_dir is None:
                    progress["skipped_repos"].append(rid)
                    self._flush_checkpoint(existing_rows, progress)
                    continue

                try:
                    with self.loader.load_local_dir(repo_dir) as loaded:
                        if not loaded.python_files:
                            progress["skipped_repos"].append(rid)
                            continue

                        git_res = self.forensics.analyze(loaded)
                        parsed_files = [
                            self.parser.parse_file(p, loaded.root_path)
                            for p in loaded.python_files
                        ]
                        cg_res = self.cg_builder.build(parsed_files)

                        gt_map: dict[str, dict[str, Any]] = {}
                        selected_nodes: dict[str, dict[str, Any]] = {}
                        safe_candidates: list[tuple[str, dict[str, Any]]] = []

                        for nid, node in cg_res.nodes.items():
                            code_hash = hashlib.sha256(
                                str(node.get("clean_code", "")).encode("utf-8")
                            ).hexdigest()
                            file_changed = changed_lines.get(node["file_path"], set())
                            line_overlap = any(
                                node["start_line"] <= ln <= node["end_line"]
                                for ln in file_changed
                            )
                            is_vuln = (code_hash in cand["vuln_code_hashes"]) or line_overlap
                            if is_vuln:
                                gt_map[nid] = {
                                    "is_vulnerable": 1,
                                    "cwe_raw": cand["cwe_raw"],
                                    "cvss_score": cand["cvss_score"],
                                }
                                selected_nodes[nid] = node
                            else:
                                safe_candidates.append((nid, node))

                        if not selected_nodes:
                            progress["skipped_repos"].append(rid)
                            continue

                        # Prioritize reachable or sink-bearing safe siblings for realistic balance.
                        safe_candidates.sort(
                            key=lambda kv: (
                                kv[1].get("is_reachable_from_entry", False),
                                kv[1].get("has_sensitive_sink", False),
                            ),
                            reverse=True,
                        )
                        for nid, node in safe_candidates[:max_safe_per_repo]:
                            gt_map[nid] = {"is_vulnerable": 0, "cwe_raw": "SAFE", "cvss_score": None}
                            selected_nodes[nid] = node

                        node_ids = list(selected_nodes.keys())
                        snippets = [selected_nodes[nid]["source_code"] for nid in node_ids]
                        preds = predictor.predict_batch(snippets)
                        dl_map = dict(zip(node_ids, preds))

                        rows = extract_fusion_rows(
                            nodes=selected_nodes,
                            git_per_file=git_res["per_file"],
                            dl_predictions=dl_map,
                            threat_intel=self.threat_intel,
                            cwe_label_to_id=self.cwe_label_to_id,
                            repo_id=rid,
                            split_tag=cand["split"],
                            ground_truth_by_node=gt_map,
                            config=self.cfg,
                        )
                        existing_rows.extend(rows)
                        progress["completed_repos"].append(rid)
                        print(
                            f"[M4 {len(progress['completed_repos'])}/{target_repos}] "
                            f"+{len(rows)} rows from {rid} (skipped={len(progress['skipped_repos'])})",
                            flush=True,
                        )
                finally:
                    safe_rmtree(repo_dir)

                if idx % 2 == 0 or idx == len(candidates):
                    self._flush_checkpoint(existing_rows, progress)
        finally:
            predictor.unload()

        self._flush_checkpoint(existing_rows, progress)
        return {
            "completed_repos": len(progress["completed_repos"]),
            "skipped_repos": len(progress["skipped_repos"]),
            "total_rows": len(existing_rows),
            "parquet_path": str(self.out_parquet),
        }

    def _flush_checkpoint(
        self, rows: list[dict[str, Any]], progress: dict[str, list[str]]
    ) -> None:
        if rows:
            pd.DataFrame(rows).to_parquet(self.out_parquet, index=False)
        self.progress_json.write_text(json.dumps(progress, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Module 4 real-repo fusion dataset.")
    parser.add_argument("--target-repos", type=int, default=125)
    parser.add_argument("--timeout", type=float, default=45.0)
    args = parser.parse_args()

    builder = RealRepoFusionBuilder()
    stats = builder.build_dataset(
        target_repos=args.target_repos, timeout_per_repo=args.timeout
    )
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()

