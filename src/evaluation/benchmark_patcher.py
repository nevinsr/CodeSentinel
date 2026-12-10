"""Fixed 50-function critical reachable patch benchmark for Module 5."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

import pandas as pd
import requests

from src.config_loader import PROJECT_ROOT, load_config
from src.dl_engine.predictor import VulnerabilityPredictor
from src.ml_engine.explainer import PriorityExplainer
from src.ml_engine.scorer import ExploitPriorityScorer
from src.rag_patcher.copilot import LocalRAGCopilot, free_cuda_for_ollama
from src.rag_patcher.indexer import SecurityKnowledgeIndex
from src.rag_patcher.verifier import DualVerificationGate


def ensure_ollama_running(base_url: str = "http://127.0.0.1:11434") -> None:
    """Ensure local Ollama HTTP server is reachable before running patch generation."""
    tags_url = f"{base_url.rstrip('/')}/api/tags"
    try:
        resp = requests.get(tags_url, timeout=2)
        if resp.status_code == 200:
            return
    except requests.RequestException:
        pass

    ollama_exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
    exe = str(ollama_exe) if ollama_exe.exists() else "ollama"
    subprocess.Popen(
        [exe, "serve"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(15):
        time.sleep(1.0)
        try:
            resp = requests.get(tags_url, timeout=2)
            if resp.status_code == 200:
                return
        except requests.RequestException:
            continue
    raise RuntimeError(f"Ollama server did not become reachable at {tags_url}")


def select_benchmark_functions(
    df: pd.DataFrame,
    scorer: ExploitPriorityScorer,
    limit: int = 50,
    max_source_chars: int = 5500,
) -> pd.DataFrame:
    """Select deterministic top-N critical reachable vulnerable functions from test_ml."""
    work = df.copy()
    preds = scorer.predict(work)
    work["priority_score"] = [p["priority_score"] for p in preds]

    pool = work[
        (work["split"] == "test_ml")
        & (work["is_vulnerable"] == 1)
        & (work["is_reachable_from_entry"] == 1)
    ].copy()
    pool["src_len"] = pool["source_code"].astype(str).str.len()
    compact_pool = pool[pool["src_len"] <= max_source_chars].copy()
    if len(compact_pool) >= limit:
        pool = compact_pool

    if len(pool) < limit:
        extra = work[
            (work["is_vulnerable"] == 1)
            & (work["is_reachable_from_entry"] == 1)
            & (~work.index.isin(pool.index))
        ].copy()
        extra["src_len"] = extra["source_code"].astype(str).str.len()
        extra = extra[extra["src_len"] <= max_source_chars]
        pool = pd.concat([pool, extra], axis=0)

    pool = pool.sort_values(
        by=["priority_score", "repo_id", "node_id"],
        ascending=[False, True, True],
    ).head(limit)
    return pool.reset_index(drop=True)


def run_patch_benchmark(
    features_path: str | Path | None = None,
    limit: int = 50,
    save_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run LocalRAGCopilot + DualVerificationGate across fixed 50 critical reachable functions."""
    cfg = config or load_config()
    paths_cfg = cfg.get("paths", {})
    rag_dir = PROJECT_ROOT / paths_cfg.get("rag_index_dir", "models/rag_index")
    rag_dir.mkdir(parents=True, exist_ok=True)

    feat_file = (
        Path(features_path)
        if features_path
        else PROJECT_ROOT / paths_cfg.get("processed_data_dir", "data/processed") / "ml_fusion_features.parquet"
    )
    df = pd.read_parquet(feat_file)

    scorer = ExploitPriorityScorer(config=cfg)
    scorer.load()
    explainer = PriorityExplainer(scorer.model)

    bench_df = select_benchmark_functions(df, scorer=scorer, limit=limit)
    explanations = explainer.explain_batch(bench_df, top_k=3)

    # Guarantee CUDA memory is clean before starting Ollama inference.
    free_cuda_for_ollama()
    ollama_url = cfg.get("rag_patcher", {}).get("ollama", {}).get("base_url", "http://127.0.0.1:11434")
    ensure_ollama_running(ollama_url)

    kb_index = SecurityKnowledgeIndex(config=cfg)
    kb_index.load()
    copilot = LocalRAGCopilot(index=kb_index, config=cfg)
    cpu_predictor = VulnerabilityPredictor(device="cpu", config=cfg)
    gate = DualVerificationGate(cpu_predictor=cpu_predictor, config=cfg)

    sample_results: list[dict[str, Any]] = []
    latencies: list[float] = []
    orig_probs: list[float] = []
    post_probs: list[float] = []

    records = bench_df.to_dict(orient="records")
    total = len(records)

    for idx, (row, exp) in enumerate(zip(records, explanations), start=1):
        code = str(row.get("source_code") or "")
        pred_cwe = str(row.get("predicted_cwe") or row.get("gt_cwe") or "Other-CWE")
        if pred_cwe == "SAFE":
            pred_cwe = "Other-CWE"
        raw_path = row.get("exact_attack_path")
        attack_path = list(raw_path) if raw_path is not None and len(raw_path) > 0 else []
        orig_prob = float(row.get("dl_vuln_prob", 0.5))
        orig_probs.append(orig_prob)

        t_start = time.perf_counter()
        try:
            res = gate.remediate_and_verify(
                copilot=copilot,
                source_code=code,
                predicted_cwe=pred_cwe,
                original_vuln_prob=orig_prob,
                attack_path=attack_path,
                shap_summary=exp["summary"],
            )
            entry = {
                "index": idx,
                "repo_id": str(row.get("repo_id")),
                "node_id": str(row.get("node_id")),
                "cwe": pred_cwe,
                "priority_score": float(row.get("priority_score", 0.0)),
                "original_vuln_prob": res["original_vuln_prob"],
                "post_patch_vuln_prob": res["post_patch_vuln_prob"],
                "gate1_passed": bool(res["gate1_passed"]),
                "gate2_passed": bool(res["gate2_passed"]),
                "pass1_verified": bool(res["pass1_verified"]),
                "verified_safe": bool(res["verified_safe"]),
                "attempts": int(res["attempts"]),
                "latency_sec": float(res["latency_sec"]),
                "failure_reasons": res.get("failure_reasons", []),
            }
            post_probs.append(float(res["post_patch_vuln_prob"]))
        except Exception as exc:
            elapsed = round(time.perf_counter() - t_start, 3)
            entry = {
                "index": idx,
                "repo_id": str(row.get("repo_id")),
                "node_id": str(row.get("node_id")),
                "cwe": pred_cwe,
                "priority_score": float(row.get("priority_score", 0.0)),
                "original_vuln_prob": round(orig_prob, 4),
                "post_patch_vuln_prob": 1.0,
                "gate1_passed": False,
                "gate2_passed": False,
                "pass1_verified": False,
                "verified_safe": False,
                "attempts": 1,
                "latency_sec": elapsed,
                "failure_reasons": [f"generation_error: {type(exc).__name__}: {exc}"],
            }
            post_probs.append(1.0)

        latencies.append(entry["latency_sec"])
        sample_results.append(entry)
        print(
            f"[Patch {idx}/{total}] {entry['node_id']} | "
            f"G1={entry['gate1_passed']} G2={entry['gate2_passed']} "
            f"Pass1={entry['pass1_verified']} Safe={entry['verified_safe']} "
            f"({entry['latency_sec']:.1f}s)",
            flush=True,
        )

    pass1_cnt = sum(1 for r in sample_results if r["pass1_verified"])
    pass2_cnt = sum(1 for r in sample_results if r["verified_safe"])
    g1_cnt = sum(1 for r in sample_results if r["gate1_passed"])
    g2_cnt = sum(1 for r in sample_results if r["gate2_passed"])

    metrics = {
        "benchmark_size": total,
        "split_source": "test_ml_reachable_vulnerable",
        "ollama_model": copilot.model,
        "num_ctx": 4096,
        "keep_alive": "30s",
        "pass_at_1_count": pass1_cnt,
        "pass_at_1_rate": round(pass1_cnt / max(1, total), 4),
        "pass_at_2_count": pass2_cnt,
        "pass_at_2_rate": round(pass2_cnt / max(1, total), 4),
        "gate1_pass_count": g1_cnt,
        "gate1_pass_rate": round(g1_cnt / max(1, total), 4),
        "gate2_pass_count": g2_cnt,
        "gate2_pass_rate": round(g2_cnt / max(1, total), 4),
        "avg_latency_sec": round(statistics.mean(latencies), 3) if latencies else 0.0,
        "median_latency_sec": round(statistics.median(latencies), 3) if latencies else 0.0,
        "avg_original_vuln_prob": round(statistics.mean(orig_probs), 4) if orig_probs else 0.0,
        "avg_post_patch_vuln_prob": round(statistics.mean(post_probs), 4) if post_probs else 0.0,
        "sample_results": sample_results,
    }

    out_path = Path(save_path) if save_path else rag_dir / "patch_eval_metrics.json"
    out_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Module 5 RAG patcher & Dual Verification Gate.")
    parser.add_argument("--limit", type=int, default=50, help="Fixed number of critical reachable functions.")
    args = parser.parse_args()

    result = run_patch_benchmark(limit=args.limit)
    summary = {k: v for k, v in result.items() if k != "sample_results"}
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

