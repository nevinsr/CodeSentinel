"""Held-out evaluation comparing Bandit, standalone UniXcoder, and Hybrid CodeSentinel."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    mean_squared_error,
    ndcg_score,
    precision_score,
    recall_score,
)

from src.config_loader import PROJECT_ROOT, load_config
from src.ingestion.repo_loader import safe_rmtree
from src.ml_engine.scorer import ExploitPriorityScorer

_BANDIT_SEVERITY_SCORE = {"HIGH": 90.0, "MEDIUM": 65.0, "LOW": 35.0}


def run_bandit_on_functions(
    functions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Run Bandit static analysis over a list of function source snippets."""
    if not functions:
        return []

    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_bandit_eval_"))
    try:
        file_map: dict[str, int] = {}
        for idx, fn in enumerate(functions):
            fpath = tmp_dir / f"fn_{idx}.py"
            code = str(fn.get("source_code") or fn.get("clean_code") or "")
            fpath.write_text(code, encoding="utf-8")
            file_map[str(fpath.resolve())] = idx

        bandit_exe = Path(sys.executable).parent / "bandit.exe"
        cmd = (
            [str(bandit_exe)]
            if bandit_exe.exists()
            else [sys.executable, "-m", "bandit"]
        )
        cmd.extend(["-r", str(tmp_dir), "-f", "json", "-q"])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

        # Bandit exits 0 (no issues) or 1 (issues found).
        raw_out = proc.stdout.strip()
        per_fn_issues: list[list[dict[str, Any]]] = [[] for _ in functions]
        if raw_out:
            try:
                payload = json.loads(raw_out)
                for issue in payload.get("results", []):
                    fname = str(Path(issue.get("filename", "")).resolve())
                    fn_idx = file_map.get(fname)
                    if fn_idx is not None:
                        per_fn_issues[fn_idx].append(issue)
            except json.JSONDecodeError:
                pass

        outputs: list[dict[str, Any]] = []
        for issues in per_fn_issues:
            if not issues:
                outputs.append({"flagged": 0, "score": 0.0, "issue_count": 0, "test_ids": []})
            else:
                max_score = max(
                    _BANDIT_SEVERITY_SCORE.get(str(i.get("issue_severity", "LOW")).upper(), 35.0)
                    for i in issues
                )
                outputs.append(
                    {
                        "flagged": 1,
                        "score": max_score,
                        "issue_count": len(issues),
                        "test_ids": [i.get("test_id") for i in issues],
                    }
                )
        return outputs
    finally:
        safe_rmtree(tmp_dir)


def _compute_ranking_and_classification_metrics(
    y_true_bin: np.ndarray,
    y_true_score: np.ndarray,
    pred_scores: np.ndarray,
    pred_bin: np.ndarray,
    bandit_fp: int | None = None,
) -> dict[str, Any]:
    rmse = float(np.sqrt(mean_squared_error(y_true_score, pred_scores)))

    if np.std(y_true_score) > 1e-9 and np.std(pred_scores) > 1e-9:
        rho_val = spearmanr(y_true_score, pred_scores).statistic
        spearman_rho = float(rho_val) if not np.isnan(rho_val) else 0.0
    else:
        spearman_rho = 0.0

    if len(y_true_score) >= 2 and np.any(y_true_score > 0):
        ndcg_10 = float(
            ndcg_score(
                y_true_score.reshape(1, -1),
                pred_scores.reshape(1, -1),
                k=min(10, len(y_true_score)),
            )
        )
    else:
        ndcg_10 = 0.0

    precision = float(precision_score(y_true_bin, pred_bin, zero_division=0))
    recall = float(recall_score(y_true_bin, pred_bin, zero_division=0))
    f1 = float(f1_score(y_true_bin, pred_bin, zero_division=0))
    pr_auc = (
        float(average_precision_score(y_true_bin, pred_scores / 100.0))
        if len(np.unique(y_true_bin)) > 1
        else 0.0
    )

    fp = int(np.sum((pred_bin == 1) & (y_true_bin == 0)))
    tp = int(np.sum((pred_bin == 1) & (y_true_bin == 1)))
    fn = int(np.sum((pred_bin == 0) & (y_true_bin == 1)))
    tn = int(np.sum((pred_bin == 0) & (y_true_bin == 0)))

    fp_reduction = (
        round((bandit_fp - fp) / bandit_fp, 4)
        if bandit_fp is not None and bandit_fp > 0
        else 0.0
    )

    return {
        "rmse": round(rmse, 4),
        "spearman_rho": round(spearman_rho, 4),
        "ndcg_at_10": round(ndcg_10, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "false_positive_reduction_vs_bandit": fp_reduction,
    }


def evaluate_baselines_and_hybrid(
    df: pd.DataFrame,
    scorer: ExploitPriorityScorer | None = None,
    hybrid_flag_threshold: float = 15.0,
    config: dict[str, Any] | None = None,
    save_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare Bandit, standalone UniXcoder, and Hybrid CodeSentinel on held-out test repos."""
    cfg = config or load_config()
    ml_dir = PROJECT_ROOT / cfg.get("paths", {}).get("ml_model_dir", "models/ml_scorer")
    ml_dir.mkdir(parents=True, exist_ok=True)

    eval_df = df[df["split"] == "test_ml"].copy() if "split" in df.columns and (df["split"] == "test_ml").any() else df.copy()
    if eval_df.empty:
        raise ValueError("Evaluation DataFrame is empty.")

    active_scorer = scorer or ExploitPriorityScorer(config=cfg)
    if active_scorer.model is None:
        active_scorer.load()

    y_true_bin = eval_df["is_vulnerable"].astype(int).to_numpy()
    y_true_score = eval_df["target_score"].astype(float).to_numpy()

    # 1. Standalone Bandit baseline.
    fn_records = eval_df.to_dict(orient="records")
    bandit_out = run_bandit_on_functions(fn_records)
    bandit_scores = np.array([b["score"] for b in bandit_out], dtype=float)
    bandit_bin = np.array([b["flagged"] for b in bandit_out], dtype=int)
    bandit_metrics = _compute_ranking_and_classification_metrics(
        y_true_bin, y_true_score, bandit_scores, bandit_bin
    )
    bandit_fp = int(bandit_metrics["fp"])

    # 2. Standalone UniXcoder DL baseline.
    dl_scores = (eval_df["dl_vuln_prob"].astype(float).to_numpy()) * 100.0
    dl_bin = (eval_df["dl_vuln_prob"].astype(float).to_numpy() >= 0.5).astype(int)
    dl_metrics = _compute_ranking_and_classification_metrics(
        y_true_bin, y_true_score, dl_scores, dl_bin, bandit_fp=bandit_fp
    )

    # 3. Full Hybrid CodeSentinel (AST Graph + UniXcoder + LightGBM).
    hybrid_preds = active_scorer.predict(eval_df)
    hybrid_scores = np.array([p["priority_score"] for p in hybrid_preds], dtype=float)
    hybrid_bin = (hybrid_scores >= hybrid_flag_threshold).astype(int)
    hybrid_metrics = _compute_ranking_and_classification_metrics(
        y_true_bin, y_true_score, hybrid_scores, hybrid_bin, bandit_fp=bandit_fp
    )

    report = {
        "eval_rows": len(eval_df),
        "eval_repos": int(eval_df["repo_id"].nunique()) if "repo_id" in eval_df else 0,
        "vulnerable_rows": int(y_true_bin.sum()),
        "hybrid_flag_threshold": hybrid_flag_threshold,
        "models": {
            "bandit": bandit_metrics,
            "unixcoder_only": dl_metrics,
            "codesentinel_hybrid": hybrid_metrics,
        },
    }

    out_path = Path(save_path) if save_path else ml_dir / "eval_metrics.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LightGBM scorer and evaluate baselines.")
    parser.add_argument(
        "--features-path",
        type=str,
        default=str(PROJECT_ROOT / "data" / "processed" / "ml_fusion_features.parquet"),
    )
    args = parser.parse_args()

    df = pd.read_parquet(args.features_path)
    scorer = ExploitPriorityScorer()
    train_metrics = scorer.train(df)
    eval_report = evaluate_baselines_and_hybrid(df, scorer=scorer)
    print(json.dumps({"train": train_metrics, "evaluation": eval_report}, indent=2))


if __name__ == "__main__":
    main()

