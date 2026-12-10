"""Step 4 unit tests for Module 4 (threat intel, target formula, LightGBM, SHAP, eval)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

from src.evaluation.benchmark_ml import evaluate_baselines_and_hybrid
from src.ingestion.repo_loader import safe_rmtree
from src.ml_engine.explainer import PriorityExplainer
from src.ml_engine.feature_builder import compute_deterministic_target
from src.ml_engine.scorer import ExploitPriorityScorer, assign_severity_tier
from src.ml_engine.threat_intel import OfflineThreatIntel


def test_deterministic_target_formula_and_hop_decay() -> None:
    """Verify Y=0 when safe, exact formula math, hop decay, and unreachable 0.15 floor."""
    y_safe = compute_deterministic_target(
        is_vulnerable=0,
        cvss=9.8,
        epss=0.54,
        is_reachable_from_entry=True,
        shortest_entry_hops=0,
        commits_30d=15,
        off_hours_ratio=1.0,
        fix_keyword_ratio=1.0,
    )
    assert y_safe == 0.0

    y_hop0 = compute_deterministic_target(1, 9.8, 0.50, True, 0, 10, 0.5, 0.5)
    y_hop1 = compute_deterministic_target(1, 9.8, 0.50, True, 1, 10, 0.5, 0.5)
    y_hop2 = compute_deterministic_target(1, 9.8, 0.50, True, 2, 10, 0.5, 0.5)
    y_unreach = compute_deterministic_target(1, 9.8, 0.50, False, -1, 10, 0.5, 0.5)

    assert 0.0 < y_unreach < y_hop2 < y_hop1 < y_hop0 <= 100.0

    # Verify exact 0.15 unreachable floor arithmetic.
    expected_s_threat = 0.60 * 0.50 + 0.40 * (9.8 / 10.0)
    expected_s_churn = 0.40 * 1.0 + 0.30 * 0.5 + 0.30 * 0.5
    expected_unreach = round(100.0 * (0.45 * expected_s_threat + 0.35 * 0.15 + 0.20 * expected_s_churn), 4)
    assert abs(y_unreach - expected_unreach) < 1e-4


def test_offline_threat_intel_lookup() -> None:
    """Verify CWE threat intel lookup and Other-CWE fallback."""
    intel = OfflineThreatIntel()
    cvss_89, epss_89, kev_89 = intel.lookup("CWE-89")
    assert cvss_89 == 9.8 and epss_89 == 0.42 and kev_89 == 1

    cvss_22, epss_22, kev_22 = intel.lookup("cwe-22")
    assert cvss_22 == 7.5 and epss_22 == 0.31 and kev_22 == 1

    cvss_unk, epss_unk, kev_unk = intel.lookup("CWE-99999")
    assert cvss_unk == 6.5 and epss_unk == 0.10 and kev_unk == 0


def _build_synthetic_fusion_df() -> pd.DataFrame:
    rng = np.random.default_rng(42)
    rows = []
    for repo_idx in range(10):
        split = "train_ml" if repo_idx < 7 else "test_ml"
        repo_id = f"org/repo_{repo_idx}"
        for fn_idx in range(6):
            is_vuln = 1 if fn_idx < 3 else 0
            reachable = bool(fn_idx % 2 == 0)
            hops = (fn_idx % 3) if reachable else -1
            c30 = int(rng.integers(1, 12)) if is_vuln else int(rng.integers(0, 3))
            off_h = float(rng.uniform(0.2, 0.8)) if is_vuln else 0.05
            fix_r = float(rng.uniform(0.2, 0.7)) if is_vuln else 0.1
            cvss = 9.8 if is_vuln else 6.5
            epss = 0.42 if is_vuln else 0.10

            target = compute_deterministic_target(
                is_vulnerable=is_vuln,
                cvss=cvss,
                epss=epss,
                is_reachable_from_entry=reachable,
                shortest_entry_hops=hops,
                commits_30d=c30,
                off_hours_ratio=off_h,
                fix_keyword_ratio=fix_r,
            )
            code = (
                "import os\ndef run_cmd(x):\n    os.system(x)\n"
                if is_vuln
                else "import subprocess\ndef safe_fn(x):\n    return int(x)\n"
            )
            # Also include one benign snippet with a false-alarm style sink in safe set to test Bandit FP reduction.
            if not is_vuln and fn_idx == 5:
                code = "import pickle\ndef unused_helper(x):\n    return pickle.loads(x)\n"

            rows.append(
                {
                    "repo_id": repo_id,
                    "split": split,
                    "node_id": f"{repo_id}/app.py::fn_{fn_idx}",
                    "file_path": "app.py",
                    "function_name": f"fn_{fn_idx}",
                    "exact_attack_path": ["app.py::api_login", f"app.py::fn_{fn_idx}"] if reachable else [],
                    "source_code": code,
                    "clean_code": code,
                    "dl_vuln_prob": float(rng.uniform(0.75, 0.96)) if is_vuln else float(rng.uniform(0.03, 0.25)),
                    "dl_cwe_id": 0 if is_vuln else 5,
                    "predicted_cwe": "CWE-89" if is_vuln else "Other-CWE",
                    "dl_cwe_conf": 0.88 if is_vuln else 0.40,
                    "is_reachable_from_entry": int(reachable),
                    "shortest_entry_hops": hops,
                    "has_sensitive_sink": 1 if (is_vuln or fn_idx == 5) else 0,
                    "ast_cyclomatic_complexity": 4 if is_vuln else 1,
                    "commits_30d": c30,
                    "churn_intensity": 1.4 if is_vuln else 0.2,
                    "unique_authors": 3 if is_vuln else 1,
                    "off_hours_ratio": off_h,
                    "fix_keyword_ratio": fix_r,
                    "cwe_avg_cvss": cvss,
                    "cwe_avg_epss": epss,
                    "in_cisa_kev_flag": 1 if is_vuln else 0,
                    "is_vulnerable": is_vuln,
                    "target_score": target,
                }
            )
    return pd.DataFrame(rows)


def test_lightgbm_scorer_shap_and_evaluation() -> None:
    """Verify LightGBM training/clipping/tiers, SHAP top-3 drivers, and baseline eval."""
    assert assign_severity_tier(85.0) == "CRITICAL"
    assert assign_severity_tier(65.0) == "HIGH"
    assert assign_severity_tier(40.0) == "MEDIUM"
    assert assign_severity_tier(10.0) == "LOW"

    df = _build_synthetic_fusion_df()
    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_m4_test_"))
    try:
        scorer = ExploitPriorityScorer(model_dir=tmp_dir)
        train_metrics = scorer.train(df, n_estimators=40)
        assert "rmse" in train_metrics
        assert (tmp_dir / "lgbm_scorer.pkl").exists()

        reloaded = ExploitPriorityScorer(model_dir=tmp_dir)
        reloaded.load()
        test_df = df[df["split"] == "test_ml"].copy()
        preds = reloaded.predict(test_df)
        assert len(preds) == len(test_df)
        for p in preds:
            assert 0.0 <= p["priority_score"] <= 100.0
            assert p["severity_tier"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

        explainer = PriorityExplainer(reloaded.model)
        explanations = explainer.explain_batch(test_df, top_k=3)
        assert len(explanations) == len(test_df)
        first_exp = explanations[0]
        assert len(first_exp["top_drivers"]) == 3
        assert " | " in first_exp["summary"]
        assert "(" in first_exp["summary"] and ")" in first_exp["summary"]

        eval_path = tmp_dir / "eval_metrics.json"
        report = evaluate_baselines_and_hybrid(df, scorer=reloaded, save_path=eval_path)
        assert eval_path.exists()
        saved = json.loads(eval_path.read_text(encoding="utf-8"))
        for model_key in ("bandit", "unixcoder_only", "codesentinel_hybrid"):
            m = saved["models"][model_key]
            for metric_name in (
                "rmse",
                "spearman_rho",
                "ndcg_at_10",
                "precision",
                "recall",
                "f1",
                "pr_auc",
                "false_positive_reduction_vs_bandit",
            ):
                assert metric_name in m
    finally:
        safe_rmtree(tmp_dir)

