"""LightGBM exploit-priority scorer and severity-tier classifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import mean_squared_error

from src.config_loader import PROJECT_ROOT, load_config
from src.ml_engine.feature_builder import FEATURE_COLUMNS


def assign_severity_tier(
    score: float, tiers: dict[str, int] | None = None
) -> str:
    """Map numeric priority score in [0, 100] to CRITICAL/HIGH/MEDIUM/LOW."""
    t = tiers or {"critical": 80, "high": 60, "medium": 35}
    if score >= float(t.get("critical", 80)):
        return "CRITICAL"
    if score >= float(t.get("high", 60)):
        return "HIGH"
    if score >= float(t.get("medium", 35)):
        return "MEDIUM"
    return "LOW"


class ExploitPriorityScorer:
    """Trains and serves the LightGBM priority regressor on fused ML+DL+Graph+Git features."""

    def __init__(
        self,
        model_dir: str | Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.cfg = config or load_config()
        paths_cfg = self.cfg.get("paths", {})
        ml_cfg = self.cfg.get("ml_engine", {})

        self.model_dir = (
            Path(model_dir)
            if model_dir
            else PROJECT_ROOT / paths_cfg.get("ml_model_dir", "models/ml_scorer")
        )
        self.severity_tiers: dict[str, int] = ml_cfg.get(
            "severity_tiers", {"critical": 80, "high": 60, "medium": 35}
        )
        self.seed: int = int(self.cfg.get("project", {}).get("seed", 42))
        self.feature_columns: list[str] = list(FEATURE_COLUMNS)
        self.model: lgb.LGBMRegressor | None = None

    def train(
        self,
        df: pd.DataFrame,
        target_col: str = "target_score",
        n_estimators: int = 120,
        learning_rate: float = 0.05,
    ) -> dict[str, Any]:
        """Train LightGBM on repo-split fusion features and persist model artifacts."""
        self.model_dir.mkdir(parents=True, exist_ok=True)

        if "split" in df.columns and (df["split"] == "train_ml").any():
            train_df = df[df["split"] == "train_ml"].copy()
            eval_df = df[df["split"] == "test_ml"].copy()
            if eval_df.empty:
                eval_df = train_df.copy()
        else:
            repos = sorted(df["repo_id"].astype(str).unique())
            split_idx = max(1, int(len(repos) * 0.8))
            train_repos = set(repos[:split_idx])
            train_df = df[df["repo_id"].astype(str).isin(train_repos)].copy()
            eval_df = df[~df["repo_id"].astype(str).isin(train_repos)].copy()
            if eval_df.empty:
                eval_df = train_df.copy()

        X_train = train_df[self.feature_columns].astype(float)
        y_train = train_df[target_col].astype(float).clip(0.0, 100.0)
        X_eval = eval_df[self.feature_columns].astype(float)
        y_eval = eval_df[target_col].astype(float).clip(0.0, 100.0)

        model = lgb.LGBMRegressor(
            n_estimators=n_estimators,
            learning_rate=learning_rate,
            max_depth=4,
            num_leaves=12,
            min_child_samples=max(2, min(20, len(X_train) // 8)),
            reg_alpha=1.0,
            reg_lambda=5.0,
            subsample=0.85,
            colsample_bytree=0.85,
            random_state=self.seed,
            verbose=-1,
        )
        model.fit(X_train, y_train)
        self.model = model

        eval_preds = np.clip(model.predict(X_eval), 0.0, 100.0)
        rmse = float(np.sqrt(mean_squared_error(y_eval, eval_preds)))

        joblib.dump(model, self.model_dir / "lgbm_scorer.pkl")
        meta = {
            "feature_columns": self.feature_columns,
            "severity_tiers": self.severity_tiers,
            "train_rows": len(train_df),
            "eval_rows": len(eval_df),
            "train_repos": int(train_df["repo_id"].nunique()) if "repo_id" in train_df else 0,
            "eval_repos": int(eval_df["repo_id"].nunique()) if "repo_id" in eval_df else 0,
        }
        (self.model_dir / "feature_meta.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )
        metrics = {
            "rmse": round(rmse, 4),
            "train_rows": len(train_df),
            "eval_rows": len(eval_df),
        }
        (self.model_dir / "train_metrics.json").write_text(
            json.dumps(metrics, indent=2), encoding="utf-8"
        )
        return metrics

    def load(self) -> None:
        """Load trained LightGBM model and metadata from disk."""
        model_path = self.model_dir / "lgbm_scorer.pkl"
        if not model_path.exists():
            raise FileNotFoundError(f"Trained LightGBM scorer not found at {model_path}")
        self.model = joblib.load(model_path)

        meta_path = self.model_dir / "feature_meta.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.feature_columns = list(meta.get("feature_columns", FEATURE_COLUMNS))
            self.severity_tiers = dict(meta.get("severity_tiers", self.severity_tiers))

    def predict(self, rows: pd.DataFrame | list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Score rows in [0, 100] and attach severity tiers."""
        if self.model is None:
            self.load()

        df = rows.copy() if isinstance(rows, pd.DataFrame) else pd.DataFrame(rows)
        if df.empty:
            return []

        X = df[self.feature_columns].astype(float)
        raw_preds = self.model.predict(X)
        clipped = np.clip(raw_preds, 0.0, 100.0)

        results: list[dict[str, Any]] = []
        for score in clipped:
            val = round(float(score), 2)
            results.append(
                {
                    "priority_score": val,
                    "severity_tier": assign_severity_tier(val, self.severity_tiers),
                }
            )
        return results

