"""SHAP TreeExplainer wrapper producing human-readable top-3 score drivers."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
import shap

from src.ml_engine.feature_builder import FEATURE_COLUMNS


def _format_driver_text(
    feature_name: str, shap_val: float, row: dict[str, Any]
) -> str:
    sign = "+" if shap_val >= 0 else "-"
    mag = abs(shap_val)
    delta = f"({sign}{mag:.1f})"

    if feature_name in {"is_reachable_from_entry", "shortest_entry_hops"}:
        reachable = bool(row.get("is_reachable_from_entry", 0))
        hops = int(row.get("shortest_entry_hops", -1))
        raw_path = row.get("exact_attack_path")
        path = list(raw_path) if raw_path is not None and len(raw_path) > 0 else []
        entry_label = str(path[0]) if path else "entry point"
        if "::" in entry_label:
            entry_label = entry_label.split("::", 1)[1]
        if reachable and hops >= 0:
            hop_word = "hop" if hops == 1 else "hops"
            return f"Reachable in {hops} {hop_word} from {entry_label} {delta}"
        return f"Unreachable from public entry points {delta}"

    if feature_name in {"dl_vuln_prob", "dl_cwe_conf", "dl_cwe_id"}:
        cwe = str(row.get("predicted_cwe") or "CWE")
        prob = float(row.get("dl_vuln_prob", 0.0))
        if shap_val >= 0:
            return f"High {cwe} DL confidence ({prob:.2f}) {delta}"
        return f"Low {cwe} DL risk signal ({prob:.2f}) {delta}"

    if feature_name == "commits_30d":
        c30 = int(row.get("commits_30d", 0))
        return f"{c30} recent commits {delta}"

    if feature_name == "churn_intensity":
        ci = float(row.get("churn_intensity", 0.0))
        return f"Code churn intensity {ci:.2f} {delta}"

    if feature_name == "off_hours_ratio":
        ratio = float(row.get("off_hours_ratio", 0.0))
        return f"Late-night commit ratio {ratio:.2f} {delta}"

    if feature_name == "fix_keyword_ratio":
        ratio = float(row.get("fix_keyword_ratio", 0.0))
        return f"Past bug-fix commit ratio {ratio:.2f} {delta}"

    if feature_name == "unique_authors":
        authors = int(row.get("unique_authors", 0))
        return f"{authors} distinct file authors {delta}"

    if feature_name == "has_sensitive_sink":
        has_sink = bool(row.get("has_sensitive_sink", 0))
        return (
            f"Contains sensitive sink call {delta}"
            if has_sink
            else f"No direct sensitive sink {delta}"
        )

    if feature_name == "ast_cyclomatic_complexity":
        cc = int(row.get("ast_cyclomatic_complexity", 1))
        return f"AST complexity {cc} {delta}"

    if feature_name == "cwe_avg_cvss":
        cvss = float(row.get("cwe_avg_cvss", 0.0))
        return f"NVD median CVSS {cvss:.1f} {delta}"

    if feature_name == "cwe_avg_epss":
        epss = float(row.get("cwe_avg_epss", 0.0))
        return f"EPSS exploit prob {epss:.2f} {delta}"

    if feature_name == "in_cisa_kev_flag":
        in_kev = bool(row.get("in_cisa_kev_flag", 0))
        return (
            f"Listed in CISA KEV {delta}"
            if in_kev
            else f"Not in CISA KEV {delta}"
        )

    return f"{feature_name} {delta}"


class PriorityExplainer:
    """Computes per-function SHAP attributions and formats top-3 drivers."""

    def __init__(
        self,
        model: Any,
        feature_columns: list[str] | None = None,
    ) -> None:
        self.model = model
        self.feature_columns = list(feature_columns or FEATURE_COLUMNS)
        self.explainer = shap.TreeExplainer(model)

    def explain_batch(
        self, rows: pd.DataFrame | list[dict[str, Any]], top_k: int = 3
    ) -> list[dict[str, Any]]:
        """Return top-k formatted SHAP drivers and raw attribution vectors per row."""
        df = rows.copy() if isinstance(rows, pd.DataFrame) else pd.DataFrame(rows)
        if df.empty:
            return []

        X = df[self.feature_columns].astype(float)
        shap_vals = np.asarray(self.explainer.shap_values(X))
        if shap_vals.ndim == 1:
            shap_vals = shap_vals.reshape(1, -1)

        records = df.to_dict(orient="records")
        explanations: list[dict[str, Any]] = []

        for row_dict, row_shap in zip(records, shap_vals):
            ranked_indices = sorted(
                range(len(self.feature_columns)),
                key=lambda idx: abs(float(row_shap[idx])),
                reverse=True,
            )
            drivers: list[dict[str, Any]] = []
            used_reachability_group = False

            for idx in ranked_indices:
                fname = self.feature_columns[idx]
                if fname in {"is_reachable_from_entry", "shortest_entry_hops"}:
                    if used_reachability_group:
                        continue
                    used_reachability_group = True

                sval = float(row_shap[idx])
                drivers.append(
                    {
                        "feature": fname,
                        "shap_value": round(sval, 2),
                        "text": _format_driver_text(fname, sval, row_dict),
                    }
                )
                if len(drivers) >= top_k:
                    break

            explanations.append(
                {
                    "top_drivers": drivers,
                    "summary": " | ".join(d["text"] for d in drivers),
                }
            )

        return explanations

