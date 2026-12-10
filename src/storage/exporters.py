"""SARIF 2.1.0 and Markdown security audit report exporters."""

from __future__ import annotations

from typing import Any

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)


def _severity_to_sarif_level(severity: str) -> str:
    sev = str(severity).upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def export_sarif(
    scan_record: dict[str, Any],
    min_risk_score: float = 15.0,
) -> dict[str, Any]:
    """Export scan findings as GitHub Code Scanning compatible SARIF 2.1.0 JSON."""
    findings = scan_record.get("findings", [])
    graph_nodes = {
        n["node_id"]: n for n in scan_record.get("graph", {}).get("nodes", [])
    }
    by_node = {f["node_id"]: f for f in findings}

    exported_findings = [
        f
        for f in findings
        if float(f.get("risk_score", 0.0)) >= min_risk_score
        or str(f.get("severity", "")).upper() in {"CRITICAL", "HIGH", "MEDIUM"}
    ]

    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in exported_findings:
        cwe = str(f.get("predicted_cwe") or "Other-CWE")
        rule_id = f"CODESENTINEL/{cwe}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f"CodeSentinel_{cwe.replace('-', '_')}",
                "shortDescription": {"text": f"Potential {cwe} vulnerability"},
                "fullDescription": {
                    "text": (
                        f"Detected via CodeSentinel hybrid analysis "
                        f"(AST reachability + UniXcoder + LightGBM exploit scoring) for {cwe}."
                    )
                },
                "defaultConfiguration": {"level": "warning"},
                "properties": {"tags": ["security", cwe]},
            }

        drivers = f.get("shap_drivers") or []
        driver_str = " | ".join(
            d.get("text", str(d)) if isinstance(d, dict) else str(d)
            for d in drivers
        )
        msg_text = (
            f"[{f.get('severity', 'LOW')}] Risk Score {f.get('risk_score', 0.0):.1f}/100 "
            f"(UniXcoder={f.get('dl_vuln_prob', 0.0):.2f}, {cwe}). "
            f"Drivers: {driver_str or 'N/A'}"
        )

        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _severity_to_sarif_level(f.get("severity", "LOW")),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": str(f.get("file_path", "")),
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": max(1, int(f.get("start_line", 1))),
                            "endLine": max(1, int(f.get("end_line", 1))),
                        },
                    }
                }
            ],
            "properties": {
                "finding_id": f.get("finding_id"),
                "node_id": f.get("node_id"),
                "risk_score": float(f.get("risk_score", 0.0)),
                "severity": f.get("severity"),
                "dl_vuln_prob": float(f.get("dl_vuln_prob", 0.0)),
                "is_reachable": bool(f.get("is_reachable", False)),
                "hops": int(f.get("hops", -1)),
                "shap_drivers": drivers,
            },
        }

        attack_path = f.get("attack_path") or []
        if attack_path:
            thread_locs: list[dict[str, Any]] = []
            for step_idx, nid in enumerate(attack_path):
                meta = graph_nodes.get(nid) or by_node.get(nid) or {}
                step_file = str(meta.get("file_path") or f.get("file_path", ""))
                step_line = max(1, int(meta.get("start_line") or 1))
                step_fn = str(meta.get("function_name") or nid)
                thread_locs.append(
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": step_file,
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": {"startLine": step_line},
                            },
                            "message": {
                                "text": f"Step {step_idx + 1}: {step_fn} ({nid})"
                            },
                        }
                    }
                )
            result_obj["codeFlows"] = [
                {"threadFlows": [{"locations": thread_locs}]}
            ]

        results.append(result_obj)

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeSentinel",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/nevinsr/CodeSentinel",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_markdown(scan_record: dict[str, Any]) -> str:
    """Render an executive Markdown security audit report for a scan."""
    summary = scan_record.get("summary", {})
    findings = scan_record.get("findings", [])
    time_bombs = scan_record.get("git_time_bombs", [])

    lines = [
        f"# CodeSentinel Security Audit Report — `{scan_record.get('target_name', 'Unknown')}`",
        "",
        f"- **Scan ID:** `{scan_record.get('scan_id')}`",
        f"- **Input Mode:** `{scan_record.get('input_mode')}`",
        f"- **Commit Hash:** `{scan_record.get('commit_hash', 'no-git')}`",
        f"- **Timestamp (UTC):** {scan_record.get('timestamp', '')}",
        "",
        "## Executive Summary",
        f"- **Total Python Functions Scanned:** {summary.get('total_functions', len(findings))}",
        f"- **Reachable Functions:** {summary.get('reachable_functions', 0)}",
        f"- **Critical / High Findings:** {summary.get('critical_count', 0)} Critical, {summary.get('high_count', 0)} High",
        f"- **Medium / Low Findings:** {summary.get('medium_count', 0)} Medium, {summary.get('low_count', 0)} Low",
        f"- **Unresolved Dynamic Attribute Calls Logged:** {summary.get('unresolved_dynamic_call_count', 0)}",
        "",
    ]

    if time_bombs:
        lines.extend(
            [
                "## Top Git \"Time-Bomb\" Files",
                "| File | Commits (30d) | Churn Intensity | Off-Hours Ratio | Fix Ratio | Time-Bomb Score |",
                "| :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for tb in time_bombs[:5]:
            lines.append(
                f"| `{tb.get('file_path')}` | {tb.get('commits_30d', 0)} | "
                f"{tb.get('churn_intensity', 0.0):.2f} | {tb.get('off_hours_commit_ratio', 0.0):.2f} | "
                f"{tb.get('fix_keyword_ratio', 0.0):.2f} | {tb.get('time_bomb_score', 0.0):.1f} |"
            )
        lines.append("")

    prioritized = [
        f
        for f in findings
        if float(f.get("risk_score", 0.0)) >= 15.0
        or str(f.get("severity", "")).upper() in {"CRITICAL", "HIGH", "MEDIUM"}
    ][:25]

    lines.append("## Prioritized Findings")
    if not prioritized:
        lines.append("No elevated findings exceeded the reporting threshold.")
    else:
        for f in prioritized:
            drivers = f.get("shap_drivers") or []
            driver_str = " | ".join(
                d.get("text", str(d)) if isinstance(d, dict) else str(d)
                for d in drivers
            )
            attack_path = " -> ".join(f.get("attack_path") or []) or "Unreachable / Isolated"
            lines.extend(
                [
                    f"### [{f.get('severity')}] `{f.get('node_id')}` — Score `{f.get('risk_score', 0.0):.1f}/100`",
                    f"- **Location:** `{f.get('file_path')}:{f.get('start_line')}-{f.get('end_line')}`",
                    f"- **Predicted CWE / UniXcoder Prob:** `{f.get('predicted_cwe')}` (`{f.get('dl_vuln_prob', 0.0):.2f}`)",
                    f"- **Reachable:** `{f.get('is_reachable')}` (Hops: `{f.get('hops')}`)",
                    f"- **Attack Path:** `{attack_path}`",
                    f"- **Top SHAP Drivers:** {driver_str or 'N/A'}",
                ]
            )
            patch = f.get("patch")
            ver = f.get("verification")
            if patch and ver:
                lines.extend(
                    [
                        f"- **Verification:** Gate 1=`{ver.get('gate1_passed')}`, Gate 2=`{ver.get('gate2_passed')}`, "
                        f"Pre=`{ver.get('original_vuln_prob', f.get('dl_vuln_prob'))}` -> Post=`{ver.get('post_patch_vuln_prob')}`",
                        f"- **Remediation Explanation:** {patch.get('explanation', '')}",
                        "```python",
                        str(patch.get("patched_code", "")).rstrip(),
                        "```",
                    ]
                )
            lines.append("")

    return "\n".join(lines).strip() + "\n"

