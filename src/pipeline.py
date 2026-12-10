"""End-to-end CodeSentinel scan and on-demand remediation orchestrator (lazy imports)."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from src.config_loader import load_config
from src.storage.db import ScanDatabase

if TYPE_CHECKING:
    from src.ingestion.repo_loader import LoadedRepo
    from src.rag_patcher.copilot import LocalRAGCopilot
    from src.rag_patcher.verifier import DualVerificationGate

InputMode = Literal["github_url", "local_dir", "pr_diff", "snippet"]


def _derive_target_name(loaded: LoadedRepo, override_name: str | None = None) -> str:
    if override_name and override_name.strip():
        return override_name.strip()
    label = loaded.source_label.strip()
    if loaded.input_mode == "github_url" and "github.com/" in label:
        slug = label.split("github.com/", 1)[1].rstrip("/").removesuffix(".git")
        return slug
    if loaded.input_mode == "local_dir":
        return Path(label).name or label
    return label


def _derive_commit_hash(loaded: LoadedRepo) -> str:
    if loaded.is_git_repo and loaded._git_repo is not None:
        try:
            if not loaded._git_repo.bare and loaded._git_repo.head.is_valid():
                return str(loaded._git_repo.head.commit.hexsha)[:12]
        except Exception:
            pass

    digest = hashlib.sha256()
    for p in loaded.python_files:
        rel = p.relative_to(loaded.root_path).as_posix()
        digest.update(rel.encode("utf-8"))
        try:
            digest.update(p.read_bytes())
        except OSError:
            pass
    return f"content-{digest.hexdigest()[:10]}"


def run_scan_pipeline(
    target: str | Path,
    input_mode: InputMode | None = None,
    force_rescan: bool = False,
    target_name: str | None = None,
    db: ScanDatabase | None = None,
    config: dict[str, Any] | None = None,
    use_cuda_dl: bool = True,
) -> dict[str, Any]:
    """Execute Modules 1-4 sequentially with SQLite caching and strict VRAM cleanup."""
    from src.analysis.ast_parser import PythonASTParser
    from src.analysis.call_graph import ScopedCallGraphBuilder
    from src.dl_engine.predictor import VulnerabilityPredictor
    from src.ingestion.git_forensics import GitForensicsAnalyzer
    from src.ingestion.repo_loader import RepoLoader
    from src.ml_engine.explainer import PriorityExplainer
    from src.ml_engine.feature_builder import _load_cwe_label_to_id, extract_fusion_rows
    from src.ml_engine.scorer import ExploitPriorityScorer
    from src.ml_engine.threat_intel import OfflineThreatIntel
    from src.rag_patcher.copilot import free_cuda_for_ollama

    cfg = config or load_config()
    active_db = db or ScanDatabase(config=cfg)
    loader = RepoLoader(cfg)

    with loader.load(target, mode=input_mode) as loaded:
        resolved_name = _derive_target_name(loaded, override_name=target_name)
        commit_hash = _derive_commit_hash(loaded)

        if not force_rescan:
            cached = active_db.get_cached_scan(resolved_name, commit_hash)
            if cached is not None:
                cached["cache_hit"] = True
                return cached

        forensics = GitForensicsAnalyzer(cfg)
        git_res = forensics.analyze(loaded)

        parser = PythonASTParser()
        parsed_files = [
            parser.parse_file(py_path, loaded.root_path)
            for py_path in loaded.python_files
        ]
        cg_res = ScopedCallGraphBuilder(cfg).build(parsed_files)

        node_ids = list(cg_res.nodes.keys())
        dl_map: dict[str, dict[str, Any]] = {}
        if node_ids:
            dl_device = "cuda" if use_cuda_dl else "cpu"
            predictor = VulnerabilityPredictor(device=dl_device, config=cfg)
            try:
                snippets = [str(cg_res.nodes[nid]["source_code"]) for nid in node_ids]
                preds = predictor.predict_batch(snippets, batch_size=8)
                dl_map = dict(zip(node_ids, preds))
            finally:
                predictor.unload()
                free_cuda_for_ollama()

        threat_intel = OfflineThreatIntel(config=cfg)
        cwe_label_to_id = _load_cwe_label_to_id(cfg)
        fusion_rows = extract_fusion_rows(
            nodes=cg_res.nodes,
            git_per_file=git_res["per_file"],
            dl_predictions=dl_map,
            threat_intel=threat_intel,
            cwe_label_to_id=cwe_label_to_id,
            repo_id=resolved_name,
            split_tag="live",
            config=cfg,
        )

        findings: list[dict[str, Any]] = []
        node_risk_lookup: dict[str, dict[str, Any]] = {}

        if fusion_rows:
            scorer = ExploitPriorityScorer(config=cfg)
            scorer.load()
            scores = scorer.predict(fusion_rows)
            explainer = PriorityExplainer(scorer.model)
            explanations = explainer.explain_batch(fusion_rows, top_k=3)

            for row, sc, exp in zip(fusion_rows, scores, explanations):
                nid = str(row["node_id"])
                finding = {
                    "node_id": nid,
                    "file_path": str(row["file_path"]),
                    "function_name": str(row.get("function_name") or ""),
                    "start_line": int(row.get("start_line", 1)),
                    "end_line": int(row.get("end_line", 1)),
                    "is_reachable": bool(row.get("is_reachable_from_entry", 0)),
                    "hops": int(row.get("shortest_entry_hops", -1)),
                    "attack_path": list(row.get("exact_attack_path") or []),
                    "dl_vuln_prob": float(row.get("dl_vuln_prob", 0.0)),
                    "predicted_cwe": str(row.get("predicted_cwe", "Other-CWE")),
                    "risk_score": float(sc["priority_score"]),
                    "severity": str(sc["severity_tier"]),
                    "shap_drivers": exp["top_drivers"],
                    "source_code": str(row.get("source_code", "")),
                    "patch": None,
                    "verification": None,
                }
                findings.append(finding)
                node_risk_lookup[nid] = {
                    "risk_score": finding["risk_score"],
                    "severity": finding["severity"],
                    "predicted_cwe": finding["predicted_cwe"],
                    "dl_vuln_prob": finding["dl_vuln_prob"],
                    "shap_drivers": finding["shap_drivers"],
                }

        findings.sort(key=lambda item: item["risk_score"], reverse=True)

        graph_nodes = []
        for nid, attrs in cg_res.nodes.items():
            risk_meta = node_risk_lookup.get(nid, {})
            graph_nodes.append(
                {
                    "node_id": nid,
                    "file_path": attrs["file_path"],
                    "function_name": attrs["function_name"],
                    "start_line": attrs["start_line"],
                    "end_line": attrs["end_line"],
                    "is_entry_point": bool(attrs["is_entry_point"]),
                    "has_sensitive_sink": bool(attrs["has_sensitive_sink"]),
                    "matched_sinks": list(attrs.get("matched_sinks", [])),
                    "is_reachable": bool(attrs["is_reachable_from_entry"]),
                    "hops": int(attrs["shortest_entry_hops"]),
                    "attack_path": list(attrs.get("exact_attack_path", [])),
                    "risk_score": float(risk_meta.get("risk_score", 0.0)),
                    "severity": str(risk_meta.get("severity", "LOW")),
                    "predicted_cwe": str(risk_meta.get("predicted_cwe", "Other-CWE")),
                    "dl_vuln_prob": float(risk_meta.get("dl_vuln_prob", 0.0)),
                }
            )

        graph_edges = [
            {
                "source": u,
                "target": v,
                "line": int(edge_data.get("line", 0)),
                "callee_expr": str(edge_data.get("callee_expr", "")),
            }
            for u, v, edge_data in cg_res.graph.edges(data=True)
        ]

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

        cg_summary = cg_res.summary()
        scan_record = {
            "scan_id": uuid.uuid4().hex[:12],
            "target_name": resolved_name,
            "input_mode": loaded.input_mode,
            "commit_hash": commit_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_files": len(loaded.python_files),
                "total_functions": len(findings),
                "reachable_functions": sum(1 for f in findings if f["is_reachable"]),
                "critical_count": sev_counts["CRITICAL"],
                "high_count": sev_counts["HIGH"],
                "medium_count": sev_counts["MEDIUM"],
                "low_count": sev_counts["LOW"],
                "edge_count": cg_summary["edge_count"],
                "entry_count": cg_summary["entry_count"],
                "sink_count": cg_summary["sink_count"],
                "unresolved_dynamic_call_count": cg_summary["unresolved_dynamic_call_count"],
                "is_git_repo": bool(git_res["is_git_repo"]),
            },
            "git_time_bombs": git_res.get("time_bomb_files", []),
            "unresolved_calls": cg_res.unresolved_dynamic_calls,
            "graph": {"nodes": graph_nodes, "edges": graph_edges},
            "findings": findings,
        }
        scan_id = active_db.save_scan(scan_record)
        hydrated = active_db.get_scan(scan_id)
        assert hydrated is not None
        hydrated["cache_hit"] = False
        return hydrated


def run_patch_for_finding(
    finding_id: str,
    db: ScanDatabase | None = None,
    config: dict[str, Any] | None = None,
    copilot: LocalRAGCopilot | None = None,
    gate: DualVerificationGate | None = None,
) -> dict[str, Any]:
    """Run Module 5 local RAG copilot + Dual Verification Gate for a saved finding."""
    from src.dl_engine.predictor import VulnerabilityPredictor
    from src.rag_patcher.copilot import LocalRAGCopilot, free_cuda_for_ollama
    from src.rag_patcher.indexer import SecurityKnowledgeIndex
    from src.rag_patcher.verifier import DualVerificationGate

    cfg = config or load_config()
    active_db = db or ScanDatabase(config=cfg)
    finding = active_db.get_finding(finding_id)
    if finding is None:
        raise KeyError(f"Finding not found: {finding_id}")

    free_cuda_for_ollama()
    if copilot is None:
        kb_index = SecurityKnowledgeIndex(config=cfg)
        kb_index.load()
        copilot = LocalRAGCopilot(index=kb_index, config=cfg)

    if gate is None:
        cpu_predictor = VulnerabilityPredictor(device="cpu", config=cfg)
        gate = DualVerificationGate(cpu_predictor=cpu_predictor, config=cfg)

    shap_summary = " | ".join(
        d.get("text", str(d)) if isinstance(d, dict) else str(d)
        for d in finding.get("shap_drivers", [])
    )

    result = gate.remediate_and_verify(
        copilot=copilot,
        source_code=finding["source_code"],
        predicted_cwe=finding["predicted_cwe"],
        original_vuln_prob=finding["dl_vuln_prob"],
        attack_path=finding.get("attack_path", []),
        shap_summary=shap_summary,
    )

    patch_data = {
        "hacker_storyboard": result.get("hacker_storyboard", []),
        "explanation": result.get("explanation", ""),
        "patched_code": result.get("patched_code", ""),
        "citations": result.get("citations", []),
    }
    verification_data = {
        "gate1_passed": bool(result.get("gate1_passed", False)),
        "gate2_passed": bool(result.get("gate2_passed", False)),
        "verified_safe": bool(result.get("verified_safe", False)),
        "original_vuln_prob": float(result.get("original_vuln_prob", finding["dl_vuln_prob"])),
        "post_patch_vuln_prob": float(result.get("post_patch_vuln_prob", 1.0)),
        "post_patch_cwe": str(result.get("post_patch_cwe", "Other-CWE")),
        "pass1_verified": bool(result.get("pass1_verified", False)),
        "attempts": int(result.get("attempts", 1)),
        "latency_sec": float(result.get("latency_sec", 0.0)),
        "failure_reasons": list(result.get("failure_reasons", [])),
    }

    active_db.save_finding_patch(finding_id, patch_data, verification_data)
    updated = active_db.get_finding(finding_id)
    assert updated is not None
    return updated
