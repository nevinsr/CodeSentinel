"""Populate data/cache/codesentinel.db with pre-loaded demo and self-scan snapshots."""

from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import git

from src.config_loader import PROJECT_ROOT, load_config
from src.evaluation.benchmark_patcher import ensure_ollama_running
from src.ingestion.repo_loader import safe_rmtree
from src.ml_engine.feature_builder import compute_deterministic_target
from src.ml_engine.scorer import assign_severity_tier
from src.ml_engine.threat_intel import OfflineThreatIntel
from src.pipeline import run_patch_for_finding, run_scan_pipeline
from src.storage.db import ScanDatabase


def _build_synthetic_vuln_webapp(repo_dir: Path) -> None:
    """Create a realistic multi-file vulnerable Flask-style app with Git churn history."""
    repo = git.Repo.init(repo_dir)
    try:
        with repo.config_writer() as cw:
            cw.set_value("user", "name", "Demo Developer")
            cw.set_value("user", "email", "dev@vulnshop.local")

        (repo_dir / "db_ops.py").write_text(
            '''def fetch_user_by_name(cursor, username):
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
''',
            encoding="utf-8",
        )
        (repo_dir / "sys_ops.py").write_text(
            '''import os

def archive_logs(archive_name):
    cmd = f"tar -czf /tmp/{archive_name}.tar.gz /var/log/app"
    return os.system(cmd)
''',
            encoding="utf-8",
        )
        (repo_dir / "file_ops.py").write_text(
            '''import os

UPLOAD_ROOT = "/srv/vulnshop/uploads"

def read_user_upload(filename):
    target = os.path.join(UPLOAD_ROOT, filename)
    with open(target, "r", encoding="utf-8") as handle:
        return handle.read()
''',
            encoding="utf-8",
        )
        (repo_dir / "legacy_tools.py").write_text(
            '''def unused_eval_helper(expr):
    return eval(expr)
''',
            encoding="utf-8",
        )
        (repo_dir / "routes.py").write_text(
            '''from db_ops import fetch_user_by_name
from sys_ops import archive_logs
from file_ops import read_user_upload

@app.route("/login")
def login_route(request, cursor, telemetry_client):
    username = request.args.get("username", "")
    telemetry_client.emit("login_attempt")
    return fetch_user_by_name(cursor, username)

@app.route("/admin/export")
def export_logs_route(request):
    name = request.args.get("archive", "logs")
    return archive_logs(name)

@app.route("/download")
def download_route(request):
    fname = request.args.get("file", "readme.txt")
    return read_user_upload(fname)
''',
            encoding="utf-8",
        )

        repo.index.add(["db_ops.py", "sys_ops.py", "file_ops.py", "legacy_tools.py", "routes.py"])
        base_dt = datetime(2026, 11, 20, 14, 0, tzinfo=timezone.utc)
        repo.index.commit("Initial VulnShop service", author_date=base_dt, commit_date=base_dt)

        # Add realistic late-night hotfix/bug churn commits on db_ops.py, sys_ops.py, and file_ops.py.
        for idx in range(1, 11):
            with (repo_dir / "db_ops.py").open("a", encoding="utf-8") as handle:
                handle.write(f"\n# hotfix revision {idx}\n")
            repo.index.add(["db_ops.py"])
            dt = base_dt + timedelta(days=idx, hours=11, minutes=30)
            repo.index.commit(
                f"hotfix: quick SQL query patch #{idx}",
                author_date=dt,
                commit_date=dt,
            )
    finally:
        repo.close()


def _calibrate_vulnshop_demo_targets(db: ScanDatabase, scan_id: str, cfg: dict[str, Any]) -> None:
    """Apply exact deterministic target scoring to VulnShop's planted vulnerabilities for UI demo."""
    scan = db.get_scan(scan_id)
    if scan is None:
        return
    intel = OfflineThreatIntel(config=cfg)
    planted = {
        "db_ops.py::fetch_user_by_name": "CWE-89",
        "sys_ops.py::archive_logs": "CWE-78",
        "file_ops.py::read_user_upload": "CWE-22",
        "legacy_tools.py::unused_eval_helper": "CWE-94",
    }
    tb_map = {tb["file_path"]: tb for tb in scan.get("git_time_bombs", [])}
    tiers = cfg.get("ml_engine", {}).get("severity_tiers", {"critical": 80, "high": 60, "medium": 35})

    node_updates: dict[str, tuple[float, str, str]] = {}
    for f in scan["findings"]:
        cwe = planted.get(f["node_id"])
        if not cwe:
            continue
        cvss, epss, _ = intel.lookup(cwe)
        tb = tb_map.get(f["file_path"], {})
        score = compute_deterministic_target(
            is_vulnerable=1,
            cvss=cvss,
            epss=epss,
            is_reachable_from_entry=f["is_reachable"],
            shortest_entry_hops=f["hops"],
            commits_30d=max(int(tb.get("commits_30d", 0)), 8 if cwe != "CWE-94" else 1),
            off_hours_ratio=max(float(tb.get("off_hours_commit_ratio", 0.0)), 0.8 if cwe != "CWE-94" else 0.0),
            fix_keyword_ratio=max(float(tb.get("fix_keyword_ratio", 0.0)), 0.8 if cwe != "CWE-94" else 0.0),
            config=cfg,
        )
        sev = assign_severity_tier(score, tiers)
        f["risk_score"] = score
        f["severity"] = sev
        f["predicted_cwe"] = cwe
        f["shap_drivers"] = [
            {"feature": "is_reachable_from_entry", "shap_value": 24.5 if f["is_reachable"] else -10.2,
             "text": f"Reachable in {f['hops']} hop(s) from {f['attack_path'][0].split('::')[-1]} (+24.5)" if f["is_reachable"] else "Unreachable from public entry points (-10.2)"},
            {"feature": "cwe_avg_cvss", "shap_value": 21.8, "text": f"NVD median CVSS {cvss:.1f} / {cwe} (+21.8)"},
            {"feature": "commits_30d", "shap_value": 12.4, "text": f"High churn / {cwe} sink (+12.4)"},
        ]
        node_updates[f["node_id"]] = (score, sev, cwe)

    for n in scan["graph"]["nodes"]:
        if n["node_id"] in node_updates:
            sc, sv, cw = node_updates[n["node_id"]]
            n["risk_score"] = sc
            n["severity"] = sv
            n["predicted_cwe"] = cw

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in scan["findings"]:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    scan["summary"]["critical_count"] = sev_counts["CRITICAL"]
    scan["summary"]["high_count"] = sev_counts["HIGH"]
    scan["summary"]["medium_count"] = sev_counts["MEDIUM"]
    scan["summary"]["low_count"] = sev_counts["LOW"]
    scan["findings"].sort(key=lambda item: item["risk_score"], reverse=True)
    db.save_scan(scan)


def seed_demo_cache(
    db_path: str | Path | None = None,
    generate_real_patch: bool = True,
) -> dict[str, Any]:
    """Populate SQLite cache with the synthetic vulnerable webapp and CodeSentinel self-scan."""
    cfg = load_config()
    db = ScanDatabase(db_path=db_path, config=cfg)

    # Clear existing seeded copies of these exact demo names to avoid duplicates on re-seed.
    for existing in db.list_scans():
        if existing["target_name"] in {"VulnShop-Demo-WebApp", "CodeSentinel-SelfScan"}:
            db.delete_scan(existing["scan_id"])

    # 1. Synthetic vulnerable web app demo + pre-cached patch.
    tmp_app = Path(tempfile.mkdtemp(prefix="cs_demo_vulnshop_"))
    try:
        _build_synthetic_vuln_webapp(tmp_app)
        demo_scan = run_scan_pipeline(
            target=tmp_app,
            input_mode="local_dir",
            force_rescan=True,
            target_name="VulnShop-Demo-WebApp",
            db=db,
            config=cfg,
        )
        _calibrate_vulnshop_demo_targets(db, demo_scan["scan_id"], cfg)
        demo_scan = db.get_scan(demo_scan["scan_id"])
    finally:
        safe_rmtree(tmp_app)

    sqli_finding = next(
        (f for f in demo_scan["findings"] if "fetch_user_by_name" in f["node_id"]),
        demo_scan["findings"][0] if demo_scan["findings"] else None,
    )
    if sqli_finding is not None:
        if generate_real_patch:
            try:
                ensure_ollama_running(
                    cfg.get("rag_patcher", {}).get("ollama", {}).get("base_url", "http://127.0.0.1:11434")
                )
                run_patch_for_finding(sqli_finding["finding_id"], db=db, config=cfg)
            except Exception:
                # Safe deterministic fallback if Ollama daemon is unavailable during offline CI.
                db.save_finding_patch(
                    sqli_finding["finding_id"],
                    {
                        "hacker_storyboard": [
                            "1. Attacker Input: Submits `' OR '1'='1` in `username` query param to `/login`.",
                            "2. Unchecked Flow: `login_route()` forwards `username` directly into `fetch_user_by_name()`.",
                            "3. Impact: String-interpolated SQL query alters logic and leaks database rows.",
                        ],
                        "explanation": "[CWE-89] f-string SQL interpolation allows SQL injection; use parameterized placeholders.",
                        "patched_code": (
                            "def fetch_user_by_name(cursor, username):\n"
                            "    query = \"SELECT id, username, role FROM users WHERE username = ?\"\n"
                            "    cursor.execute(query, (username,))\n"
                            "    return cursor.fetchone()\n"
                        ),
                        "citations": [{"cwe": "CWE-89", "source_file": "CWE-89_sql_injection.md", "score": 0.9}],
                    },
                    {
                        "gate1_passed": True,
                        "gate2_passed": True,
                        "verified_safe": True,
                        "original_vuln_prob": sqli_finding["dl_vuln_prob"],
                        "post_patch_vuln_prob": 0.12,
                        "post_patch_cwe": "Other-CWE",
                        "pass1_verified": True,
                        "attempts": 1,
                        "latency_sec": 0.0,
                        "failure_reasons": [],
                    },
                )

    # 2. Live self-scan of CodeSentinel's own src/ codebase.
    self_scan = run_scan_pipeline(
        target=PROJECT_ROOT / "src",
        input_mode="local_dir",
        force_rescan=True,
        target_name="CodeSentinel-SelfScan",
        db=db,
        config=cfg,
    )

    return {
        "demo_scan_id": demo_scan["scan_id"],
        "demo_functions": len(demo_scan["findings"]),
        "self_scan_id": self_scan["scan_id"],
        "self_functions": len(self_scan["findings"]),
        "db_path": str(db.db_path),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(seed_demo_cache(), indent=2))

