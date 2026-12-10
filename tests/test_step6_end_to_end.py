"""Step 6 end-to-end verification tests for SQLite cache, SARIF, FastAPI, PyVis, and demos."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from api.main import app
from src.config_loader import PROJECT_ROOT
from src.ingestion.repo_loader import safe_rmtree
from src.pipeline import run_scan_pipeline
from src.storage.db import ScanDatabase
from src.storage.exporters import export_markdown, export_sarif
from ui.graph_viz import build_exploded_architecture_html, build_pyvis_graph_html


def _make_sample_vuln_dir(root: Path) -> None:
    (root / "db.py").write_text(
        '''def query_user(cursor, name):
    return cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
''',
        encoding="utf-8",
    )
    (root / "routes.py").write_text(
        '''from db import query_user

@app.route("/user")
def user_route(request, cursor, audit_client):
    audit_client.track("hit")
    return query_user(cursor, request.args.get("name", ""))

def dead_eval_helper(payload):
    return eval(payload)

def safe_helper(val):
    return str(val)
''',
        encoding="utf-8",
    )


def test_sqlite_cache_sarif_markdown_and_pyvis() -> None:
    """Verify SQLite scan caching, SARIF 2.1.0 + Markdown export, and PyVis HTML generation."""
    tmp_root = Path(tempfile.mkdtemp(prefix="cs_e2e_db_"))
    try:
        repo_dir = tmp_root / "sample_app"
        repo_dir.mkdir(parents=True)
        _make_sample_vuln_dir(repo_dir)

        db_file = tmp_root / "test_codesentinel.db"
        db = ScanDatabase(db_path=db_file)

        first = run_scan_pipeline(
            target=repo_dir,
            input_mode="local_dir",
            force_rescan=False,
            target_name="SampleApp",
            db=db,
            use_cuda_dl=False,
        )
        assert first["cache_hit"] is False
        assert first["summary"]["total_functions"] == 4
        assert first["summary"]["unresolved_dynamic_call_count"] >= 1

        # Second scan with force_rescan=False must hit SQLite cache.
        second = run_scan_pipeline(
            target=repo_dir,
            input_mode="local_dir",
            force_rescan=False,
            target_name="SampleApp",
            db=db,
            use_cuda_dl=False,
        )
        assert second["cache_hit"] is True
        assert second["scan_id"] == first["scan_id"]

        # Force rescan creates a fresh scan_id.
        third = run_scan_pipeline(
            target=repo_dir,
            input_mode="local_dir",
            force_rescan=True,
            target_name="SampleApp",
            db=db,
            use_cuda_dl=False,
        )
        assert third["cache_hit"] is False
        assert third["scan_id"] != first["scan_id"]

        # Boost one reachable finding to >= 60 to verify glowing red SARIF & PyVis chain styling.
        for n in third["graph"]["nodes"]:
            if "query_user" in n["node_id"]:
                n["risk_score"] = 84.0
                n["severity"] = "CRITICAL"
        for f in third["findings"]:
            if "query_user" in f["node_id"]:
                f["risk_score"] = 84.0
                f["severity"] = "CRITICAL"

        sarif = export_sarif(third, min_risk_score=15.0)
        assert sarif["version"] == "2.1.0"
        run0 = sarif["runs"][0]
        assert run0["tool"]["driver"]["name"] == "CodeSentinel"
        assert len(run0["tool"]["driver"]["rules"]) >= 1
        assert len(run0["results"]) >= 1
        crit_res = next(r for r in run0["results"] if r["properties"]["risk_score"] == 84.0)
        assert crit_res["level"] == "error"
        assert len(crit_res["codeFlows"][0]["threadFlows"][0]["locations"]) == 2

        md_report = export_markdown(third)
        assert "# CodeSentinel Security Audit Report" in md_report
        assert "query_user" in md_report

        html_full = build_pyvis_graph_html(
            third, leak_paths_only=False, show_unresolved_dynamic=True
        )
        assert "vis-network" in html_full or "Network" in html_full
        assert "#ff2b2b" in html_full
        assert "#f59e0b" in html_full
        assert "audit_client.track" in html_full
        assert '"direction": "LR"' in html_full

        html_leaks = build_pyvis_graph_html(
            third,
            leak_paths_only=True,
            selected_chain_node_id="db.py::query_user",
            show_unresolved_dynamic=False,
        )
        assert "0.15" in html_leaks

        exploded_light = build_exploded_architecture_html(
            third,
            selected_chain_node_id="db.py::query_user",
            show_unresolved_dynamic=True,
            theme_mode="light",
        )
        assert "TIER 1: PUBLIC SURFACE &amp; HTTP INGRESS" in exploded_light
        assert "TIER 2: ROUTING &amp; DISPATCH [AST CALL TREE]" in exploded_light
        assert "TIER 3: BUSINESS LOGIC &amp; SERVICE FUNCTIONS" in exploded_light
        assert "TIER 4: EXECUTION &amp; SYSTEM SINKS" in exploded_light
        assert "DETACHED: UNREACHABLE (0-HOP / DEAD)" in exploded_light
        assert "#DC2626" in exploded_light
        assert "#FAF7EE" in exploded_light
        assert "Risk: 84.0" in exploded_light
        assert "audit_client.track" in exploded_light

        exploded_dark = build_exploded_architecture_html(
            third,
            selected_finding_id=third["findings"][0]["finding_id"],
            theme_mode="dark",
        )
        assert "#1E1D1A" in exploded_dark
        assert "#D6CEB2" in exploded_dark
        assert "#FF3B3B" in exploded_dark

        pyvis_dark = build_pyvis_graph_html(third, theme_mode="dark")
        assert "#1E1D1A" in pyvis_dark
    finally:
        safe_rmtree(tmp_root)


def test_graph_viz_ui_app_keyword_signatures() -> None:
    """Verify graph_viz helpers accept exact keyword args from ui/app.py in light and dark modes."""
    sample_nodes = [
        {
            "finding_id": "f_test_1",
            "node_id": "routes.py::checkout",
            "function_name": "checkout",
            "file_path": "routes.py",
            "is_entry_point": True,
            "is_reachable": True,
            "has_sensitive_sink": True,
            "hops": 0,
            "risk_score": 82.5,
            "severity": "CRITICAL",
            "predicted_cwe": "CWE-89",
            "dl_vuln_prob": 0.91,
            "attack_path": ["routes.py::checkout"],
            "matched_sinks": ["cursor.execute"],
        },
        {
            "finding_id": "f_test_2",
            "node_id": "utils.py::dead_helper",
            "function_name": "dead_helper",
            "file_path": "utils.py",
            "is_entry_point": False,
            "is_reachable": False,
            "has_sensitive_sink": True,
            "hops": -1,
            "risk_score": 41.0,
            "severity": "MEDIUM",
            "predicted_cwe": "CWE-78",
            "dl_vuln_prob": 0.62,
            "attack_path": [],
            "matched_sinks": ["os.system"],
        },
    ]
    sample_scan = {
        "findings": sample_nodes,
        "graph": {"nodes": sample_nodes, "edges": []},
        "unresolved_calls": [
            {"caller": "routes.py::checkout", "callee_expr": "client.track", "line": 12}
        ],
    }

    for mode in ("light", "dark"):
        exploded = build_exploded_architecture_html(
            scan_record=sample_scan,
            selected_finding_id="f_test_1",
            selected_chain_node_id="routes.py::checkout",
            show_dynamic_calls=True,
            leak_flows_only=True,
            theme_mode=mode,
            height="620px",
        )
        pyvis_html = build_pyvis_graph_html(
            scan_record=sample_scan,
            selected_finding_id="f_test_1",
            selected_chain_node_id="routes.py::checkout",
            show_dynamic_calls=True,
            leak_flows_only=True,
            theme_mode=mode,
            height="620px",
        )
        assert "<svg" in exploded
        assert "client.track" in exploded
        assert "vis-network" in pyvis_html or "network" in pyvis_html
        assert "client.track" in pyvis_html


def test_fastapi_end_to_end_endpoints() -> None:
    """Verify FastAPI /scan, /scans, /patch/{finding_id}, /export/sarif, /export/markdown."""
    tmp_root = Path(tempfile.mkdtemp(prefix="cs_e2e_api_"))
    old_db_path = getattr(app.state, "db_path", None)
    try:
        db_file = tmp_root / "api_test.db"
        app.state.db_path = str(db_file)
        client = TestClient(app)

        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        snippet = (
            '@app.route("/run")\n'
            "def run_cmd(request):\n"
            '    import os\n'
            '    return os.system(request.args.get("cmd", "id"))\n'
        )
        scan_resp = client.post(
            "/api/scan",
            json={"target": snippet, "input_mode": "snippet", "target_name": "ApiSnippetDemo"},
        )
        assert scan_resp.status_code == 200, scan_resp.text
        scan_data = scan_resp.json()
        scan_id = scan_data["scan_id"]
        finding_id = scan_data["findings"][0]["finding_id"]

        list_resp = client.get("/api/scans")
        assert list_resp.status_code == 200
        assert any(s["scan_id"] == scan_id for s in list_resp.json()["scans"])

        get_resp = client.get(f"/api/scans/{scan_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["target_name"] == "ApiSnippetDemo"

        fake_ollama_resp = MagicMock()
        fake_ollama_resp.status_code = 200
        fake_ollama_resp.json.return_value = {
            "response": json.dumps(
                {
                    "hacker_storyboard": [
                        "1. Attacker Input: Passes shell payload in `cmd` param.",
                        "2. Unchecked Flow: Passed straight to os.system().",
                        "3. Impact: Arbitrary OS command execution.",
                    ],
                    "explanation": "[CWE-78] Avoid os.system with user input; validate and pass list args with shell=False.",
                    "patched_code": (
                        "def run_cmd(request):\n"
                        "    import subprocess\n"
                        '    cmd = request.args.get("cmd", "id")\n'
                        '    if cmd not in {"id", "whoami"}:\n'
                        '        raise ValueError("Invalid command")\n'
                        "    return subprocess.run([cmd], shell=False, check=True)\n"
                    ),
                }
            )
        }
        with patch("src.rag_patcher.copilot.requests.post", return_value=fake_ollama_resp):
            patch_resp = client.post(f"/api/patch/{finding_id}")

        assert patch_resp.status_code == 200, patch_resp.text
        patched_finding = patch_resp.json()
        assert patched_finding["patch"] is not None
        assert patched_finding["verification"]["gate1_passed"] is True

        sarif_resp = client.get(f"/api/export/{scan_id}/sarif")
        assert sarif_resp.status_code == 200
        assert sarif_resp.json()["version"] == "2.1.0"

        md_resp = client.get(f"/api/export/{scan_id}/markdown")
        assert md_resp.status_code == 200
        assert "ApiSnippetDemo" in md_resp.text
    finally:
        app.state.db_path = old_db_path
        safe_rmtree(tmp_root)


def test_preloaded_demo_cache_populated() -> None:
    """Verify data/cache/codesentinel.db contains both pre-loaded demo and self-scan."""
    db = ScanDatabase(PROJECT_ROOT / "data" / "cache" / "codesentinel.db")
    scans = db.list_scans()
    names = {s["target_name"] for s in scans}
    assert "VulnShop-Demo-WebApp" in names
    assert "CodeSentinel-SelfScan" in names

    demo_meta = next(s for s in scans if s["target_name"] == "VulnShop-Demo-WebApp")
    demo_scan = db.get_scan(demo_meta["scan_id"])
    assert demo_scan is not None
    assert any(f.get("patch") is not None for f in demo_scan["findings"])
    assert any(f["is_reachable"] and "fetch_user_by_name" in f["node_id"] for f in demo_scan["findings"])
    assert any((not f["is_reachable"]) and "unused_eval_helper" in f["node_id"] for f in demo_scan["findings"])


def test_cloud_lazy_imports_and_capability_fallback() -> None:
    """Verify ui.app and src.pipeline import zero heavy ML/DL libraries at startup."""
    probe = (
        "import sys, src.pipeline, ui.app; "
        "heavy = [m for m in ('torch','transformers','lightgbm','shap','faiss','tree_sitter') if m in sys.modules]; "
        "assert not heavy, f'Unexpected heavy imports at startup: {heavy}'; "
        "print('LAZY_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "LAZY_OK" in proc.stdout

    from ui.app import choose_default_scan_id, detect_runtime_capabilities, get_theme_css_vars
    from src.config_loader import load_config

    cfg = load_config()
    with patch("ui.app.importlib.util.find_spec", return_value=None):
        caps = detect_runtime_capabilities(cfg)
    assert caps["has_local_scanner"] is False
    assert caps["can_live_scan"] is False
    assert caps["can_live_patch"] is False
    assert caps["offline_verified"] is False

    picked = choose_default_scan_id(
        [
            {"scan_id": "s1", "target_name": "CodeSentinel-SelfScan"},
            {"scan_id": "s2", "target_name": "VulnShop-Demo-WebApp"},
        ]
    )
    assert picked == "s2"

    light_vars = get_theme_css_vars("Warm Cream Light")
    dark_vars = get_theme_css_vars("Obsidian Dark")
    assert light_vars["bg_canvas"] == "#EAE0BD" and light_vars["card_bg"] == "#FAF7EE"
    assert dark_vars["bg_canvas"] == "#141311" and dark_vars["card_bg"] == "#1E1D1A"


def test_css_injection_no_blank_lines_or_markdown_indentation() -> None:
    """Verify UI and SVG <style> injection uses st.markdown with @import fonts, 1 <style> pair, and no blank/indented lines."""
    import ui.app as app_mod
    from ui.app import _inject_neobrutalist_css, build_neobrutalist_style_html

    for theme_name in ("Warm Cream Light", "Obsidian Dark"):
        style_markup, _ = build_neobrutalist_style_html(
            theme_label=theme_name,
            active_nav="leak_map",
            active_graph_view="EXPLODED VIEW",
        )
        assert style_markup.count("<style>") == 1
        assert style_markup.count("</style>") == 1
        assert style_markup.startswith("<style>")
        assert style_markup.endswith("</style>")
        assert "\n\n" not in style_markup
        assert not any(line.startswith("    ") for line in style_markup.splitlines())
        lines = style_markup.splitlines()
        assert lines[1].startswith("@import url('https://fonts.googleapis.com/css2?family=Chakra+Petch")
        for expected_rule in (
            ".cs-masthead",
            ".cs-section-bar",
            ".cs-cloud-strip",
            ".cs-kpi-card",
            ".cs-footer-bar",
            ".st-key-run_local_scan_btn",
            ".st-key-apply_patch_btn",
            "#E4BE74",
            "#4ADE80",
        ):
            assert expected_rule in style_markup

    with patch.object(app_mod.st, "markdown") as mock_md, patch.object(
        app_mod.st, "html", create=True
    ) as mock_html:
        _inject_neobrutalist_css("Obsidian Dark", "leak_map", "EXPLODED VIEW")
        mock_html.assert_not_called()
        mock_md.assert_called_once()
        args, kwargs = mock_md.call_args
        assert kwargs.get("unsafe_allow_html") is True
        assert "<style>" in args[0] and "\n\n" not in args[0]

    exploded = build_exploded_architecture_html({"findings": [], "graph": {"nodes": [], "edges": []}})
    style_start = exploded.index("<style>")
    style_end = exploded.index("</style>") + len("</style>")
    svg_style = exploded[style_start:style_end]
    assert "\n\n" not in svg_style
    assert not any(line.startswith("    ") for line in svg_style.splitlines())


