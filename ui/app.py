"""CodeSentinel Warm Cream & Mustard Gold Neo-Brutalist Workbench (Cloud-safe lazy imports)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config_loader import load_config
from src.storage.db import ScanDatabase
from src.storage.exporters import export_markdown, export_sarif
from ui.graph_viz import build_exploded_architecture_html, build_pyvis_graph_html

st.set_page_config(
    page_title="CodeSentinel — AI Security Workbench",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

NAV_OPTIONS = [
    ("leak_map", "1. Architecture & Leak Map"),
    ("triage", "2. Triage & AI Remediation"),
    ("benchmarks", "3. Git Forensics & Benchmarks"),
]


def _inject_neobrutalist_css(active_nav: str, active_graph_view: str) -> None:
    """Inject Warm Cream & Mustard Gold Neo-Brutalist CSS with semantic button states."""
    nav_rules = []
    for nav_key, _ in NAV_OPTIONS:
        if nav_key == active_nav:
            nav_rules.append(
                f"""
                .st-key-nav_{nav_key} button {{
                    background-color: #E4BE74 !important;
                    color: #111111 !important;
                    font-weight: 800 !important;
                    border: 2px solid #111111 !important;
                    box-shadow: 3px 3px 0px #111111 !important;
                }}
                """
            )
        else:
            nav_rules.append(
                f"""
                .st-key-nav_{nav_key} button {{
                    background-color: #FAF7EE !important;
                    color: #111111 !important;
                    font-weight: 600 !important;
                    border: 2px solid #111111 !important;
                    box-shadow: 2px 2px 0px #111111 !important;
                }}
                """
            )

    pill_keys = {
        "EXPLODED VIEW": "pill_exploded",
        "FLAT SCHEMA": "pill_flat",
        "LEAK FLOWS ONLY": "pill_leaks",
    }
    pill_rules = []
    for view_label, key_name in pill_keys.items():
        if view_label == active_graph_view:
            pill_rules.append(
                f"""
                .st-key-{key_name} button {{
                    background-color: #111111 !important;
                    color: #FAF7EE !important;
                    font-weight: 800 !important;
                    border: 2px solid #111111 !important;
                    box-shadow: 3px 3px 0px #E4BE74 !important;
                }}
                """
            )
        else:
            pill_rules.append(
                f"""
                .st-key-{key_name} button {{
                    background-color: #FAF7EE !important;
                    color: #111111 !important;
                    font-weight: 700 !important;
                    border: 2px solid #111111 !important;
                    box-shadow: 2px 2px 0px #111111 !important;
                }}
                """
            )

    st.markdown(
        f"""
        <style>
        .stApp, [data-testid="stAppViewContainer"] {{
            background-color: #EAE0BD !important;
            color: #111111 !important;
        }}
        [data-testid="stHeader"] {{
            background-color: #EAE0BD !important;
        }}
        [data-testid="stSidebar"] {{
            background-color: #FAF7EE !important;
            border-right: 3px solid #111111 !important;
            color: #111111 !important;
        }}
        [data-testid="stSidebar"] * {{
            color: #111111;
        }}
        h1, h2, h3, h4, p, label, span, div {{
            color: #111111;
        }}
        [data-testid="stMetric"] {{
            background-color: #FAF7EE !important;
            border: 2px solid #111111 !important;
            box-shadow: 4px 4px 0px #111111 !important;
            padding: 12px 14px !important;
            border-radius: 4px !important;
        }}
        [data-testid="stDataFrame"] {{
            background-color: #FAF7EE !important;
            border: 2px solid #111111 !important;
            box-shadow: 4px 4px 0px #111111 !important;
            padding: 4px !important;
        }}
        .cs-card {{
            background-color: #FAF7EE;
            border: 2px solid #111111;
            box-shadow: 4px 4px 0px #111111;
            border-radius: 4px;
            padding: 14px 16px;
            margin-bottom: 12px;
            color: #111111;
        }}
        .cs-header-bar {{
            background-color: #FAF7EE;
            border: 2px solid #111111;
            box-shadow: 4px 4px 0px #111111;
            padding: 12px 18px;
            margin-bottom: 14px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }}
        .cs-status-pill-verified {{
            display: inline-block;
            background-color: #4ADE80;
            color: #111111 !important;
            border: 2px solid #111111;
            box-shadow: 3px 3px 0px #111111;
            padding: 5px 12px;
            font-family: monospace;
            font-weight: 800;
            font-size: 12px;
            letter-spacing: 0.5px;
        }}
        .cs-status-pill-cloud {{
            display: inline-block;
            background-color: #E4BE74;
            color: #111111 !important;
            border: 2px solid #111111;
            box-shadow: 3px 3px 0px #111111;
            padding: 5px 12px;
            font-family: monospace;
            font-weight: 800;
            font-size: 12px;
            letter-spacing: 0.5px;
        }}
        .cs-badge-pass {{
            display: inline-block;
            padding: 4px 10px;
            background: #4ADE80;
            color: #111111 !important;
            border: 2px solid #111111;
            box-shadow: 2px 2px 0px #111111;
            font-weight: 800;
            font-size: 12px;
        }}
        .cs-badge-fail {{
            display: inline-block;
            padding: 4px 10px;
            background: #DC2626;
            color: #FAF7EE !important;
            border: 2px solid #111111;
            box-shadow: 2px 2px 0px #111111;
            font-weight: 800;
            font-size: 12px;
        }}
        /* Primary scan button: matte Charcoal Black with Warm Cream text */
        .st-key-run_local_scan_btn button {{
            background-color: #111111 !important;
            color: #EAE0BD !important;
            border: 2px solid #111111 !important;
            box-shadow: 4px 4px 0px #E4BE74 !important;
            font-weight: 800 !important;
        }}
        .st-key-run_local_scan_btn button p,
        .st-key-run_local_scan_btn button span {{
            color: #EAE0BD !important;
        }}
        /* Verified remediation button ("Apply Patch"): Mint Emerald with #111111 text */
        .st-key-apply_patch_btn button {{
            background-color: #4ADE80 !important;
            color: #111111 !important;
            border: 2px solid #111111 !important;
            box-shadow: 4px 4px 0px #111111 !important;
            font-weight: 800 !important;
        }}
        .st-key-apply_patch_btn button p,
        .st-key-apply_patch_btn button span {{
            color: #111111 !important;
        }}
        /* Secondary export buttons (SARIF 2.1.0 / Markdown) */
        [data-testid="stDownloadButton"] button {{
            background-color: #FAF7EE !important;
            color: #111111 !important;
            border: 2px solid #111111 !important;
            box-shadow: 3px 3px 0px #111111 !important;
            font-weight: 700 !important;
        }}
        {''.join(nav_rules)}
        {''.join(pill_rules)}
        </style>
        """,
        unsafe_allow_html=True,
    )


def _get_db() -> ScanDatabase:
    return ScanDatabase()


def _load_json_safe(rel_path: str) -> dict[str, Any] | None:
    p = PROJECT_ROOT / rel_path
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def detect_runtime_capabilities(cfg: dict[str, Any]) -> dict[str, bool]:
    """Check local ML/DL packages, CUDA hardware, and Ollama without importing torch."""
    required_local = ("torch", "transformers", "tree_sitter", "lightgbm", "git")
    has_local_scanner = all(importlib.util.find_spec(pkg) is not None for pkg in required_local)
    has_local_weights = (
        PROJECT_ROOT
        / cfg.get("paths", {}).get("dl_model_dir", "models/dl_detector")
        / "best_model.pt"
    ).exists()
    has_cuda_driver = shutil.which("nvidia-smi") is not None

    ollama_url = str(
        cfg.get("rag_patcher", {}).get("ollama", {}).get("base_url", "http://127.0.0.1:11434")
    ).rstrip("/")
    ollama_available = False
    if has_local_scanner and importlib.util.find_spec("faiss") is not None:
        try:
            resp = requests.get(f"{ollama_url}/api/tags", timeout=1.0)
            ollama_available = resp.status_code == 200
        except requests.RequestException:
            ollama_available = False

    can_live_scan = has_local_scanner and has_local_weights
    can_live_patch = can_live_scan and ollama_available
    offline_verified = can_live_scan and ollama_available and has_cuda_driver
    return {
        "has_local_scanner": has_local_scanner,
        "has_local_weights": has_local_weights,
        "has_cuda_driver": has_cuda_driver,
        "ollama_available": ollama_available,
        "can_live_scan": can_live_scan,
        "can_live_patch": can_live_patch,
        "offline_verified": offline_verified,
    }


def main() -> None:
    cfg = load_config()
    db = _get_db()
    caps = detect_runtime_capabilities(cfg)

    if "active_scan_id" not in st.session_state:
        st.session_state["active_scan_id"] = None
    if "active_nav" not in st.session_state:
        st.session_state["active_nav"] = "leak_map"
    if "active_graph_view" not in st.session_state:
        st.session_state["active_graph_view"] = "EXPLODED VIEW"

    _inject_neobrutalist_css(
        active_nav=st.session_state["active_nav"],
        active_graph_view=st.session_state["active_graph_view"],
    )

    with st.sidebar:
        st.markdown("## 🛡️ CodeSentinel")
        st.caption("Neo-Brutalist Local Code Forensics Workbench")
        st.divider()

        st.subheader("Navigation")
        for nav_key, nav_label in NAV_OPTIONS:
            if st.button(nav_label, key=f"nav_{nav_key}", use_container_width=True):
                st.session_state["active_nav"] = nav_key
                st.rerun()

        st.divider()
        st.subheader("New Security Scan")
        mode_labels = {
            "GitHub URL": "github_url",
            "Local Directory": "local_dir",
            "Unified PR Diff": "pr_diff",
            "Raw Python Snippet": "snippet",
        }
        selected_mode_label = st.selectbox("Input Mode", list(mode_labels.keys()))
        input_mode = mode_labels[selected_mode_label]

        if input_mode in {"pr_diff", "snippet"}:
            target_input = st.text_area(
                "Paste Diff or Python Code",
                height=140,
                placeholder="def route_handler(cursor, uid):\n    cursor.execute(f'SELECT * FROM u WHERE id={uid}')",
                disabled=not caps["can_live_scan"],
            )
        elif input_mode == "local_dir":
            target_input = st.text_input(
                "Local Folder Path",
                value=str(PROJECT_ROOT / "src"),
                disabled=not caps["can_live_scan"],
            )
        else:
            target_input = st.text_input(
                "Public GitHub Repository URL",
                placeholder="https://github.com/owner/repo",
                disabled=not caps["can_live_scan"],
            )

        custom_name = st.text_input(
            "Optional Display Label",
            placeholder="Auto-detected",
            disabled=not caps["can_live_scan"],
        )
        force_rescan = st.checkbox(
            "Force Rescan (bypass SQLite cache)",
            value=False,
            disabled=not caps["can_live_scan"],
        )

        if st.button(
            "Run Local Scan",
            key="run_local_scan_btn",
            use_container_width=True,
            disabled=not caps["can_live_scan"],
        ):
            if not target_input.strip():
                st.warning("Provide a target repository, path, diff, or snippet first.")
            else:
                with st.spinner("Running AST Call Graph -> UniXcoder -> LightGBM + SHAP..."):
                    try:
                        from src.pipeline import run_scan_pipeline

                        res = run_scan_pipeline(
                            target=target_input.strip(),
                            input_mode=input_mode,
                            force_rescan=force_rescan,
                            target_name=custom_name.strip() or None,
                            db=db,
                            config=cfg,
                        )
                        st.session_state["active_scan_id"] = res["scan_id"]
                        cache_msg = (
                            "Loaded from SQLite cache."
                            if res.get("cache_hit")
                            else "Fresh scan completed & cached."
                        )
                        st.success(cache_msg)
                    except Exception as exc:
                        st.error(f"Scan failed: {exc}")

        st.divider()
        st.subheader("Instant Scan History")
        scans = db.list_scans()
        if scans:
            scan_options = {
                f"{s['target_name']} [{s['commit_hash']}] ({s['summary'].get('total_functions', 0)} fns)": s["scan_id"]
                for s in scans
            }
            option_labels = list(scan_options.keys())
            default_idx = 0
            if st.session_state["active_scan_id"] in scan_options.values():
                for i, lbl in enumerate(option_labels):
                    if scan_options[lbl] == st.session_state["active_scan_id"]:
                        default_idx = i
                        break
            picked_label = st.selectbox("Select Saved Scan", option_labels, index=default_idx)
            st.session_state["active_scan_id"] = scan_options[picked_label]
        else:
            st.info("No cached scans found yet.")

    active_id = st.session_state.get("active_scan_id")
    if not active_id:
        st.title("CodeSentinel Security Workbench")
        st.info("Run a local scan or select a pre-cached demo scan from the sidebar.")
        return

    scan = db.get_scan(active_id)
    if scan is None:
        st.error("Selected scan could not be loaded.")
        return

    with st.sidebar:
        st.divider()
        st.subheader("Export Audit Reports")
        sarif_bytes = json.dumps(export_sarif(scan), indent=2).encode("utf-8")
        md_bytes = export_markdown(scan).encode("utf-8")
        st.download_button(
            "SARIF 2.1.0",
            data=sarif_bytes,
            file_name=f"codesentinel_{scan['scan_id']}.sarif.json",
            mime="application/sarif+json",
            use_container_width=True,
        )
        st.download_button(
            "Markdown",
            data=md_bytes,
            file_name=f"codesentinel_{scan['scan_id']}.md",
            mime="text/markdown",
            use_container_width=True,
        )

    # Top Header Bar with Runtime Status Pill connected to detect_runtime_capabilities().
    if caps["offline_verified"]:
        status_pill_html = "<span class='cs-status-pill-verified'>OFFLINE MODE: VERIFIED</span>"
    else:
        status_pill_html = "<span class='cs-status-pill-cloud'>CLOUD DEMO MODE: PRE-CACHED</span>"

    st.markdown(
        f"""
        <div class="cs-header-bar">
          <div>
            <span style="font-size:22px;font-weight:900;">🛡️ {scan['target_name']}</span>
            <span style="margin-left:12px;font-family:monospace;font-size:13px;">
              MODE: <b>{scan['input_mode']}</b> | COMMIT: <b>{scan['commit_hash']}</b>
            </span>
          </div>
          <div>{status_pill_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not caps["offline_verified"]:
        st.markdown(
            """
            <div class="cs-card" style="background-color:#FAF7EE;">
              <b>Cloud Demo Mode (Pre-Cached Snapshots):</b> Live uncached repo cloning/scanning and live Ollama patching
              are disabled when local CUDA/Ollama runtimes are absent. Interactive Isometric Exploded Leak Maps,
              Scan History snapshots, pre-cached verified patches, benchmarks, and SARIF 2.1.0 / Markdown exports remain fully active.
            </div>
            """,
            unsafe_allow_html=True,
        )

    summary = scan.get("summary", {})
    findings = scan.get("findings", [])
    time_bombs = scan.get("git_time_bombs", [])

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Functions Scanned", summary.get("total_functions", len(findings)))
    k2.metric("Reachable Nodes", summary.get("reachable_functions", 0))
    k3.metric(
        "Critical / High",
        f"{summary.get('critical_count', 0)} / {summary.get('high_count', 0)}",
    )
    k4.metric("Dynamic Calls Logged", summary.get("unresolved_dynamic_call_count", 0))
    top_tb = time_bombs[0]["file_path"].split("/")[-1] if time_bombs else "N/A (Non-Git)"
    k5.metric("Top Time-Bomb File", top_tb)

    st.write("")
    active_nav = st.session_state["active_nav"]

    # ------------------------------------------------------------------
    # VIEW 1: Repo Architecture & Leak Map
    # ------------------------------------------------------------------
    if active_nav == "leak_map":
        p_col1, p_col2, p_col3, sel_col, dyn_col = st.columns([0.9, 0.9, 1.0, 1.8, 1.1])
        with p_col1:
            if st.button("EXPLODED VIEW", key="pill_exploded", use_container_width=True):
                st.session_state["active_graph_view"] = "EXPLODED VIEW"
                st.rerun()
        with p_col2:
            if st.button("FLAT SCHEMA", key="pill_flat", use_container_width=True):
                st.session_state["active_graph_view"] = "FLAT SCHEMA"
                st.rerun()
        with p_col3:
            if st.button("LEAK FLOWS ONLY", key="pill_leaks", use_container_width=True):
                st.session_state["active_graph_view"] = "LEAK FLOWS ONLY"
                st.rerun()

        leak_chains = [
            f
            for f in findings
            if f["is_reachable"] and (f["risk_score"] >= 60.0 or f["hops"] >= 1)
        ]
        chain_labels = {"All Highlighted Chains": None}
        for f in leak_chains:
            lbl = f"[{f['severity']} {f['risk_score']:.1f}] {f['node_id']} ({f['predicted_cwe']})"
            chain_labels[lbl] = f["node_id"]

        with sel_col:
            chosen_chain_label = st.selectbox(
                "Attack-Path Selector",
                list(chain_labels.keys()),
                label_visibility="collapsed",
            )
            selected_chain_nid = chain_labels[chosen_chain_label]

        with dyn_col:
            show_unresolved = st.checkbox("Unresolved Dynamic Calls", value=False)

        left_col, right_col = st.columns([2.25, 1.15])
        with left_col:
            cur_view = st.session_state["active_graph_view"]
            if cur_view == "EXPLODED VIEW":
                html = build_exploded_architecture_html(
                    scan_record=scan,
                    selected_chain_node_id=selected_chain_nid,
                    show_unresolved_dynamic=show_unresolved,
                    height="650px",
                )
                components.html(html, height=665, scrolling=False)
            else:
                html = build_pyvis_graph_html(
                    scan_record=scan,
                    leak_paths_only=(cur_view == "LEAK FLOWS ONLY"),
                    selected_chain_node_id=selected_chain_nid,
                    show_unresolved_dynamic=show_unresolved,
                    height="640px",
                )
                components.html(html, height=655, scrolling=False)

        with right_col:
            st.markdown("<div class='cs-card'>", unsafe_allow_html=True)
            st.subheader("Exploit Inspector")
            inspector_target = None
            if selected_chain_nid:
                inspector_target = next(
                    (f for f in findings if f["node_id"] == selected_chain_nid), None
                )
            elif leak_chains:
                inspector_target = leak_chains[0]
            elif findings:
                inspector_target = findings[0]

            if inspector_target is None:
                st.info("No functions available to inspect.")
            else:
                st.markdown(
                    f"**Node:** `{inspector_target['node_id']}`  \n"
                    f"**Risk Score:** `{inspector_target['risk_score']:.1f}/100` (`{inspector_target['severity']}`)  \n"
                    f"**Predicted CWE:** `{inspector_target['predicted_cwe']}` (`UniXcoder {inspector_target['dl_vuln_prob']:.2f}`)"
                )
                path_txt = " ➔ ".join(inspector_target.get("attack_path") or []) or "Unreachable from public entries"
                st.markdown(f"**Call Path:** `{path_txt}`")

                st.markdown("**Top-3 SHAP Risk Drivers**")
                for drv in inspector_target.get("shap_drivers") or []:
                    txt = drv.get("text", str(drv)) if isinstance(drv, dict) else str(drv)
                    st.markdown(f"- {txt}")

                st.markdown("**3-Step Hacker Storyboard**")
                patch = inspector_target.get("patch")
                if patch and patch.get("hacker_storyboard"):
                    for step_line in patch["hacker_storyboard"]:
                        st.markdown(f"- {step_line}")
                else:
                    entry_fn = (
                        inspector_target["attack_path"][0]
                        if inspector_target.get("attack_path")
                        else "Entry Point"
                    )
                    st.markdown(
                        f"- 1. Attacker Input: Untrusted payload enters `{entry_fn}`.\n"
                        f"- 2. Unchecked Flow: Reaches `{inspector_target['function_name']}()` in `{inspector_target['hops']}` hop(s).\n"
                        f"- 3. Impact: Potential `{inspector_target['predicted_cwe']}` exposure."
                    )
            st.markdown("</div>", unsafe_allow_html=True)

    # ------------------------------------------------------------------
    # VIEW 2: Prioritized Triage & AI Remediation
    # ------------------------------------------------------------------
    elif active_nav == "triage":
        f_col1, f_col2 = st.columns([1.5, 1.0])
        with f_col1:
            sev_filter = st.multiselect(
                "Filter Severity",
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
        with f_col2:
            reach_only = st.checkbox("Reachable Functions Only", value=False)

        filtered = [
            f
            for f in findings
            if f["severity"] in sev_filter and (not reach_only or f["is_reachable"])
        ]

        if not filtered:
            st.warning("No findings match the selected filters.")
        else:
            table_rows = [
                {
                    "Severity": f["severity"],
                    "Risk Score": round(f["risk_score"], 2),
                    "CWE": f["predicted_cwe"],
                    "DL Prob": round(f["dl_vuln_prob"], 3),
                    "Reachable": f["is_reachable"],
                    "Hops": f["hops"],
                    "Node": f["node_id"],
                    "Patched": bool(f.get("patch")),
                }
                for f in filtered
            ]
            st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

            st.divider()
            finding_labels = {
                f"[{f['severity']} {f['risk_score']:.1f}] {f['node_id']} ({f['predicted_cwe']})": f["finding_id"]
                for f in filtered
            }
            chosen_f_label = st.selectbox("Select Finding for AI Remediation", list(finding_labels.keys()))
            chosen_fid = finding_labels[chosen_f_label]
            chosen_finding = next(f for f in filtered if f["finding_id"] == chosen_fid)

            btn_col, info_col = st.columns([1.0, 3.0])
            with btn_col:
                if st.button(
                    "Apply Patch",
                    key="apply_patch_btn",
                    use_container_width=True,
                    disabled=not caps["can_live_patch"],
                ):
                    with st.spinner("Retrieving OWASP/CWE guides, running Qwen2.5-Coder-3B, and executing Dual Verification Gate..."):
                        try:
                            from src.pipeline import run_patch_for_finding

                            chosen_finding = run_patch_for_finding(chosen_fid, db=db, config=cfg)
                            st.success("Verified patch generated and saved to SQLite!")
                        except Exception as exc:
                            st.error(f"Patch generation error: {exc}")
            with info_col:
                if caps["can_live_patch"]:
                    st.caption(
                        "Mint Emerald action: Generates/verifies via Qwen2.5-Coder-3B (`num_ctx=4096`, `keep_alive=30s`) "
                        "and Gate 1 (Bandit/AST) + Gate 2 (CPU UniXcoder)."
                    )
                else:
                    st.caption(
                        "Cloud Demo Mode: Live Ollama patching disabled; pre-cached verified patches remain inspectable below."
                    )

            patch = chosen_finding.get("patch")
            ver = chosen_finding.get("verification")
            if patch and ver:
                b1, b2, b3, b4 = st.columns(4)
                g1_html = (
                    "<span class='cs-badge-pass'>Gate 1: PASS (Syntax + Bandit + AST)</span>"
                    if ver.get("gate1_passed")
                    else "<span class='cs-badge-fail'>Gate 1: FAIL</span>"
                )
                g2_html = (
                    "<span class='cs-badge-pass'>Gate 2: PASS (UniXcoder <= 0.30)</span>"
                    if ver.get("gate2_passed")
                    else "<span class='cs-badge-fail'>Gate 2: FAIL (> 0.30)</span>"
                )
                b1.markdown(g1_html, unsafe_allow_html=True)
                b2.markdown(g2_html, unsafe_allow_html=True)
                b3.metric("Before Patch DL Risk", f"{ver.get('original_vuln_prob', 0.0):.2f}")
                b4.metric("After Patch DL Risk", f"{ver.get('post_patch_vuln_prob', 0.0):.2f}")

                st.markdown(f"**OWASP/CWE Explanation:** {patch.get('explanation', '')}")
                if patch.get("citations"):
                    cites = ", ".join(f"{c['cwe']} ({c['source_file']})" for c in patch["citations"])
                    st.caption(f"RAG Citations: {cites}")
                if ver.get("failure_reasons"):
                    st.warning("Verification notes: " + " | ".join(ver["failure_reasons"]))

                c_left, c_right = st.columns(2)
                with c_left:
                    st.markdown("**Original Vulnerable Code**")
                    st.code(chosen_finding["source_code"], language="python")
                with c_right:
                    st.markdown("**Verified Patched Code**")
                    st.code(patch.get("patched_code", ""), language="python")
            else:
                st.markdown("**Source Function Preview**")
                st.code(chosen_finding["source_code"], language="python")

    # ------------------------------------------------------------------
    # VIEW 3: Git Forensics & Model Benchmarks
    # ------------------------------------------------------------------
    else:
        st.subheader("Top-5 Git \"Time-Bomb\" Files")
        if time_bombs:
            st.dataframe(pd.DataFrame(time_bombs), use_container_width=True, hide_index=True)
        else:
            st.info("No Git commit history available for this scan target.")

        st.divider()
        st.subheader("Held-Out Model Evaluation Benchmarks")
        ml_eval = _load_json_safe("models/ml_scorer/eval_metrics.json")
        dl_eval = _load_json_safe("models/dl_detector/metrics.json")
        patch_eval = _load_json_safe("models/rag_index/patch_eval_metrics.json")

        if ml_eval:
            st.markdown(
                f"**Multi-File Repository Ablation (`{ml_eval.get('eval_repos', 0)}` held-out repos / "
                f"`{ml_eval.get('eval_rows', 0)}` functions)**"
            )
            models_dict = ml_eval.get("models", {})
            bench_rows = []
            for name, m in models_dict.items():
                bench_rows.append(
                    {
                        "Model": name,
                        "RMSE": m["rmse"],
                        "Spearman Rho": m["spearman_rho"],
                        "NDCG@10": m["ndcg_at_10"],
                        "Precision": m["precision"],
                        "Recall": m["recall"],
                        "F1": m["f1"],
                        "PR-AUC": m["pr_auc"],
                        "FP": m["fp"],
                        "FP Reduction vs Bandit": f"{m['false_positive_reduction_vs_bandit'] * 100:.1f}%",
                    }
                )
            st.dataframe(pd.DataFrame(bench_rows), use_container_width=True, hide_index=True)

        c_dl, c_rag = st.columns(2)
        with c_dl:
            if dl_eval:
                st.markdown("**UniXcoder Fine-Tuning (`models/dl_detector/metrics.json`)**")
                tm = dl_eval.get("test_metrics", {})
                st.json(
                    {
                        "peak_vram_mb": dl_eval.get("peak_vram_mb"),
                        "best_epoch": dl_eval.get("best_epoch"),
                        **tm,
                    }
                )
        with c_rag:
            if patch_eval:
                st.markdown("**RAG Patch Benchmark (`50` Reachable Test Functions)**")
                st.json(
                    {
                        "benchmark_size": patch_eval.get("benchmark_size"),
                        "gate1_pass_rate": patch_eval.get("gate1_pass_rate"),
                        "gate2_pass_rate": patch_eval.get("gate2_pass_rate"),
                        "avg_latency_sec": patch_eval.get("avg_latency_sec"),
                    }
                )


if __name__ == "__main__":
    main()
