"""CodeSentinel Warm Cream & Obsidian Neo-Brutalist Workbench (Cloud-safe lazy imports)."""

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


def choose_default_scan_id(scans: list[dict[str, Any]]) -> str | None:
    """Prefer VulnShop-Demo-WebApp when present in SQLite so demo exploit chains load immediately."""
    if not scans:
        return None
    for s in scans:
        if s.get("target_name") == "VulnShop-Demo-WebApp":
            return str(s["scan_id"])
    return str(scans[0]["scan_id"])


def get_theme_css_vars(theme_label: str) -> dict[str, str]:
    """Return CSS variable map for Warm Cream Light or Obsidian Dark theme."""
    if theme_label == "Obsidian Dark":
        return {
            "theme_mode": "dark",
            "bg_canvas": "#141311",
            "card_bg": "#1E1D1A",
            "subcard_bg": "#272521",
            "border_color": "#D6CEB2",
            "shadow_color": "#000000",
            "text_primary": "#EAE0BD",
            "text_muted": "#B8B094",
            "btn_primary_bg": "#EAE0BD",
            "btn_primary_fg": "#111111",
            "leak_red": "#FF3B3B",
            "diff_add_bg": "rgba(74, 222, 128, 0.18)",
            "diff_del_bg": "rgba(255, 59, 59, 0.20)",
        }
    return {
        "theme_mode": "light",
        "bg_canvas": "#EAE0BD",
        "card_bg": "#FAF7EE",
        "subcard_bg": "#F3EDD8",
        "border_color": "#111111",
        "shadow_color": "#111111",
        "text_primary": "#111111",
        "text_muted": "#4A463B",
        "btn_primary_bg": "#111111",
        "btn_primary_fg": "#FAF7EE",
        "leak_red": "#DC2626",
        "diff_add_bg": "rgba(74, 222, 128, 0.22)",
        "diff_del_bg": "rgba(220, 38, 38, 0.16)",
    }


def _inject_neobrutalist_css(
    theme_label: str,
    active_nav: str,
    active_graph_view: str,
) -> dict[str, str]:
    """Inject dual-theme Neo-Brutalist CSS with strict border targeting and contrast rules."""
    tv = get_theme_css_vars(theme_label)

    nav_rules = []
    for nav_key, _ in NAV_OPTIONS:
        if nav_key == active_nav:
            nav_rules.append(
                f"""
                .st-key-nav_{nav_key} button,
                .st-key-nav_{nav_key} button p,
                .st-key-nav_{nav_key} button span {{
                    background-color: #E4BE74 !important;
                    color: #111111 !important;
                    font-weight: 800 !important;
                }}
                .st-key-nav_{nav_key} button {{
                    border: 2px solid var(--border-color) !important;
                    box-shadow: 3px 3px 0px var(--shadow-color) !important;
                }}
                """
            )
        else:
            nav_rules.append(
                f"""
                .st-key-nav_{nav_key} button,
                .st-key-nav_{nav_key} button p,
                .st-key-nav_{nav_key} button span {{
                    background-color: var(--card-bg) !important;
                    color: var(--text-primary) !important;
                    font-weight: 700 !important;
                }}
                .st-key-nav_{nav_key} button {{
                    border: 2px solid var(--border-color) !important;
                    box-shadow: 2px 2px 0px var(--shadow-color) !important;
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
                .st-key-{key_name} button,
                .st-key-{key_name} button p,
                .st-key-{key_name} button span {{
                    background-color: var(--btn-primary-bg) !important;
                    color: var(--btn-primary-fg) !important;
                    font-weight: 800 !important;
                }}
                .st-key-{key_name} button {{
                    border: 2px solid var(--border-color) !important;
                    box-shadow: 3px 3px 0px #E4BE74 !important;
                }}
                """
            )
        else:
            pill_rules.append(
                f"""
                .st-key-{key_name} button,
                .st-key-{key_name} button p,
                .st-key-{key_name} button span {{
                    background-color: var(--card-bg) !important;
                    color: var(--text-primary) !important;
                    font-weight: 700 !important;
                }}
                .st-key-{key_name} button {{
                    border: 2px solid var(--border-color) !important;
                    box-shadow: 2px 2px 0px var(--shadow-color) !important;
                }}
                """
            )

    st.markdown(
        f"""
        <style>
        :root {{
            --bg-canvas: {tv['bg_canvas']};
            --card-bg: {tv['card_bg']};
            --subcard-bg: {tv['subcard_bg']};
            --border-color: {tv['border_color']};
            --shadow-color: {tv['shadow_color']};
            --text-primary: {tv['text_primary']};
            --text-muted: {tv['text_muted']};
            --btn-primary-bg: {tv['btn_primary_bg']};
            --btn-primary-fg: {tv['btn_primary_fg']};
            --leak-red: {tv['leak_red']};
            --diff-add-bg: {tv['diff_add_bg']};
            --diff-del-bg: {tv['diff_del_bg']};
            --text-color: var(--text-primary);
            --background-color: var(--bg-canvas);
            --secondary-background-color: var(--card-bg);
        }}

        /* 1. Compact Header & Sidebar Spacing */
        [data-testid="stDecoration"] {{
            display: none !important;
        }}
        header[data-testid="stHeader"] {{
            background: transparent !important;
            height: 1.8rem !important;
            min-height: 1.8rem !important;
        }}
        header[data-testid="stHeader"] button,
        header[data-testid="stHeader"] svg,
        [data-testid="stSidebarCollapseButton"] svg {{
            color: var(--text-primary) !important;
            fill: var(--text-primary) !important;
        }}
        [data-testid="stSidebarHeader"] {{
            height: 1.75rem !important;
            min-height: 1.75rem !important;
            padding: 0.25rem 0.75rem 0 0.75rem !important;
            margin: 0 !important;
        }}
        [data-testid="stSidebarUserContent"] {{
            padding-top: 0.15rem !important;
            margin-top: -0.25rem !important;
        }}
        .stMainBlockContainer, .block-container {{
            padding-top: 0.6rem !important;
            padding-bottom: 1.5rem !important;
            padding-left: 1.5rem !important;
            padding-right: 1.5rem !important;
            max-width: 100% !important;
        }}

        /* 2. Canvas & Typography (forcing native Streamlit widgets off config.toml black) */
        .stApp, [data-testid="stAppViewContainer"] {{
            background-color: var(--bg-canvas) !important;
            color: var(--text-primary) !important;
        }}
        [data-testid="stSidebar"] {{
            background-color: var(--card-bg) !important;
            border-right: 3px solid var(--border-color) !important;
            color: var(--text-primary) !important;
        }}
        .stApp p,
        .stApp span,
        .stApp label,
        .stApp li,
        .stApp h1,
        .stApp h2,
        .stApp h3,
        .stApp h4,
        [data-testid="stMarkdownContainer"] *,
        [data-testid="stWidgetLabel"] *,
        [data-testid="stMetricValue"],
        [data-testid="stMetricValue"] *,
        [data-testid="stMetricLabel"],
        [data-testid="stMetricLabel"] *,
        [data-testid="stCaptionContainer"] *,
        .stCaption {{
            color: var(--text-primary) !important;
        }}
        .stApp .cs-text-muted {{
            color: var(--text-muted) !important;
        }}
        hr {{
            border-color: var(--border-color) !important;
            opacity: 0.35 !important;
        }}

        /* 3. Strict Neo-Brutalist Card Borders ONLY on st.container(border=True) */
        div[data-testid="stVerticalBlockBorderWrapper"],
        div[data-testid="stContainer"],
        div[data-testid="stVerticalBlock"] > div[style*="border"] {{
            border: 2px solid var(--border-color) !important;
            border-radius: 8px !important;
            box-shadow: 4px 4px 0px var(--shadow-color) !important;
            background-color: var(--card-bg) !important;
            padding: 16px !important;
        }}
        [data-testid="stMetric"] {{
            background-color: var(--card-bg) !important;
            border: 2px solid var(--border-color) !important;
            box-shadow: 4px 4px 0px var(--shadow-color) !important;
            padding: 10px 14px !important;
            border-radius: 8px !important;
        }}

        /* 4. Inputs, Dropdown Popovers, Tables & Code Blocks */
        input,
        textarea,
        [data-baseweb="input"] > div,
        [data-baseweb="textarea"] > div,
        div[data-baseweb="select"] > div {{
            background-color: var(--subcard-bg) !important;
            color: var(--text-primary) !important;
            border: 2px solid var(--border-color) !important;
        }}
        div[data-baseweb="select"] span,
        div[data-baseweb="select"] div,
        div[data-baseweb="select"] input,
        input::placeholder,
        textarea::placeholder {{
            color: var(--text-primary) !important;
            -webkit-text-fill-color: var(--text-primary) !important;
        }}
        div[data-baseweb="select"] svg {{
            fill: var(--text-primary) !important;
            color: var(--text-primary) !important;
        }}
        ul[data-baseweb="menu"],
        div[data-baseweb="popover"],
        div[data-baseweb="popover"] > div,
        [role="listbox"],
        [role="option"] {{
            background-color: var(--subcard-bg) !important;
            color: var(--text-primary) !important;
            border-color: var(--border-color) !important;
        }}
        [role="option"]:hover,
        [role="option"][aria-selected="true"] {{
            background-color: #E4BE74 !important;
            color: #111111 !important;
        }}
        [data-baseweb="tag"] {{
            background-color: #E4BE74 !important;
            color: #111111 !important;
            border: 1.5px solid var(--border-color) !important;
        }}
        [data-baseweb="tag"] span,
        [data-baseweb="tag"] svg {{
            color: #111111 !important;
            fill: #111111 !important;
        }}
        table,
        thead,
        tbody,
        tr,
        th,
        td,
        [data-testid="stDataFrame"],
        [data-testid="stDataFrame"] > div,
        [data-testid="stTable"] {{
            background-color: var(--card-bg) !important;
            color: var(--text-primary) !important;
            border-color: var(--border-color) !important;
        }}
        pre,
        code,
        [data-testid="stCode"],
        [data-testid="stCode"] pre,
        [data-testid="stCode"] code,
        [data-testid="stCode"] code *,
        [data-testid="stJson"],
        [data-testid="stJson"] * {{
            background-color: var(--subcard-bg) !important;
            color: var(--text-primary) !important;
            border-color: var(--border-color) !important;
        }}
        .cs-diff-add {{
            background-color: var(--diff-add-bg) !important;
            color: var(--text-primary) !important;
        }}
        .cs-diff-del {{
            background-color: var(--diff-del-bg) !important;
            color: var(--text-primary) !important;
        }}

        /* 5. Header Bar & Status Pills */
        .cs-header-bar {{
            background-color: var(--card-bg);
            border: 2px solid var(--border-color);
            border-radius: 8px;
            box-shadow: 4px 4px 0px var(--shadow-color);
            padding: 10px 16px;
            margin-bottom: 12px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }}
        .stApp .cs-status-pill-verified {{
            display: inline-block;
            background-color: #4ADE80 !important;
            color: #111111 !important;
            border: 2px solid var(--border-color);
            box-shadow: 3px 3px 0px var(--shadow-color);
            padding: 5px 12px;
            font-family: monospace;
            font-weight: 800;
            font-size: 12px;
        }}
        .stApp .cs-status-pill-cloud {{
            display: inline-block;
            background-color: #E4BE74 !important;
            color: #111111 !important;
            border: 2px solid var(--border-color);
            box-shadow: 3px 3px 0px var(--shadow-color);
            padding: 5px 12px;
            font-family: monospace;
            font-weight: 800;
            font-size: 12px;
        }}
        .cs-cloud-banner {{
            background-color: var(--card-bg);
            border: 2px solid var(--border-color);
            border-radius: 8px;
            box-shadow: 3px 3px 0px var(--shadow-color);
            padding: 9px 14px;
            margin-bottom: 12px;
            font-size: 13px;
            color: var(--text-primary) !important;
        }}
        .stApp .cs-fn-pill {{
            display: inline-block;
            background-color: #E4BE74 !important;
            color: #111111 !important;
            border: 2px solid var(--border-color);
            box-shadow: 2px 2px 0px var(--shadow-color);
            padding: 4px 10px;
            font-family: monospace;
            font-weight: 800;
            font-size: 12px;
            margin-bottom: 8px;
        }}
        .stApp .cs-badge-pass {{
            display: inline-block;
            padding: 4px 10px;
            background: #4ADE80 !important;
            color: #111111 !important;
            border: 2px solid var(--border-color);
            box-shadow: 2px 2px 0px var(--shadow-color);
            font-weight: 800;
            font-size: 11.5px;
        }}
        .stApp .cs-badge-fail {{
            display: inline-block;
            padding: 4px 10px;
            background: var(--leak-red) !important;
            color: #FFFFFF !important;
            border: 2px solid var(--border-color);
            box-shadow: 2px 2px 0px var(--shadow-color);
            font-weight: 800;
            font-size: 11.5px;
        }}

        /* 6. Explicit Semantic Button Contrast (forcing inner <p> and <span> colors) */
        button[kind="secondary"],
        button[kind="secondary"] p,
        button[kind="secondary"] span {{
            background-color: var(--card-bg) !important;
            color: var(--text-primary) !important;
            font-weight: 700 !important;
        }}
        button[kind="secondary"] {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 2px 2px 0px var(--shadow-color) !important;
        }}
        button[kind="primary"],
        button[kind="primary"] p,
        button[kind="primary"] span {{
            background-color: var(--btn-primary-bg) !important;
            color: var(--btn-primary-fg) !important;
            font-weight: 800 !important;
        }}
        button[kind="primary"] {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 3px 3px 0px var(--shadow-color) !important;
        }}

        .st-key-run_local_scan_btn button,
        .st-key-run_local_scan_btn button p,
        .st-key-run_local_scan_btn button span {{
            background-color: var(--btn-primary-bg) !important;
            color: var(--btn-primary-fg) !important;
            font-weight: 800 !important;
        }}
        .st-key-run_local_scan_btn button {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 4px 4px 0px #E4BE74 !important;
        }}

        .st-key-apply_patch_btn button,
        .st-key-apply_patch_btn button p,
        .st-key-apply_patch_btn button span,
        .st-key-apply_patch_triage_btn button,
        .st-key-apply_patch_triage_btn button p,
        .st-key-apply_patch_triage_btn button span {{
            background-color: #4ADE80 !important;
            color: #111111 !important;
            font-weight: 800 !important;
        }}
        .st-key-apply_patch_btn button,
        .st-key-apply_patch_triage_btn button {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 3px 3px 0px var(--shadow-color) !important;
        }}

        [data-testid="stDownloadButton"] button,
        [data-testid="stDownloadButton"] button p,
        [data-testid="stDownloadButton"] button span {{
            background-color: var(--card-bg) !important;
            color: var(--text-primary) !important;
            font-weight: 700 !important;
        }}
        [data-testid="stDownloadButton"] button {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 3px 3px 0px var(--shadow-color) !important;
        }}

        /* 7. Neo-Brutalist Theme Toggle Switch */
        [data-testid="stToggle"] label > div:first-of-type {{
            border: 2px solid var(--border-color) !important;
            box-shadow: 2px 2px 0px var(--shadow-color) !important;
            background-color: var(--card-bg) !important;
            transition: background-color 0.28s cubic-bezier(0.22, 1, 0.36, 1),
                        border-color 0.28s ease,
                        box-shadow 0.28s ease !important;
        }}
        [data-testid="stToggle"] label:has(input:checked) > div:first-of-type,
        [data-testid="stToggle"] input:checked + div {{
            background-color: #E4BE74 !important;
        }}
        [data-testid="stToggle"] label > div:first-of-type > div {{
            background-color: var(--text-primary) !important;
            border: 1.5px solid var(--border-color) !important;
            transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1),
                        background-color 0.28s ease !important;
        }}
        [data-testid="stToggle"] label:has(input:checked) > div:first-of-type > div {{
            background-color: #111111 !important;
        }}

        /* 8. Smooth 0.3s Cross-Fade Transitions Across Theme Switch */
        .stApp,
        [data-testid="stAppViewContainer"],
        [data-testid="stSidebar"],
        div[data-testid="stVerticalBlockBorderWrapper"],
        div[data-testid="stContainer"],
        div[data-testid="stVerticalBlock"] > div[style*="border"],
        [data-testid="stMetric"],
        button,
        button p,
        button span,
        [data-testid="stDownloadButton"] button,
        .cs-header-bar,
        .cs-status-pill-verified,
        .cs-status-pill-cloud,
        .cs-cloud-banner,
        .cs-fn-pill,
        .cs-badge-pass,
        .cs-badge-fail,
        [data-baseweb="select"] > div,
        [data-baseweb="input"] > div,
        [data-baseweb="textarea"] > div,
        [data-testid="stDataFrame"],
        [data-testid="stTable"],
        table,
        th,
        td {{
            transition: background-color 0.3s cubic-bezier(0.22, 1, 0.36, 1),
                        color 0.3s ease,
                        border-color 0.3s ease,
                        box-shadow 0.3s ease !important;
        }}

        {''.join(nav_rules)}
        {''.join(pill_rules)}
        </style>
        """,
        unsafe_allow_html=True,
    )
    return tv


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


def _render_patch_details(finding: dict[str, Any]) -> None:
    patch = finding.get("patch")
    ver = finding.get("verification")
    if patch and ver:
        b1, b2 = st.columns(2)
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
        st.caption(
            f"DL Risk Score: Before `{ver.get('original_vuln_prob', 0.0):.2f}` ➔ "
            f"After `{ver.get('post_patch_vuln_prob', 0.0):.2f}` | "
            f"Explanation: {patch.get('explanation', '')}"
        )
        c_left, c_right = st.columns(2)
        with c_left:
            st.markdown("**Original Vulnerable Code**")
            st.code(finding["source_code"], language="python")
        with c_right:
            st.markdown("**Verified Patched Code**")
            st.code(patch.get("patched_code", ""), language="python")
    else:
        st.markdown("**Vulnerable Function Source**")
        st.code(finding["source_code"], language="python")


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
    st.session_state["theme_label"] = (
        "Obsidian Dark"
        if st.session_state.get("obsidian_dark_toggle", False)
        else "Warm Cream Light"
    )

    tv = _inject_neobrutalist_css(
        theme_label=st.session_state["theme_label"],
        active_nav=st.session_state["active_nav"],
        active_graph_view=st.session_state["active_graph_view"],
    )

    with st.sidebar:
        st.markdown("## 🛡️ CodeSentinel")
        is_dark_theme = st.toggle(
            "Obsidian Dark",
            value=False,
            key="obsidian_dark_toggle",
        )
        st.session_state["theme_label"] = (
            "Obsidian Dark" if is_dark_theme else "Warm Cream Light"
        )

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
                height=130,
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
            type="primary",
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
            if st.session_state["active_scan_id"] not in scan_options.values():
                st.session_state["active_scan_id"] = choose_default_scan_id(scans)

            default_idx = 0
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

    sarif_bytes = json.dumps(export_sarif(scan), indent=2).encode("utf-8")
    md_bytes = export_markdown(scan).encode("utf-8")

    with st.sidebar:
        st.divider()
        st.subheader("Export Audit Reports")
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
            <span style="font-size:21px;font-weight:900;">🛡️ {scan['target_name']}</span>
            <span class="cs-text-muted" style="margin-left:12px;font-family:monospace;font-size:12.5px;">
              MODE: <b>{scan['input_mode']}</b> | COMMIT: <b>{scan['commit_hash']}</b>
            </span>
          </div>
          <div>{status_pill_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not caps["offline_verified"]:
        missing_parts = []
        if not caps["has_local_scanner"]:
            missing_parts.append("local ML/DL runtime (`torch`/`transformers`)")
        elif not caps["has_local_weights"]:
            missing_parts.append("local model weights (`best_model.pt`)")
        if not caps["ollama_available"]:
            missing_parts.append("local Ollama (`qwen2.5-coder:3b`)")
        st.markdown(
            f"""
            <div class="cs-cloud-banner">
              <b>Cloud Demo Mode (Pre-Cached Snapshots):</b> Running without {', '.join(missing_parts)}.
              Live uncached repo scanning/patching is disabled; interactive 3D Isometric Exploded Leak Maps,
              Scan History snapshots, pre-cached verified patches, and SARIF 2.1.0 / Markdown exports remain active.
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

    active_nav = st.session_state["active_nav"]

    # ------------------------------------------------------------------
    # VIEW 1: Repo Architecture & Leak Map + Exploit Inspector + Triage Table
    # ------------------------------------------------------------------
    if active_nav == "leak_map":
        leak_chains = [
            f
            for f in findings
            if f["is_reachable"] and (f["risk_score"] >= 60.0 or f["hops"] >= 1)
        ]
        chain_labels = {"All Highlighted Chains": None}
        for f in leak_chains:
            lbl = f"[{f['severity']} {f['risk_score']:.1f}] {f['node_id']} ({f['predicted_cwe']})"
            chain_labels[lbl] = f["node_id"]

        left_col, right_col = st.columns([0.62, 0.38])

        with left_col:
            with st.container(border=True):
                st.markdown("**REPO ARCHITECTURE & LEAK MAP // ISOMETRIC EXPLODED BREAKDOWN**")
                p1, p2, p3, sel_c, dyn_c = st.columns([1.0, 1.0, 1.1, 1.8, 1.0])
                with p1:
                    if st.button(
                        "EXPLODED VIEW",
                        key="pill_exploded",
                        type="primary" if st.session_state["active_graph_view"] == "EXPLODED VIEW" else "secondary",
                        use_container_width=True,
                    ):
                        st.session_state["active_graph_view"] = "EXPLODED VIEW"
                        st.rerun()
                with p2:
                    if st.button(
                        "FLAT SCHEMA",
                        key="pill_flat",
                        type="primary" if st.session_state["active_graph_view"] == "FLAT SCHEMA" else "secondary",
                        use_container_width=True,
                    ):
                        st.session_state["active_graph_view"] = "FLAT SCHEMA"
                        st.rerun()
                with p3:
                    if st.button(
                        "LEAK FLOWS ONLY",
                        key="pill_leaks",
                        type="primary" if st.session_state["active_graph_view"] == "LEAK FLOWS ONLY" else "secondary",
                        use_container_width=True,
                    ):
                        st.session_state["active_graph_view"] = "LEAK FLOWS ONLY"
                        st.rerun()
                with sel_c:
                    chosen_chain_label = st.selectbox(
                        "Attack-Path Selector",
                        list(chain_labels.keys()),
                        label_visibility="collapsed",
                    )
                    selected_chain_nid = chain_labels[chosen_chain_label]
                with dyn_c:
                    show_unresolved = st.checkbox("Dynamic Calls", value=False)

                selected_finding_id = (
                    next((f["finding_id"] for f in findings if f["node_id"] == selected_chain_nid), None)
                    if selected_chain_nid
                    else None
                )
                cur_view = st.session_state["active_graph_view"]
                if cur_view == "EXPLODED VIEW":
                    html = build_exploded_architecture_html(
                        scan_record=scan,
                        selected_finding_id=selected_finding_id,
                        selected_chain_node_id=selected_chain_nid,
                        show_dynamic_calls=show_unresolved,
                        leak_flows_only=(cur_view == "LEAK FLOWS ONLY"),
                        theme_mode=tv["theme_mode"],
                        height="620px",
                    )
                    components.html(html, height=635, scrolling=False)
                else:
                    html = build_pyvis_graph_html(
                        scan_record=scan,
                        selected_finding_id=selected_finding_id,
                        selected_chain_node_id=selected_chain_nid,
                        show_dynamic_calls=show_unresolved,
                        leak_flows_only=(cur_view == "LEAK FLOWS ONLY"),
                        theme_mode=tv["theme_mode"],
                        height="620px",
                    )
                    components.html(html, height=635, scrolling=False)

        with right_col:
            with st.container(border=True):
                st.markdown("**EXPLOIT ANALYSIS & SELF-VERIFIED REMEDIATION**")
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
                        f"<span class='cs-fn-pill'>{inspector_target['node_id']} | "
                        f"{inspector_target['severity']} {inspector_target['risk_score']:.1f}/100 | "
                        f"{inspector_target['predicted_cwe']}</span>",
                        unsafe_allow_html=True,
                    )
                    path_txt = " ➔ ".join(inspector_target.get("attack_path") or []) or "Unreachable from public entries"
                    st.markdown(f"**Call Path:** `{path_txt}`")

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

                    st.markdown("**Top-3 SHAP Risk Drivers**")
                    for drv in inspector_target.get("shap_drivers") or []:
                        txt = drv.get("text", str(drv)) if isinstance(drv, dict) else str(drv)
                        st.markdown(f"- {txt}")

                    st.divider()
                    _render_patch_details(inspector_target)

                    act1, act2 = st.columns(2)
                    with act1:
                        if st.button(
                            "Apply Patch",
                            key="apply_patch_btn",
                            use_container_width=True,
                            disabled=not caps["can_live_patch"],
                        ):
                            with st.spinner("Generating & verifying patch via Qwen2.5-Coder-3B..."):
                                try:
                                    from src.pipeline import run_patch_for_finding

                                    run_patch_for_finding(
                                        inspector_target["finding_id"], db=db, config=cfg
                                    )
                                    st.success("Verified patch saved to SQLite!")
                                    st.rerun()
                                except Exception as exc:
                                    st.error(f"Patch failed: {exc}")
                    with act2:
                        st.download_button(
                            "Download SARIF Report",
                            data=sarif_bytes,
                            file_name=f"codesentinel_{scan['scan_id']}.sarif.json",
                            mime="application/sarif+json",
                            use_container_width=True,
                        )

        with st.container(border=True):
            st.markdown("**PRIORITIZED VULNERABILITY TRIAGE (LIGHTGBM + SHAP)**")
            if not findings:
                st.info("No functions extracted for this scan.")
            else:
                triage_rows = [
                    {
                        "Severity": f["severity"],
                        "Risk Score": round(f["risk_score"], 2),
                        "CWE": f["predicted_cwe"],
                        "DL Prob": round(f["dl_vuln_prob"], 3),
                        "Reachable": f["is_reachable"],
                        "Hops": f["hops"],
                        "Node": f["node_id"],
                        "Top SHAP Driver": (
                            f["shap_drivers"][0].get("text", "")
                            if f.get("shap_drivers") and isinstance(f["shap_drivers"][0], dict)
                            else ""
                        ),
                        "Patched": bool(f.get("patch")),
                    }
                    for f in findings
                ]
                st.dataframe(pd.DataFrame(triage_rows), use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # VIEW 2: Prioritized Triage & AI Remediation
    # ------------------------------------------------------------------
    elif active_nav == "triage":
        with st.container(border=True):
            st.markdown("**PRIORITIZED VULNERABILITY TRIAGE & AI REMEDIATION**")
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
                        key="apply_patch_triage_btn",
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
                            "Generates/verifies via Qwen2.5-Coder-3B (`num_ctx=4096`, `keep_alive=30s`) "
                            "and Gate 1 (Bandit/AST) + Gate 2 (CPU UniXcoder)."
                        )
                    else:
                        st.caption(
                            "Cloud Demo Mode: Live Ollama patching disabled; pre-cached verified patches remain inspectable below."
                        )

                _render_patch_details(chosen_finding)

    # ------------------------------------------------------------------
    # VIEW 3: Git Forensics & Model Benchmarks
    # ------------------------------------------------------------------
    else:
        with st.container(border=True):
            st.markdown("**TOP-5 GIT \"TIME-BOMB\" FILES**")
            if time_bombs:
                st.dataframe(pd.DataFrame(time_bombs), use_container_width=True, hide_index=True)
            else:
                st.info("No Git commit history available for this scan target.")

        with st.container(border=True):
            st.markdown("**HELD-OUT MODEL EVALUATION BENCHMARKS**")
            ml_eval = _load_json_safe("models/ml_scorer/eval_metrics.json")
            dl_eval = _load_json_safe("models/dl_detector/metrics.json")
            patch_eval = _load_json_safe("models/rag_index/patch_eval_metrics.json")

            if ml_eval:
                st.markdown(
                    f"Multi-File Repository Ablation (`{ml_eval.get('eval_repos', 0)}` held-out repos / "
                    f"`{ml_eval.get('eval_rows', 0)}` functions)"
                )
                models_dict = ml_eval.get("models", {})
                bench_rows = [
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
                    for name, m in models_dict.items()
                ]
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
