"""PyVis vis.js hierarchical LR call-graph and leak-path HTML builder."""

from __future__ import annotations

import json
from typing import Any

from pyvis.network import Network


def _assign_node_level(node: dict[str, Any]) -> int:
    """Assign LR architectural flow column: Entry (0) -> Helpers (1) -> Sinks (2)."""
    if node.get("is_entry_point"):
        return 0
    if node.get("has_sensitive_sink"):
        return 2
    hops = int(node.get("hops", -1))
    if hops >= 2:
        return 2
    return 1


def build_pyvis_graph_html(
    scan_record: dict[str, Any],
    leak_paths_only: bool = False,
    selected_chain_node_id: str | None = None,
    show_unresolved_dynamic: bool = False,
    height: str = "620px",
) -> str:
    """Render an interactive dark-themed PyVis hierarchical LR call graph."""
    graph_data = scan_record.get("graph", {})
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    unresolved = scan_record.get("unresolved_calls", [])

    net = Network(
        height=height,
        width="100%",
        directed=True,
        bgcolor="#0b1120",
        font_color="#e2e8f0",
    )

    # Identify active reachable high-risk exploit chains (is_reachable=True and risk_score>=60)
    # plus fallback to the explicitly selected attack chain if chosen.
    active_chain_nodes: set[str] = set()
    active_chain_edges: set[tuple[str, str]] = set()
    chain_sources = [
        n
        for n in nodes
        if n.get("is_reachable")
        and (
            float(n.get("risk_score", 0.0)) >= 60.0
            or (selected_chain_node_id and n["node_id"] == selected_chain_node_id)
        )
    ]

    if selected_chain_node_id:
        chain_sources = [n for n in chain_sources if n["node_id"] == selected_chain_node_id]

    for n in chain_sources:
        path = list(n.get("attack_path") or [])
        for nid in path:
            active_chain_nodes.add(nid)
        for idx in range(len(path) - 1):
            active_chain_edges.add((path[idx], path[idx + 1]))

    for node in nodes:
        nid = str(node["node_id"])
        is_reach = bool(node.get("is_reachable", False))
        has_sink = bool(node.get("has_sensitive_sink", False))
        is_entry = bool(node.get("is_entry_point", False))
        risk = float(node.get("risk_score", 0.0))
        cwe = str(node.get("predicted_cwe", "Other-CWE"))
        fn_name = str(node.get("function_name") or nid.split("::")[-1])
        file_short = str(node.get("file_path", "")).split("/")[-1]
        label = f"{fn_name}\n({file_short})"
        level = _assign_node_level(node)

        in_active_chain = nid in active_chain_nodes
        is_hot_leak = is_reach and (risk >= 60.0 or in_active_chain)

        if is_hot_leak:
            color_obj: dict[str, Any] = {
                "background": "#991b1b",
                "border": "#ff2b2b",
                "highlight": {"background": "#b91c1c", "border": "#ff6b6b"},
            }
            shadow_obj: dict[str, Any] = {
                "enabled": True,
                "color": "#ff2b2b",
                "size": 22,
                "x": 0,
                "y": 0,
            }
            size = 28
            opacity = 1.0
        elif not is_reach and has_sink:
            dim = leak_paths_only and not in_active_chain
            color_obj = (
                {"background": "rgba(146, 64, 14, 0.15)", "border": "rgba(245, 158, 11, 0.15)"}
                if dim
                else {
                    "background": "#92400e",
                    "border": "#f59e0b",
                    "highlight": {"background": "#b45309", "border": "#fbbf24"},
                }
            )
            shadow_obj = {"enabled": False}
            size = 22
            opacity = 0.15 if dim else 1.0
        elif is_entry:
            dim = leak_paths_only and not in_active_chain
            color_obj = (
                {"background": "rgba(30, 58, 138, 0.15)", "border": "rgba(59, 130, 246, 0.15)"}
                if dim
                else {
                    "background": "#1e3a8a",
                    "border": "#3b82f6",
                    "highlight": {"background": "#1d4ed8", "border": "#60a5fa"},
                }
            )
            shadow_obj = {"enabled": False}
            size = 24
            opacity = 0.15 if dim else 1.0
        else:
            dim = leak_paths_only and not in_active_chain
            color_obj = (
                {"background": "rgba(51, 65, 85, 0.15)", "border": "rgba(100, 116, 139, 0.15)"}
                if dim
                else {
                    "background": "#334155",
                    "border": "#64748b",
                    "highlight": {"background": "#475569", "border": "#94a3b8"},
                }
            )
            shadow_obj = {"enabled": False}
            size = 18
            opacity = 0.15 if dim else 1.0

        sinks_str = ", ".join(node.get("matched_sinks") or []) or "None"
        tooltip = (
            f"{nid} | Severity: {node.get('severity', 'LOW')} | Risk: {risk:.1f}/100 | "
            f"CWE: {cwe} | DL Prob: {float(node.get('dl_vuln_prob', 0.0)):.2f} | "
            f"Hops: {node.get('hops', -1)} | Sinks: {sinks_str}"
        )

        font_obj = {"color": "rgba(226, 232, 240, 0.15)"} if opacity < 1.0 else {"color": "#e2e8f0"}
        net.add_node(
            nid,
            label=label,
            title=tooltip,
            level=level,
            size=size,
            color=color_obj,
            font=font_obj,
            shadow=shadow_obj,
            opacity=opacity,
            borderWidth=3 if is_hot_leak else 1.5,
            shape="dot" if not is_entry else "diamond",
        )

    for edge in edges:
        src = str(edge["source"])
        dst = str(edge["target"])
        is_hot_edge = (src, dst) in active_chain_edges
        if is_hot_edge:
            net.add_edge(
                src,
                dst,
                color="#ff2b2b",
                width=3.5,
                title=f"Exploit flow: {edge.get('callee_expr', '')} (line {edge.get('line', 0)})",
            )
        else:
            edge_color = "rgba(100, 116, 139, 0.18)" if leak_paths_only else "#475569"
            net.add_edge(
                src,
                dst,
                color=edge_color,
                width=1.2,
                title=f"Call: {edge.get('callee_expr', '')} (line {edge.get('line', 0)})",
            )

    if show_unresolved_dynamic and unresolved:
        seen_virtual: set[str] = set()
        node_ids = {str(n["node_id"]) for n in nodes}
        for ucall in unresolved[:60]:
            caller = str(ucall.get("caller", ""))
            expr = str(ucall.get("callee_expr", ""))
            if caller not in node_ids or not expr:
                continue
            v_id = f"unresolved::{expr}"
            if v_id not in seen_virtual:
                seen_virtual.add(v_id)
                net.add_node(
                    v_id,
                    label=f"? {expr}()",
                    title=f"Unresolved dynamic attribute call: {expr} (line {ucall.get('line', 0)})",
                    level=2,
                    size=14,
                    shape="box",
                    color={"background": "#1e293b", "border": "#94a3b8"},
                    font={"color": "#94a3b8", "size": 11},
                    opacity=0.85,
                )
            net.add_edge(
                caller,
                v_id,
                color="#94a3b8",
                width=1.2,
                dashes=True,
                title=f"Unresolved dynamic call at line {ucall.get('line', 0)}",
            )

    options = {
        "layout": {
            "hierarchical": {
                "enabled": True,
                "direction": "LR",
                "sortMethod": "directed",
                "nodeSpacing": 130,
                "levelSeparation": 240,
            }
        },
        "physics": {"enabled": False},
        "interaction": {
            "hover": True,
            "navigationButtons": True,
            "keyboard": True,
        },
        "edges": {
            "arrows": {"to": {"enabled": True, "scaleFactor": 0.85}},
            "smooth": {"enabled": True, "type": "cubicBezier", "forceDirection": "horizontal"},
        },
    }
    net.set_options(json.dumps(options))
    return net.generate_html()

