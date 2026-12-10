"""3D extruded isometric 4-tier architecture blueprint & dual-theme PyVis call graph."""

from __future__ import annotations

import html as html_lib
import json
from typing import Any

from pyvis.network import Network

_CWE_SHORT_NAMES = {
    "CWE-89": "SQL Injection",
    "CWE-78": "Command Injection",
    "CWE-77": "Command Injection",
    "CWE-22": "Path Traversal",
    "CWE-502": "Unsafe Deserialization",
    "CWE-79": "XSS",
    "CWE-94": "Code Injection",
    "CWE-264": "Access Control",
    "CWE-601": "Open Redirect",
    "CWE-200": "Info Exposure",
    "CWE-20": "Input Validation",
    "Other-CWE": "Security Flaw",
}


def _classify_sink_plate(sinks: list[str]) -> str:
    joined = " ".join(sinks).lower()
    if any(k in joined for k in ("execute", "raw", "sql")):
        return "SQL DATABASE"
    if any(k in joined for k in ("os.system", "os.popen", "subprocess")):
        return "OS SUBPROCESS"
    return "FILE / CODE EVAL"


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


def _partition_tiers(
    scan_record: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Classify scanned functions into 4 architectural tiers + detached unreachable."""
    nodes = scan_record.get("graph", {}).get("nodes", [])
    edges = scan_record.get("graph", {}).get("edges", [])

    out_counts: dict[str, int] = {}
    for e in edges:
        src = str(e.get("source", ""))
        out_counts[src] = out_counts.get(src, 0) + 1

    tier1_ingress: list[dict[str, Any]] = []
    tier2_dispatch: list[dict[str, Any]] = []
    tier3_logic: list[dict[str, Any]] = []
    tier3_detached: list[dict[str, Any]] = []
    tier4_sinks: list[dict[str, Any]] = []

    for n in nodes:
        is_entry = bool(n.get("is_entry_point", False))
        has_sink = bool(n.get("has_sensitive_sink", False))
        is_reach = bool(n.get("is_reachable", False))
        hops = int(n.get("hops", -1))
        nid = str(n.get("node_id", ""))

        if is_entry:
            tier1_ingress.append(n)
        elif has_sink:
            if is_reach:
                tier4_sinks.append(n)
            else:
                tier3_detached.append(n)
        elif not is_reach or hops < 0:
            tier3_detached.append(n)
        elif hops == 1 and out_counts.get(nid, 0) > 0:
            tier2_dispatch.append(n)
        else:
            tier3_logic.append(n)

    for bucket in (tier1_ingress, tier2_dispatch, tier3_logic, tier3_detached, tier4_sinks):
        bucket.sort(key=lambda item: float(item.get("risk_score", 0.0)), reverse=True)

    return {
        "tier1": tier1_ingress,
        "tier2": tier2_dispatch,
        "tier3": tier3_logic,
        "detached": tier3_detached,
        "tier4": tier4_sinks,
    }


def _short_fn_label(node: dict[str, Any], max_len: int = 18) -> str:
    name = str(node.get("function_name") or node.get("node_id", "").split("::")[-1])
    return name if len(name) <= max_len else name[: max_len - 2] + ".."


def _format_cwe_badge(node: dict[str, Any]) -> str:
    cwe = str(node.get("predicted_cwe", "Other-CWE"))
    risk = float(node.get("risk_score", 0.0))
    cwe_name = _CWE_SHORT_NAMES.get(cwe, "Vulnerability")
    return f"{cwe}: {cwe_name} (Risk: {risk:.1f})"


def _get_palette(theme_mode: str) -> dict[str, str]:
    if str(theme_mode).lower() == "dark":
        return {
            "canvas": "#141311",
            "card": "#1E1D1A",
            "plate": "#1E1D1A",
            "plate_t1": "#2B261A",
            "plate_t4": "#2B1818",
            "edge_depth": "#111111",
            "edge_depth_t1": "#4E4121",
            "edge_depth_t4": "#5B1E1E",
            "stroke": "#D6CEB2",
            "shadow": "#000000",
            "text": "#EAE0BD",
            "muted": "#A8A08B",
            "grid_dot": "#34312A",
            "grid_line": "#2D2A24",
            "tile_bg": "#272521",
            "tile_entry": "#332B19",
            "leak_red": "#FF3B3B",
            "amber": "#F59E0B",
            "amber_bg": "#3B280D",
            "badge_bg": "#E4BE74",
            "badge_fg": "#111111",
        }
    return {
        "canvas": "#EAE0BD",
        "card": "#FAF7EE",
        "plate": "#FAF7EE",
        "plate_t1": "#F5EAD0",
        "plate_t4": "#FDF2F2",
        "edge_depth": "#D6CEB2",
        "edge_depth_t1": "#C9A155",
        "edge_depth_t4": "#F5B5B5",
        "stroke": "#111111",
        "shadow": "#111111",
        "text": "#111111",
        "muted": "#57534E",
        "grid_dot": "#D6CEB2",
        "grid_line": "#E5DEC9",
        "tile_bg": "#FFFFFF",
        "tile_entry": "#E4BE74",
        "leak_red": "#DC2626",
        "amber": "#D97706",
        "amber_bg": "#FEF3C7",
        "badge_bg": "#E4BE74",
        "badge_fg": "#111111",
    }


def build_exploded_architecture_html(
    scan_record: dict[str, Any],
    selected_finding_id: str | None = None,
    theme_mode: str = "light",
    selected_chain_node_id: str | None = None,
    show_unresolved_dynamic: bool = False,
    show_dynamic_calls: bool | None = None,
    leak_flows_only: bool = False,
    height: str = "640px",
    **kwargs: Any,
) -> str:
    """Render a 4-tier 3D extruded isometric blueprint with outside leader-line callout badges."""
    _ = kwargs
    show_dynamic = (
        bool(show_dynamic_calls)
        if show_dynamic_calls is not None
        else bool(show_unresolved_dynamic)
    )
    pal = _get_palette(theme_mode)
    tiers = _partition_tiers(scan_record)
    nodes = scan_record.get("graph", {}).get("nodes", [])
    findings = scan_record.get("findings", [])
    unresolved = scan_record.get("unresolved_calls", [])
    node_map = {str(n["node_id"]): n for n in nodes}

    # Resolve selected_finding_id -> node_id if passed.
    active_target_nid = selected_chain_node_id
    if not active_target_nid and selected_finding_id:
        match_f = next(
            (f for f in findings if f.get("finding_id") == selected_finding_id), None
        )
        if match_f:
            active_target_nid = str(match_f["node_id"])

    chain_targets = [
        n
        for n in nodes
        if n.get("is_reachable")
        and (n.get("has_sensitive_sink") or float(n.get("risk_score", 0.0)) >= 60.0)
    ]
    if active_target_nid:
        filtered = [n for n in chain_targets if n["node_id"] == active_target_nid]
        if filtered:
            chain_targets = filtered
    chain_targets.sort(key=lambda item: float(item.get("risk_score", 0.0)), reverse=True)
    chain_targets = chain_targets[:5]

    highlighted_ids: set[str] = set()
    for t in chain_targets:
        for step_id in t.get("attack_path") or [t["node_id"]]:
            highlighted_ids.add(str(step_id))

    slab_specs = [
        ("tier1", "TIER 1: PUBLIC SURFACE & HTTP INGRESS", 70, 38, pal["plate_t1"], pal["edge_depth_t1"]),
        ("tier2", "TIER 2: ROUTING & DISPATCH [AST CALL TREE]", 70, 174, pal["plate"], pal["edge_depth"]),
        ("tier3", "TIER 3: BUSINESS LOGIC & SERVICE FUNCTIONS", 70, 310, pal["plate"], pal["edge_depth"]),
        ("tier4", "TIER 4: EXECUTION & SYSTEM SINKS", 70, 448, pal["plate_t4"], pal["edge_depth_t4"]),
    ]

    chip_coords: dict[str, tuple[float, float]] = {}
    svg_elements: list[str] = []

    # Vertical dashed alignment guides linking all 4 stacked slabs.
    for gx in (165, 315, 465, 615):
        svg_elements.append(
            f'<line x1="{gx}" y1="54" x2="{gx - 34}" y2="548" '
            f'stroke="{pal["muted"]}" stroke-width="1.2" stroke-dasharray="5,5" opacity="0.55" />'
        )

    for key, title, x, y, fill_top, fill_side in slab_specs:
        w = 640
        h = 92
        skew = 40
        depth = 8

        ax, ay = x + skew, y
        bx, by = x + skew + w, y
        cx, cy = x + w, y + h
        dx, dy = x, y + h

        # Clean isometric shadow + 8px extruded bottom/side slab edge.
        svg_elements.append(
            f'<polygon points="{ax+4},{ay+depth+4} {bx+4},{by+depth+4} {cx+4},{cy+depth+4} {dx+4},{dy+depth+4}" '
            f'fill="{pal["shadow"]}" opacity="0.22" />'
        )
        svg_elements.append(
            f'<polygon points="{dx},{dy} {cx},{cy} {cx},{cy+depth} {dx},{dy+depth}" '
            f'fill="{fill_side}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
        )
        svg_elements.append(
            f'<polygon points="{cx},{cy} {bx},{by} {bx},{by+depth} {cx},{cy+depth}" '
            f'fill="{fill_side}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
        )
        svg_elements.append(
            f'<polygon points="{ax},{ay} {bx},{by} {cx},{cy} {dx},{dy}" '
            f'fill="{fill_top}" stroke="{pal["stroke"]}" stroke-width="2" />'
        )

        # Subtle isometric grid lines inside each slab top surface.
        for g_off in range(90, w, 110):
            svg_elements.append(
                f'<line x1="{ax + g_off}" y1="{ay}" x2="{dx + g_off}" y2="{dy}" '
                f'stroke="{pal["grid_line"]}" stroke-width="1" />'
            )
        svg_elements.append(
            f'<line x1="{x + skew * 0.5}" y1="{y + h * 0.5}" x2="{x + skew * 0.5 + w}" y2="{y + h * 0.5}" '
            f'stroke="{pal["grid_line"]}" stroke-width="1" />'
        )

        # Clean light/dark Neo-Brutalist label tag (replacing heavy solid black rectangles).
        tag_w = min(380, int(len(title) * 7.1 + 22))
        svg_elements.append(
            f'<rect x="{ax + 12}" y="{ay - 12}" width="{tag_w}" height="21" '
            f'fill="{pal["badge_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.6" />'
        )
        svg_elements.append(
            f'<text x="{ax + 21}" y="{ay + 2.5}" fill="{pal["badge_fg"]}" font-size="10.5" '
            'font-weight="800" font-family="monospace" letter-spacing="0.4">'
            f"{html_lib.escape(title)}</text>"
        )

        bucket = tiers[key]
        if key == "tier2" and not bucket:
            cx_mid = x + skew / 2 + 285
            cy_mid = y + 48
            svg_elements.append(
                f'<rect x="{cx_mid - 155}" y="{cy_mid - 16}" width="310" height="32" '
                f'fill="{pal["tile_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.6" stroke-dasharray="5,3" />'
            )
            svg_elements.append(
                f'<text x="{cx_mid}" y="{cy_mid + 4}" text-anchor="middle" fill="{pal["text"]}" '
                'font-size="10.5" font-weight="700" font-family="monospace">'
                "DIRECT AST CALL-TREE DISPATCH BRIDGE</text>"
            )
        elif key == "tier4":
            plates = [
                ("SQL DATABASE", x + 28, y + 18, 186),
                ("OS SUBPROCESS", x + 230, y + 18, 186),
                ("FILE / CODE EVAL", x + 432, y + 18, 186),
            ]
            by_plate: dict[str, list[dict[str, Any]]] = {p[0]: [] for p in plates}
            for s_node in bucket:
                by_plate[_classify_sink_plate(list(s_node.get("matched_sinks") or []))].append(s_node)

            for p_title, px, py, pw in plates:
                svg_elements.append(
                    f'<rect x="{px}" y="{py}" width="{pw}" height="64" '
                    f'fill="{pal["tile_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
                )
                svg_elements.append(
                    f'<text x="{px + 8}" y="{py + 14}" fill="{pal["text"]}" font-size="9.5" '
                    'font-weight="800" font-family="monospace">'
                    f"{p_title}</text>"
                )
                items = by_plate[p_title][:2]
                if not items:
                    svg_elements.append(
                        f'<text x="{px + 8}" y="{py + 40}" fill="{pal["muted"]}" font-size="9.5" '
                        'font-family="monospace">No reachable sinks</text>'
                    )
                for i_idx, item in enumerate(items):
                    nid = str(item["node_id"])
                    risk = float(item.get("risk_score", 0.0))
                    cwe = str(item.get("predicted_cwe", "Other-CWE"))
                    is_hot = nid in highlighted_ids or risk >= 60.0
                    chip_bg = pal["leak_red"] if is_hot else pal["tile_entry"]
                    chip_fg = "#FAF7EE" if is_hot else "#111111"
                    cy_chip = py + 22 + i_idx * 19
                    chip_coords[nid] = (px + pw / 2, cy_chip + 8)
                    lbl = f"{_short_fn_label(item, 14)} ({risk:.0f})"
                    tip = html_lib.escape(
                        f"{nid} | Risk: {risk:.1f}/100 | {cwe} | Sinks: {', '.join(item.get('matched_sinks') or [])}"
                    )
                    svg_elements.append(
                        f'<g class="cs-node" data-tip="{tip}">'
                        f'<rect x="{px + 6}" y="{cy_chip}" width="{pw - 12}" height="17" '
                        f'fill="{chip_bg}" stroke="{pal["stroke"]}" stroke-width="1.4" />'
                        f'<text x="{px + 11}" y="{cy_chip + 12}" fill="{chip_fg}" '
                        'font-size="9.5" font-weight="700" font-family="monospace">'
                        f"{html_lib.escape(lbl)}</text></g>"
                    )
        else:
            shown = bucket[:4]
            if not shown:
                msg = "0 Explicit Entry Routes" if key == "tier1" else "0 Intermediate Service Helpers"
                svg_elements.append(
                    f'<text x="{x + skew + 22}" y="{y + 52}" fill="{pal["muted"]}" font-size="10.5" '
                    'font-weight="600" font-family="monospace">'
                    f"{msg}</text>"
                )
            for idx, item in enumerate(shown):
                nid = str(item["node_id"])
                risk = float(item.get("risk_score", 0.0))
                cwe = str(item.get("predicted_cwe", "Other-CWE"))
                is_hot = nid in highlighted_ids or (bool(item.get("is_reachable")) and risk >= 60.0)
                chip_w = 142
                cx_chip = x + 36 + idx * 150
                cy_chip = y + 30
                chip_coords[nid] = (cx_chip + chip_w / 2, cy_chip + 19)

                if is_hot and key != "tier1":
                    chip_fill, chip_text = pal["leak_red"], "#FAF7EE"
                elif key == "tier1":
                    chip_fill, chip_text = pal["tile_entry"], "#111111"
                else:
                    chip_fill, chip_text = pal["tile_bg"], pal["text"]

                opacity_attr = (
                    'opacity="0.22"'
                    if (
                        (active_target_nid and nid not in highlighted_ids)
                        or (leak_flows_only and nid not in highlighted_ids)
                    )
                    else 'opacity="1"'
                )
                tip = html_lib.escape(
                    f"{nid} | Risk: {risk:.1f}/100 ({item.get('severity', 'LOW')}) | {cwe} | Hops: {item.get('hops', -1)}"
                )
                svg_elements.append(
                    f'<g class="cs-node" data-tip="{tip}" {opacity_attr}>'
                    f'<rect x="{cx_chip+2}" y="{cy_chip+2}" width="{chip_w}" height="38" fill="{pal["shadow"]}" opacity="0.35" />'
                    f'<rect x="{cx_chip}" y="{cy_chip}" width="{chip_w}" height="38" '
                    f'fill="{chip_fill}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
                    f'<text x="{cx_chip + 8}" y="{cy_chip + 15}" fill="{chip_text}" '
                    'font-size="10.5" font-weight="800" font-family="monospace">'
                    f"{html_lib.escape(_short_fn_label(item, 17))}</text>"
                    f'<text x="{cx_chip + 8}" y="{cy_chip + 30}" fill="{chip_text}" '
                    'font-size="9" font-weight="600" font-family="monospace">'
                    f"Risk {risk:.0f} | {html_lib.escape(cwe)}</text></g>"
                )
            if len(bucket) > 4:
                svg_elements.append(
                    f'<text x="{x + 36}" y="{y + 84}" fill="{pal["text"]}" font-size="9.5" '
                    'font-weight="700" font-family="monospace">'
                    f"+{len(bucket) - 4} additional functions in {key.upper()}</text>"
                )

    # Detached dashed sub-assembly on the right for unreachable (0-hop / isolated) functions.
    detached_nodes = tiers["detached"]
    dx_box, dy_box, dw_box, dh_box = 785, 225, 305, 195
    svg_elements.append(
        f'<line x1="710" y1="355" x2="{dx_box}" y2="{dy_box + 85}" '
        f'stroke="{pal["stroke"]}" stroke-width="1.8" stroke-dasharray="6,4" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box}" y="{dy_box}" width="{dw_box}" height="{dh_box}" '
        f'fill="{pal["plate"]}" stroke="{pal["stroke"]}" stroke-width="2" stroke-dasharray="8,5" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box}" y="{dy_box - 14}" width="278" height="21" '
        f'fill="{pal["badge_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.6" />'
    )
    svg_elements.append(
        f'<text x="{dx_box + 8}" y="{dy_box}" fill="{pal["badge_fg"]}" font-size="10" font-weight="800" font-family="monospace">'
        "DETACHED: UNREACHABLE (0-HOP / DEAD)</text>"
    )

    detached_dim_attr = 'opacity="0.2"' if leak_flows_only else 'opacity="1"'
    if not detached_nodes:
        svg_elements.append(
            f'<text x="{dx_box + 14}" y="{dy_box + 44}" fill="{pal["muted"]}" font-size="10" font-family="monospace">'
            "No detached unreachable functions.</text>"
        )
    else:
        for idx, dnode in enumerate(detached_nodes[:5]):
            nid = str(dnode["node_id"])
            has_sink = bool(dnode.get("has_sensitive_sink", False))
            risk = float(dnode.get("risk_score", 0.0))
            cwe = str(dnode.get("predicted_cwe", "Other-CWE"))
            fill_d = pal["amber_bg"] if has_sink else pal["tile_bg"]
            border_d = pal["amber"] if has_sink else pal["muted"]
            cy_d = dy_box + 18 + idx * 33
            tip = html_lib.escape(
                f"{nid} | UNREACHABLE (hops=-1) | Risk: {risk:.1f}/100 | {cwe}"
            )
            tag = "DEAD SINK" if has_sink else "ISOLATED"
            svg_elements.append(
                f'<g class="cs-node" data-tip="{tip}" {detached_dim_attr}>'
                f'<rect x="{dx_box + 12}" y="{cy_d}" width="{dw_box - 24}" height="27" '
                f'fill="{fill_d}" stroke="{border_d}" stroke-width="1.6" stroke-dasharray="4,2" />'
                f'<text x="{dx_box + 20}" y="{cy_d + 17}" fill="{pal["text"]}" font-size="9.5" font-weight="700" font-family="monospace">'
                f"[{tag}] {_short_fn_label(dnode, 16)} ({risk:.0f})</text></g>"
            )
        if len(detached_nodes) > 5:
            svg_elements.append(
                f'<text x="{dx_box + 14}" y="{dy_box + dh_box - 8}" fill="{pal["muted"]}" font-size="9" font-weight="700" font-family="monospace">'
                f"+{len(detached_nodes) - 5} more unreachable functions</text>"
            )

    # Vivid red exploit flow streams + outside callout badges with clean leader lines!
    # Bottom slots (y=585..640) and right slots (x=785, y=450..570) sit strictly outside Tier 4 edges.
    bottom_callout_slots = [(80, 588), (395, 588), (80, 624), (395, 624)]
    right_callout_slots = [(785, 456), (785, 496), (785, 536)]

    for chain_idx, target_node in enumerate(chain_targets):
        path = [str(p) for p in (target_node.get("attack_path") or [target_node["node_id"]])]
        points: list[tuple[float, float]] = []
        for step_id in path:
            if step_id in chip_coords:
                points.append(chip_coords[step_id])
            elif step_id in node_map:
                lvl = _assign_node_level(node_map[step_id])
                points.append((250.0 + chain_idx * 75.0, 78.0 + lvl * 136.0))

        if len(points) >= 2:
            for seg_i in range(len(points) - 1):
                x1, y1 = points[seg_i]
                x2, y2 = points[seg_i + 1]
                mid_y = (y1 + y2) / 2
                d_path = f"M {x1:.1f} {y1:.1f} C {x1:.1f} {mid_y:.1f}, {x2:.1f} {mid_y:.1f}, {x2:.1f} {y2:.1f}"
                svg_elements.append(
                    f'<path d="{d_path}" fill="none" stroke="{pal["leak_red"]}" stroke-width="3.4" '
                    'marker-end="url(#cs-arrow-red)" />'
                )

        # Anchor leader line from target sink node to an external callout badge outside bottom/right edges.
        sx, sy = points[-1] if points else (360.0, 510.0)
        badge_txt = _format_cwe_badge(target_node)
        badge_w = min(295, max(205, int(len(badge_txt) * 6.5 + 20)))

        if chain_idx < len(bottom_callout_slots):
            bx, by = bottom_callout_slots[chain_idx]
            lx_end, ly_end = bx + badge_w / 2, by
            elbow_y = 562 + (chain_idx % 2) * 10
            leader_d = f"M {sx:.1f} {sy:.1f} L {sx:.1f} {elbow_y:.1f} L {lx_end:.1f} {elbow_y:.1f} L {lx_end:.1f} {ly_end:.1f}"
        else:
            r_idx = min(len(right_callout_slots) - 1, chain_idx - len(bottom_callout_slots))
            bx, by = right_callout_slots[r_idx]
            lx_end, ly_end = bx, by + 13
            elbow_x = 746 + r_idx * 10
            leader_d = f"M {sx:.1f} {sy:.1f} L {elbow_x:.1f} {sy:.1f} L {elbow_x:.1f} {ly_end:.1f} L {lx_end:.1f} {ly_end:.1f}"

        svg_elements.append(
            f'<circle cx="{sx:.1f}" cy="{sy:.1f}" r="4" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="1.2" />'
            f'<path d="{leader_d}" fill="none" stroke="{pal["leak_red"]}" stroke-width="1.8" stroke-dasharray="4,2" />'
            f'<rect x="{bx + 2}" y="{by + 2}" width="{badge_w}" height="25" fill="{pal["shadow"]}" opacity="0.45" />'
            f'<rect x="{bx}" y="{by}" width="{badge_w}" height="25" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
            f'<text x="{bx + 10}" y="{by + 16}" fill="#FAF7EE" font-size="9.5" font-weight="800" font-family="monospace">'
            f"{html_lib.escape(badge_txt)}</text>"
        )

    if show_dynamic and unresolved:
        ux, uy, uw, uh = 785, 572, 305, 90
        svg_elements.append(
            f'<rect x="{ux}" y="{uy}" width="{uw}" height="{uh}" fill="{pal["plate"]}" stroke="{pal["muted"]}" stroke-width="1.6" stroke-dasharray="5,4" />'
        )
        svg_elements.append(
            f'<text x="{ux + 10}" y="{uy + 16}" fill="{pal["text"]}" font-size="9.5" font-weight="800" font-family="monospace">'
            f"UNRESOLVED DYNAMIC CALLS ({len(unresolved)})</text>"
        )
        for u_idx, ucall in enumerate(unresolved[:3]):
            expr = f"? {ucall.get('callee_expr', '')}() (L{ucall.get('line', 0)})"
            svg_elements.append(
                f'<text x="{ux + 12}" y="{uy + 34 + u_idx * 17}" fill="{pal["muted"]}" font-size="9" font-family="monospace">'
                f"{html_lib.escape(expr[:38])}</text>"
            )

    summary = scan_record.get("summary", {})
    svg_content = "\n".join(svg_elements)
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<style>
  body {{
    margin: 0;
    padding: 0;
    background: {pal["card"]};
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color: {pal["text"]};
  }}
  .blueprint-wrap {{
    background: {pal["card"]};
    border: 2px solid {pal["stroke"]};
    box-shadow: 4px 4px 0px {pal["shadow"]};
    padding: 8px;
    box-sizing: border-box;
    height: {height};
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .blueprint-svg {{
    width: 100%;
    height: calc(100% - 36px);
    background-image: radial-gradient({pal["grid_dot"]} 1px, transparent 1px);
    background-size: 18px 18px;
  }}
  .cs-node {{ cursor: pointer; }}
  .cs-node:hover rect {{ stroke-width: 2.6px; }}
  .inspector-bar {{
    border-top: 2px solid {pal["stroke"]};
    background: {pal["badge_bg"]};
    color: {pal["badge_fg"]};
    padding: 6px 10px;
    font-size: 11.5px;
    font-weight: 800;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
</style>
</head>
<body>
  <div class="blueprint-wrap">
    <svg class="blueprint-svg" viewBox="0 0 1110 672" preserveAspectRatio="xMidYMid meet">
      <defs>
        <marker id="cs-arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="0.6" />
        </marker>
      </defs>
      <rect x="785" y="34" width="305" height="86" fill="{pal["plate"]}" stroke="{pal["stroke"]}" stroke-width="2" />
      <rect x="789" y="38" width="305" height="86" fill="none" stroke="{pal["stroke"]}" stroke-width="1.6" />
      <text x="799" y="54" fill="{pal["text"]}" font-size="10" font-weight="800">ISOMETRIC ASSEMBLY SPEC ({theme_mode.upper()})</text>
      <text x="799" y="72" fill="{pal["text"]}" font-size="9.5">Functions: {summary.get("total_functions", len(nodes))} | Reachable: {summary.get("reachable_functions", 0)}</text>
      <text x="799" y="88" fill="{pal["leak_red"]}" font-size="9.5" font-weight="800">Active Exploit Streams: {len(chain_targets)}</text>
      <text x="799" y="104" fill="{pal["muted"]}" font-size="9.5">Unresolved Dynamic: {len(unresolved)}</text>
      {svg_content}
    </svg>
    <div id="cs-tip-bar" class="inspector-bar">
      EXPLODED ARCHITECTURE READY — Hover or click any plate tile to inspect risk score, CWE, and sink details.
    </div>
  </div>
  <script>
    const bar = document.getElementById("cs-tip-bar");
    document.querySelectorAll(".cs-node").forEach(el => {{
      el.addEventListener("mouseenter", () => {{ bar.textContent = el.dataset.tip; }});
      el.addEventListener("click", () => {{ bar.textContent = el.dataset.tip; }});
    }});
  </script>
</body>
</html>"""


def build_pyvis_graph_html(
    scan_record: dict[str, Any],
    leak_paths_only: bool = False,
    selected_chain_node_id: str | None = None,
    show_unresolved_dynamic: bool = False,
    theme_mode: str = "light",
    height: str = "620px",
    selected_finding_id: str | None = None,
    show_dynamic_calls: bool | None = None,
    leak_flows_only: bool | None = None,
    **kwargs: Any,
) -> str:
    """Render an interactive dual-theme PyVis hierarchical LR call graph."""
    _ = kwargs
    eff_leak_only = bool(leak_flows_only) if leak_flows_only is not None else bool(leak_paths_only)
    eff_show_dynamic = (
        bool(show_dynamic_calls)
        if show_dynamic_calls is not None
        else bool(show_unresolved_dynamic)
    )
    pal = _get_palette(theme_mode)
    graph_data = scan_record.get("graph", {})
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    unresolved = scan_record.get("unresolved_calls", [])
    findings = scan_record.get("findings", [])

    eff_chain_nid = selected_chain_node_id
    if not eff_chain_nid and selected_finding_id:
        match_f = next(
            (f for f in findings if f.get("finding_id") == selected_finding_id), None
        )
        if match_f:
            eff_chain_nid = str(match_f["node_id"])

    net = Network(
        height=height,
        width="100%",
        directed=True,
        bgcolor=pal["plate"],
        font_color=pal["text"],
    )

    active_chain_nodes: set[str] = set()
    active_chain_edges: set[tuple[str, str]] = set()
    chain_sources = [
        n
        for n in nodes
        if n.get("is_reachable")
        and (
            float(n.get("risk_score", 0.0)) >= 60.0
            or (eff_chain_nid and n["node_id"] == eff_chain_nid)
        )
    ]

    if eff_chain_nid:
        chain_sources = [n for n in chain_sources if n["node_id"] == eff_chain_nid]

    for n in chain_sources:
        path = list(n.get("attack_path") or [])
        for nid in path:
            active_chain_nodes.add(nid)
        for idx in range(len(path) - 1):
            active_chain_edges.add((path[idx], path[idx + 1]))

    dim_border = "rgba(214, 206, 178, 0.15)" if theme_mode == "dark" else "rgba(17, 17, 17, 0.15)"
    dim_font = "rgba(234, 224, 189, 0.15)" if theme_mode == "dark" else "rgba(17, 17, 17, 0.15)"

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
                "background": pal["leak_red"],
                "border": pal["stroke"],
                "highlight": {"background": "#ff2b2b", "border": pal["stroke"]},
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
            dim = eff_leak_only and not in_active_chain
            color_obj = (
                {"background": "rgba(245, 158, 11, 0.15)", "border": dim_border}
                if dim
                else {
                    "background": "#f59e0b",
                    "border": pal["stroke"],
                    "highlight": {"background": "#fbbf24", "border": pal["stroke"]},
                }
            )
            shadow_obj = {"enabled": False}
            size = 22
            opacity = 0.15 if dim else 1.0
        elif is_entry:
            dim = eff_leak_only and not in_active_chain
            color_obj = (
                {"background": "rgba(228, 190, 116, 0.15)", "border": dim_border}
                if dim
                else {
                    "background": "#E4BE74",
                    "border": pal["stroke"],
                    "highlight": {"background": "#f3cf86", "border": pal["stroke"]},
                }
            )
            shadow_obj = {"enabled": False}
            size = 24
            opacity = 0.15 if dim else 1.0
        else:
            dim = eff_leak_only and not in_active_chain
            color_obj = (
                {"background": "rgba(100, 116, 139, 0.15)", "border": dim_border}
                if dim
                else {
                    "background": pal["tile_bg"],
                    "border": pal["stroke"],
                    "highlight": {"background": "#E4BE74", "border": pal["stroke"]},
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

        if opacity < 1.0:
            font_obj = {"color": dim_font}
        elif is_hot_leak:
            font_obj = {"color": "#FAF7EE"}
        elif is_entry or (not is_reach and has_sink):
            font_obj = {"color": "#111111"}
        else:
            font_obj = {"color": pal["text"]}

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
            borderWidth=3 if is_hot_leak else 2,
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
            edge_color = dim_border if eff_leak_only else pal["stroke"]
            net.add_edge(
                src,
                dst,
                color=edge_color,
                width=1.4,
                title=f"Call: {edge.get('callee_expr', '')} (line {edge.get('line', 0)})",
            )

    if eff_show_dynamic and unresolved:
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
                    color={"background": pal["tile_bg"], "border": pal["muted"]},
                    font={"color": pal["text"], "size": 11},
                    opacity=0.9,
                )
            net.add_edge(
                caller,
                v_id,
                color=pal["muted"],
                width=1.3,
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
