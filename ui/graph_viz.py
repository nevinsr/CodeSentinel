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


def _classify_sink_plate_idx(sinks: list[str]) -> int:
    joined = " ".join(sinks).lower()
    if any(k in joined for k in ("execute", "raw", "sql")):
        return 0
    if any(k in joined for k in ("os.system", "os.popen", "subprocess")):
        return 1
    return 2


def _classify_sink_plate(sinks: list[str]) -> str:
    return ("SQL DATABASE", "OS SUBPROCESS", "FILE / CODE EVAL")[_classify_sink_plate_idx(sinks)]


def _format_sink_primitive(sinks: list[str], plate_name: str) -> str:
    if not sinks:
        return {
            "SQL DATABASE": "SQL: cursor.execute()",
            "OS SUBPROCESS": "OS: subprocess.run()",
            "FILE / CODE EVAL": "FILE: open()",
        }[plate_name]
    raw = str(sinks[0]).strip().rstrip("()")
    if plate_name == "SQL DATABASE":
        return f"SQL: {raw}()"
    if plate_name == "OS SUBPROCESS":
        return f"OS: {raw}()"
    if any(tok in raw.lower() for tok in ("open", "path", "file", "read", "write")):
        return f"FILE: {raw}()"
    return f"EVAL: {raw}()"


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
            if has_sink and is_reach:
                tier4_sinks.append(n)
        elif not is_reach or hops < 0:
            tier3_detached.append(n)
        elif hops == 1 and not has_sink and out_counts.get(nid, 0) > 0:
            tier2_dispatch.append(n)
        else:
            tier3_logic.append(n)
            if has_sink:
                tier4_sinks.append(n)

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
            "muted": "#B8B094",
            "grid_dot": "#34312A",
            "grid_line": "#2D2A24",
            "tile_bg": "#272521",
            "tile_entry": "#332B19",
            "tile_entry_fg": "#EAE0BD",
            "leak_red": "#FF3B3B",
            "amber": "#F59E0B",
            "amber_bg": "#3B280D",
            "badge_bg": "#E4BE74",
            "badge_fg": "#111111",
            "bar_bg": "#272521",
            "bar_fg": "#EAE0BD",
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
        "muted": "#4A463B",
        "grid_dot": "#D6CEB2",
        "grid_line": "#E5DEC9",
        "tile_bg": "#FFFFFF",
        "tile_entry": "#E4BE74",
        "tile_entry_fg": "#111111",
        "leak_red": "#DC2626",
        "amber": "#D97706",
        "amber_bg": "#FEF3C7",
        "badge_bg": "#E4BE74",
        "badge_fg": "#111111",
        "bar_bg": "#E4BE74",
        "bar_fg": "#111111",
    }


def _allocate_exploded_lanes(
    chain_targets: list[dict[str, Any]],
    tiers: dict[str, list[dict[str, Any]]],
    node_map: dict[str, dict[str, Any]],
) -> tuple[dict[str, int], dict[int, dict[str, Any] | None], dict[int, dict[str, Any] | None], dict[int, dict[str, Any] | None], dict[int, dict[str, Any] | None]]:
    """Assign up to 3 active chains to vertical lanes (0=SQL, 1=OS, 2=FILE) so arrows never cross."""
    tier1_ids = {str(n["node_id"]) for n in tiers["tier1"]}
    tier2_ids = {str(n["node_id"]) for n in tiers["tier2"]}
    tier3_ids = {str(n["node_id"]) for n in tiers["tier3"]}

    lane_target: dict[int, dict[str, Any] | None] = {0: None, 1: None, 2: None}
    lane_t1: dict[int, dict[str, Any] | None] = {0: None, 1: None, 2: None}
    lane_t2: dict[int, dict[str, Any] | None] = {0: None, 1: None, 2: None}
    lane_t3: dict[int, dict[str, Any] | None] = {0: None, 1: None, 2: None}
    target_lane_map: dict[str, int] = {}

    for target in chain_targets[:3]:
        pref = _classify_sink_plate_idx(list(target.get("matched_sinks") or []))
        if lane_target[pref] is None:
            chosen = pref
        else:
            chosen = next((i for i in (0, 1, 2) if lane_target[i] is None), pref)
        lane_target[chosen] = target
        target_lane_map[str(target["node_id"])] = chosen

        path = [str(p) for p in (target.get("attack_path") or [target["node_id"]])]
        for step_id in path:
            s_node = node_map.get(step_id)
            if not s_node:
                continue
            if step_id in tier1_ids and lane_t1[chosen] is None:
                lane_t1[chosen] = s_node
            elif step_id in tier2_ids and lane_t2[chosen] is None:
                lane_t2[chosen] = s_node
            elif step_id in tier3_ids and lane_t3[chosen] is None:
                lane_t3[chosen] = s_node

    def _fill_remaining(bucket: list[dict[str, Any]], lane_dict: dict[int, dict[str, Any] | None]) -> None:
        placed = {str(v["node_id"]) for v in lane_dict.values() if v is not None}
        for item in bucket:
            if str(item["node_id"]) in placed:
                continue
            free = next((i for i in (0, 1, 2) if lane_dict[i] is None), None)
            if free is None:
                break
            lane_dict[free] = item
            placed.add(str(item["node_id"]))

    _fill_remaining(tiers["tier1"], lane_t1)
    _fill_remaining(tiers["tier2"], lane_t2)
    _fill_remaining(tiers["tier3"], lane_t3)
    return target_lane_map, lane_t1, lane_t2, lane_t3, lane_target


def build_exploded_architecture_html(
    scan_record: dict[str, Any],
    selected_finding_id: str | None = None,
    theme_mode: str = "light",
    selected_chain_node_id: str | None = None,
    show_unresolved_dynamic: bool = False,
    show_dynamic_calls: bool | None = None,
    leak_flows_only: bool = False,
    height: str = "690px",
    **kwargs: Any,
) -> str:
    """Render a crisp 4-tier 3D extruded isometric blueprint (880x580) with vertical uncrossed lanes."""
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
    chain_targets = chain_targets[:3]

    highlighted_ids: set[str] = set()
    for t in chain_targets:
        for step_id in t.get("attack_path") or [t["node_id"]]:
            highlighted_ids.add(str(step_id))

    target_lane_map, lane_t1, lane_t2, lane_t3, lane_t4 = _allocate_exploded_lanes(
        chain_targets, tiers, node_map
    )

    # 3 aligned vertical lanes inside 576px slabs (x=18..616)
    lane_x = (26, 216, 406)
    lane_w = 178
    lane_cx = (115.0, 305.0, 495.0)

    slab_specs = [
        ("tier1", "TIER 1: PUBLIC SURFACE & HTTP INGRESS", 18, 26, 82, pal["plate_t1"], pal["edge_depth_t1"]),
        ("tier2", "TIER 2: ROUTING & DISPATCH [AST CALL TREE]", 18, 148, 68, pal["plate"], pal["edge_depth"]),
        ("tier3", "TIER 3: BUSINESS LOGIC & SERVICE FUNCTIONS", 18, 258, 84, pal["plate"], pal["edge_depth"]),
        ("tier4", "TIER 4: EXECUTION & SYSTEM SINKS", 18, 384, 96, pal["plate_t4"], pal["edge_depth_t4"]),
    ]

    svg_elements: list[str] = []

    # Vertical dashed alignment guides linking all 4 stacked slabs down the 3 lane centers.
    for cx_guide in lane_cx:
        svg_elements.append(
            f'<line x1="{cx_guide:.0f}" y1="34" x2="{cx_guide:.0f}" y2="492" '
            f'stroke="{pal["muted"]}" stroke-width="1.2" stroke-dasharray="5,5" opacity="0.5" />'
        )

    t1_coords: dict[str, tuple[float, float]] = {}
    t2_coords: dict[str, tuple[float, float, float]] = {}
    t3_coords: dict[str, tuple[float, float, float]] = {}
    t4_coords: dict[int, tuple[float, float, float]] = {}

    def _draw_slab(key: str, title: str, x: int, y: int, h: int, fill_top: str, fill_side: str) -> None:
        w = 576
        skew = 22
        depth = 8
        ax, ay = x + skew, y
        bx, by = x + skew + w, y
        cx, cy = x + w, y + h
        dx, dy = x, y + h

        svg_elements.append(
            f'<polygon points="{ax+4},{ay+depth+4} {bx+4},{by+depth+4} {cx+4},{cy+depth+4} {dx+4},{dy+depth+4}" '
            f'fill="{pal["shadow"]}" opacity="0.2" />'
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
        for g_off in (100, 210, 320, 430, 530):
            svg_elements.append(
                f'<line x1="{ax + g_off}" y1="{ay}" x2="{dx + g_off}" y2="{dy}" '
                f'stroke="{pal["grid_line"]}" stroke-width="1" />'
            )
        svg_elements.append(
            f'<line x1="{x + skew * 0.5}" y1="{y + h * 0.5}" x2="{x + skew * 0.5 + w}" y2="{y + h * 0.5}" '
            f'stroke="{pal["grid_line"]}" stroke-width="1" />'
        )
        tag_w = min(500, int(len(title) * 8.4 + 26))
        svg_elements.append(
            f'<rect x="{ax + 8}" y="{ay - 15}" width="{tag_w}" height="24" '
            f'fill="{pal["badge_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
        )
        svg_elements.append(
            f'<text x="{ax + 18}" y="{ay + 1.5}" fill="{pal["badge_fg"]}" font-size="13" '
            'font-weight="800" font-family="\'Chakra Petch\', ui-sans-serif, system-ui, sans-serif" letter-spacing="0.4">'
            f"{html_lib.escape(title)}</text>"
        )

    def _draw_lane_node(item: dict[str, Any], lane_i: int, cy_chip: int, is_tier1: bool = False) -> None:
        nid = str(item["node_id"])
        risk = float(item.get("risk_score", 0.0))
        cwe = str(item.get("predicted_cwe", "Other-CWE"))
        is_hot = nid in highlighted_ids or (bool(item.get("is_reachable")) and risk >= 60.0)
        lx = lane_x[lane_i]
        ch = 48

        if is_tier1:
            chip_fill, chip_text = pal["tile_entry"], pal["tile_entry_fg"]
        elif is_hot:
            chip_fill, chip_text = pal["leak_red"], "#FFFFFF"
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
        label = _short_fn_label(item, 21)
        sub_txt = f"Risk {risk:.0f} | {cwe}"
        cx_mid = lx + lane_w / 2
        svg_elements.append(
            f'<g class="cs-node" data-tip="{tip}" {opacity_attr}>'
            f'<rect x="{lx + 3}" y="{cy_chip + 3}" width="{lane_w}" height="{ch}" fill="{pal["shadow"]}" opacity="0.35" />'
            f'<rect x="{lx}" y="{cy_chip}" width="{lane_w}" height="{ch}" '
            f'fill="{chip_fill}" stroke="{pal["stroke"]}" stroke-width="2" />'
            f'<text x="{cx_mid:.1f}" y="{cy_chip + 20}" text-anchor="middle" fill="{chip_text}" '
            'font-size="13" font-weight="700" font-family="\'Fira Code\', ui-monospace, SFMono-Regular, Menlo, monospace">'
            f"{html_lib.escape(label)}</text>"
            f'<text x="{cx_mid:.1f}" y="{cy_chip + 38}" text-anchor="middle" fill="{chip_text}" '
            'font-size="11" font-weight="700" font-family="\'Fira Code\', ui-monospace, sans-serif">'
            f"{html_lib.escape(sub_txt)}</text></g>"
        )

    # Render Slabs 1, 2, 3, 4 cleanly
    for key, title, x, y, h, fill_top, fill_side in slab_specs:
        _draw_slab(key, title, x, y, h, fill_top, fill_side)
        if key == "tier1":
            has_any_t1 = any(lane_t1[i] is not None for i in (0, 1, 2))
            if not has_any_t1:
                svg_elements.append(
                    f'<text x="{x + 36}" y="{y + 48}" fill="{pal["muted"]}" font-size="13" '
                    'font-weight="700" font-family="monospace">0 Explicit Entry Routes</text>'
                )
            for l_idx in (0, 1, 2):
                item = lane_t1[l_idx]
                if item is not None:
                    _draw_lane_node(item, l_idx, y + 18, is_tier1=True)
                    t1_coords[str(item["node_id"])] = (lane_cx[l_idx], float(y + 18 + 48))
        elif key == "tier2":
            for l_idx in (0, 1, 2):
                item = lane_t2[l_idx]
                if item is not None:
                    _draw_lane_node(item, l_idx, y + 13, is_tier1=False)
                    t2_coords[str(item["node_id"])] = (lane_cx[l_idx], float(y + 13), float(y + 13 + 48))
        elif key == "tier3":
            has_any_t3 = any(lane_t3[i] is not None for i in (0, 1, 2))
            if not has_any_t3:
                svg_elements.append(
                    f'<text x="{x + 36}" y="{y + 50}" fill="{pal["muted"]}" font-size="13" '
                    'font-weight="700" font-family="monospace">Direct Entry-to-Sink Execution (0 Intermediate Helpers)</text>'
                )
            for l_idx in (0, 1, 2):
                item = lane_t3[l_idx]
                if item is not None:
                    _draw_lane_node(item, l_idx, y + 19, is_tier1=False)
                    t3_coords[str(item["node_id"])] = (lane_cx[l_idx], float(y + 19), float(y + 19 + 48))
        elif key == "tier4":
            plate_defs = [
                ("SQL DATABASE", 0),
                ("OS SUBPROCESS", 1),
                ("FILE / CODE EVAL", 2),
            ]
            for p_title, l_idx in plate_defs:
                px = lane_x[l_idx]
                py = y + 16
                pw = lane_w
                ph = 68
                svg_elements.append(
                    f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" '
                    f'fill="{pal["tile_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
                )
                svg_elements.append(
                    f'<text x="{px + pw / 2:.1f}" y="{py + 17}" text-anchor="middle" fill="{pal["text"]}" font-size="11.5" '
                    'font-weight="800" font-family="ui-sans-serif, system-ui, sans-serif">'
                    f"{p_title}</text>"
                )
                target_item = lane_t4[l_idx]
                if target_item is None:
                    # Also check if any non-selected reachable tier4 sink sits in this plate category
                    fallback_items = [
                        s for s in tiers["tier4"]
                        if _classify_sink_plate_idx(list(s.get("matched_sinks") or [])) == l_idx
                    ]
                    target_item = fallback_items[0] if fallback_items else None
                if target_item is None:
                    svg_elements.append(
                        f'<text x="{px + pw / 2:.1f}" y="{py + 46}" text-anchor="middle" fill="{pal["muted"]}" font-size="11.5" '
                        'font-weight="600" font-family="ui-sans-serif, system-ui, sans-serif">No reachable sinks</text>'
                    )
                else:
                    nid = str(target_item["node_id"])
                    risk = float(target_item.get("risk_score", 0.0))
                    cwe = str(target_item.get("predicted_cwe", "Other-CWE"))
                    sinks = list(target_item.get("matched_sinks") or [])
                    prim_lbl = _format_sink_primitive(sinks, p_title)
                    is_hot = nid in highlighted_ids or risk >= 60.0
                    chip_bg = pal["leak_red"] if is_hot else pal["tile_entry"]
                    chip_fg = "#FFFFFF" if is_hot else pal["tile_entry_fg"]
                    cy_chip = py + 24
                    ch_chip = 36
                    t4_coords[l_idx] = (px + pw / 2, float(cy_chip), float(cy_chip + ch_chip))
                    opacity_attr_t4 = (
                        'opacity="0.22"'
                        if (
                            (active_target_nid and nid not in highlighted_ids)
                            or (leak_flows_only and nid not in highlighted_ids)
                        )
                        else 'opacity="1"'
                    )
                    tip = html_lib.escape(
                        f"{nid} | Risk: {risk:.1f}/100 | {cwe} | Sink: {prim_lbl}"
                    )
                    svg_elements.append(
                        f'<g class="cs-node" data-tip="{tip}" {opacity_attr_t4}>'
                        f'<rect x="{px + 6}" y="{cy_chip}" width="{pw - 12}" height="{ch_chip}" '
                        f'fill="{chip_bg}" stroke="{pal["stroke"]}" stroke-width="1.6" />'
                        f'<text x="{px + pw / 2:.1f}" y="{cy_chip + 22}" text-anchor="middle" fill="{chip_fg}" '
                        'font-size="12" font-weight="700" font-family="\'Fira Code\', ui-monospace, SFMono-Regular, Menlo, monospace">'
                        f"{html_lib.escape(prim_lbl[:22])}</text></g>"
                    )

    # Straight uncrossed vertical red exploit arrows across Tiers 1 -> 2 -> 3 -> 4
    for target_node in chain_targets:
        t_nid = str(target_node["node_id"])
        l_idx = target_lane_map.get(t_nid, 0)
        path = [str(p) for p in (target_node.get("attack_path") or [t_nid])]

        t1_pt = next((t1_coords[s] for s in path if s in t1_coords), None)
        t2_span = next((t2_coords[s] for s in path if s in t2_coords), None)
        t3_span = next((t3_coords[s] for s in path if s in t3_coords), None)
        t4_span = t4_coords.get(l_idx)

        def _draw_arrow_seg(x1: float, y1: float, x2: float, y2: float) -> None:
            if abs(x1 - x2) < 1.5:
                d_str = f"M {x1:.1f} {y1:.1f} L {x2:.1f} {y2:.1f}"
            else:
                mid_y = (y1 + y2) / 2
                d_str = f"M {x1:.1f} {y1:.1f} C {x1:.1f} {mid_y:.1f}, {x2:.1f} {mid_y:.1f}, {x2:.1f} {y2:.1f}"
            svg_elements.append(
                f'<path d="{d_str}" fill="none" stroke="{pal["leak_red"]}" stroke-width="3.2" '
                'marker-end="url(#cs-arrow-red)" />'
            )

        cur_x: float | None = t1_pt[0] if t1_pt else None
        cur_y: float | None = t1_pt[1] if t1_pt else None
        if t2_span is not None:
            if cur_x is not None and cur_y is not None:
                _draw_arrow_seg(cur_x, cur_y, t2_span[0], t2_span[1] - 2)
            cur_x, cur_y = t2_span[0], t2_span[2]
        if t3_span is not None:
            if cur_x is not None and cur_y is not None:
                _draw_arrow_seg(cur_x, cur_y, t3_span[0], t3_span[1] - 2)
            cur_x, cur_y = t3_span[0], t3_span[2]
        if t4_span is not None and cur_x is not None and cur_y is not None:
            _draw_arrow_seg(cur_x, cur_y, t4_span[0], t4_span[1] - 2)

    # Render Tier 2 dispatch bridge badge AFTER vertical arrows so text stays 100% crisp & uncrossed
    if not tiers["tier2"]:
        cx_mid = 306
        cy_mid = 182
        svg_elements.append(
            f'<rect x="{cx_mid - 165}" y="{cy_mid - 14}" width="330" height="28" '
            f'fill="{pal["tile_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.8" stroke-dasharray="5,3" />'
        )
        svg_elements.append(
            f'<text x="{cx_mid}" y="{cy_mid + 5}" text-anchor="middle" fill="{pal["text"]}" '
            'font-size="11.5" font-weight="800" font-family="ui-sans-serif, system-ui, sans-serif">'
            "DIRECT AST CALL-TREE DISPATCH BRIDGE</text>"
        )

    # Detached dashed sub-assembly on the right for unreachable (0-hop / dead) functions.
    detached_nodes = tiers["detached"]
    dx_box, dy_box, dw_box, dh_box = 632, 156, 235, 238
    svg_elements.append(
        f'<line x1="596" y1="295" x2="{dx_box}" y2="{dy_box + 100}" '
        f'stroke="{pal["stroke"]}" stroke-width="1.8" stroke-dasharray="6,4" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box}" y="{dy_box}" width="{dw_box}" height="{dh_box}" '
        f'fill="{pal["plate"]}" stroke="{pal["stroke"]}" stroke-width="2" stroke-dasharray="8,5" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box - 6}" y="{dy_box - 16}" width="246" height="24" '
        f'fill="{pal["badge_bg"]}" stroke="{pal["stroke"]}" stroke-width="1.8" />'
    )
    svg_elements.append(
        f'<text x="{dx_box + 117}" y="{dy_box}" text-anchor="middle" fill="{pal["badge_fg"]}" font-size="10.8" font-weight="800" font-family="ui-sans-serif, system-ui, sans-serif">'
        "DETACHED: UNREACHABLE (0-HOP / DEAD)</text>"
    )

    detached_dim_attr = 'opacity="0.2"' if leak_flows_only else 'opacity="1"'
    if not detached_nodes:
        svg_elements.append(
            f'<text x="{dx_box + 14}" y="{dy_box + 46}" fill="{pal["muted"]}" font-size="11.5" font-family="ui-sans-serif, system-ui, sans-serif">'
            "No detached functions.</text>"
        )
    else:
        for idx, dnode in enumerate(detached_nodes[:4]):
            nid = str(dnode["node_id"])
            has_sink = bool(dnode.get("has_sensitive_sink", False))
            risk = float(dnode.get("risk_score", 0.0))
            cwe = str(dnode.get("predicted_cwe", "Other-CWE"))
            fill_d = pal["amber_bg"] if has_sink else pal["tile_bg"]
            border_d = pal["amber"] if has_sink else pal["muted"]
            cy_d = dy_box + 18 + idx * 50
            tip = html_lib.escape(
                f"{nid} | UNREACHABLE (0 hops) | Risk: {risk:.1f}/100 | {cwe}"
            )
            tag = "DEAD SINK" if has_sink else "ISOLATED"
            fn_lbl = _short_fn_label(dnode, 22)
            svg_elements.append(
                f'<g class="cs-node" data-tip="{tip}" {detached_dim_attr}>'
                f'<rect x="{dx_box + 10}" y="{cy_d}" width="{dw_box - 20}" height="43" '
                f'fill="{fill_d}" stroke="{border_d}" stroke-width="1.8" stroke-dasharray="4,2" />'
                f'<text x="{dx_box + 18}" y="{cy_d + 18}" fill="{pal["text"]}" font-size="12" font-weight="700" font-family="\'Fira Code\', ui-monospace, SFMono-Regular, Menlo, monospace">'
                f"{html_lib.escape(fn_lbl)}</text>"
                f'<text x="{dx_box + 18}" y="{cy_d + 35}" fill="{pal["muted"]}" font-size="10.5" font-weight="700" font-family="\'Fira Code\', ui-monospace, sans-serif">'
                f"0 hops | {tag} | Risk {risk:.0f}</text></g>"
            )
        if len(detached_nodes) > 4:
            svg_elements.append(
                f'<text x="{dx_box + 12}" y="{dy_box + dh_box - 8}" fill="{pal["muted"]}" font-size="10.5" font-weight="700" font-family="ui-sans-serif, system-ui, sans-serif">'
                f"+{len(detached_nodes) - 4} more unreachable</text>"
            )

    # Bottom CWE Callout Badges aligned to each target lane (width=255, height=30, white bold 12.5px text)
    bottom_badge_x = (22, 294, 566)
    badge_y = 524
    badge_w = 255
    badge_h = 30

    for target_node in chain_targets:
        t_nid = str(target_node["node_id"])
        l_idx = target_lane_map.get(t_nid, 0)
        bx = bottom_badge_x[l_idx]
        by = badge_y
        lx_end = bx + badge_w / 2

        if l_idx in t4_coords:
            sx, _, sy = t4_coords[l_idx]
        else:
            sx, sy = lane_cx[l_idx], 468.0
        elbow_y = 498.0
        leader_d = f"M {sx:.1f} {sy:.1f} L {sx:.1f} {elbow_y:.1f} L {lx_end:.1f} {elbow_y:.1f} L {lx_end:.1f} {by:.1f}"
        badge_txt = _format_cwe_badge(target_node)

        svg_elements.append(
            f'<circle cx="{sx:.1f}" cy="{sy:.1f}" r="4" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="1.2" />'
            f'<path d="{leader_d}" fill="none" stroke="{pal["leak_red"]}" stroke-width="2" stroke-dasharray="4,2" />'
            f'<rect x="{bx + 3}" y="{by + 3}" width="{badge_w}" height="{badge_h}" fill="{pal["shadow"]}" opacity="0.45" />'
            f'<rect x="{bx}" y="{by}" width="{badge_w}" height="{badge_h}" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="2" />'
            f'<text x="{lx_end:.1f}" y="{by + 19.5}" text-anchor="middle" fill="#FFFFFF" font-size="12.5" font-weight="700" font-family="\'Chakra Petch\', ui-sans-serif, system-ui, sans-serif">'
            f"{html_lib.escape(badge_txt)}</text>"
        )

    if show_dynamic and unresolved:
        ux, uy, uw, uh = 632, 412, 235, 92
        svg_elements.append(
            f'<rect x="{ux}" y="{uy}" width="{uw}" height="{uh}" fill="{pal["plate"]}" stroke="{pal["muted"]}" stroke-width="1.8" stroke-dasharray="5,4" />'
        )
        svg_elements.append(
            f'<text x="{ux + 10}" y="{uy + 19}" fill="{pal["text"]}" font-size="11" font-weight="800" font-family="ui-sans-serif, system-ui, sans-serif">'
            f"UNRESOLVED DYNAMIC ({len(unresolved)})</text>"
        )
        for u_idx, ucall in enumerate(unresolved[:3]):
            expr = f"? {ucall.get('callee_expr', '')}() (L{ucall.get('line', 0)})"
            svg_elements.append(
                f'<text x="{ux + 10}" y="{uy + 39 + u_idx * 18}" fill="{pal["muted"]}" font-size="10.5" font-family="ui-monospace, monospace">'
                f"{html_lib.escape(expr[:28])}</text>"
            )

    summary = scan_record.get("summary", {})
    svg_content = "\n".join(svg_elements)
    raw_svg_css = f"""
      @import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@600;700&family=Fira+Code:wght@500;700&display=swap');
      body {{
        margin: 0;
        padding: 0;
        background: {pal["card"]};
        font-family: 'Chakra Petch', ui-sans-serif, system-ui, sans-serif;
        color: {pal["text"]};
      }}
      .blueprint-wrap {{
        background: {pal["card"]};
        border: 2px solid {pal["stroke"]};
        box-shadow: 4px 4px 0px {pal["shadow"]};
        padding: 8px;
        box-sizing: border-box;
        min-height: 520px;
        max-height: {height};
        display: flex;
        flex-direction: column;
        justify-content: space-between;
      }}
      .blueprint-svg {{
        width: 100%;
        height: auto;
        background-image: radial-gradient({pal["grid_dot"]} 1px, transparent 1px);
        background-size: 18px 18px;
      }}
      body, .blueprint-wrap, .blueprint-svg, .inspector-bar {{
        transition: fill 0.3s ease, stroke 0.3s ease, background-color 0.3s ease, color 0.3s ease, border-color 0.3s ease, box-shadow 0.3s ease;
      }}
      .blueprint-svg rect, .blueprint-svg polygon, .blueprint-svg path, .blueprint-svg line, .blueprint-svg text, .blueprint-svg circle {{
        transition: fill 0.3s ease, stroke 0.3s ease, background-color 0.3s ease;
      }}
      .cs-node {{ cursor: pointer; }}
      .cs-node:hover rect {{ stroke-width: 2.6px; }}
      .inspector-bar {{
        border-top: 2px solid {pal["stroke"]};
        background: {pal["bar_bg"]};
        color: {pal["bar_fg"]};
        padding: 7px 12px;
        font-size: 12px;
        font-weight: 700;
        font-family: 'Fira Code', ui-monospace, SFMono-Regular, Menlo, monospace;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }}
    """
    clean_svg_css = "\n".join(line.strip() for line in raw_svg_css.splitlines() if line.strip())
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@600;700&family=Fira+Code:wght@500;700&display=swap" rel="stylesheet" />
<style>
{clean_svg_css}
</style>
</head>
<body>
  <div class="blueprint-wrap">
    <svg class="blueprint-svg" viewBox="0 0 880 580" preserveAspectRatio="xMidYMid meet" style="width: 100%; height: auto; shape-rendering: geometricPrecision; text-rendering: geometricPrecision;">
      <defs>
        <marker id="cs-arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="{pal["leak_red"]}" stroke="{pal["stroke"]}" stroke-width="0.6" />
        </marker>
      </defs>
      <rect x="636" y="18" width="235" height="112" fill="{pal["shadow"]}" opacity="0.25" />
      <rect x="632" y="14" width="235" height="112" fill="{pal["plate"]}" stroke="{pal["stroke"]}" stroke-width="2" />
      <text x="644" y="36" fill="{pal["text"]}" font-size="12" font-weight="800">ISOMETRIC ASSEMBLY SPEC</text>
      <text x="644" y="58" fill="{pal["text"]}" font-size="11.5" font-weight="600">Functions: {summary.get("total_functions", len(nodes))} | Reach: {summary.get("reachable_functions", 0)}</text>
      <text x="644" y="76" fill="{pal["leak_red"]}" font-size="11.5" font-weight="800">Active Exploit Streams: {len(chain_targets)}</text>
      <text x="644" y="94" fill="{pal["text"]}" font-size="11.5" font-weight="600">Unresolved Dynamic: {len(unresolved)}</text>
      <text x="644" y="112" fill="{pal["muted"]}" font-size="11.5" font-weight="700">Theme Mode: {theme_mode.upper()}</text>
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
            font_obj = {"color": "#FFFFFF"}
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
