"""Isometric 4-tier exploded architecture blueprint & PyVis flat call-graph renderer."""

from __future__ import annotations

import html as html_lib
import json
from typing import Any

from pyvis.network import Network

_SQL_SINKS = {"execute", "executemany", "raw"}
_CMD_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call"}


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
    """Classify scanned functions into the 4 isometric architectural tiers + detached unreachable."""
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

    # Sort each tier by risk_score descending so the highest-risk items appear first.
    for bucket in (tier1_ingress, tier2_dispatch, tier3_logic, tier3_detached, tier4_sinks):
        bucket.sort(key=lambda item: float(item.get("risk_score", 0.0)), reverse=True)

    return {
        "tier1": tier1_ingress,
        "tier2": tier2_dispatch,
        "tier3": tier3_logic,
        "detached": tier3_detached,
        "tier4": tier4_sinks,
    }


def _short_fn_label(node: dict[str, Any], max_len: int = 20) -> str:
    name = str(node.get("function_name") or node.get("node_id", "").split("::")[-1])
    return name if len(name) <= max_len else name[: max_len - 2] + ".."


def build_exploded_architecture_html(
    scan_record: dict[str, Any],
    selected_chain_node_id: str | None = None,
    show_unresolved_dynamic: bool = False,
    height: str = "660px",
) -> str:
    """Render a 4-tier isometric exploded Neo-Brutalist SVG blueprint of the repository."""
    tiers = _partition_tiers(scan_record)
    nodes = scan_record.get("graph", {}).get("nodes", [])
    unresolved = scan_record.get("unresolved_calls", [])
    node_map = {str(n["node_id"]): n for n in nodes}

    # Build active exploit chains (reachable high-risk or sink-bearing chains).
    chain_targets = [
        n
        for n in nodes
        if n.get("is_reachable")
        and (n.get("has_sensitive_sink") or float(n.get("risk_score", 0.0)) >= 60.0)
    ]
    if selected_chain_node_id:
        chain_targets = [n for n in chain_targets if n["node_id"] == selected_chain_node_id]
    chain_targets.sort(key=lambda item: float(item.get("risk_score", 0.0)), reverse=True)
    chain_targets = chain_targets[:6]

    highlighted_ids: set[str] = set()
    for t in chain_targets:
        for step_id in t.get("attack_path") or [t["node_id"]]:
            highlighted_ids.add(str(step_id))

    # Isometric slab geometry constants inside SVG viewBox (0 0 1120 720).
    # Each tier plate is an extruded isometric parallelogram: top-left (x0, y0), top-right (x1, y1), etc.
    slab_specs = [
        ("tier1", "TIER 1: PUBLIC SURFACE & HTTP INGRESS", 90, 48, "#E4BE74", "#C9A155", "#FAF7EE"),
        ("tier2", "TIER 2: ROUTING & DISPATCH [AST CALL TREE]", 90, 200, "#FAF7EE", "#D6CEB2", "#E4BE74"),
        ("tier3", "TIER 3: BUSINESS LOGIC & SERVICE FUNCTIONS", 90, 355, "#FAF7EE", "#D6CEB2", "#E2E8F0"),
        ("tier4", "TIER 4: EXECUTION & SYSTEM SINKS", 90, 515, "#FEE2E2", "#FCA5A5", "#DC2626"),
    ]

    # Track rendered chip coordinates (center x, center y) so red exploit flow streams connect exact chips!
    chip_coords: dict[str, tuple[float, float]] = {}
    svg_elements: list[str] = []

    # Vertical dashed isometric alignment guides across the 4 stacked plates.
    for gx in (190, 340, 490, 640):
        svg_elements.append(
            f'<line x1="{gx}" y1="68" x2="{gx - 35}" y2="625" '
            'stroke="#64748b" stroke-width="1.4" stroke-dasharray="6,5" opacity="0.55" />'
        )

    # Render each of the 4 main isometric plates (top-left skew creating 2.5D isometric perspective).
    for key, title, x, y, fill_top, fill_side, accent in slab_specs:
        w = 640
        h = 92
        skew = 44
        depth = 14

        # Main isometric plate vertices: A(x+skew, y), B(x+skew+w, y), C(x+w, y+h), D(x, y+h)
        ax, ay = x + skew, y
        bx, by = x + skew + w, y
        cx, cy = x + w, y + h
        dx, dy = x, y + h

        # Extruded 3D thickness edge (front & right bevel) + Neo-Brutalist offset shadow.
        svg_elements.append(
            f'<polygon points="{ax+6},{ay+6} {bx+6},{by+6} {cx+6},{cy+depth+6} {dx+6},{dy+depth+6}" '
            'fill="#111111" opacity="0.92" />'
        )
        svg_elements.append(
            f'<polygon points="{dx},{dy} {cx},{cy} {cx},{cy+depth} {dx},{dy+depth}" '
            f'fill="{fill_side}" stroke="#111111" stroke-width="2" />'
        )
        svg_elements.append(
            f'<polygon points="{cx},{cy} {bx},{by} {bx},{by+depth} {cx},{cy+depth}" '
            f'fill="{fill_side}" stroke="#111111" stroke-width="2" />'
        )
        svg_elements.append(
            f'<polygon points="{ax},{ay} {bx},{by} {cx},{cy} {dx},{dy}" '
            f'fill="{fill_top}" stroke="#111111" stroke-width="2.2" />'
        )

        # Tier label banner on upper plate edge.
        svg_elements.append(
            f'<rect x="{ax + 12}" y="{ay - 12}" width="{len(title)*7.2 + 20:.0f}" height="22" '
            'fill="#111111" />'
        )
        svg_elements.append(
            f'<text x="{ax + 22}" y="{ay + 3}" fill="#FAF7EE" font-size="11" '
            'font-weight="800" font-family="monospace" letter-spacing="0.5">'
            f"{html_lib.escape(title)}</text>"
        )

        bucket = tiers[key]
        if key == "tier2" and not bucket:
            # Show AST Call-Tree bridge callout when entries jump straight to Tier 3/4.
            cx_mid = x + skew / 2 + 280
            cy_mid = y + 48
            svg_elements.append(
                f'<rect x="{cx_mid - 150}" y="{cy_mid - 17}" width="300" height="34" '
                'fill="#FAF7EE" stroke="#111111" stroke-width="1.8" stroke-dasharray="5,3" />'
            )
            svg_elements.append(
                f'<text x="{cx_mid}" y="{cy_mid + 4}" text-anchor="middle" fill="#111111" '
                'font-size="11" font-weight="700" font-family="monospace">'
                "DIRECT AST CALL-TREE DISPATCH BRIDGE</text>"
            )
        elif key == "tier4":
            # Render the 3 execution sink sub-plates (SQL Database, OS Subprocess, File/Eval).
            plates = [
                ("SQL DATABASE", x + 28, y + 20, 186),
                ("OS SUBPROCESS", x + 230, y + 20, 186),
                ("FILE / CODE EVAL", x + 432, y + 20, 186),
            ]
            by_plate: dict[str, list[dict[str, Any]]] = {p[0]: [] for p in plates}
            for s_node in bucket:
                p_name = _classify_sink_plate(list(s_node.get("matched_sinks") or []))
                by_plate[p_name].append(s_node)

            for p_title, px, py, pw in plates:
                svg_elements.append(
                    f'<rect x="{px}" y="{py}" width="{pw}" height="62" '
                    'fill="#FAF7EE" stroke="#111111" stroke-width="1.8" />'
                )
                svg_elements.append(
                    f'<text x="{px + 8}" y="{py + 15}" fill="#111111" font-size="9.5" '
                    'font-weight="800" font-family="monospace">'
                    f"{p_title}</text>"
                )
                items = by_plate[p_title][:2]
                if not items:
                    svg_elements.append(
                        f'<text x="{px + 8}" y="{py + 40}" fill="#64748b" font-size="10" '
                        'font-family="monospace">No reachable sinks</text>'
                    )
                for i_idx, item in enumerate(items):
                    nid = str(item["node_id"])
                    risk = float(item.get("risk_score", 0.0))
                    cwe = str(item.get("predicted_cwe", "Other-CWE"))
                    is_hot = nid in highlighted_ids or risk >= 60.0
                    chip_bg = "#DC2626" if is_hot else "#E4BE74"
                    chip_fg = "#FAF7EE" if is_hot else "#111111"
                    cy_chip = py + 24 + i_idx * 18
                    chip_coords[nid] = (px + pw / 2, cy_chip + 7)
                    lbl = f"{_short_fn_label(item, 14)} ({risk:.0f})"
                    tip = html_lib.escape(
                        f"{nid} | Risk: {risk:.1f}/100 | {cwe} | Sinks: {', '.join(item.get('matched_sinks') or [])}"
                    )
                    svg_elements.append(
                        f'<g class="cs-node" data-tip="{tip}">'
                        f'<rect x="{px + 6}" y="{cy_chip}" width="{pw - 12}" height="16" '
                        f'fill="{chip_bg}" stroke="#111111" stroke-width="1.4" />'
                        f'<text x="{px + 12}" y="{cy_chip + 11.5}" fill="{chip_fg}" '
                        'font-size="9.5" font-weight="700" font-family="monospace">'
                        f"{html_lib.escape(lbl)}</text></g>"
                    )
        else:
            shown = bucket[:4]
            if not shown:
                msg = "0 Explicit Entry Routes" if key == "tier1" else "0 Intermediate Service Helpers"
                svg_elements.append(
                    f'<text x="{x + skew + 22}" y="{y + 52}" fill="#475569" font-size="11" '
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
                cy_chip = y + 32
                chip_coords[nid] = (cx_chip + chip_w / 2, cy_chip + 18)

                if is_hot and key != "tier1":
                    chip_fill, chip_text = "#DC2626", "#FAF7EE"
                elif key == "tier1":
                    chip_fill, chip_text = "#111111", "#EAE0BD"
                else:
                    chip_fill, chip_text = "#FAF7EE", "#111111"

                if selected_chain_node_id and nid not in highlighted_ids:
                    opacity_attr = 'opacity="0.28"'
                else:
                    opacity_attr = 'opacity="1"'

                tip = html_lib.escape(
                    f"{nid} | Risk: {risk:.1f}/100 ({item.get('severity', 'LOW')}) | {cwe} | Hops: {item.get('hops', -1)}"
                )
                svg_elements.append(
                    f'<g class="cs-node" data-tip="{tip}" {opacity_attr}>'
                    f'<rect x="{cx_chip+3}" y="{cy_chip+3}" width="{chip_w}" height="38" fill="#111111" />'
                    f'<rect x="{cx_chip}" y="{cy_chip}" width="{chip_w}" height="38" '
                    f'fill="{chip_fill}" stroke="#111111" stroke-width="1.8" />'
                    f'<text x="{cx_chip + 8}" y="{cy_chip + 15}" fill="{chip_text}" '
                    'font-size="10.5" font-weight="800" font-family="monospace">'
                    f"{html_lib.escape(_short_fn_label(item, 17))}</text>"
                    f'<text x="{cx_chip + 8}" y="{cy_chip + 30}" fill="{chip_text}" '
                    'font-size="9.5" font-weight="600" font-family="monospace">'
                    f"Risk {risk:.0f} | {html_lib.escape(cwe)}</text></g>"
                )
            if len(bucket) > 4:
                svg_elements.append(
                    f'<text x="{x + 36}" y="{y + 84}" fill="#111111" font-size="9.5" '
                    'font-weight="700" font-family="monospace">'
                    f"+{len(bucket) - 4} additional functions in {key.upper()}</text>"
                )

    # Detached dashed sub-assembly on the right for unreachable 0-hop / isolated functions.
    detached_nodes = tiers["detached"]
    dx_box, dy_box, dw_box, dh_box = 800, 290, 290, 210
    svg_elements.append(
        f'<line x1="730" y1="400" x2="{dx_box}" y2="{dy_box + 70}" '
        'stroke="#111111" stroke-width="1.8" stroke-dasharray="6,4" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box}" y="{dy_box}" width="{dw_box}" height="{dh_box}" '
        'fill="#FAF7EE" stroke="#111111" stroke-width="2" stroke-dasharray="8,5" />'
    )
    svg_elements.append(
        f'<rect x="{dx_box}" y="{dy_box - 14}" width="268" height="22" fill="#E4BE74" stroke="#111111" stroke-width="1.8" />'
    )
    svg_elements.append(
        f'<text x="{dx_box + 8}" y="{dy_box + 1}" fill="#111111" font-size="10" font-weight="800" font-family="monospace">'
        "DETACHED: UNREACHABLE (ISOLATED)</text>"
    )

    if not detached_nodes:
        svg_elements.append(
            f'<text x="{dx_box + 14}" y="{dy_box + 44}" fill="#64748b" font-size="10.5" font-family="monospace">'
            "No detached unreachable functions.</text>"
        )
    else:
        for idx, dnode in enumerate(detached_nodes[:5]):
            nid = str(dnode["node_id"])
            has_sink = bool(dnode.get("has_sensitive_sink", False))
            risk = float(dnode.get("risk_score", 0.0))
            cwe = str(dnode.get("predicted_cwe", "Other-CWE"))
            fill_d = "#FEF3C7" if has_sink else "#E2E8F0"
            border_d = "#D97706" if has_sink else "#475569"
            cy_d = dy_box + 20 + idx * 34
            tip = html_lib.escape(
                f"{nid} | UNREACHABLE (hops=-1) | Risk: {risk:.1f}/100 | {cwe}"
            )
            tag = "DEAD SINK" if has_sink else "ISOLATED"
            svg_elements.append(
                f'<g class="cs-node" data-tip="{tip}">'
                f'<rect x="{dx_box + 12}" y="{cy_d}" width="{dw_box - 24}" height="28" '
                f'fill="{fill_d}" stroke="{border_d}" stroke-width="1.8" stroke-dasharray="4,2" />'
                f'<text x="{dx_box + 20}" y="{cy_d + 17}" fill="#111111" font-size="10" font-weight="700" font-family="monospace">'
                f"[{tag}] {_short_fn_label(dnode, 15)} ({risk:.0f})</text></g>"
            )
        if len(detached_nodes) > 5:
            svg_elements.append(
                f'<text x="{dx_box + 14}" y="{dy_box + dh_box - 10}" fill="#475569" font-size="9.5" font-weight="700" font-family="monospace">'
                f"+{len(detached_nodes) - 5} more unreachable functions</text>"
            )

    # Vivid red (#DC2626) vertical exploit flow streams + CWE & Risk callout badges!
    badge_y_offset = 0
    for chain_idx, target_node in enumerate(chain_targets):
        path = [str(p) for p in (target_node.get("attack_path") or [target_node["node_id"]])]
        points: list[tuple[float, float]] = []
        for step_id in path:
            if step_id in chip_coords:
                points.append(chip_coords[step_id])
            elif step_id in node_map:
                # Fallback anchor on Tier 2/3 if chip was beyond first 4 rendered in a bucket.
                lvl = _assign_node_level(node_map[step_id])
                points.append((260.0 + chain_idx * 70.0, 95.0 + lvl * 155.0))

        if len(points) >= 2:
            for seg_i in range(len(points) - 1):
                x1, y1 = points[seg_i]
                x2, y2 = points[seg_i + 1]
                mid_y = (y1 + y2) / 2
                d_path = f"M {x1:.1f} {y1:.1f} C {x1:.1f} {mid_y:.1f}, {x2:.1f} {mid_y:.1f}, {x2:.1f} {y2:.1f}"
                svg_elements.append(
                    f'<path d="{d_path}" fill="none" stroke="#DC2626" stroke-width="3.6" '
                    'marker-end="url(#cs-arrow-red)" />'
                )
            # Place Neo-Brutalist CWE + Risk callout badge near midpoint of the exploit flow.
            bx_badge = (points[0][0] + points[-1][0]) / 2 - 48
            by_badge = (points[0][1] + points[-1][1]) / 2 - 12 + (badge_y_offset % 3) * 20
            badge_y_offset += 1
            cwe = str(target_node.get("predicted_cwe", "Other-CWE"))
            risk = float(target_node.get("risk_score", 0.0))
            badge_txt = f"{cwe} | {risk:.1f}"
            svg_elements.append(
                f'<rect x="{bx_badge + 2}" y="{by_badge + 2}" width="106" height="20" fill="#111111" />'
                f'<rect x="{bx_badge}" y="{by_badge}" width="106" height="20" fill="#DC2626" stroke="#111111" stroke-width="1.6" />'
                f'<text x="{bx_badge + 53}" y="{by_badge + 13.5}" text-anchor="middle" fill="#FAF7EE" '
                f'font-size="9.5" font-weight="800" font-family="monospace">{html_lib.escape(badge_txt)}</text>'
            )

    # Optional Unresolved Dynamic Attribute Calls callout box (bottom right).
    if show_unresolved_dynamic and unresolved:
        ux, uy, uw, uh = 800, 530, 290, 120
        svg_elements.append(
            f'<rect x="{ux}" y="{uy}" width="{uw}" height="{uh}" fill="#FAF7EE" stroke="#475569" stroke-width="1.8" stroke-dasharray="5,4" />'
        )
        svg_elements.append(
            f'<text x="{ux + 10}" y="{uy + 18}" fill="#111111" font-size="10" font-weight="800" font-family="monospace">'
            f"UNRESOLVED DYNAMIC CALLS ({len(unresolved)})</text>"
        )
        for u_idx, ucall in enumerate(unresolved[:4]):
            expr = f"? {ucall.get('callee_expr', '')}() (L{ucall.get('line', 0)})"
            svg_elements.append(
                f'<text x="{ux + 12}" y="{uy + 38 + u_idx * 18}" fill="#475569" font-size="9.5" font-family="monospace">'
                f"{html_lib.escape(expr[:36])}</text>"
            )

    # Top-right architecture summary badge.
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
    background: #EAE0BD;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color: #111111;
  }}
  .blueprint-wrap {{
    background: #FAF7EE;
    border: 2px solid #111111;
    box-shadow: 4px 4px 0px #111111;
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
    background-image: radial-gradient(#cbd5e1 1px, transparent 1px);
    background-size: 18px 18px;
  }}
  .cs-node {{ cursor: pointer; }}
  .cs-node:hover rect {{ stroke-width: 2.8px; }}
  .inspector-bar {{
    border-top: 2px solid #111111;
    background: #E4BE74;
    padding: 6px 10px;
    font-size: 12px;
    font-weight: 700;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
</style>
</head>
<body>
  <div class="blueprint-wrap">
    <svg class="blueprint-svg" viewBox="0 0 1120 675" preserveAspectRatio="xMidYMid meet">
      <defs>
        <marker id="cs-arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#DC2626" stroke="#111111" stroke-width="0.6" />
        </marker>
      </defs>
      <rect x="800" y="34" width="290" height="86" fill="#FAF7EE" stroke="#111111" stroke-width="2" />
      <rect x="804" y="38" width="290" height="86" fill="none" stroke="#111111" stroke-width="2" />
      <text x="814" y="56" fill="#111111" font-size="10.5" font-weight="800">ISOMETRIC ASSEMBLY SPEC</text>
      <text x="814" y="74" fill="#111111" font-size="10">Functions: {summary.get("total_functions", len(nodes))} | Reachable: {summary.get("reachable_functions", 0)}</text>
      <text x="814" y="90" fill="#DC2626" font-size="10" font-weight="800">Active Exploit Streams: {len(chain_targets)}</text>
      <text x="814" y="106" fill="#475569" font-size="10">Unresolved Dynamic: {len(unresolved)}</text>
      {svg_content}
    </svg>
    <div id="cs-tip-bar" class="inspector-bar">
      EXPLODED ARCHITECTURE READY — Hover or click any node plate above to inspect risk score, CWE, and sink details.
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
    height: str = "620px",
) -> str:
    """Render an interactive Neo-Brutalist PyVis hierarchical LR call graph."""
    graph_data = scan_record.get("graph", {})
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    unresolved = scan_record.get("unresolved_calls", [])

    net = Network(
        height=height,
        width="100%",
        directed=True,
        bgcolor="#FAF7EE",
        font_color="#111111",
    )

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
                "background": "#DC2626",
                "border": "#111111",
                "highlight": {"background": "#ff2b2b", "border": "#111111"},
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
                {"background": "rgba(245, 158, 11, 0.15)", "border": "rgba(17, 17, 17, 0.15)"}
                if dim
                else {
                    "background": "#f59e0b",
                    "border": "#111111",
                    "highlight": {"background": "#fbbf24", "border": "#111111"},
                }
            )
            shadow_obj = {"enabled": False}
            size = 22
            opacity = 0.15 if dim else 1.0
        elif is_entry:
            dim = leak_paths_only and not in_active_chain
            color_obj = (
                {"background": "rgba(228, 190, 116, 0.15)", "border": "rgba(17, 17, 17, 0.15)"}
                if dim
                else {
                    "background": "#E4BE74",
                    "border": "#111111",
                    "highlight": {"background": "#f3cf86", "border": "#111111"},
                }
            )
            shadow_obj = {"enabled": False}
            size = 24
            opacity = 0.15 if dim else 1.0
        else:
            dim = leak_paths_only and not in_active_chain
            color_obj = (
                {"background": "rgba(100, 116, 139, 0.15)", "border": "rgba(17, 17, 17, 0.15)"}
                if dim
                else {
                    "background": "#EAE0BD",
                    "border": "#111111",
                    "highlight": {"background": "#E4BE74", "border": "#111111"},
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

        font_obj = (
            {"color": "rgba(17, 17, 17, 0.15)"}
            if opacity < 1.0
            else {"color": "#FAF7EE" if is_hot_leak else "#111111"}
        )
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
            edge_color = "rgba(17, 17, 17, 0.15)" if leak_paths_only else "#111111"
            net.add_edge(
                src,
                dst,
                color=edge_color,
                width=1.4,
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
                    color={"background": "#EAE0BD", "border": "#64748b"},
                    font={"color": "#111111", "size": 11},
                    opacity=0.9,
                )
            net.add_edge(
                caller,
                v_id,
                color="#64748b",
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
