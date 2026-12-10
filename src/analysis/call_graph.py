"""Scoped NetworkX call-graph builder, entry/sink tagger, and reachability analyzer."""

from __future__ import annotations

import builtins
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx

from src.analysis.ast_parser import CallSite, FunctionRecord, ParsedFile
from src.config_loader import load_config

_BUILTIN_NAMES = set(dir(builtins))


@dataclass
class CallGraphResult:
    """Complete scoped call graph and per-node reachability metadata."""

    graph: nx.DiGraph
    nodes: dict[str, dict[str, Any]]
    unresolved_dynamic_calls: list[dict[str, Any]] = field(default_factory=list)
    entry_nodes: list[str] = field(default_factory=list)
    sink_nodes: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {
            "node_count": self.graph.number_of_nodes(),
            "edge_count": self.graph.number_of_edges(),
            "entry_count": len(self.entry_nodes),
            "sink_count": len(self.sink_nodes),
            "unresolved_dynamic_call_count": len(self.unresolved_dynamic_calls),
        }


def _build_module_index(parsed_files: list[ParsedFile]) -> dict[str, str]:
    """Map dotted module names (e.g. 'pkg.utils', 'utils') to repository rel_paths."""
    module_index: dict[str, str] = {}
    basename_counts: dict[str, list[str]] = {}

    for pf in parsed_files:
        p = Path(pf.file_path)
        parts = list(p.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue

        full_mod = ".".join(parts)
        module_index[full_mod] = pf.file_path
        if len(parts) > 1 and parts[0] == "src":
            module_index.setdefault(".".join(parts[1:]), pf.file_path)

        basename_counts.setdefault(parts[-1], []).append(pf.file_path)

    for short_name, paths in basename_counts.items():
        if len(paths) == 1:
            module_index.setdefault(short_name, paths[0])

    return module_index


class ScopedCallGraphBuilder:
    """Builds a NetworkX DiGraph using strict 3-pattern static call resolution."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or load_config()
        analysis_cfg = cfg.get("analysis", {})
        cg_cfg = analysis_cfg.get("call_graph", {})

        self.resolve_direct_calls: bool = bool(cg_cfg.get("resolve_direct_calls", True))
        self.resolve_explicit_imports: bool = bool(
            cg_cfg.get("resolve_explicit_imports", True)
        )
        self.resolve_intra_file_self_methods: bool = bool(
            cg_cfg.get("resolve_intra_file_self_methods", True)
        )
        self.log_unresolved_dynamic_calls: bool = bool(
            cg_cfg.get("log_unresolved_dynamic_calls", True)
        )

        self.entry_decorators: list[str] = list(
            analysis_cfg.get(
                "entry_decorators",
                [
                    "app.route",
                    "route",
                    "get",
                    "post",
                    "put",
                    "delete",
                    "patch",
                    "router.get",
                    "router.post",
                    "api_view",
                ],
            )
        )
        self.sensitive_sinks: list[str] = list(
            analysis_cfg.get(
                "sensitive_sinks",
                [
                    "execute",
                    "executemany",
                    "raw",
                    "os.system",
                    "os.popen",
                    "subprocess.run",
                    "subprocess.Popen",
                    "subprocess.call",
                    "eval",
                    "exec",
                    "pickle.loads",
                    "pickle.load",
                    "yaml.load",
                    "render_template_string",
                    "open",
                ],
            )
        )

    def _is_entry_point(
        self, fn: FunctionRecord, main_guard_calls: set[str]
    ) -> bool:
        for dec in fn.decorators:
            dec_head = dec.split("(")[0].strip()
            for pat in self.entry_decorators:
                if dec_head == pat or dec_head.endswith(f".{pat}"):
                    return True

        # Django view signature heuristic: top-level or non-private method taking `request`.
        if fn.parameters and not fn.function_name.startswith("_"):
            if fn.class_name is None and fn.parameters[0] == "request":
                return True
            if (
                fn.class_name is not None
                and len(fn.parameters) >= 2
                and fn.parameters[0] in {"self", "cls"}
                and fn.parameters[1] == "request"
            ):
                return True

        if fn.uses_sys_argv or fn.uses_request_attr:
            return True

        for call in fn.calls:
            if call.call_kind == "direct" and call.callee_expr == "input":
                return True

        if fn.class_name is None and fn.function_name in main_guard_calls:
            return True

        return False

    def _normalize_callee_with_imports(
        self, call: CallSite, pf: ParsedFile
    ) -> str:
        if call.call_kind == "direct" and call.callee_expr in pf.imports.symbol_imports:
            mod, sym = pf.imports.symbol_imports[call.callee_expr]
            return f"{mod}.{sym}" if mod else sym
        if call.object_chain:
            prefix = ".".join(call.object_chain)
            if prefix in pf.imports.module_aliases:
                resolved_mod = pf.imports.module_aliases[prefix]
                return f"{resolved_mod}.{call.attr_name}"
            base = call.object_chain[0]
            if base in pf.imports.module_aliases:
                resolved_base = pf.imports.module_aliases[base]
                rest = call.object_chain[1:] + ([call.attr_name] if call.attr_name else [])
                return ".".join([resolved_base] + rest)
        return call.callee_expr

    def _detect_sinks(self, fn: FunctionRecord, pf: ParsedFile) -> list[str]:
        matched: list[str] = []
        for call in fn.calls:
            normalized = self._normalize_callee_with_imports(call, pf)
            for sink in self.sensitive_sinks:
                if "." in sink:
                    if normalized == sink or normalized.endswith(f".{sink}"):
                        matched.append(sink)
                        break
                    if sink.startswith("subprocess.") and normalized.startswith("subprocess."):
                        matched.append(normalized)
                        break
                else:
                    if call.call_kind == "direct" and normalized == sink:
                        matched.append(sink)
                        break
                    if (
                        sink in {"execute", "executemany", "raw"}
                        and call.attr_name == sink
                    ):
                        matched.append(call.callee_expr)
                        break
        return sorted(set(matched))

    def build(self, parsed_files: list[ParsedFile]) -> CallGraphResult:
        """Build the scoped NetworkX DiGraph and compute reachability for all functions."""
        graph = nx.DiGraph()
        module_index = _build_module_index(parsed_files)

        fn_lookup: dict[str, tuple[FunctionRecord, ParsedFile]] = {}
        nodes_data: dict[str, dict[str, Any]] = {}
        entry_nodes: list[str] = []
        sink_nodes: list[str] = []

        for pf in parsed_files:
            main_calls = set(pf.main_guard_calls)
            for fn in pf.functions:
                fn_lookup[fn.node_id] = (fn, pf)
                is_entry = self._is_entry_point(fn, main_calls)
                matched_sinks = self._detect_sinks(fn, pf)
                has_sink = len(matched_sinks) > 0

                if is_entry:
                    entry_nodes.append(fn.node_id)
                if has_sink:
                    sink_nodes.append(fn.node_id)

                node_attrs = {
                    **fn.to_dict(),
                    "is_entry_point": is_entry,
                    "has_sensitive_sink": has_sink,
                    "matched_sinks": matched_sinks,
                    "is_reachable_from_entry": False,
                    "shortest_entry_hops": -1,
                    "exact_attack_path": [],
                    "in_degree": 0,
                    "out_degree": 0,
                }
                nodes_data[fn.node_id] = node_attrs
                graph.add_node(fn.node_id, **node_attrs)

        unresolved_dynamic_calls: list[dict[str, Any]] = []

        for pf in parsed_files:
            for fn in pf.functions:
                for call in fn.calls:
                    target_id = self._resolve_call(
                        call=call,
                        caller=fn,
                        pf=pf,
                        module_index=module_index,
                        fn_lookup=fn_lookup,
                    )
                    if target_id is not None:
                        if target_id != fn.node_id:
                            graph.add_edge(
                                fn.node_id,
                                target_id,
                                line=call.line,
                                callee_expr=call.callee_expr,
                            )
                        continue

                    if self.log_unresolved_dynamic_calls and self._should_log_unresolved(
                        call, pf
                    ):
                        unresolved_dynamic_calls.append(
                            {
                                "file": fn.file_path,
                                "line": call.line,
                                "caller": fn.node_id,
                                "callee_expr": call.callee_expr,
                            }
                        )

        self._compute_reachability_and_degrees(graph, nodes_data, entry_nodes)

        return CallGraphResult(
            graph=graph,
            nodes=nodes_data,
            unresolved_dynamic_calls=unresolved_dynamic_calls,
            entry_nodes=entry_nodes,
            sink_nodes=sink_nodes,
        )

    def _resolve_call(
        self,
        call: CallSite,
        caller: FunctionRecord,
        pf: ParsedFile,
        module_index: dict[str, str],
        fn_lookup: dict[str, tuple[FunctionRecord, ParsedFile]],
    ) -> str | None:
        # Pattern 1: Direct calls (`foo()`) in same file or explicit `from mod import foo`.
        if call.call_kind == "direct" and self.resolve_direct_calls:
            same_file_id = f"{pf.file_path}::{call.callee_expr}"
            if same_file_id in fn_lookup:
                return same_file_id

            if (
                self.resolve_explicit_imports
                and call.callee_expr in pf.imports.symbol_imports
            ):
                target_mod, orig_sym = pf.imports.symbol_imports[call.callee_expr]
                target_file = module_index.get(target_mod)
                if target_file:
                    candidate_id = f"{target_file}::{orig_sym}"
                    if candidate_id in fn_lookup:
                        return candidate_id
            return None

        # Pattern 3: Intra-file `self.method()` within the same class.
        if (
            call.call_kind == "self_method"
            and self.resolve_intra_file_self_methods
            and caller.class_name
            and call.attr_name
        ):
            self_target_id = f"{pf.file_path}::{caller.class_name}.{call.attr_name}"
            if self_target_id in fn_lookup:
                return self_target_id
            return None

        # Pattern 2: Explicit module-prefixed calls (`mod.foo()`) where `mod` was imported.
        if (
            call.call_kind == "attribute"
            and self.resolve_explicit_imports
            and call.object_chain
            and call.attr_name
        ):
            prefix = ".".join(call.object_chain)
            target_mod = pf.imports.module_aliases.get(prefix)
            if target_mod:
                target_file = module_index.get(target_mod)
                if target_file:
                    candidate_id = f"{target_file}::{call.attr_name}"
                    if candidate_id in fn_lookup:
                        return candidate_id
            return None

        return None

    @staticmethod
    def _should_log_unresolved(call: CallSite, pf: ParsedFile) -> bool:
        """Log unresolved dynamic attribute calls (`obj.method()`) without type inference."""
        if call.call_kind == "direct":
            # Builtins or un-imported direct symbols are not attribute dispatch calls.
            return False
        if call.call_kind == "dynamic":
            return True
        if call.call_kind == "self_method":
            return True
        if call.call_kind == "attribute":
            if call.object_chain:
                prefix = ".".join(call.object_chain)
                base = call.object_chain[0]
                # Explicitly imported external/stdlib modules (e.g., os.system) are known.
                if prefix in pf.imports.module_aliases or base in pf.imports.module_aliases:
                    return False
                if base in _BUILTIN_NAMES:
                    return False
            return True
        return False

    @staticmethod
    def _compute_reachability_and_degrees(
        graph: nx.DiGraph,
        nodes_data: dict[str, dict[str, Any]],
        entry_nodes: list[str],
    ) -> None:
        best_paths: dict[str, list[str]] = {}
        for entry_id in entry_nodes:
            lengths_and_paths = nx.single_source_shortest_path(graph, entry_id)
            for target_id, path in lengths_and_paths.items():
                existing = best_paths.get(target_id)
                if existing is None or len(path) < len(existing):
                    best_paths[target_id] = path

        for node_id, attrs in nodes_data.items():
            in_deg = graph.in_degree(node_id)
            out_deg = graph.out_degree(node_id)
            attrs["in_degree"] = in_deg
            attrs["out_degree"] = out_deg
            graph.nodes[node_id]["in_degree"] = in_deg
            graph.nodes[node_id]["out_degree"] = out_deg

            path = best_paths.get(node_id)
            if path is not None:
                hops = len(path) - 1
                attrs["is_reachable_from_entry"] = True
                attrs["shortest_entry_hops"] = hops
                attrs["exact_attack_path"] = path
                graph.nodes[node_id]["is_reachable_from_entry"] = True
                graph.nodes[node_id]["shortest_entry_hops"] = hops
                graph.nodes[node_id]["exact_attack_path"] = path

