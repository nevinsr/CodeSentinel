"""Modern tree-sitter (>=0.22) Python AST parser, cleaner, and call/import extractor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import tree_sitter
import tree_sitter_python

PY_LANGUAGE = tree_sitter.Language(tree_sitter_python.language())

_BRANCH_NODE_TYPES = {
    "if_statement",
    "elif_clause",
    "conditional_expression",
    "boolean_operator",
    "except_clause",
    "case_clause",
}
_LOOP_NODE_TYPES = {
    "for_statement",
    "while_statement",
    "for_in_clause",
}
_NESTING_NODE_TYPES = {
    "if_statement",
    "elif_clause",
    "else_clause",
    "for_statement",
    "while_statement",
    "try_statement",
    "except_clause",
    "finally_clause",
    "with_statement",
    "match_statement",
}


@dataclass
class CallSite:
    """Raw call expression extracted from a Python function body."""

    callee_expr: str
    line: int
    call_kind: str  # "direct" | "self_method" | "attribute" | "dynamic"
    base_obj: str | None = None
    attr_name: str | None = None
    object_chain: list[str] = field(default_factory=list)


@dataclass
class ImportMappings:
    """Intra-file static import resolution tables."""

    # local_alias -> target_module_dotted (e.g. "sp" -> "subprocess", "mod" -> "pkg.mod")
    module_aliases: dict[str, str] = field(default_factory=dict)
    # local_symbol -> (target_module_dotted, original_symbol_name)
    symbol_imports: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass
class FunctionRecord:
    """Extracted Python function or class method with clean code and AST metrics."""

    node_id: str
    file_path: str
    function_name: str
    class_name: str | None
    start_line: int
    end_line: int
    parameters: list[str]
    decorators: list[str]
    source_code: str
    clean_code: str
    branch_count: int
    loop_count: int
    max_nesting_depth: int
    cyclomatic_complexity: int
    calls: list[CallSite] = field(default_factory=list)
    uses_sys_argv: bool = False
    uses_request_attr: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class ParsedFile:
    """Complete AST parse result for a single Python source file."""

    file_path: str
    functions: list[FunctionRecord] = field(default_factory=list)
    imports: ImportMappings = field(default_factory=ImportMappings)
    main_guard_calls: list[str] = field(default_factory=list)
    has_syntax_errors: bool = False


def _node_text(node: tree_sitter.Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _resolve_relative_module(current_rel_path: str, level: int, module_part: str) -> str:
    """Resolve relative import dots against the current file's package path."""
    parts = Path(current_rel_path).with_suffix("").parts
    if parts and parts[-1] == "__init__":
        pkg_parts = list(parts[:-1])
    else:
        pkg_parts = list(parts[:-1])

    up_steps = max(0, level - 1)
    if up_steps > len(pkg_parts):
        base_parts: list[str] = []
    else:
        base_parts = pkg_parts[: len(pkg_parts) - up_steps]

    if module_part:
        base_parts.extend(module_part.split("."))
    return ".".join(base_parts)


def _is_docstring_expr(stmt_node: tree_sitter.Node) -> bool:
    """Check whether an expression_statement consists purely of string literal(s)."""
    if stmt_node.type != "expression_statement":
        return False
    named = stmt_node.named_children
    return len(named) == 1 and named[0].type in {"string", "concatenated_string"}


def _collect_strip_spans(
    root: tree_sitter.Node, base_offset: int
) -> list[tuple[int, int]]:
    """Collect byte intervals for all comments and block-leading docstrings inside root."""
    spans: list[tuple[int, int]] = []

    def visit(node: tree_sitter.Node) -> None:
        if node.type == "comment":
            spans.append((node.start_byte - base_offset, node.end_byte - base_offset))
            return

        if node.type == "block":
            saw_first_stmt = False
            for child in node.named_children:
                if child.type == "comment":
                    continue
                if not saw_first_stmt:
                    saw_first_stmt = True
                    if _is_docstring_expr(child):
                        spans.append(
                            (child.start_byte - base_offset, child.end_byte - base_offset)
                        )
                        continue
                break

        for child in node.children:
            visit(child)

    visit(root)
    return spans


def strip_comments_and_docstrings_bytes(
    fn_node: tree_sitter.Node, source_bytes: bytes
) -> str:
    """Strip all # comments and AST docstrings from a function node cleanly."""
    base_offset = fn_node.start_byte
    fn_bytes = source_bytes[fn_node.start_byte : fn_node.end_byte]
    spans = sorted(_collect_strip_spans(fn_node, base_offset))

    if not spans:
        return fn_bytes.decode("utf-8", errors="replace")

    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if start < 0 or end > len(fn_bytes) or start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    chunks: list[bytes] = []
    cursor = 0
    for start, end in merged:
        chunks.append(fn_bytes[cursor:start])
        cursor = end
    chunks.append(fn_bytes[cursor:])

    stripped_text = b"".join(chunks).decode("utf-8", errors="replace")
    cleaned_lines = [line.rstrip() for line in stripped_text.splitlines() if line.strip()]
    return "\n".join(cleaned_lines)


def _extract_parameters(fn_node: tree_sitter.Node, source_bytes: bytes) -> list[str]:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is None:
        return []
    params: list[str] = []
    for child in params_node.named_children:
        if child.type == "identifier":
            params.append(_node_text(child, source_bytes))
        elif child.type in {
            "typed_parameter",
            "default_parameter",
            "typed_default_parameter",
            "list_splat_pattern",
            "dictionary_splat_pattern",
        }:
            for sub in child.named_children:
                if sub.type == "identifier":
                    params.append(_node_text(sub, source_bytes))
                    break
                if sub.type in {"list_splat_pattern", "dictionary_splat_pattern"}:
                    ident = next(
                        (n for n in sub.named_children if n.type == "identifier"), None
                    )
                    if ident is not None:
                        params.append(_node_text(ident, source_bytes))
                        break
    return params


def _extract_decorators(
    decorated_node: tree_sitter.Node, source_bytes: bytes
) -> list[str]:
    decorators: list[str] = []
    for child in decorated_node.children:
        if child.type == "decorator":
            raw = _node_text(child, source_bytes).lstrip("@").strip()
            decorators.append(raw)
    return decorators


def _extract_attr_chain(
    node: tree_sitter.Node, source_bytes: bytes
) -> list[str] | None:
    if node.type == "identifier":
        return [_node_text(node, source_bytes)]
    if node.type == "attribute":
        obj = node.child_by_field_name("object")
        attr = node.child_by_field_name("attribute")
        if obj is None or attr is None:
            return None
        prefix = _extract_attr_chain(obj, source_bytes)
        if prefix is None:
            return None
        return prefix + [_node_text(attr, source_bytes)]
    return None


def _analyze_function_body(
    fn_node: tree_sitter.Node, source_bytes: bytes
) -> tuple[int, int, int, list[CallSite], bool, bool]:
    branch_count = 0
    loop_count = 0
    max_depth = 0
    calls: list[CallSite] = []
    uses_sys_argv = False
    uses_request_attr = False

    def walk(node: tree_sitter.Node, depth: int) -> None:
        nonlocal branch_count, loop_count, max_depth, uses_sys_argv, uses_request_attr

        cur_depth = depth
        if node.type in _NESTING_NODE_TYPES:
            cur_depth = depth + 1
            if cur_depth > max_depth:
                max_depth = cur_depth

        if node.type in _BRANCH_NODE_TYPES:
            branch_count += 1
        if node.type in _LOOP_NODE_TYPES:
            loop_count += 1

        if node.type == "attribute":
            chain = _extract_attr_chain(node, source_bytes)
            if chain:
                if chain[:2] == ["sys", "argv"]:
                    uses_sys_argv = True
                if chain[0] == "request":
                    uses_request_attr = True

        if node.type == "call":
            func_expr = node.child_by_field_name("function")
            line = node.start_point[0] + 1
            if func_expr is not None:
                if func_expr.type == "identifier":
                    name = _node_text(func_expr, source_bytes)
                    calls.append(
                        CallSite(
                            callee_expr=name,
                            line=line,
                            call_kind="direct",
                            base_obj=None,
                            attr_name=name,
                            object_chain=[],
                        )
                    )
                elif func_expr.type == "attribute":
                    chain = _extract_attr_chain(func_expr, source_bytes)
                    if chain and len(chain) >= 2:
                        obj_chain = chain[:-1]
                        attr = chain[-1]
                        callee_str = ".".join(chain)
                        kind = (
                            "self_method"
                            if len(obj_chain) == 1 and obj_chain[0] == "self"
                            else "attribute"
                        )
                        calls.append(
                            CallSite(
                                callee_expr=callee_str,
                                line=line,
                                call_kind=kind,
                                base_obj=obj_chain[0],
                                attr_name=attr,
                                object_chain=obj_chain,
                            )
                        )
                    else:
                        calls.append(
                            CallSite(
                                callee_expr=_node_text(func_expr, source_bytes),
                                line=line,
                                call_kind="dynamic",
                            )
                        )
                else:
                    calls.append(
                        CallSite(
                            callee_expr=_node_text(func_expr, source_bytes),
                            line=line,
                            call_kind="dynamic",
                        )
                    )

        for child in node.children:
            walk(child, cur_depth)

    body = fn_node.child_by_field_name("body")
    if body is not None:
        walk(body, 0)

    return branch_count, loop_count, max_depth, calls, uses_sys_argv, uses_request_attr


def _extract_imports(
    root_node: tree_sitter.Node, source_bytes: bytes, rel_path: str
) -> ImportMappings:
    mappings = ImportMappings()

    def handle_import_stmt(node: tree_sitter.Node) -> None:
        for child in node.named_children:
            if child.type == "dotted_name":
                mod = _node_text(child, source_bytes)
                mappings.module_aliases[mod] = mod
                top = mod.split(".")[0]
                mappings.module_aliases.setdefault(top, top)
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                if name_node is not None and alias_node is not None:
                    mod = _node_text(name_node, source_bytes)
                    alias = _node_text(alias_node, source_bytes)
                    mappings.module_aliases[alias] = mod

    def handle_import_from_stmt(node: tree_sitter.Node) -> None:
        mod_node = node.child_by_field_name("module_name")
        target_mod = ""
        if mod_node is not None:
            if mod_node.type == "relative_import":
                prefix_node = next(
                    (c for c in mod_node.children if c.type == "import_prefix"), None
                )
                dotted_node = next(
                    (c for c in mod_node.children if c.type == "dotted_name"), None
                )
                level = len(_node_text(prefix_node, source_bytes)) if prefix_node else 1
                sub_mod = _node_text(dotted_node, source_bytes) if dotted_node else ""
                target_mod = _resolve_relative_module(rel_path, level, sub_mod)
            else:
                target_mod = _node_text(mod_node, source_bytes)

        for child in node.named_children:
            if child == mod_node:
                continue
            if child.type == "dotted_name":
                sym = _node_text(child, source_bytes)
                mappings.symbol_imports[sym] = (target_mod, sym)
                full_mod = f"{target_mod}.{sym}" if target_mod else sym
                mappings.module_aliases.setdefault(sym, full_mod)
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                if name_node is not None and alias_node is not None:
                    sym = _node_text(name_node, source_bytes)
                    alias = _node_text(alias_node, source_bytes)
                    mappings.symbol_imports[alias] = (target_mod, sym)
                    full_mod = f"{target_mod}.{sym}" if target_mod else sym
                    mappings.module_aliases.setdefault(alias, full_mod)

    def walk(node: tree_sitter.Node) -> None:
        if node.type == "import_statement":
            handle_import_stmt(node)
        elif node.type == "import_from_statement":
            handle_import_from_stmt(node)
        for child in node.children:
            walk(child)

    walk(root_node)
    return mappings


def _extract_main_guard_calls(
    root_node: tree_sitter.Node, source_bytes: bytes
) -> list[str]:
    """Extract direct function names invoked inside `if __name__ == '__main__':`."""
    calls: list[str] = []
    for child in root_node.named_children:
        if child.type != "if_statement":
            continue
        cond = child.child_by_field_name("condition")
        if cond is None:
            continue
        cond_text = _node_text(cond, source_bytes).replace("'", '"')
        if "__name__" in cond_text and '"__main__"' in cond_text:
            consequence = child.child_by_field_name("consequence")
            if consequence is None:
                continue
            stack = [consequence]
            while stack:
                cur = stack.pop()
                if cur.type == "call":
                    fn_node = cur.child_by_field_name("function")
                    if fn_node is not None and fn_node.type == "identifier":
                        calls.append(_node_text(fn_node, source_bytes))
                stack.extend(cur.children)
    return calls


class PythonASTParser:
    """Modern tree-sitter (>=0.22) Python AST parser for functions, imports, and calls."""

    def __init__(self) -> None:
        self.language = PY_LANGUAGE
        self.parser = tree_sitter.Parser(self.language)

    def strip_function_code(self, code: str) -> str:
        """Strip # comments and docstrings from an isolated Python snippet or function."""
        code_bytes = code.encode("utf-8", errors="replace")
        tree = self.parser.parse(code_bytes)
        return strip_comments_and_docstrings_bytes(tree.root_node, code_bytes)

    def parse_source(self, source: str, rel_path: str) -> ParsedFile:
        """Parse a Python source string and extract functions, imports, and call sites."""
        norm_rel = Path(rel_path).as_posix()
        source_bytes = source.encode("utf-8", errors="replace")
        tree = self.parser.parse(source_bytes)
        root = tree.root_node

        imports = _extract_imports(root, source_bytes, norm_rel)
        main_guard_calls = _extract_main_guard_calls(root, source_bytes)
        functions: list[FunctionRecord] = []

        def build_record(
            fn_node: tree_sitter.Node,
            class_name: str | None,
            decorators: list[str],
        ) -> FunctionRecord | None:
            name_node = fn_node.child_by_field_name("name")
            if name_node is None:
                return None
            func_name = _node_text(name_node, source_bytes)
            qual = f"{class_name}.{func_name}" if class_name else func_name
            node_id = f"{norm_rel}::{qual}"

            branches, loops, depth, calls, sys_argv, req_attr = _analyze_function_body(
                fn_node, source_bytes
            )
            return FunctionRecord(
                node_id=node_id,
                file_path=norm_rel,
                function_name=func_name,
                class_name=class_name,
                start_line=fn_node.start_point[0] + 1,
                end_line=fn_node.end_point[0] + 1,
                parameters=_extract_parameters(fn_node, source_bytes),
                decorators=decorators,
                source_code=_node_text(fn_node, source_bytes),
                clean_code=strip_comments_and_docstrings_bytes(fn_node, source_bytes),
                branch_count=branches,
                loop_count=loops,
                max_nesting_depth=depth,
                cyclomatic_complexity=1 + branches + loops,
                calls=calls,
                uses_sys_argv=sys_argv,
                uses_request_attr=req_attr,
            )

        def collect_from_block(block_node: tree_sitter.Node, class_name: str | None) -> None:
            for stmt in block_node.named_children:
                if stmt.type == "function_definition":
                    rec = build_record(stmt, class_name, [])
                    if rec is not None:
                        functions.append(rec)
                elif stmt.type == "decorated_definition":
                    decs = _extract_decorators(stmt, source_bytes)
                    defn = stmt.child_by_field_name("definition")
                    if defn is not None and defn.type == "function_definition":
                        rec = build_record(defn, class_name, decs)
                        if rec is not None:
                            functions.append(rec)
                    elif defn is not None and defn.type == "class_definition" and class_name is None:
                        handle_class(defn)
                elif stmt.type == "class_definition" and class_name is None:
                    handle_class(stmt)

        def handle_class(cls_node: tree_sitter.Node) -> None:
            cls_name_node = cls_node.child_by_field_name("name")
            body = cls_node.child_by_field_name("body")
            if cls_name_node is None or body is None:
                return
            cls_name = _node_text(cls_name_node, source_bytes)
            collect_from_block(body, cls_name)

        collect_from_block(root, None)
        return ParsedFile(
            file_path=norm_rel,
            functions=functions,
            imports=imports,
            main_guard_calls=main_guard_calls,
            has_syntax_errors=root.has_error,
        )

    def parse_file(self, file_path: Path, root_path: Path) -> ParsedFile:
        """Read and parse a Python file on disk relative to root_path."""
        rel_path = file_path.relative_to(root_path).as_posix()
        source = file_path.read_text(encoding="utf-8", errors="replace")
        return self.parse_source(source, rel_path)

