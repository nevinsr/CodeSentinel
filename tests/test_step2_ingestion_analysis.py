"""Step 2 verification tests for Module 1 (ingestion) and Module 2 (analysis)."""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

import git

from src.analysis.ast_parser import PythonASTParser
from src.analysis.call_graph import ScopedCallGraphBuilder
from src.ingestion.git_forensics import GitForensicsAnalyzer
from src.ingestion.repo_loader import RepoLoader, safe_rmtree


def test_multifile_call_graph_reachability_and_unresolved_logging() -> None:
    """Verify 3-pattern edge resolution, reachability hops, uncalled sinks, and dynamic call logs."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_test_repo_"))
    try:
        (tmp_dir / "db.py").write_text(
            '''def run_user_query(cursor, user_id):
    """Execute user query."""
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return cursor.execute(query)

def helper_log(msg):
    return len(msg)
''',
            encoding="utf-8",
        )
        (tmp_dir / "app.py").write_text(
            '''import db as db_mod
from db import run_user_query

@app.route("/user")
def handle_request(client, cursor, user_id):
    client.fetch()
    db_mod.helper_log("req")
    return run_user_query(cursor, user_id)

class Worker:
    def start(self, val):
        return self.execute_task(val)

    def execute_task(self, val):
        return val
''',
            encoding="utf-8",
        )
        (tmp_dir / "legacy.py").write_text(
            '''def unused_dangerous_eval(payload):
    return eval(payload)
''',
            encoding="utf-8",
        )

        loader = RepoLoader()
        parser = PythonASTParser()
        cg_builder = ScopedCallGraphBuilder()

        with loader.load_local_dir(tmp_dir) as loaded:
            parsed_files = [parser.parse_file(p, loaded.root_path) for p in loaded.python_files]
            result = cg_builder.build(parsed_files)

        nodes = result.nodes

        # Pattern 1: Entry route -> imported run_user_query
        route_node = nodes["app.py::handle_request"]
        sink_node = nodes["db.py::run_user_query"]
        assert route_node["is_entry_point"] is True
        assert route_node["is_reachable_from_entry"] is True
        assert route_node["shortest_entry_hops"] == 0

        assert sink_node["has_sensitive_sink"] is True
        assert sink_node["is_reachable_from_entry"] is True
        assert sink_node["shortest_entry_hops"] == 1
        assert sink_node["exact_attack_path"] == [
            "app.py::handle_request",
            "db.py::run_user_query",
        ]

        # Pattern 2: Explicit aliased module import call (`db_mod.helper_log`)
        helper_node = nodes["db.py::helper_log"]
        assert helper_node["is_reachable_from_entry"] is True
        assert helper_node["shortest_entry_hops"] == 1
        assert result.graph.has_edge("app.py::handle_request", "db.py::helper_log")

        # Pattern 3: Intra-file `self.method()` resolution
        assert result.graph.has_edge("app.py::Worker.start", "app.py::Worker.execute_task")

        # Uncalled vulnerable helper remains unreachable
        unused_node = nodes["legacy.py::unused_dangerous_eval"]
        assert unused_node["has_sensitive_sink"] is True
        assert unused_node["is_reachable_from_entry"] is False
        assert unused_node["shortest_entry_hops"] == -1
        assert unused_node["exact_attack_path"] == []

        # Unresolved dynamic attribute call (`client.fetch()`) logged cleanly
        dynamic_exprs = [entry["callee_expr"] for entry in result.unresolved_dynamic_calls]
        assert "client.fetch" in dynamic_exprs
    finally:
        safe_rmtree(tmp_dir)


def test_comment_and_docstring_stripping() -> None:
    """Ensure # comments and docstrings are stripped while strings and code stay valid."""
    code = '''def sanitize_and_run(user_input):
    """Dangerous function docstring.
    Contains CVE-2024-9999 hint that should be stripped.
    """
    # Full line comment to strip
    marker = "#keep_this_hash_in_string"  # trailing inline comment
    if user_input:
        return marker + user_input
    return marker
'''
    parser = PythonASTParser()
    parsed = parser.parse_source(code, "sample.py")
    assert len(parsed.functions) == 1
    clean = parsed.functions[0].clean_code

    assert "Dangerous function docstring" not in clean
    assert "CVE-2024-9999" not in clean
    assert "Full line comment" not in clean
    assert "trailing inline comment" not in clean
    assert '"#keep_this_hash_in_string"' in clean
    assert "def sanitize_and_run(user_input):" in clean
    assert "return marker + user_input" in clean

    # Verify stripped clean_code re-parses cleanly without syntax errors.
    reparsed = parser.parse_source(clean, "sample_clean.py")
    assert reparsed.has_syntax_errors is False
    assert len(reparsed.functions) == 1


def test_git_forensics_real_repo_and_snippet_diff_fallback() -> None:
    """Verify Git metrics on a local git repo, shallow clone cleanup, diff, and snippet fallback."""
    tmp_git = Path(tempfile.mkdtemp(prefix="cs_git_test_"))
    try:
        repo = git.Repo.init(tmp_git)
        try:
            with repo.config_writer() as cw:
                cw.set_value("user", "name", "Alice Dev")
                cw.set_value("user", "email", "alice@example.com")

            target = tmp_git / "service.py"
            target.write_text("def run():\n    return 1\n", encoding="utf-8")
            repo.index.add(["service.py"])
            daytime = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
            repo.index.commit(
                "Initial service commit",
                author_date=daytime,
                commit_date=daytime,
            )

            # Second commit at 02:15 local time with a fix keyword.
            target.write_text(
                "def run(x=1):\n    val = x + 2\n    return val\n", encoding="utf-8"
            )
            repo.index.add(["service.py"])
            late_night = datetime(2026, 12, 8, 2, 15, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
            repo.index.commit(
                "hotfix: patch critical bug",
                author_date=late_night,
                commit_date=late_night,
            )
        finally:
            repo.close()

        loader = RepoLoader()
        forensics = GitForensicsAnalyzer()

        with loader.load_local_dir(tmp_git) as loaded:
            res = forensics.analyze(loaded)
            assert res["is_git_repo"] is True
            m = res["per_file"]["service.py"]
            assert m.commits_total == 2
            assert m.commits_30d == 2
            assert m.churn_intensity > 0.0
            assert m.unique_authors == 1
            assert m.off_hours_commit_ratio == 0.5
            assert m.fix_keyword_ratio == 0.5
            assert len(res["time_bomb_files"]) == 1

        # Verify shallow clone + Windows read-only .git cleanup works without PermissionError.
        cloned = loader.load_github_url(tmp_git.as_uri())
        cloned_root = cloned.root_path
        assert cloned_root.exists()
        assert len(cloned.python_files) == 1
        cloned.cleanup()
        assert not cloned_root.exists()

        # Verify raw snippet fallback returns safe zeroed defaults.
        with loader.load_snippet("def ping():\n    return 'pong'\n") as snip:
            snip_res = forensics.analyze(snip)
            assert snip_res["is_git_repo"] is False
            assert snip_res["time_bomb_files"] == []
            assert snip_res["per_file"]["snippet.py"].commits_30d == 0

        # Verify PR unified diff ingestion reconstructs valid Python and changed line numbers.
        diff_text = """--- a/handler.py
+++ b/handler.py
@@ -1,2 +1,3 @@
 def greet(name):
+    print(name)
     return name
"""
        with loader.load_pr_diff(diff_text) as diff_repo:
            assert "handler.py" in diff_repo.relative_paths()
            assert diff_repo.changed_lines["handler.py"] == [2]
    finally:
        safe_rmtree(tmp_git)


def test_self_scan_on_project_src() -> None:
    """Run Module 1 and Module 2 on CodeSentinel's own src/ folder without errors."""
    src_dir = Path(r"d:\Msc AI\Main-project\src")
    loader = RepoLoader()
    forensics = GitForensicsAnalyzer()
    parser = PythonASTParser()
    cg_builder = ScopedCallGraphBuilder()

    with loader.load_local_dir(src_dir) as loaded:
        assert len(loaded.python_files) >= 3
        git_res = forensics.analyze(loaded)
        parsed_files = [parser.parse_file(p, loaded.root_path) for p in loaded.python_files]
        assert all(not pf.has_syntax_errors for pf in parsed_files)
        cg_res = cg_builder.build(parsed_files)

    summary = cg_res.summary()
    print(
        f"\n[SELF-SCAN src/] files={len(parsed_files)} | "
        f"nodes={summary['node_count']} | edges={summary['edge_count']} | "
        f"entries={summary['entry_count']} | sinks={summary['sink_count']} | "
        f"unresolved_dynamic_calls={summary['unresolved_dynamic_call_count']} | "
        f"is_git_repo={git_res['is_git_repo']}"
    )
    assert summary["node_count"] > 0
    assert summary["edge_count"] > 0

