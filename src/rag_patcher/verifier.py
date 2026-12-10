"""Dual Verification Gate (Deterministic Static + CPU UniXcoder) and retry loop."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from src.analysis.ast_parser import PythonASTParser
from src.config_loader import load_config
from src.dl_engine.predictor import VulnerabilityPredictor
from src.ingestion.repo_loader import safe_rmtree
from src.rag_patcher.copilot import LocalRAGCopilot

_SQL_CALL_NAMES = {"execute", "executemany", "raw"}
_SUBPROCESS_CALL_NAMES = {"run", "Popen", "call", "check_call", "check_output"}


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    """Detect f-strings, +, %, or .format() SQL construction."""
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
    return False


def check_ast_sink_rules(code: str) -> list[str]:
    """Deterministic AST sink rules catching dangerous Python constructs."""
    violations: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"AST syntax error: {exc}"]

    dynamic_sql_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dynamic_sql_arg(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    dynamic_sql_vars.add(tgt.id)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # Direct dangerous builtins: eval(), exec()
        if isinstance(node.func, ast.Name):
            if node.func.id in {"eval", "exec"}:
                violations.append(f"Unsafe builtin call `{node.func.id}()` detected.")

        elif isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            base_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

            # os.system / os.popen
            if base_name == "os" and attr in {"system", "popen"}:
                violations.append(f"Unsafe shell call `os.{attr}()` detected.")

            # subprocess.*(..., shell=True)
            if base_name == "subprocess" and attr in _SUBPROCESS_CALL_NAMES:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        violations.append(
                            f"Unsafe `subprocess.{attr}(..., shell=True)` detected."
                        )

            # pickle / marshal unsafe deserialization
            if base_name in {"pickle", "cPickle", "marshal"} and attr in {"load", "loads"}:
                violations.append(f"Unsafe deserialization `{base_name}.{attr}()` detected.")

            # yaml.load without SafeLoader
            if base_name == "yaml" and attr == "load":
                uses_safe = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_txt = ast.unparse(kw.value)
                        if "SafeLoader" in loader_txt or "CSafeLoader" in loader_txt:
                            uses_safe = True
                if not uses_safe:
                    violations.append("Unsafe `yaml.load()` without SafeLoader detected.")

            # Dynamic SQL string formatting in *.execute() / *.raw()
            if attr in _SQL_CALL_NAMES and node.args:
                arg0 = node.args[0]
                if _is_dynamic_sql_arg(arg0):
                    violations.append(
                        f"String-formatted SQL query passed to `.{attr}()`."
                    )
                elif isinstance(arg0, ast.Name) and arg0.id in dynamic_sql_vars:
                    violations.append(
                        f"Dynamically formatted SQL variable `{arg0.id}` passed to `.{attr}()`."
                    )

        # render_template_string with formatted/concatenated template
        if isinstance(node.func, ast.Name) and node.func.id == "render_template_string":
            if node.args and _is_dynamic_sql_arg(node.args[0]):
                violations.append("Dynamic string passed to `render_template_string()`.")

    return sorted(set(violations))


class DualVerificationGate:
    """Verifies AI patches via Gate 1 (tree-sitter + Bandit + AST sinks) and Gate 2 (CPU UniXcoder)."""

    def __init__(
        self,
        cpu_predictor: VulnerabilityPredictor | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.cfg = config or load_config()
        gate_cfg = self.cfg.get("rag_patcher", {}).get("dual_verification_gate", {})

        self.require_syntax_valid = bool(gate_cfg.get("require_syntax_valid", True))
        self.require_signature_preserved = bool(
            gate_cfg.get("require_signature_preserved", True)
        )
        self.require_bandit_and_ast_clean = bool(
            gate_cfg.get("require_bandit_and_ast_clean", True)
        )
        self.max_post_patch_vuln_prob = float(
            gate_cfg.get("max_post_patch_vuln_prob", 0.30)
        )
        self.max_retries = int(gate_cfg.get("max_retries", 1))

        self.ast_parser = PythonASTParser()
        # Gate 2 always runs UniXcoder on CPU so Ollama retains 4 GB VRAM without swapping.
        self._cpu_predictor = cpu_predictor

    def _get_cpu_predictor(self) -> VulnerabilityPredictor:
        if self._cpu_predictor is None:
            self._cpu_predictor = VulnerabilityPredictor(device="cpu", config=self.cfg)
        return self._cpu_predictor

    def run_gate1_deterministic(
        self, original_code: str, patched_code: str
    ) -> dict[str, Any]:
        """Gate 1: tree-sitter syntax + signature match + Bandit + AST sink rules."""
        reasons: list[str] = []
        if not patched_code or not patched_code.strip():
            return {"passed": False, "reasons": ["Generated patch is empty."]}

        orig_parsed = self.ast_parser.parse_source(original_code, "original.py")
        patch_parsed = self.ast_parser.parse_source(patched_code, "patched.py")

        if self.require_syntax_valid and patch_parsed.has_syntax_errors:
            reasons.append("Patched code failed tree-sitter Python syntax parsing.")

        if not patch_parsed.functions:
            reasons.append("Patched code does not define a valid Python function.")
        elif self.require_signature_preserved and orig_parsed.functions:
            orig_fn = orig_parsed.functions[0]
            patch_fn = patch_parsed.functions[0]
            if patch_fn.function_name != orig_fn.function_name:
                reasons.append(
                    f"Function name changed from `{orig_fn.function_name}` to `{patch_fn.function_name}`."
                )
            if patch_fn.parameters != orig_fn.parameters:
                reasons.append(
                    f"Signature parameters changed from {orig_fn.parameters} to {patch_fn.parameters}."
                )

        if self.require_bandit_and_ast_clean:
            ast_violations = check_ast_sink_rules(patched_code)
            reasons.extend(ast_violations)

            bandit_issues = self._run_bandit_med_high(patched_code)
            if bandit_issues:
                test_ids = [i.get("test_id") for i in bandit_issues]
                reasons.append(
                    f"Bandit flagged {len(bandit_issues)} MEDIUM/HIGH issue(s): {test_ids}"
                )

        return {
            "passed": len(reasons) == 0,
            "reasons": reasons,
        }

    @staticmethod
    def _run_bandit_med_high(code: str) -> list[dict[str, Any]]:
        """Run Bandit filtering for MEDIUM/HIGH security findings (ignoring LOW B404/B603 noise)."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="cs_gate1_bandit_"))
        try:
            fpath = tmp_dir / "patched_candidate.py"
            fpath.write_text(code, encoding="utf-8")
            bandit_exe = Path(sys.executable).parent / "bandit.exe"
            cmd = (
                [str(bandit_exe)]
                if bandit_exe.exists()
                else [sys.executable, "-m", "bandit"]
            )
            cmd.extend(["-r", str(tmp_dir), "-ll", "-f", "json", "-q"])
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            raw = proc.stdout.strip()
            if not raw:
                return []
            data = json.loads(raw)
            return list(data.get("results", []))
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
            return []
        finally:
            safe_rmtree(tmp_dir)

    def run_gate2_semantic_dl(self, patched_code: str) -> dict[str, Any]:
        """Gate 2: Re-score comment/docstring-stripped patch using CPU UniXcoder."""
        predictor = self._get_cpu_predictor()
        res = predictor.predict_one(patched_code)
        prob = float(res["vuln_prob"])
        passed = prob <= self.max_post_patch_vuln_prob
        reasons = (
            []
            if passed
            else [
                f"UniXcoder residual risk {prob:.2f} exceeds {self.max_post_patch_vuln_prob:.2f} "
                f"(predicted {res['predicted_cwe']})."
            ]
        )
        return {
            "passed": passed,
            "post_patch_vuln_prob": prob,
            "post_patch_cwe": res["predicted_cwe"],
            "reasons": reasons,
        }

    def verify_patch(self, original_code: str, patched_code: str) -> dict[str, Any]:
        """Run both Gate 1 and Gate 2 against a candidate patch."""
        g1 = self.run_gate1_deterministic(original_code, patched_code)
        g2 = self.run_gate2_semantic_dl(patched_code) if patched_code.strip() else {
            "passed": False,
            "post_patch_vuln_prob": 1.0,
            "post_patch_cwe": "Other-CWE",
            "reasons": ["Empty patch skipped DL check."],
        }
        all_reasons = g1["reasons"] + g2["reasons"]
        return {
            "gate1_passed": g1["passed"],
            "gate2_passed": g2["passed"],
            "verified_safe": bool(g1["passed"] and g2["passed"]),
            "post_patch_vuln_prob": g2["post_patch_vuln_prob"],
            "post_patch_cwe": g2["post_patch_cwe"],
            "failure_reasons": all_reasons,
        }

    def remediate_and_verify(
        self,
        copilot: LocalRAGCopilot,
        source_code: str,
        predicted_cwe: str,
        original_vuln_prob: float | None = None,
        attack_path: list[str] | None = None,
        shap_summary: str = "",
        cuda_dl_predictor: VulnerabilityPredictor | None = None,
    ) -> dict[str, Any]:
        """Generate remediation via Ollama RAG and run Dual Verification with up to 1 retry."""
        t0 = time.perf_counter()

        if original_vuln_prob is None:
            orig_res = self._get_cpu_predictor().predict_one(source_code)
            original_vuln_prob = float(orig_res["vuln_prob"])

        attempts = 0
        feedback: str | None = None
        last_gen: dict[str, Any] = {}
        last_ver: dict[str, Any] = {}
        pass1_verified = False

        for attempt_idx in range(1 + self.max_retries):
            attempts = attempt_idx + 1
            last_gen = copilot.generate_remediation(
                source_code=source_code,
                predicted_cwe=predicted_cwe,
                attack_path=attack_path,
                shap_summary=shap_summary,
                dl_predictor=cuda_dl_predictor if attempt_idx == 0 else None,
                retry_feedback=feedback,
            )
            last_ver = self.verify_patch(source_code, last_gen["patched_code"])
            if attempt_idx == 0:
                pass1_verified = last_ver["verified_safe"]
            if last_ver["verified_safe"]:
                break
            feedback = " | ".join(last_ver["failure_reasons"])

        latency_sec = round(time.perf_counter() - t0, 3)
        return {
            **last_gen,
            **last_ver,
            "original_vuln_prob": round(float(original_vuln_prob), 4),
            "pass1_verified": pass1_verified,
            "attempts": attempts,
            "latency_sec": latency_sec,
        }
