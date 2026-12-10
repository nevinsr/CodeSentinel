"""Step 5 unit tests for Module 5 (FAISS RAG, Ollama payload, Dual Verification Gate)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.rag_patcher.copilot import LocalRAGCopilot
from src.rag_patcher.indexer import SecurityKnowledgeIndex
from src.rag_patcher.verifier import DualVerificationGate, check_ast_sink_rules
from src.ingestion.repo_loader import safe_rmtree


def test_faiss_owasp_cwe_retrieval() -> None:
    """Verify CPU FAISS index builds from OWASP/CWE guides and ranks CWE matches first."""
    tmp_idx = Path(tempfile.mkdtemp(prefix="cs_faiss_test_"))
    try:
        idx = SecurityKnowledgeIndex(index_dir=tmp_idx)
        stats = idx.build_index()
        assert stats["guide_files"] >= 10
        assert stats["total_chunks"] >= 10
        assert (tmp_idx / "owasp_cwe.faiss").exists()

        res_89 = idx.retrieve("cursor.execute(f'SELECT * FROM users WHERE id={uid}')", cwe_hint="CWE-89", top_k=3)
        assert len(res_89) == 3
        assert res_89[0]["cwe"] == "CWE-89"

        res_502 = idx.retrieve("pickle.loads(untrusted_bytes)", cwe_hint="CWE-502", top_k=3)
        assert res_502[0]["cwe"] == "CWE-502"
    finally:
        safe_rmtree(tmp_idx)


def test_ollama_payload_enforces_num_ctx_4096_and_unloads_dl() -> None:
    """Verify Ollama API calls hardcode num_ctx=4096, keep_alive=30s, and unload DL model."""
    tmp_idx = Path(tempfile.mkdtemp(prefix="cs_copilot_test_"))
    try:
        idx = SecurityKnowledgeIndex(index_dir=tmp_idx)
        idx.build_index()
        copilot = LocalRAGCopilot(index=idx)

        payload = copilot.build_ollama_payload("test prompt")
        assert payload["options"]["num_ctx"] == 4096
        assert payload["keep_alive"] == "30s"

        mock_predictor = MagicMock()
        mock_predictor.model = object()

        fake_ollama_resp = MagicMock()
        fake_ollama_resp.status_code = 200
        fake_ollama_resp.json.return_value = {
            "response": json.dumps(
                {
                    "hacker_storyboard": [
                        "1. Attacker Input: Sends `' OR 1=1--` as uid.",
                        "2. Unchecked Flow: Formatted directly into SQL string.",
                        "3. Impact: Dumps all rows from users table.",
                    ],
                    "explanation": "[CWE-89] Unparameterized SQL query allows injection.",
                    "patched_code": 'def get_user(cursor, uid):\n    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))\n',
                }
            )
        }

        with patch("src.rag_patcher.copilot.requests.post", return_value=fake_ollama_resp) as post_mock:
            out = copilot.generate_remediation(
                source_code='def get_user(cursor, uid):\n    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
                predicted_cwe="CWE-89",
                attack_path=["routes.py::user_api", "db.py::get_user"],
                shap_summary="Reachable in 1 hop (+24.0)",
                dl_predictor=mock_predictor,
            )

        mock_predictor.unload.assert_called_once()
        sent_json = post_mock.call_args.kwargs["json"]
        assert sent_json["options"]["num_ctx"] == 4096
        assert sent_json["keep_alive"] == "30s"
        assert len(out["hacker_storyboard"]) == 3
        assert "cursor.execute" in out["patched_code"]
        assert len(out["citations"]) == 3
    finally:
        safe_rmtree(tmp_idx)


def test_dual_verification_gate_rejection_and_retry() -> None:
    """Verify Gate 1 catches insecure sinks/signatures and triggers 1 feedback retry."""
    assert len(check_ast_sink_rules('def f(x):\n    os.system(x)\n')) >= 1
    assert len(check_ast_sink_rules('def f(x):\n    subprocess.run(x, shell=True)\n')) >= 1
    assert len(check_ast_sink_rules('def f(x):\n    return eval(x)\n')) >= 1
    assert len(check_ast_sink_rules('def f(b):\n    return pickle.loads(b)\n')) >= 1
    assert len(check_ast_sink_rules('def f(y):\n    return yaml.load(y)\n')) >= 1
    assert len(check_ast_sink_rules('def f(c, u):\n    c.execute(f"SELECT * FROM t WHERE a={u}")\n')) >= 1

    # Valid safe subprocess.run(..., shell=False) must pass Gate 1 despite Bandit LOW B404/B603.
    orig_cmd = 'import os\ndef ping_host(host):\n    return os.system(f"ping -c 1 {host}")\n'
    safe_cmd = 'import subprocess\ndef ping_host(host):\n    return subprocess.run(["ping", "-c", "1", host], shell=False, check=True)\n'
    mock_cpu_pred = MagicMock()
    mock_cpu_pred.predict_one.return_value = {"vuln_prob": 0.12, "predicted_cwe": "Other-CWE"}
    gate = DualVerificationGate(cpu_predictor=mock_cpu_pred)

    g1_safe = gate.run_gate1_deterministic(orig_cmd, safe_cmd)
    assert g1_safe["passed"] is True, f"Expected safe subprocess patch to pass Gate 1, got: {g1_safe}"

    # Signature change must fail Gate 1.
    wrong_sig = 'def renamed_fn(host):\n    return host\n'
    g1_sig = gate.run_gate1_deterministic(orig_cmd, wrong_sig)
    assert g1_sig["passed"] is False

    # End-to-end closed-loop retry test: attempt 1 fails Gate 1 (SQL f-string), attempt 2 passes both gates.
    orig_sql = 'def get_user(cursor, uid):\n    return cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    bad_patch = 'def get_user(cursor, uid):\n    return cursor.execute("SELECT * FROM users WHERE id = " + str(uid))\n'
    good_patch = 'def get_user(cursor, uid):\n    return cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'

    def fake_dl_predict(code: str) -> dict:
        if "+" in code or "f\"SELECT" in code:
            return {"vuln_prob": 0.88, "predicted_cwe": "CWE-89"}
        return {"vuln_prob": 0.09, "predicted_cwe": "Other-CWE"}

    mock_cpu_pred.predict_one.side_effect = fake_dl_predict

    mock_copilot = MagicMock()
    mock_copilot.generate_remediation.side_effect = [
        {
            "hacker_storyboard": ["1. Input", "2. Flow", "3. Impact"],
            "explanation": "[CWE-89] Attempt 1",
            "patched_code": bad_patch,
            "citations": [],
        },
        {
            "hacker_storyboard": ["1. Input", "2. Flow", "3. Impact"],
            "explanation": "[CWE-89] Attempt 2 parameterized",
            "patched_code": good_patch,
            "citations": [],
        },
    ]

    result = gate.remediate_and_verify(
        copilot=mock_copilot,
        source_code=orig_sql,
        predicted_cwe="CWE-89",
        original_vuln_prob=0.91,
    )

    assert result["attempts"] == 2
    assert result["pass1_verified"] is False
    assert result["gate1_passed"] is True
    assert result["gate2_passed"] is True
    assert result["verified_safe"] is True
    assert result["post_patch_vuln_prob"] == 0.09
    retry_fb = mock_copilot.generate_remediation.call_args_list[1].kwargs["retry_feedback"]
    assert retry_fb is not None and "SQL" in retry_fb

