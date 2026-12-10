"""Local OWASP/CWE RAG security copilot backed by Ollama (Qwen2.5-Coder-3B)."""

from __future__ import annotations

import gc
import json
import re
from typing import Any

import requests
import torch

from src.config_loader import load_config
from src.dl_engine.predictor import VulnerabilityPredictor
from src.rag_patcher.indexer import SecurityKnowledgeIndex

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL)


def free_cuda_for_ollama() -> None:
    """Release PyTorch CUDA allocations before invoking Ollama on 4 GB VRAM."""
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.synchronize()
        torch.cuda.empty_cache()


def _parse_json_response(raw_text: str) -> dict[str, Any]:
    """Parse strict JSON from Ollama output with resilient fence/brace extraction."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty response received from Ollama.")

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    fence_match = _CODE_FENCE_RE.search(text)
    if fence_match:
        try:
            parsed = json.loads(fence_match.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(text[start : end + 1])
        if isinstance(parsed, dict):
            return parsed

    raise ValueError(f"Could not parse JSON object from Ollama output: {text[:240]}")


def _normalize_storyboard(val: Any) -> list[str]:
    if isinstance(val, list):
        steps = [str(item).strip() for item in val if str(item).strip()]
        if len(steps) >= 3:
            return steps[:3]
        while len(steps) < 3:
            steps.append(f"{len(steps) + 1}. Potential security impact observed.")
        return steps
    if isinstance(val, str) and val.strip():
        lines = [ln.strip() for ln in val.splitlines() if ln.strip()]
        return lines[:3] if len(lines) >= 3 else lines
    return [
        "1. Attacker Input: Untrusted input enters the function.",
        "2. Unchecked Flow: Input reaches a sensitive operation without sanitization.",
        "3. Impact: Unauthorized execution, data exposure, or integrity compromise.",
    ]


class LocalRAGCopilot:
    """Retrieves OWASP/CWE guides via CPU FAISS and generates patches with Qwen2.5-Coder-3B."""

    def __init__(
        self,
        index: SecurityKnowledgeIndex | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.cfg = config or load_config()
        rag_cfg = self.cfg.get("rag_patcher", {})
        ollama_cfg = rag_cfg.get("ollama", {})

        self.base_url = str(ollama_cfg.get("base_url", "http://127.0.0.1:11434")).rstrip("/")
        self.model = str(ollama_cfg.get("model", "qwen2.5-coder:3b"))
        self.keep_alive = str(ollama_cfg.get("keep_alive", "30s"))
        opts = ollama_cfg.get("options", {})
        self.num_ctx = int(opts.get("num_ctx", 4096))
        self.temperature = float(opts.get("temperature", 0.1))

        self.index = index or SecurityKnowledgeIndex(config=self.cfg)
        self.index.load()

    def build_ollama_payload(self, prompt: str) -> dict[str, Any]:
        """Construct Ollama API payload with hardcoded num_ctx=4096 and keep_alive=30s."""
        return {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "keep_alive": "30s" if self.keep_alive != "30s" else self.keep_alive,
            "options": {
                "num_ctx": 4096,
                "temperature": self.temperature,
            },
        }

    def _call_ollama(self, prompt: str, timeout: float = 120.0) -> str:
        payload = self.build_ollama_payload(prompt)
        # Hard-enforce VRAM safety parameters on every outgoing request.
        payload["options"]["num_ctx"] = 4096
        payload["keep_alive"] = "30s"
        resp = requests.post(
            f"{self.base_url}/api/generate",
            json=payload,
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        return str(data.get("response", ""))

    def generate_remediation(
        self,
        source_code: str,
        predicted_cwe: str,
        attack_path: list[str] | None = None,
        shap_summary: str = "",
        dl_predictor: VulnerabilityPredictor | None = None,
        retry_feedback: str | None = None,
    ) -> dict[str, Any]:
        """Unload GPU DL model, retrieve top-3 OWASP/CWE chunks, and generate JSON patch."""
        if dl_predictor is not None and dl_predictor.model is not None:
            dl_predictor.unload()
        free_cuda_for_ollama()

        query_text = f"{predicted_cwe} python mitigation secure coding\n{source_code[:800]}"
        docs = self.index.retrieve(query_text, cwe_hint=predicted_cwe, top_k=3)
        context_block = "\n\n".join(
            f"[{d['cwe']} | {d['source_file']}]\n{d['text']}" for d in docs
        )

        path_str = " -> ".join(attack_path) if attack_path else "Direct function entry"
        retry_section = (
            f"\nPREVIOUS PATCH FAILED VERIFICATION WITH THIS ERROR:\n{retry_feedback}\n"
            "Fix the error above while keeping the exact function name and parameters.\n"
            if retry_feedback
            else ""
        )

        prompt = f"""You are a senior Python application security engineer.
Analyze the vulnerable Python function below and produce a minimal, safe fix grounded in the provided OWASP/CWE guides.

TARGET CWE: {predicted_cwe}
ATTACK PATH: {path_str}
RISK DRIVERS: {shap_summary or "Detected vulnerable pattern"}

REFERENCE OWASP/CWE GUIDES:
{context_block}

VULNERABLE PYTHON FUNCTION:
```python
{source_code}
```
{retry_section}
Return ONLY a valid JSON object with these exact keys:
- "hacker_storyboard": array of exactly 3 strings numbered "1. Attacker Input: ...", "2. Unchecked Flow: ...", "3. Impact: ..."
- "explanation": concise plain-English root cause citing the OWASP/CWE guide (e.g. "[{predicted_cwe}] ...")
- "patched_code": complete fixed Python function code preserving the exact original function name and parameter signature, without markdown backticks.
"""

        raw_response = self._call_ollama(prompt)
        parsed = _parse_json_response(raw_response)

        patched = str(parsed.get("patched_code", "")).strip()
        if patched.startswith("```"):
            patched = re.sub(r"^```(?:python)?\s*|\s*```$", "", patched, flags=re.DOTALL).strip()

        return {
            "hacker_storyboard": _normalize_storyboard(parsed.get("hacker_storyboard")),
            "explanation": str(parsed.get("explanation", "")).strip(),
            "patched_code": patched,
            "citations": [{"cwe": d["cwe"], "source_file": d["source_file"], "score": d["score"]} for d in docs],
        }

