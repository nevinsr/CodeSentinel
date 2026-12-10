"""Batched GPU/CPU inference wrapper for fine-tuned multi-task UniXcoder."""

from __future__ import annotations

import gc
import json
from pathlib import Path
from typing import Any

import torch
from transformers import AutoConfig, AutoTokenizer

from src.analysis.ast_parser import PythonASTParser
from src.config_loader import PROJECT_ROOT, load_config
from src.dl_engine.model import UniXcoderMultiTask


class VulnerabilityPredictor:
    """Loads fine-tuned UniXcoder and predicts vulnerability probabilities and CWE classes."""

    def __init__(
        self,
        model_dir: str | Path | None = None,
        device: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        cfg = config or load_config()
        dl_cfg = cfg.get("dl_engine", {})
        paths_cfg = cfg.get("paths", {})

        self.model_dir = Path(model_dir) if model_dir else PROJECT_ROOT / paths_cfg.get("dl_model_dir", "models/dl_detector")
        requested_device = device or cfg.get("hardware", {}).get("device", "cuda")
        if requested_device == "cuda" and not torch.cuda.is_available():
            requested_device = "cpu"
        self.device = torch.device(requested_device)
        self.use_fp16 = bool(dl_cfg.get("fp16", True) and self.device.type == "cuda")

        meta_path = self.model_dir / "model_meta.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        else:
            meta = {
                "base_model": dl_cfg.get("base_model", "microsoft/unixcoder-base"),
                "max_length": int(dl_cfg.get("max_length", 384)),
                "num_cwe_classes": int(dl_cfg.get("cwe_head", {}).get("num_classes", 6)),
            }

        self.max_length = int(meta.get("max_length", 384))
        self.num_cwe_classes = int(meta.get("num_cwe_classes", 6))

        label_map_path = self.model_dir / "cwe_label_map.json"
        if label_map_path.exists():
            label_map = json.loads(label_map_path.read_text(encoding="utf-8"))
            self.id_to_label = {int(k): v for k, v in label_map["id_to_label"].items()}
        else:
            self.id_to_label = {0: "CWE-89", 1: "CWE-78", 2: "CWE-22", 3: "CWE-502", 4: "CWE-79", 5: "Other-CWE"}

        self.tokenizer = AutoTokenizer.from_pretrained(str(self.model_dir))
        hf_cfg = AutoConfig.from_pretrained(str(self.model_dir))
        self.model: UniXcoderMultiTask | None = UniXcoderMultiTask.from_hf_config(
            hf_config=hf_cfg,
            num_cwe_classes=self.num_cwe_classes,
        )
        ckpt_path = self.model_dir / "best_model.pt"
        if ckpt_path.exists():
            state = torch.load(ckpt_path, map_location=self.device, weights_only=True)
            self.model.load_state_dict(state)
        self.model.to(self.device)
        self.model.eval()
        self.ast_parser = PythonASTParser()

    def predict_batch(
        self, code_snippets: list[str], batch_size: int = 8
    ) -> list[dict[str, Any]]:
        """Strip comments/docstrings and predict vuln_prob + CWE for a list of code snippets."""
        if self.model is None:
            raise RuntimeError("VulnerabilityPredictor model has been unloaded.")
        if not code_snippets:
            return []

        cleaned_codes = [
            self.ast_parser.strip_function_code(code) or code.strip()
            for code in code_snippets
        ]

        results: list[dict[str, Any]] = []
        with torch.no_grad():
            for idx in range(0, len(cleaned_codes), batch_size):
                chunk = cleaned_codes[idx : idx + batch_size]
                enc = self.tokenizer(
                    chunk,
                    padding=True,
                    truncation=True,
                    max_length=self.max_length,
                    return_tensors="pt",
                )
                input_ids = enc["input_ids"].to(self.device)
                attention_mask = enc["attention_mask"].to(self.device)

                if self.use_fp16:
                    with torch.amp.autocast("cuda", dtype=torch.float16):
                        out = self.model(input_ids=input_ids, attention_mask=attention_mask)
                else:
                    out = self.model(input_ids=input_ids, attention_mask=attention_mask)

                bin_probs = torch.softmax(out.binary_logits.float(), dim=-1)[:, 1].cpu().tolist()
                cwe_probs_batch = torch.softmax(out.cwe_logits.float(), dim=-1).cpu().tolist()

                for v_prob, c_probs in zip(bin_probs, cwe_probs_batch):
                    best_cwe_idx = max(range(len(c_probs)), key=lambda i: c_probs[i])
                    results.append(
                        {
                            "vuln_prob": round(float(v_prob), 4),
                            "predicted_cwe": self.id_to_label.get(best_cwe_idx, "Other-CWE"),
                            "cwe_confidence": round(float(c_probs[best_cwe_idx]), 4),
                            "cwe_probs": {
                                self.id_to_label.get(i, str(i)): round(float(p), 4)
                                for i, p in enumerate(c_probs)
                            },
                        }
                    )
        return results

    def predict_one(self, code: str) -> dict[str, Any]:
        return self.predict_batch([code], batch_size=1)[0]

    def unload(self) -> None:
        """Release model weights and clear CUDA cache so Ollama can claim 4GB VRAM."""
        if self.model is not None:
            self.model.to("cpu")
            del self.model
            self.model = None
        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.synchronize()
            torch.cuda.empty_cache()

