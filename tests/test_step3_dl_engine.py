"""Step 3 unit tests for Module 3 (dataset builder, multi-task model, predictor)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import torch
from transformers import RobertaConfig

from src.dl_engine.dataset_builder import StreamingDatasetBuilder
from src.dl_engine.model import UniXcoderMultiTask
from src.dl_engine.predictor import VulnerabilityPredictor
from src.ingestion.repo_loader import safe_rmtree


def test_repo_level_anti_leakage_split_and_cwe_mapping() -> None:
    """Verify zero repository overlap across splits and Top-5 + Other-CWE mapping."""
    builder = StreamingDatasetBuilder()
    cwes = ["CWE-89", "CWE-78", "CWE-22", "CWE-502", "CWE-79", "CWE-94", "CWE-611"]
    records = []
    for idx in range(12):
        repo_id = f"org/repo_{idx}"
        for j in range(4):
            cwe = cwes[(idx + j) % len(cwes)]
            records.append(
                {
                    "sample_id": f"s_{idx}_{j}_v",
                    "code_hash": f"hv_{idx}_{j}",
                    "repo_id": repo_id,
                    "source": "unit_test",
                    "cve_id": f"CVE-2025-{idx:04d}",
                    "cwe_raw": cwe,
                    "label": 1,
                    "clean_code": f"def vuln_{idx}_{j}(x):\n    return eval(x)\n",
                    "cvss_score": 8.5,
                    "repo_url": None,
                    "commit_hash": None,
                }
            )
            records.append(
                {
                    "sample_id": f"s_{idx}_{j}_s",
                    "code_hash": f"hs_{idx}_{j}",
                    "repo_id": repo_id,
                    "source": "unit_test",
                    "cve_id": f"CVE-2025-{idx:04d}",
                    "cwe_raw": "SAFE",
                    "label": 0,
                    "clean_code": f"def safe_{idx}_{j}(x):\n    return str(x)\n",
                    "cvss_score": None,
                    "repo_url": None,
                    "commit_hash": None,
                }
            )

    splits = builder.assign_repo_splits(records, train_ratio=0.70, val_ratio=0.15, seed=42)
    train_repos = {r["repo_id"] for r in splits["train"]}
    val_repos = {r["repo_id"] for r in splits["val"]}
    test_repos = {r["repo_id"] for r in splits["test"]}

    assert train_repos and val_repos and test_repos
    assert train_repos.isdisjoint(val_repos)
    assert train_repos.isdisjoint(test_repos)
    assert val_repos.isdisjoint(test_repos)

    cwe_map = builder.build_cwe_label_map(splits["train"])
    assert len(cwe_map["top_5_cwes"]) == 5
    assert cwe_map["label_to_id"]["Other-CWE"] == 5

    labeled_test = builder.apply_cwe_labels(splits["test"], cwe_map)
    for row in labeled_test:
        if row["label"] == 0:
            assert row["cwe_label"] == -100
            assert row["cwe_class"] == "SAFE"
        else:
            assert 0 <= row["cwe_label"] <= 5


def test_multitask_loss_masking_and_predictor_unload() -> None:
    """Verify multi-task forward shapes, ignore_index=-100 safe batch, and CUDA unload."""
    tiny_cfg = RobertaConfig(
        vocab_size=256,
        hidden_size=32,
        num_hidden_layers=1,
        num_attention_heads=2,
        intermediate_size=64,
        max_position_embeddings=128,
    )
    model = UniXcoderMultiTask.from_hf_config(tiny_cfg, num_cwe_classes=6)

    input_ids = torch.randint(0, 256, (4, 16))
    attention_mask = torch.ones((4, 16), dtype=torch.long)

    # Mixed vulnerable + safe batch.
    out_mixed = model(
        input_ids=input_ids,
        attention_mask=attention_mask,
        binary_labels=torch.tensor([1, 0, 1, 0]),
        cwe_labels=torch.tensor([0, -100, 5, -100]),
        pos_weight=1.5,
    )
    assert out_mixed.binary_logits.shape == (4, 2)
    assert out_mixed.cwe_logits.shape == (4, 6)
    assert out_mixed.loss is not None and torch.isfinite(out_mixed.loss)

    # Safe-only batch (all cwe_labels == -100) must not produce NaN.
    out_safe = model(
        input_ids=input_ids,
        attention_mask=attention_mask,
        binary_labels=torch.tensor([0, 0, 0, 0]),
        cwe_labels=torch.tensor([-100, -100, -100, -100]),
    )
    assert out_safe.loss is not None and torch.isfinite(out_safe.loss)
    assert float(out_safe.cwe_loss.item()) == 0.0

    # Save tiny model dir and test VulnerabilityPredictor + CUDA unload.
    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_dl_pred_"))
    try:
        tiny_cfg.save_pretrained(tmp_dir)
        torch.save(model.state_dict(), tmp_dir / "best_model.pt")
        (tmp_dir / "model_meta.json").write_text(
            json.dumps({"max_length": 64, "num_cwe_classes": 6}), encoding="utf-8"
        )
        (tmp_dir / "cwe_label_map.json").write_text(
            json.dumps(
                {
                    "id_to_label": {
                        "0": "CWE-89",
                        "1": "CWE-78",
                        "2": "CWE-22",
                        "3": "CWE-502",
                        "4": "CWE-79",
                        "5": "Other-CWE",
                    }
                }
            ),
            encoding="utf-8",
        )

        class _DummyTokenizer:
            def __call__(self, texts, padding=True, truncation=True, max_length=64, return_tensors="pt"):
                b = len(texts)
                return {
                    "input_ids": torch.randint(1, 100, (b, 12)),
                    "attention_mask": torch.ones((b, 12), dtype=torch.long),
                }

        device = "cuda" if torch.cuda.is_available() else "cpu"
        baseline_cuda = 0
        if torch.cuda.is_available():
            # Warm up cuBLAS workspace so we measure model tensor allocation cleanly.
            _ = torch.matmul(torch.ones((2, 2), device="cuda"), torch.ones((2, 2), device="cuda"))
            torch.cuda.synchronize()
            baseline_cuda = torch.cuda.memory_allocated()

        with patch("src.dl_engine.predictor.AutoTokenizer.from_pretrained", return_value=_DummyTokenizer()):
            pred = VulnerabilityPredictor(model_dir=tmp_dir, device=device)

        loaded_cuda = torch.cuda.memory_allocated() if torch.cuda.is_available() else 0
        if torch.cuda.is_available():
            assert loaded_cuda > baseline_cuda

        preds = pred.predict_batch(
            [
                'def f(x):\n    """doc"""\n    # comment\n    return eval(x)\n',
                "def g(x):\n    return int(x)\n",
            ]
        )
        assert len(preds) == 2
        assert 0.0 <= preds[0]["vuln_prob"] <= 1.0
        assert preds[0]["predicted_cwe"] in {"CWE-89", "CWE-78", "CWE-22", "CWE-502", "CWE-79", "Other-CWE"}

        pred.unload()
        assert pred.model is None
        if torch.cuda.is_available():
            assert torch.cuda.memory_allocated() <= baseline_cuda
    finally:
        safe_rmtree(tmp_dir)

