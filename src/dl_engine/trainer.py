"""GTX 1650 FP16 multi-task UniXcoder trainer with PR-AUC early stopping."""

from __future__ import annotations

import argparse
import gc
import json
import math
import random
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import requests
import torch
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score
from torch.utils.data import DataLoader, Dataset
from transformers import AutoTokenizer, get_cosine_schedule_with_warmup

from src.config_loader import PROJECT_ROOT, load_config
from src.dl_engine.dataset_builder import StreamingDatasetBuilder
from src.dl_engine.model import UniXcoderMultiTask


class CodeVulnDataset(Dataset):
    """PyTorch Dataset wrapping AST-cleaned Python snippets and multi-task labels."""

    def __init__(self, df: pd.DataFrame) -> None:
        self.codes = df["clean_code"].astype(str).tolist()
        self.labels = df["label"].astype(int).tolist()
        self.cwe_labels = df["cwe_label"].astype(int).tolist()

    def __len__(self) -> int:
        return len(self.codes)

    def __getitem__(self, idx: int) -> dict[str, Any]:
        return {
            "clean_code": self.codes[idx],
            "label": self.labels[idx],
            "cwe_label": self.cwe_labels[idx],
        }


def _seed_everything(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def ensure_ollama_unloaded(base_url: str = "http://127.0.0.1:11434") -> list[str]:
    """Check Ollama /api/ps and unload any active models from VRAM before DL training."""
    unloaded: list[str] = []
    try:
        resp = requests.get(f"{base_url.rstrip('/')}/api/ps", timeout=2)
        if resp.status_code != 200:
            return unloaded
        models = resp.json().get("models", [])
        for entry in models:
            name = entry.get("name") or entry.get("model")
            if not name:
                continue
            requests.post(
                f"{base_url.rstrip('/')}/api/generate",
                json={"model": name, "prompt": "", "keep_alive": 0, "options": {"num_ctx": 4096}},
                timeout=5,
            )
            unloaded.append(name)
    except requests.RequestException:
        pass
    return unloaded


def compute_metrics(
    y_true_bin: list[int],
    y_prob_bin: list[float],
    y_true_cwe: list[int],
    y_pred_cwe: list[int],
    threshold: float = 0.5,
) -> dict[str, float]:
    """Compute binary classification metrics + 6-class CWE Macro-F1 on vulnerable samples."""
    y_pred_bin = [1 if p >= threshold else 0 for p in y_prob_bin]
    precision = float(precision_score(y_true_bin, y_pred_bin, zero_division=0))
    recall = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    f1 = float(f1_score(y_true_bin, y_pred_bin, zero_division=0))
    if len(set(y_true_bin)) > 1:
        pr_auc = float(average_precision_score(y_true_bin, y_prob_bin))
    else:
        pr_auc = 0.0

    cwe_pairs = [
        (t, p) for t, p in zip(y_true_cwe, y_pred_cwe) if t != -100
    ]
    if cwe_pairs:
        t_cwe, p_cwe = zip(*cwe_pairs)
        cwe_macro_f1 = float(f1_score(t_cwe, p_cwe, average="macro", zero_division=0))
    else:
        cwe_macro_f1 = 0.0

    return {
        "binary_precision": round(precision, 4),
        "binary_recall": round(recall, 4),
        "binary_f1": round(f1, 4),
        "binary_pr_auc": round(pr_auc, 4),
        "cwe_macro_f1": round(cwe_macro_f1, 4),
    }


def _evaluate_loader(
    model: UniXcoderMultiTask,
    loader: DataLoader,
    device: torch.device,
    use_amp: bool,
) -> dict[str, float]:
    model.eval()
    y_true_bin: list[int] = []
    y_prob_bin: list[float] = []
    y_true_cwe: list[int] = []
    y_pred_cwe: list[int] = []

    with torch.no_grad():
        for batch in loader:
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            if use_amp and device.type == "cuda":
                with torch.amp.autocast("cuda", dtype=torch.float16):
                    out = model(input_ids=input_ids, attention_mask=attention_mask)
            else:
                out = model(input_ids=input_ids, attention_mask=attention_mask)

            bin_probs = torch.softmax(out.binary_logits.float(), dim=-1)[:, 1]
            cwe_preds = torch.argmax(out.cwe_logits.float(), dim=-1)

            y_true_bin.extend(batch["binary_labels"].tolist())
            y_prob_bin.extend(bin_probs.cpu().tolist())
            y_true_cwe.extend(batch["cwe_labels"].tolist())
            y_pred_cwe.extend(cwe_preds.cpu().tolist())

    return compute_metrics(y_true_bin, y_prob_bin, y_true_cwe, y_pred_cwe)


def train_unixcoder(
    config: dict[str, Any] | None = None,
    smoke_test: bool = False,
    skip_dataset_prep: bool = False,
    epochs_override: int | None = None,
    max_samples_override: int | None = None,
) -> dict[str, Any]:
    """Run dataset preparation (unless skipped) and FP16 UniXcoder multi-task fine-tuning."""
    cfg = config or load_config()
    seed = int(cfg.get("project", {}).get("seed", 42))
    _seed_everything(seed)

    paths_cfg = cfg.get("paths", {})
    dl_cfg = cfg.get("dl_engine", {})
    rag_cfg = cfg.get("rag_patcher", {})

    processed_dir = PROJECT_ROOT / paths_cfg.get("processed_data_dir", "data/processed")
    dl_model_dir = PROJECT_ROOT / paths_cfg.get("dl_model_dir", "models/dl_detector")
    dl_model_dir.mkdir(parents=True, exist_ok=True)

    ollama_url = rag_cfg.get("ollama", {}).get("base_url", "http://127.0.0.1:11434")
    unloaded_ollama = ensure_ollama_unloaded(ollama_url)

    dataset_stats: dict[str, Any] | None = None
    if not skip_dataset_prep:
        builder = StreamingDatasetBuilder(cfg)
        target_max = 120 if smoke_test else max_samples_override
        dataset_stats = builder.build_and_save(max_samples=target_max, use_hf_streaming=True)

    train_df = pd.read_parquet(processed_dir / "train.parquet")
    val_df = pd.read_parquet(processed_dir / "val.parquet")
    test_df = pd.read_parquet(processed_dir / "test.parquet")

    base_model = str(dl_cfg.get("base_model", "microsoft/unixcoder-base"))
    max_length = int(dl_cfg.get("max_length", 384))
    batch_size = int(dl_cfg.get("batch_size", 8))
    grad_accum = int(dl_cfg.get("gradient_accumulation_steps", 4))
    lr = float(dl_cfg.get("learning_rate", 2e-5))
    epochs = 1 if smoke_test else int(epochs_override or dl_cfg.get("epochs", 4))
    num_cwe_classes = int(dl_cfg.get("cwe_head", {}).get("num_classes", 6))
    use_fp16 = bool(dl_cfg.get("fp16", True))

    tokenizer = AutoTokenizer.from_pretrained(base_model)
    tokenizer.save_pretrained(dl_model_dir)

    def collate_fn(items: list[dict[str, Any]]) -> dict[str, torch.Tensor]:
        codes = [it["clean_code"] for it in items]
        enc = tokenizer(
            codes,
            padding=True,
            truncation=True,
            max_length=max_length,
            return_tensors="pt",
        )
        return {
            "input_ids": enc["input_ids"],
            "attention_mask": enc["attention_mask"],
            "binary_labels": torch.tensor([it["label"] for it in items], dtype=torch.long),
            "cwe_labels": torch.tensor([it["cwe_label"] for it in items], dtype=torch.long),
        }

    train_loader = DataLoader(
        CodeVulnDataset(train_df), batch_size=batch_size, shuffle=True, collate_fn=collate_fn
    )
    val_loader = DataLoader(
        CodeVulnDataset(val_df), batch_size=batch_size, shuffle=False, collate_fn=collate_fn
    )
    test_loader = DataLoader(
        CodeVulnDataset(test_df), batch_size=batch_size, shuffle=False, collate_fn=collate_fn
    )

    pos_count = max(1, int((train_df["label"] == 1).sum()))
    neg_count = max(1, int((train_df["label"] == 0).sum()))
    pos_weight = min(5.0, max(0.5, neg_count / pos_count))

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = bool(use_fp16 and device.type == "cuda")

    if device.type == "cuda":
        torch.cuda.empty_cache()
        torch.cuda.reset_peak_memory_stats(device)

    model = UniXcoderMultiTask(
        model_name=base_model, num_cwe_classes=num_cwe_classes, from_pretrained=True
    ).to(device)
    if model.hf_config is not None:
        model.hf_config.save_pretrained(dl_model_dir)
    if device.type == "cuda" and hasattr(model.encoder, "gradient_checkpointing_enable"):
        model.encoder.gradient_checkpointing_enable()

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_opt_steps = max(1, math.ceil(len(train_loader) / grad_accum) * epochs)
    scheduler = get_cosine_schedule_with_warmup(
        optimizer,
        num_warmup_steps=max(1, int(0.1 * total_opt_steps)),
        num_training_steps=total_opt_steps,
    )
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    best_val_pr_auc = -1.0
    best_epoch = 0
    patience = 2
    no_improve = 0
    history: list[dict[str, Any]] = []
    ckpt_path = dl_model_dir / "best_model.pt"

    for epoch in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        running_loss = 0.0
        steps_in_epoch = 0

        for step_idx, batch in enumerate(train_loader, start=1):
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            binary_labels = batch["binary_labels"].to(device, non_blocking=True)
            cwe_labels = batch["cwe_labels"].to(device, non_blocking=True)

            if use_amp:
                with torch.amp.autocast("cuda", dtype=torch.float16):
                    out = model(
                        input_ids=input_ids,
                        attention_mask=attention_mask,
                        binary_labels=binary_labels,
                        cwe_labels=cwe_labels,
                        pos_weight=pos_weight,
                    )
                    loss = out.loss / grad_accum
                scaler.scale(loss).backward()
            else:
                out = model(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    binary_labels=binary_labels,
                    cwe_labels=cwe_labels,
                    pos_weight=pos_weight,
                )
                loss = out.loss / grad_accum
                loss.backward()

            running_loss += float(out.loss.item())
            steps_in_epoch += 1
            if step_idx % 50 == 0 or step_idx == len(train_loader):
                cur_mb = round(torch.cuda.max_memory_allocated(device) / (1024 * 1024), 2) if device.type == "cuda" else 0.0
                print(
                    f"  [Epoch {epoch}/{epochs} step {step_idx}/{len(train_loader)}] "
                    f"avg_loss={running_loss / steps_in_epoch:.4f} peak_vram_mb={cur_mb}",
                    flush=True,
                )

            if step_idx % grad_accum == 0 or step_idx == len(train_loader):
                if use_amp:
                    scaler.unscale_(optimizer)
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    scaler.step(optimizer)
                    scaler.update()
                else:
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)

        val_metrics = _evaluate_loader(model, val_loader, device, use_amp)
        avg_loss = running_loss / max(1, steps_in_epoch)
        epoch_record = {"epoch": epoch, "train_loss": round(avg_loss, 4), **val_metrics}
        history.append(epoch_record)
        cur_vram_mb = round(torch.cuda.max_memory_allocated(device) / (1024 * 1024), 2) if device.type == "cuda" else 0.0
        print(
            f"[Epoch {epoch}/{epochs}] loss={avg_loss:.4f} val_pr_auc={val_metrics['binary_pr_auc']:.4f} "
            f"val_f1={val_metrics['binary_f1']:.4f} cwe_f1={val_metrics['cwe_macro_f1']:.4f} peak_vram_mb={cur_vram_mb}",
            flush=True,
        )

        if val_metrics["binary_pr_auc"] >= best_val_pr_auc:
            best_val_pr_auc = val_metrics["binary_pr_auc"]
            best_epoch = epoch
            no_improve = 0
            torch.save(model.state_dict(), ckpt_path)
        else:
            no_improve += 1
            if no_improve >= patience:
                break

    if ckpt_path.exists():
        model.load_state_dict(torch.load(ckpt_path, map_location=device, weights_only=True))

    test_metrics = _evaluate_loader(model, test_loader, device, use_amp)
    peak_vram_bytes = (
        int(torch.cuda.max_memory_allocated(device)) if device.type == "cuda" else 0
    )
    peak_vram_mb = round(peak_vram_bytes / (1024 * 1024), 2)

    meta = {
        "base_model": base_model,
        "max_length": max_length,
        "num_cwe_classes": num_cwe_classes,
        "fp16": use_amp,
        "best_epoch": best_epoch,
    }
    (dl_model_dir / "model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    summary = {
        "smoke_test": smoke_test,
        "device": str(device),
        "unloaded_ollama_models": unloaded_ollama,
        "train_samples": len(train_df),
        "val_samples": len(val_df),
        "test_samples": len(test_df),
        "pos_weight": round(pos_weight, 4),
        "best_epoch": best_epoch,
        "best_val_pr_auc": best_val_pr_auc,
        "peak_vram_bytes": peak_vram_bytes,
        "peak_vram_mb": peak_vram_mb,
        "test_metrics": test_metrics,
        "history": history,
        "dataset_stats": dataset_stats,
    }
    (dl_model_dir / "metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    del model
    gc.collect()
    if device.type == "cuda":
        torch.cuda.empty_cache()

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Train multi-task UniXcoder vulnerability detector.")
    parser.add_argument("--smoke-test", action="store_true", help="Run ~120-sample 1-epoch verification.")
    parser.add_argument("--skip-dataset-prep", action="store_true", help="Reuse existing data/processed splits.")
    parser.add_argument("--epochs", type=int, default=None, help="Override training epochs.")
    parser.add_argument("--max-samples", type=int, default=None, help="Cap total streamed samples.")
    args = parser.parse_args()

    result = train_unixcoder(
        smoke_test=args.smoke_test,
        skip_dataset_prep=args.skip_dataset_prep,
        epochs_override=args.epochs,
        max_samples_override=args.max_samples,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
