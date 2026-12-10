"""Multi-task UniXcoder architecture for binary vulnerability and 6-class CWE detection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import torch
import torch.nn as nn
from transformers import AutoConfig, AutoModel


@dataclass
class MultiTaskOutput:
    """Forward-pass container holding logits and optional multi-task losses."""

    binary_logits: torch.Tensor
    cwe_logits: torch.Tensor
    loss: torch.Tensor | None = None
    binary_loss: torch.Tensor | None = None
    cwe_loss: torch.Tensor | None = None


class UniXcoderMultiTask(nn.Module):
    """microsoft/unixcoder-base encoder with binary vulnerability and 6-class CWE heads."""

    def __init__(
        self,
        model_name: str = "microsoft/unixcoder-base",
        num_cwe_classes: int = 6,
        dropout_prob: float = 0.1,
        cwe_loss_weight: float = 0.5,
        from_pretrained: bool = True,
    ) -> None:
        super().__init__()
        self.model_name = model_name
        self.num_cwe_classes = num_cwe_classes
        self.cwe_loss_weight = cwe_loss_weight

        self.hf_config = AutoConfig.from_pretrained(model_name) if from_pretrained else None
        if from_pretrained:
            self.encoder = AutoModel.from_pretrained(model_name, config=self.hf_config)
        else:
            raise ValueError("Use UniXcoderMultiTask.from_config(config) for offline init.")

        hidden_size = int(self.encoder.config.hidden_size)
        self.dropout = nn.Dropout(dropout_prob)
        self.binary_head = nn.Linear(hidden_size, 2)
        self.cwe_head = nn.Linear(hidden_size, num_cwe_classes)

    @classmethod
    def from_hf_config(
        cls,
        hf_config: Any,
        num_cwe_classes: int = 6,
        dropout_prob: float = 0.1,
        cwe_loss_weight: float = 0.5,
    ) -> UniXcoderMultiTask:
        """Instantiate with an explicit HuggingFace config (useful for unit tests)."""
        obj = cls.__new__(cls)
        nn.Module.__init__(obj)
        obj.model_name = getattr(hf_config, "_name_or_path", "custom")
        obj.num_cwe_classes = num_cwe_classes
        obj.cwe_loss_weight = cwe_loss_weight
        obj.hf_config = hf_config
        obj.encoder = AutoModel.from_config(hf_config)
        hidden_size = int(hf_config.hidden_size)
        obj.dropout = nn.Dropout(dropout_prob)
        obj.binary_head = nn.Linear(hidden_size, 2)
        obj.cwe_head = nn.Linear(hidden_size, num_cwe_classes)
        return obj

    @staticmethod
    def mean_pool(
        last_hidden_state: torch.Tensor, attention_mask: torch.Tensor
    ) -> torch.Tensor:
        """Attention-masked mean pooling over token hidden states."""
        mask = attention_mask.unsqueeze(-1).type_as(last_hidden_state)
        summed = (last_hidden_state * mask).sum(dim=1)
        counts = mask.sum(dim=1).clamp(min=1e-9)
        return summed / counts

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        binary_labels: torch.Tensor | None = None,
        cwe_labels: torch.Tensor | None = None,
        pos_weight: float = 1.0,
    ) -> MultiTaskOutput:
        outputs = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        pooled = self.mean_pool(outputs.last_hidden_state, attention_mask)
        pooled = self.dropout(pooled)

        binary_logits = self.binary_head(pooled)
        cwe_logits = self.cwe_head(pooled)

        total_loss: torch.Tensor | None = None
        binary_loss: torch.Tensor | None = None
        cwe_loss: torch.Tensor | None = None

        if binary_labels is not None:
            class_weights = torch.tensor(
                [1.0, float(pos_weight)],
                device=binary_logits.device,
                dtype=binary_logits.dtype,
            )
            bin_loss_fn = nn.CrossEntropyLoss(weight=class_weights)
            binary_loss = bin_loss_fn(binary_logits, binary_labels)
            total_loss = binary_loss

        if cwe_labels is not None:
            valid_mask = cwe_labels != -100
            if valid_mask.any():
                cwe_loss_fn = nn.CrossEntropyLoss(ignore_index=-100)
                cwe_loss = cwe_loss_fn(cwe_logits, cwe_labels)
            else:
                # Avoid NaN when a batch contains only Safe (0) samples.
                cwe_loss = cwe_logits.sum() * 0.0

            total_loss = (
                cwe_loss * self.cwe_loss_weight
                if total_loss is None
                else total_loss + self.cwe_loss_weight * cwe_loss
            )

        return MultiTaskOutput(
            binary_logits=binary_logits,
            cwe_logits=cwe_logits,
            loss=total_loss,
            binary_loss=binary_loss,
            cwe_loss=cwe_loss,
        )

