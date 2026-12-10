# CodeSentinel

**Privacy-preserving, 100% local hybrid AI framework for Python vulnerability detection, call-graph attack-path prioritization, Git churn forensics, and dual-verified local RAG remediation.**

---

## Architecture Overview

CodeSentinel executes sequentially on consumer hardware without sending source code to external cloud LLMs:

1. **Module 1 — Repo Ingestor & Git Forensics (`src/ingestion/`):**
   - Ingests public GitHub URLs (`--depth=200`), local folders, unified PR diffs, and raw snippets.
   - Extracts per-file `GitPython` churn signals (`commits_30d`, `churn_intensity`, `unique_authors`, `off_hours_commit_ratio`, `fix_keyword_ratio`) and ranks top "Time-Bomb" files.
2. **Module 2 — Modern AST Parser & Scoped Call Graph (`src/analysis/`):**
   - Uses `tree-sitter >= 0.22` (`tree_sitter_python.language()`) to extract functions, AST complexity metrics, and comment/docstring-stripped `clean_code`.
   - Builds a `NetworkX DiGraph` using strict 3-pattern resolution (direct calls, explicit imports, intra-file `self.method()`), logs unresolved dynamic attribute calls without type inference, and computes `shortest_entry_hops` + `exact_attack_path` from public entry points to dangerous sinks.
3. **Module 3 — Multi-Task Fine-Tuned `UniXcoder` (`src/dl_engine/`):**
   - Streams Python vulnerability-fix pairs from HuggingFace (`hitoshura25/crossvul`, `hitoshura25/cvefixes`) and local `data/raw/` files with strict repository-level `70 / 15 / 15` splits.
   - Predicts binary vulnerability probability (`Safe` vs. `Vulnerable`) and 6-class CWE category (Top-5 Python CWEs + `Other-CWE`).
4. **Module 4 — Forensic ML Priority Scorer & SHAP Explainer (`src/ml_engine/`):**
   - Fuses DL predictions, call-graph reachability, Git commit churn, and offline NVD CVSS / EPSS / CISA KEV lookup tables (`data/knowledge_base/cwe_threat_intel.json`) in `LightGBM` trained across `115` out-of-sample real Python CVE repositories (`commit~1`).
   - Outputs `[0, 100]` Exploit Priority Scores, severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and top-3 human-readable `SHAP` drivers.
5. **Module 5 — Local RAG Copilot & Dual Verification Gate (`src/rag_patcher/`):**
   - Retrieves curated OWASP/CWE mitigation guides via CPU `FAISS` (`all-MiniLM-L6-v2`) and generates a 3-step attack storyboard + minimal secure patch using quantized `qwen2.5-coder:3b` via local Ollama (`num_ctx: 4096`, `keep_alive: "30s"`).
   - Validates every generated patch through **Gate 1** (`tree-sitter` syntax + signature preservation + `Bandit` + AST sink rules) and **Gate 2** (`UniXcoder` CPU re-scoring `<= 0.30`), with up to 1 feedback retry.

---

## Hardware & Memory Management (4 GB VRAM Target)

* **Verified Local Environment:** Intel Core i5, 16 GB System RAM, **NVIDIA GeForce GTX 1650 (4,096 MiB VRAM)**, Windows 11, Python 3.13.1 (`torch 2.14.1+cu130`).
* **FP16 Training Memory Budget:** `batch_size: 4`, `gradient_accumulation_steps: 8` (effective batch 32), `max_length: 384`, FP16 AMP + gradient checkpointing → **Peak CUDA VRAM: `2,414.78 MB`** (with Ollama idle).
* **Inference Isolation:** `VulnerabilityPredictor.unload()` releases PyTorch CUDA weights and calls `torch.cuda.empty_cache()` before invoking Ollama; Ollama payloads hardcode `"num_ctx": 4096` and `"keep_alive": "30s"`, while Gate 2 DL re-scoring runs on CPU so `UniXcoder` and `Qwen2.5-Coder-3B` never share the 4 GB GPU simultaneously.

---

## Empirical Benchmark Results

### 1. Module 3: Fine-Tuned `UniXcoder` (Held-Out Repo-Level Test Split: 164 functions / 49 repos)
* **Dataset Totals:** `1,183` AST-cleaned Python records (`train=835`, `val=184`, `test=164`, `368` unique repos).
* **Top-5 Empirical Python CWEs:** `CWE-79`, `CWE-20`, `CWE-264`, `CWE-601`, `CWE-200` (+ `Other-CWE`).
* **Test Metrics (Epoch 4, `peak_vram_mb = 2414.78 MB`):**
  * Binary Precision: `0.5347` | Recall: `0.6585` | F1: `0.5902` | **PR-AUC: `0.5962`** | CWE Macro-F1: `0.1619`

### 2. Module 4: Held-Out Multi-File Repository Benchmark (`models/ml_scorer/eval_metrics.json`)
Evaluated across **`30` held-out real Python CVE repositories** (`690` functions: `137` vulnerable, `553` safe; `hybrid_flag_threshold = 15.0`) out of `115` cloned repositories (`2,666` total fused rows):

| Model | RMSE ↓ | Spearman $\rho$ ↑ | NDCG@10 ↑ | Precision ↑ | Recall | F1 | PR-AUC ↑ | False Positives ↓ | FP Reduction vs. Bandit ↑ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bandit** (Rule Baseline) | `23.7991` | `0.1387` | `0.1459` | `0.3333` | `0.2628` | `0.2939` | `0.2270` | `72` | `0.00%` |
| **UniXcoder Only** (DL Baseline) | `57.1786` | `-0.1311` | `0.0552` | `0.1898` | `0.7299` | `0.3012` | `0.1599` | `427` | `-493.06%` |
| **CodeSentinel Hybrid** (`LightGBM`) | **`15.8985`** | **`0.3115`** | **`0.2731`** | **`0.4833`** | `0.2117` | `0.2944` | **`0.3794`** | **`31`** | **`56.94%`** |

### 3. Module 5: Local RAG + Dual Verification Gate Benchmark (`models/rag_index/patch_eval_metrics.json`)
Evaluated across **`50` critical reachable vulnerable functions** from `test_ml` using local `qwen2.5-coder:3b` (`num_ctx: 4096`, `keep_alive: "30s"`, CPU `all-MiniLM-L6-v2` FAISS index over 10 OWASP/CWE guides):
* **Gate 1 (Deterministic: `tree-sitter` syntax + signature + `Bandit` Med/High + AST sink rules):** **`25 / 50` (`50.0%`)**
* **Gate 2 (Semantic DL: CPU `UniXcoder <= 0.30`):** **`0 / 50` (`0.0%`)** (`min post_patch_vuln_prob = 0.3922`, `avg_original_vuln_prob = 0.5645`, `avg_post_patch_vuln_prob = 0.6188`)
* **Combined Dual-Gate Pass@1 / Pass@2:** `0 / 50` (`0.0%`) | **Avg Latency:** `28.37s` (`median = 22.53s`)
* **Key Empirical Finding:** Uncalibrated `UniXcoder` trained on short CVE snippets assigns elevated baseline probabilities (`>= 0.39`) to multi-line production functions even after deterministic security rules (Gate 1) pass—highlighting probability calibration as a key area for DL-based patch gating.
