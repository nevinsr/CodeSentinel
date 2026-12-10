# CodeSentinel

**CodeSentinel** is a privacy-preserving, offline-capable AI security platform for Python repositories. It combines AST call-graph reachability analysis, a fine-tuned code transformer (`UniXcoder`), Git commit-history forensics (`LightGBM` + `SHAP`), and a local RAG remediation engine (`Qwen2.5-Coder-3B` + Dual Verification Gate) to detect exploitable vulnerabilities, trace attack paths, and verify secure code patches without sending source code to external cloud APIs.

---

## 4-Stage Architecture Pipeline

```text
[GitHub URL / Local Repo / PR Diff / Python Snippet / SQLite Scan Cache]
                                  │
                                  ▼
  1. Ingestion & Git Forensics (GitPython)
     • Shallow repo ingestion & file filtering (<= 500 .py files, <= 500 KB)
     • Per-file commit churn, off-hours commit ratio, fix-keyword ratio & Time-Bomb ranking
                                  │
                                  ▼
  2. AST Parsing & Scoped Call-Graph Reachability (tree-sitter + NetworkX)
     • Direct calls, explicit imports, and intra-file self.method() resolution
     • Unresolved dynamic attribute calls logged cleanly without type inference
     • Entry-point to sensitive-sink hop distance & exact_attack_path extraction
                                  │
                                  ▼
  3. Semantic DL Detection & Exploit Priority Scoring (UniXcoder + LightGBM + SHAP)
     • Fine-tuned UniXcoder predicts binary vulnerability risk & 6-class CWE category
     • LightGBM fuses DL confidence, call-graph hops, Git churn & offline NVD/EPSS/KEV stats
     • SHAP TreeExplainer outputs top-3 human-readable risk drivers per function
                                  │
                                  ▼
  4. Local OWASP/CWE RAG & Dual Verification Gate (FAISS + Qwen2.5-Coder-3B)
     • Retrieves top-3 OWASP/CWE mitigation guides on CPU (all-MiniLM-L6-v2)
     • Generates 3-step attack storyboard, grounded explanation & minimal code patch
     • Dual Gate: Gate 1 (tree-sitter syntax/signature + Bandit + AST sinks) & Gate 2 (CPU UniXcoder)
```

---

## Held-Out Benchmark Results

### Repository-Level `UniXcoder` Evaluation (`164` held-out test functions across `49` repositories)
* **Corpus:** `1,183` AST-cleaned, comment/docstring-stripped Python records (`train=835`, `val=184`, `test=164`, `368` unique repositories) from `CrossVul` and `CVEfixes`.
* **Top-5 Empirical Python CWEs:** `CWE-79`, `CWE-20`, `CWE-264`, `CWE-601`, `CWE-200`, plus `Other-CWE`.
* **Test Metrics (`peak_vram_mb = 2414.78 MB`):** Binary Precision `0.5347` | Recall `0.6585` | F1 `0.5902` | **PR-AUC `0.5962`** | CWE Macro-F1 `0.1619`.

### Held-Out Multi-File Repository Ablation (`30` repositories / `690` functions / `137` vulnerable)
Trained on `85` out-of-sample real Python CVE repositories (`1,976` functions) cloned at `commit~1` and evaluated on `30` unseen multi-file repositories (`hybrid_flag_threshold = 15.0`):

| Model | RMSE ↓ | Spearman $\rho$ ↑ | NDCG@10 ↑ | Precision ↑ | Recall | F1 | PR-AUC ↑ | False Positives ↓ | FP Reduction vs. Bandit ↑ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bandit** (Rule Baseline) | `23.7991` | `0.1387` | `0.1459` | `0.3333` | `0.2628` | `0.2939` | `0.2270` | `72` | `0.00%` |
| **UniXcoder Only** (DL Baseline) | `57.1786` | `-0.1311` | `0.0552` | `0.1898` | `0.7299` | `0.3012` | `0.1599` | `427` | `-493.06%` |
| **CodeSentinel Hybrid** (`LightGBM`) | **`15.8985`** | **`0.3115`** | **`0.2731`** | **`0.4833`** | `0.2117` | `0.2944` | **`0.3794`** | **`31`** | **`56.94%`** |

### Local RAG Patch & Dual Verification Gate Benchmark (`50` critical reachable test functions)
* **Gate 1 Pass Rate (`tree-sitter` syntax & signature + `Bandit` Med/High + AST sink rules):** **`25 / 50` (`50.0%`)**
* **Gate 2 Pass Rate (CPU `UniXcoder <= 0.30`):** `0 / 50` (`0.0%`; `min = 0.3922`, reflecting uncalibrated DL base probabilities on long multi-line repository functions)
* **Average Remediation Latency:** `28.37s` (`median = 22.53s`) via `qwen2.5-coder:3b` (`num_ctx: 4096`, `keep_alive: "30s"`).

---

## 4 GB GTX 1650 VRAM Management

CodeSentinel is engineered to run locally on **Intel i5 / 16 GB RAM / NVIDIA GTX 1650 (4 GB VRAM)**:
* **Training:** FP16 AMP with gradient checkpointing (`batch_size: 4`, `gradient_accumulation_steps: 8`, `max_length: 384`) keeps peak PyTorch CUDA allocation at **`2,414.78 MB`**.
* **Sequential GPU Isolation:** During live scans, `UniXcoder` runs batched FP16 inference and immediately calls `VulnerabilityPredictor.unload()` (`del model`, `gc.collect()`, `torch.cuda.empty_cache()`) before invoking Ollama.
* **Ollama Guardrails:** All Ollama requests hardcode `"options": {"num_ctx": 4096, "temperature": 0.1}` and `"keep_alive": "30s"`, while Gate 2 DL patch re-scoring runs on CPU so `UniXcoder` and `Qwen2.5-Coder-3B` never compete for the 4 GB VRAM buffer.

---

## Repository Layout

```text
CodeSentinel/
├── api/main.py                     # FastAPI REST endpoints (/scan, /scans, /patch, /export)
├── configs/config.yaml             # Pipeline thresholds, VRAM limits, and Ollama options
├── data/knowledge_base/            # Offline CWE threat intel & OWASP/CWE mitigation guides
├── models/                         # Saved metrics, label maps, and local artifacts
├── src/
│   ├── analysis/                   # tree-sitter AST parser & scoped NetworkX call graph
│   ├── dl_engine/                  # Streaming dataset builder, UniXcoder model, trainer & predictor
│   ├── evaluation/                 # Held-out ML/DL/Bandit and RAG patcher benchmarks
│   ├── ingestion/                  # GitHub/local/diff/snippet loader & Git churn forensics
│   ├── ml_engine/                  # Offline threat intel, fusion builder, LightGBM & SHAP
│   ├── rag_patcher/                # CPU FAISS retriever, Ollama copilot & Dual Verification Gate
│   ├── storage/                    # SQLite scan cache, SARIF 2.1.0 / Markdown exporters, demo seeder
│   └── pipeline.py                 # Unified scan and remediation orchestrator
├── tests/                          # Pytest verification suite
└── ui/                             # Streamlit dark security workbench & PyVis leak-map renderer
```

---

## Quickstart

### 1. Populate the Pre-Loaded Demo & Self-Scan Cache
```powershell
.\.venv\Scripts\python.exe -m src.storage.seed_demo
```

### 2. Launch the FastAPI Backend
```powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

### 3. Launch the Streamlit + PyVis Workbench
```powershell
.\.venv\Scripts\python.exe -m streamlit run ui/app.py
```

### 4. Run the Verification Test Suite
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
