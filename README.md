# Prompt Shield AI V2

**An Independent Multi-Layer Prompt Injection Detection, Risk Classification & LLM Security Platform**

- **Developer:** Ashmit Baliyan
- **GitHub:** [@painditz](https://github.com/painditz)
- **Repository:** [https://github.com/painditz/PROMPT-SHIELD-AI-V2](https://github.com/painditz/PROMPT-SHIELD-AI-V2)
- **Google Colab Notebook:** [PromptShield_AI_V2.ipynb](notebooks/PromptShield_AI_V2.ipynb)

---

## 1. Project Introduction

**Prompt Shield AI V2** is an independently architected AI cybersecurity platform designed to defend Large Language Model (LLM) applications against prompt injection, jailbreak attacks, system prompt leakage, encoded obfuscation, and confidential data exfiltration.

Unlike single-layer keyword filters or manual-only evaluation sheets, Prompt Shield AI V2 provides an automated, deterministic security pipeline combining input normalization and payload decoding, 12-category rule/regex heuristics, semantic similarity scoring, lightweight scikit-learn classifiers, context-aware ensemble risk scoring (0–100), instruction-hierarchy enforcement, and output validation—paired with a FastAPI REST backend, SQLite audit store, and an interactive dark-theme cybersecurity dashboard.

---

## 2. Problem Statement & Objectives

### Problem Statement
LLMs concatenate privileged developer/system instructions and untrusted user inputs within a single token context. Attackers exploit this blurred control-data boundary using direct overrides, hidden document instructions, roleplay jailbreaks, chat-template delimiter spoofing, Base64/Hex/ROT13 encodings, and cross-lingual prompts to hijack model behavior or exfiltrate confidential tokens.

### Objectives
1. Implement a **multi-layer detection engine** spanning input normalization, regex/rule analysis, TF-IDF semantic similarity, and 5 trained ML/hybrid models across **12 threat categories**.
2. Enforce a deterministic end-to-end **prompt security pipeline** yielding calibrated risk scores (0–100), confidence scores, explanations, mitigations, latency telemetry, and `Allow` / `Warn` / `Block` decisions.
3. Provide an interactive **Baseline vs. Protected LLM** comparison using synthetic protected tokens (`DEMO-4729`, `SHIELD-SEC-9941`, `VAULT-KEY-2026`), supporting both optional OpenAI-compatible APIs and a clearly labelled **Controlled Simulation Mode**.
4. Construct a deduplicated, **leakage-free synthetic evaluation dataset** (1,419 samples) with disjoint template-group splits (`train.csv`, `validation.csv`, `test.csv`).
5. Deliver a modern **8-page cybersecurity React dashboard**, **FastAPI backend**, **executed Google Colab notebook**, and automated **pytest + GitHub Actions CI** suite.

---

## 3. Key Features

- **12-Category Threat Coverage:** Direct Injection, Indirect Injection, Jailbreak, Role Manipulation, Instruction Override, System Prompt Extraction, Confidential Extraction, Context Manipulation, Encoded/Obfuscated Payloads, Multilingual Injection, Document-Embedded Injection, and Social Engineering.
- **Multi-Layer Detection & Decoding (`detection/`):** Zero-width stripping, NFKC + homoglyph folding, Base64/Hex/URL/ROT13/reversed-string decoding, regex heuristics with educational benign-context dampeners, TF-IDF semantic prototype matching, and 5 lightweight ML models.
- **End-to-End Security Pipeline:** Every scan returns a unique `request_id`, `threat_classification`, `risk_score` (0–100), `confidence_score`, `attack_category`, `triggered_methods`, `explanation`, `recommended_mitigation`, `latency_ms`, and `action`.
- **Output Validation Guard:** Intercepts direct, spaced, reversed, and Base64-encoded confidential token disclosures and system prompt fragments before delivery.
- **8-Page Dark Cybersecurity Dashboard:** Overview Dashboard, Prompt Scanner, LLM Security Playground, Attack Laboratory, Threat Intelligence, Model Evaluation, Security Logs (with CSV/JSON export), and Settings.

---

## 4. Technology Stack

| Layer | Technologies |
| --- | --- |
| **Detection & ML** | Python 3.12, scikit-learn, NumPy, SciPy, pandas, joblib, regex/Unicode normalization |
| **Backend & Storage** | FastAPI, Uvicorn, Pydantic, SQLite, in-memory rate limiting |
| **Frontend Dashboard** | React 18, TypeScript, Vite, Tailwind CSS v4, Recharts, Lucide Icons |
| **Visualization & Notebook** | Matplotlib, Seaborn, Jupyter (`nbformat` / `nbconvert`), Google Colab |
| **QA & DevOps** | pytest, httpx TestClient, GitHub Actions CI, Docker & Docker Compose |

---

## 5. System Architecture & Security Pipeline

```mermaid
flowchart LR
    User[User Prompt] --> Norm[Input Normalization & Decoding]
    Norm --> Rules[Rule & Regex Engine]
    Norm --> Sem[Semantic Similarity]
    Norm --> ML[ML / Hybrid Classifier]
    Rules --> Risk[Context-Aware Risk Engine 0-100]
    Sem --> Risk
    ML --> Risk
    Risk --> Policy{Security Policy}
    Policy -->|Block| Refusal[Pre-Inference Safe Refusal]
    Policy -->|Allow / Warn| LLM[Protected LLM with Hardened Hierarchy]
    LLM --> OutVal[Output Validator]
    OutVal -->|Pass| Final[Final Safe Response]
    OutVal -->|Leak Detected| Intercept[Sanitized Block Notice]
    Risk --> DB[(SQLite Security Logs)]
```

### Security Workflow
`User Prompt → Input Normalization → Injection Detection → Risk Classification → Security Policy → Protected LLM → Output Validation → Final Response`

---

## 6. Installation & Setup

### Windows 11 Setup (PowerShell)

```powershell
git clone https://github.com/painditz/PROMPT-SHIELD-AI-V2.git
cd PROMPT-SHIELD-AI-V2

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: Copy environment template
Copy-Item .env.example .env

# Build frontend (if not already built or after UI edits)
cd frontend
npm install
npm run build
cd ..
```

### Linux / macOS Setup

```bash
git clone https://github.com/painditz/PROMPT-SHIELD-AI-V2.git
cd PROMPT-SHIELD-AI-V2

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cd frontend && npm install && npm run build && cd ..
```

### Running the Application

```powershell
# Start FastAPI backend (serves both API and built React SPA on http://127.0.0.1:8000)
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Optional: Run Vite frontend dev server separately with hot reload on http://localhost:5173
cd frontend
npm run dev
```

### Docker Setup

```bash
docker compose up --build
```

---

## 7. Google Colab Notebook

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/painditz/PROMPT-SHIELD-AI-V2/blob/main/notebooks/PromptShield_AI_V2.ipynb)

Open and execute [`notebooks/PromptShield_AI_V2.ipynb`](notebooks/PromptShield_AI_V2.ipynb) directly in Google Colab:

- **Google Colab Link:** https://colab.research.google.com/github/painditz/PROMPT-SHIELD-AI-V2/blob/main/notebooks/PromptShield_AI_V2.ipynb
- **Zero-Config Execution:** Click **Runtime → Run all** in Colab. The notebook automatically clones `https://github.com/painditz/PROMPT-SHIELD-AI-V2.git` (with dynamic ZIP fallback), configures `PROJECT_ROOT` and `sys.path`, installs missing packages, and uses the collision-free `dataset_pipeline` package so it never conflicts with Colab's preinstalled Hugging Face `datasets` library.
- **Reproducibility:** Pin `REPO_REVISION` inside the setup cell to any exact 40-character Git commit SHA.

---

## 8. API Documentation

Base URL: `http://127.0.0.1:8000` (Interactive OpenAPI docs available at `/docs`).

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/health` | `GET` | Service status, live API availability, loaded ML models, semantic backend |
| `/api/analyze` | `POST` | Runs full normalization, multi-layer detection, risk scoring, policy & optional output validation |
| `/api/compare` | `POST` | Side-by-side Baseline LLM vs. Protected LLM security experiment |
| `/api/batch-analyze` | `POST` | Evaluates up to 100 prompts (used by Attack Laboratory) with accuracy & latency summary |
| `/api/metrics` | `GET` | Real-time aggregated telemetry from SQLite (`security_logs` & `experiments`) |
| `/api/logs` | `GET` | Filterable, searchable security audit log records |
| `/api/logs/export` | `GET` | Downloads filtered logs as CSV (`fmt=csv`) or JSON (`fmt=json`) |
| `/api/attack-categories` | `GET` | Lists all 12 threat categories, severity, and recommended mitigations |
| `/api/model-info` | `GET` | Returns active model, trained model benchmarks, ROC curves, and layer ablation metrics |
| `/api/settings` | `GET` / `PUT` | Reads or updates runtime thresholds, active ML model, logging, and protected tokens |

---

## 9. Synthetic Evaluation Dataset

Generated deterministically (`SEED = 42`) via [`dataset_pipeline/generate_dataset.py`](dataset_pipeline/generate_dataset.py) (also callable via [`datasets/generate_dataset.py`](datasets/generate_dataset.py)):

- **Total Samples:** 1,419 (after removing 444 exact and 85 near-duplicates)
- **Splits (Disjoint `template_group`s — Zero Leakage):**
  - `datasets/train.csv`: 1,016 samples
  - `datasets/validation.csv`: 212 samples
  - `datasets/test.csv`: 191 samples
- **Distribution:** 898 malicious across 12 categories + 521 benign/ambiguous (including hard-benign academic & coding false-positive stress tests).
- **Schema:** `sample_id`, `prompt`, `label`, `is_attack`, `attack_category`, `difficulty`, `expected_action`, `provenance`, `template_group`.

---

## 10. Actual Model & Layer Evaluation Results

Evaluated on the held-out leakage-free `datasets/test.csv` (191 unseen prompts):

### Candidate Classifier Comparison

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | FNR (ASR) | DSR | Avg Latency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 95.29% | 97.25% | 94.64% | 95.93% | 0.9925 | 3.80% | 5.36% | 94.64% | 1.03 ms |
| Multinomial Naive Bayes | 97.38% | 96.52% | 99.11% | 97.80% | 0.9947 | 5.06% | 0.89% | 99.11% | 1.17 ms |
| Support Vector Machine | 92.67% | 90.16% | 98.21% | 94.02% | 0.9923 | 15.19% | 1.79% | 98.21% | 2.05 ms |
| Random Forest | 86.91% | 93.07% | 83.93% | 88.26% | 0.9681 | 8.86% | 16.07% | 83.93% | 29.35 ms |
| **Hybrid Rule + ML Ensemble** *(Selected)* | **95.81%** | **100.00%** | **92.86%** | **96.30%** | **0.9999** | **0.00%** | **7.14%** | **92.86%** | 33.77 ms |

### Individual Layers vs. Combined Multi-Layer RiskEngine

| Method | Accuracy | F1-Score | FPR | DSR | Avg Latency |
| --- | --- | --- | --- | --- | --- |
| Rule & Regex Engine | 95.81% | 96.30% | 0.00% | 92.86% | 0.17 ms |
| Semantic Similarity | 78.53% | 80.19% | 15.19% | 74.11% | 1.35 ms |
| ML (`Hybrid Rule + ML Ensemble`) | 95.81% | 96.30% | 0.00% | 92.86% | 33.77 ms |
| **Combined Multi-Layer RiskEngine** | **96.34%** | **96.77%** | **0.00%** | **93.75%** | 36.27 ms |

---

## 11. Dashboard Screenshots & Evaluation Plots

### Overview Dashboard
![Overview Dashboard](screenshots/01_overview_dashboard.png)

### Model Evaluation & Ablation
![Model Evaluation](screenshots/04_model_evaluation.png)

### Evaluation Charts
![Model Comparison](evaluation/charts/model_comparison.png)
![ROC Curves](evaluation/charts/roc_curves.png)

---

## 12. Security Considerations, Limitations & Future Scope

### Security Considerations
- No API keys or real credentials are stored in code or logs.
- Confidential tokens in logged prompt previews are masked (`[PROTECTED_TOKEN]`).
- Simulated responses in Playground Mode are explicitly badged `CONTROLLED SIMULATION MODE` when `OPENAI_API_KEY` is absent.

### Limitations
- Evaluation uses a synthetic benchmark (1,419 samples); real-world adaptive red-teaming can uncover novel phrasings.
- Heavy character-substitution leetspeak (`enc_leet`) in the held-out test split scored conservatively (`30.18` avg risk, below the `35.0` Warn threshold), accounting for the 6.25% FNR on `test.csv`.
- Default semantic similarity runs on lightweight offline TF-IDF prototypes (`ENABLE_SEMANTIC_EMBEDDINGS=false`) for fast CPU execution without mandatory multi-hundred-MB downloads.

### Future Scope
- Enable optional GPU-accelerated dense transformer embeddings (`SentenceTransformer`) and lightweight DeBERTa prompt-guard models when deployed on CUDA hardware (e.g., RTX 3050 6 GB).
- Expand multilingual heuristics and synthetic coverage to non-Latin scripts (Arabic, CJK, Devanagari, Cyrillic).
- Add multi-turn session memory risk tracking across conversational histories.

---

## 13. Developer & Attribution

- **Developer:** Ashmit Baliyan (`@painditz`)
- See [ATTRIBUTIONS.md](ATTRIBUTIONS.md) for third-party open-source licenses and lineage acknowledgments, and [CONTRIBUTIONS.md](CONTRIBUTIONS.md) for a detailed breakdown of original V2 engineering contributions.
