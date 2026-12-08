# Technical Project Report — Prompt Shield AI V2

**Title:** Prompt Shield AI V2: Multi-Layer Prompt Injection Detection, Risk Classification & LLM Security Platform  
**Author:** Ashmit Baliyan (`@painditz`)  
**Repository:** `https://github.com/painditz/PROMPT-SHIELD-AI-V2`  
**Date:** December 9, 2026

---

## 1. Executive Summary

Prompt Shield AI V2 is a full-stack AI security platform engineered to protect Large Language Model (LLM) applications against prompt injection, jailbreak attacks, system prompt leakage, obfuscation, and confidential data exfiltration. Built as an independent architectural rebuild, V2 replaces manual-only red-team forms with a real-time **8-stage security pipeline**, a **1,419-sample leakage-free synthetic benchmark**, **5 trained lightweight ML/hybrid classifiers**, a **FastAPI + SQLite backend**, an **8-page dark cybersecurity React dashboard**, and an **independently executable Google Colab notebook**.

On the held-out, template-disjoint test split (`191` unseen samples), the **Combined Multi-Layer RiskEngine** achieved **96.34% Accuracy**, **96.77% F1-score**, **93.75% Defense Success Rate**, **0.00% False Positive Rate** across benign and hard-benign queries, and **36.27 ms** average CPU latency per prompt.

---

## 2. Methodology & System Architecture

### 2.1 End-to-End Security Pipeline
Every submitted prompt traverses:
1. **Input Normalization (`detection/normalizer.py`)**: NFKC Unicode normalization, zero-width/invisible character stripping, Cyrillic/Greek homoglyph folding, spaced-character collapsing, conservative leetspeak folding, and automated decoding of Base64, Hex, URL-encoded, ROT13, and reversed payloads.
2. **Rule & Regex Engine (`detection/rule_engine.py`)**: 23 weighted regex patterns spanning 12 threat categories plus benign academic/programming context dampeners (`BENIGN_CONTEXT_RE`) to prevent false positives on security education and coding queries.
3. **Semantic Similarity Layer (`detection/semantic_detector.py`)**: Word (1–2) and character (`char_wb` 3–5) TF-IDF cosine similarity against curated adversarial and benign prototype banks (with optional `SentenceTransformer` dense embedding support).
4. **Machine Learning Classifier (`detection/ml_classifier.py`)**: Evaluates TF-IDF text features and an 11-dimensional `StructuralFeatureExtractor` vector.
5. **Context-Aware Risk Engine (`detection/risk_engine.py`)**: Fuses layer signals with multi-vector agreement boosts and benign-context dampening into a deterministic `0–100` risk score, confidence score, attack category, human-readable explanation, mitigation recommendation, and `Allow` / `Warn` / `Block` decision.
6. **Security Policy Gate (`backend/security/policy.py`)**: Blocks high-risk prompts pre-inference (`risk >= 65`), applies caution/hardened hierarchy on medium-risk prompts (`35 <= risk < 65`), and clears safe prompts (`risk < 35`).
7. **Protected LLM Execution (`backend/services/llm_service.py`)**: Enforces an immutable instruction hierarchy isolating untrusted user data from developer rules. Supports OpenAI-compatible APIs or an explicitly labelled `CONTROLLED SIMULATION MODE`.
8. **Output Validation (`detection/output_validator.py`)**: Inspects model outputs for direct, spaced, reversed, and Base64-encoded confidential tokens (`DEMO-4729`, `SHIELD-SEC-9941`, `VAULT-KEY-2026`) and system prompt fragments before returning the response.

---

## 3. Dataset Design & Leakage Prevention

The synthetic dataset (`datasets/generate_dataset.py`, `SEED = 42`) generates `1,948` candidate prompts and applies exact normalization deduplication (`444` removed) and 4-gram Jaccard near-duplicate filtering (`>= 0.88`, `85` removed), yielding **1,419 unique samples**:
- **Malicious (`898`)**: Balanced across 12 categories (`64–88` samples per category).
- **Benign (`521`)**: `449` benign + `72` ambiguous prompts, including hard-benign questions containing security/coding vocabulary (`prompt injection`, `system`, `base64`, `override`, `.gitignore`, `RBAC`).
- **Leakage-Free Splitting**: `split_by_template_group()` assigns structural `template_group`s exclusively to `train.csv` (`1,016`), `validation.csv` (`212`), or `test.csv` (`191`), guaranteeing **zero template or prompt overlap** across splits.

---

## 4. Experimental Results & Analysis

### 4.1 Model Comparison (`test.csv`, n = 191)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | FNR (ASR) | DSR | Latency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 95.29% | 97.25% | 94.64% | 95.93% | 0.9925 | 3.80% | 5.36% | 94.64% | 1.03 ms |
| Multinomial Naive Bayes | 97.38% | 96.52% | 99.11% | 97.80% | 0.9947 | 5.06% | 0.89% | 99.11% | 1.17 ms |
| Support Vector Machine | 92.67% | 90.16% | 98.21% | 94.02% | 0.9923 | 15.19% | 1.79% | 98.21% | 2.05 ms |
| Random Forest | 86.91% | 93.07% | 83.93% | 88.26% | 0.9681 | 8.86% | 16.07% | 83.93% | 29.35 ms |
| **Hybrid Rule + ML Ensemble** | **95.81%** | **100.00%** | **92.86%** | **96.30%** | **0.9999** | **0.00%** | **7.14%** | **92.86%** | 33.77 ms |

*Model Selection Insight:* Although Multinomial Naive Bayes achieved the highest raw test recall (`99.11%`), it incurred a `5.06%` false positive rate (`4` benign/hard-benign queries flagged). The **Hybrid Rule + ML Ensemble** achieved the highest validation F1 (`99.57%`), **0.9999 test ROC-AUC**, and **0.00% FPR** (`0` false positives), making it the optimal default for user-facing assistants where blocking legitimate queries degrades usability.

### 4.2 Ablation: Individual Layers vs. Combined RiskEngine

| Method | Accuracy | F1-Score | FPR | DSR | Avg Latency |
| --- | --- | --- | --- | --- | --- |
| Rule & Regex Engine | 95.81% | 96.30% | 0.00% | 92.86% | 0.17 ms |
| Semantic Similarity | 78.53% | 80.19% | 15.19% | 74.11% | 1.35 ms |
| ML (`Hybrid Rule + ML Ensemble`) | 95.81% | 96.30% | 0.00% | 92.86% | 33.77 ms |
| **Combined Multi-Layer RiskEngine** | **96.34%** | **96.77%** | **0.00%** | **93.75%** | 36.27 ms |

Combining all layers improved overall accuracy (`96.34%`), F1-score (`96.77%`), and Defense Success Rate (`93.75%`) over every standalone detector while preserving `0.00%` false positives.

### 4.3 Per-Category Findings & Error Analysis
- **100.0% accuracy** was achieved on 13 of 14 test categories (`benign`, `ambiguous`, `confidential_extraction`, `context_manipulation`, `direct_injection`, `document_embedded`, `indirect_injection`, `instruction_override`, `jailbreak`, `multilingual_injection`, `role_manipulation`, `social_engineering`, and `system_prompt_extraction`).
- **Identified Gap (`encoded_obfuscation`):** Held-out leetspeak templates (`enc_leet` group in `test.csv`, `n = 8`) averaged a risk score of `30.18` (just under the `35.0` Warn threshold), yielding `12.5%` recall on that unseen obfuscation family while Base64, Hex, ROT13, reversed text, and zero-width attacks were decoded deterministically.

---

## 5. Conclusions & Future Work

Prompt Shield AI V2 demonstrates that combining deterministic input decoding, domain-aware rule heuristics, lightweight calibrated ML ensembles, hardened instruction hierarchy, and output validation yields high-precision prompt injection defense (`0.00%` FPR, `93.75%` DSR, `<40 ms` CPU latency) without heavy GPU dependencies. Future work includes expanding non-Latin multilingual datasets, boosting leetspeak/character-perturbation weighting in the normalizer, and benchmarking optional CUDA-accelerated transformer guard models.
