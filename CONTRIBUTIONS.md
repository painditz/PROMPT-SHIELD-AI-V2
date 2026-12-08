# Developer & Contributions

**Project:** Prompt Shield AI V2  
**Author & Lead Developer:** Ashmit Baliyan  
**GitHub:** [@painditz](https://github.com/painditz)  
**Repository:** [PROMPT-SHIELD-AI-V2](https://github.com/painditz/PROMPT-SHIELD-AI-V2)

## Original Contributions in V2

1. **Multi-Layer Detection Engine (`detection/`):**
   - Unicode/homoglyph/zero-width normalization and multi-encoding decoder (Base64, Hex, URL, ROT13, Unicode escapes) in `detection/normalizer.py`.
   - Comprehensive 12-category rule & structural pattern engine with academic/benign context dampeners in `detection/rule_engine.py`.
   - TF-IDF n-gram semantic prototype similarity detector with optional SentenceTransformer fallback in `detection/semantic_detector.py`.
   - Scikit-learn ML inference wrapper supporting 5 lightweight models including a Hybrid TF-IDF + Structural Feature ensemble in `detection/ml_classifier.py`.
   - Context-aware ensemble risk scoring (0–100), decision explanations, and mitigation generator in `detection/risk_engine.py`.
   - Output validation & confidential token leak prevention in `detection/output_validator.py`.

2. **Leakage-Free Synthetic Dataset (`datasets/`):**
   - Reproducible generator (`seed=42`) producing ~1,600+ deduplicated samples across 12 attack categories, benign queries, ambiguous cases, and hard benign negatives, with template-group disjoint train/validation/test splits.

3. **ML Training & Evaluation Suite (`evaluation/`):**
   - Head-to-head training and benchmark comparison across Logistic Regression, Multinomial Naive Bayes, Linear SVM, Random Forest, and Hybrid Ensemble, plus individual layer vs. ensemble ablation.

4. **FastAPI Backend & SQLite Telemetry (`backend/`):**
   - RESTful API with rate limiting, structured secret-safe logging, Baseline vs. Protected LLM comparison engine, and SQLite persistence.

5. **Cybersecurity React Dashboard (`frontend/`):**
   - 8-page dark-mode security operations interface with live prompt scanning, LLM playground, attack lab, threat intelligence, model evaluation charts, log explorer with CSV/JSON export, and live settings.

6. **Self-Contained Google Colab Notebook (`notebooks/PromptShield_AI_V2.ipynb`):**
   - Fully reproducible 19-section notebook linked exclusively to `painditz/PROMPT-SHIELD-AI-V2` with dynamic archive root resolution.
