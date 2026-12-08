# Changelog

All notable changes in **Prompt Shield AI V2** are documented in this file.

## [2.0.1] - 2026-12-09

### Fixed
- **Google Colab `ModuleNotFoundError: No module named 'datasets.generate_dataset'`**: Extracted dataset generation into collision-free [`dataset_pipeline/`](dataset_pipeline/generate_dataset.py) package to prevent shadowing by Hugging Face's preinstalled `datasets` package on Colab, while preserving [`datasets/generate_dataset.py`](datasets/generate_dataset.py) as a backward-compatible CLI entrypoint.
- **Package Initialization & Discovery**: Added `__init__.py` files across `dataset_pipeline/`, `datasets/`, `evaluation/`, `backend/*`, `scripts/`, and `tests/`, plus `pyproject.toml`.
- **Idempotent Colab Setup**: Updated [`notebooks/PromptShield_AI_V2.ipynb`](notebooks/PromptShield_AI_V2.ipynb) to automatically clone `painditz/PROMPT-SHIELD-AI-V2` (with dynamic ZIP fallback), configure `PROJECT_ROOT`/`sys.path`, install missing dependencies, and run cleanly across multiple re-executions.
- **Auto-Dataset Generation Guard**: Updated [`evaluation/train_and_evaluate.py`](evaluation/train_and_evaluate.py) to generate splits automatically if CSV files are missing.

## [2.0.0] - 2026-12-09

### Added
- **Independent Architecture**: Rebuilt from the ground up as a modular FastAPI + React + ML security platform in `PROMPT-SHIELD-AI-V2`.
- **Multi-Layer Detection Engine (`detection/`)**: Input normalization & obfuscation decoding, 12-category rule & structural engine, TF-IDF semantic similarity detector, 5 trained ML/hybrid models, ensemble risk engine (0–100), and output validator.
- **Original Synthetic Dataset (`datasets/`)**: Deduplicated, leakage-free train/validation/test splits covering 12 attack categories plus hard benign negatives.
- **Model Evaluation Pipeline (`evaluation/`)**: Real benchmark metrics (Accuracy, Precision, Recall, F1, ROC-AUC, FPR, FNR, ASR, DSR, latency) and generated dark-theme evaluation charts.
- **FastAPI Backend (`backend/`)**: 10+ REST endpoints, SQLite persistence, rate limiting, structured logging, and Baseline vs. Protected LLM comparison (supporting live OpenAI-compatible API or clearly labelled Simulation Mode).
- **Cybersecurity Dashboard (`frontend/`)**: 8-page dark React + Tailwind + Recharts interface (Overview, Prompt Scanner, LLM Playground, Attack Lab, Threat Intelligence, Model Evaluation, Security Logs, Settings).
- **Independent Colab Notebook (`notebooks/PromptShield_AI_V2.ipynb`)**: 19-section executed notebook targeting `painditz/PROMPT-SHIELD-AI-V2` with dynamic ZIP resolution.
- **CI/CD & Containerization**: GitHub Actions workflow, `Dockerfile`, and `docker-compose.yml`.
