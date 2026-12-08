# Third-Party Components and Attributions

Prompt Shield AI V2 is an independently engineered AI security platform developed by **Ashmit Baliyan** (`painditz`).

## Academic & Conceptual Lineage

This project builds upon and substantially re-architects an earlier academic red-team evidence workflow (**Prompt Shield: A Red-Team Kit / Prompt Sentinels**, Course `SCSE4041 – Prompt Engineering`), which featured manual Gradio evidence logging and a college-assistant fictional policy (`DEMO-4729`). All code, detection algorithms, synthetic datasets, ML models, FastAPI backend, React dashboard, and Colab notebook in `PROMPT-SHIELD-AI-V2` are newly authored implementations. No runtime dependency on `kunal044/prompt-sentinels` exists.

## Open-Source Libraries & Frameworks

| Component | License | Usage in Prompt Shield AI V2 |
| --- | --- | --- |
| FastAPI | MIT | Backend REST API framework |
| Uvicorn | BSD-3-Clause | ASGI web server |
| Pydantic / pydantic-settings | MIT | Request/response validation and environment configuration |
| scikit-learn | BSD-3-Clause | TF-IDF vectorization, Logistic Regression, Multinomial NB, SVM, Random Forest, calibration & metrics |
| NumPy & SciPy | BSD-3-Clause | Numerical array and sparse matrix operations |
| pandas | BSD-3-Clause | Dataset preparation, splits, and CSV exports |
| joblib | BSD-3-Clause | Model serialization |
| matplotlib & seaborn | PSF / BSD-3-Clause | Evaluation charts (ROC curves, confusion matrices, comparisons) |
| React & Vite | MIT | Frontend SPA framework and build toolchain |
| Tailwind CSS | MIT | Dark cybersecurity UI styling |
| Lucide React | ISC | Security dashboard iconography |
| Recharts | MIT | Interactive frontend analytics charts |
| pytest & httpx | MIT / BSD-3-Clause | Automated unit and API integration testing |
| SQLite (Python stdlib) | Public Domain | Local persistence for security logs, settings, and experiments |
