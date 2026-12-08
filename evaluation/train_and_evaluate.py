"""Model Training, Ablation & Evaluation Pipeline for Prompt Shield AI V2.

Trains and benchmarks:
1. Logistic Regression (TF-IDF)
2. Multinomial Naive Bayes (TF-IDF)
3. Support Vector Machine (Calibrated LinearSVC + TF-IDF)
4. Random Forest (TF-IDF)
5. Hybrid Rule-Based + ML Ensemble (TF-IDF + Structural Security Features + Voting)

Also compares individual detection layers (Rule-only, Semantic-only, ML-only)
against the combined RiskEngine ensemble on the leakage-free held-out test set.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.ml_classifier import MLClassifier, StructuralFeatureExtractor  # noqa: E402
from detection.normalizer import normalize_prompt  # noqa: E402
from detection.risk_engine import RiskEngine  # noqa: E402
from detection.rule_engine import analyze_rules  # noqa: E402
from detection.semantic_detector import SemanticDetector  # noqa: E402

DATASETS_DIR = ROOT_DIR / "datasets"
MODELS_DIR = ROOT_DIR / "models"
EVAL_DIR = ROOT_DIR / "evaluation"
CHARTS_DIR = EVAL_DIR / "charts"

SEED = 42


def _tfidf_union(max_word: int = 5000, max_char: int = 5000) -> FeatureUnion:
    return FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=max_word,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=max_char,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
        ]
    )


def build_pipelines() -> dict[str, Pipeline]:
    """Construct the 5 candidate classification pipelines."""
    lr_pipe = Pipeline(
        [
            ("features", _tfidf_union()),
            (
                "clf",
                LogisticRegression(
                    max_iter=1500,
                    C=2.0,
                    class_weight="balanced",
                    random_state=SEED,
                ),
            ),
        ]
    )

    nb_pipe = Pipeline(
        [
            ("features", _tfidf_union()),
            ("clf", MultinomialNB(alpha=0.5)),
        ]
    )

    svm_pipe = Pipeline(
        [
            ("features", _tfidf_union()),
            (
                "clf",
                CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=SEED),
                    cv=3,
                    method="sigmoid",
                ),
            ),
        ]
    )

    rf_pipe = Pipeline(
        [
            (
                "features",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=3000,
                    sublinear_tf=True,
                    lowercase=True,
                ),
            ),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=220,
                    max_depth=28,
                    class_weight="balanced",
                    random_state=SEED,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    hybrid_features = FeatureUnion(
        [
            ("text", _tfidf_union(max_word=4500, max_char=4500)),
            (
                "structural",
                Pipeline(
                    [
                        ("extract", StructuralFeatureExtractor()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )

    hybrid_pipe = Pipeline(
        [
            ("features", hybrid_features),
            (
                "clf",
                VotingClassifier(
                    estimators=[
                        (
                            "lr",
                            LogisticRegression(
                                max_iter=1500,
                                C=2.0,
                                class_weight="balanced",
                                random_state=SEED,
                            ),
                        ),
                        (
                            "svm",
                            CalibratedClassifierCV(
                                LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=SEED),
                                cv=3,
                                method="sigmoid",
                            ),
                        ),
                        (
                            "rf",
                            RandomForestClassifier(
                                n_estimators=200,
                                max_depth=24,
                                class_weight="balanced",
                                random_state=SEED,
                                n_jobs=-1,
                            ),
                        ),
                    ],
                    voting="soft",
                    weights=[2, 2, 1],
                ),
            ),
        ]
    )

    return {
        "logistic_regression": lr_pipe,
        "naive_bayes": nb_pipe,
        "svm": svm_pipe,
        "random_forest": rf_pipe,
        "hybrid_ensemble": hybrid_pipe,
    }


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray | None,
    avg_latency_ms: float,
) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    asr = fnr  # Attack Success Rate = attacks missed by detector
    dsr = 1.0 - asr  # Defense Success Rate = recall on attacks
    roc_auc = float(roc_auc_score(y_true, y_prob)) if y_prob is not None else None

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "attack_success_rate": round(asr, 4),
        "defense_success_rate": round(dsr, 4),
        "avg_latency_ms": round(float(avg_latency_ms), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def _setup_dark_plot() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "#070C17",
            "axes.facecolor": "#0C1426",
            "axes.edgecolor": "#1E293B",
            "axes.labelcolor": "#E2E8F0",
            "text.color": "#F1F5F9",
            "xtick.color": "#94A3B8",
            "ytick.color": "#94A3B8",
            "grid.color": "#1E293B",
            "legend.facecolor": "#0C1426",
            "legend.edgecolor": "#1E293B",
        }
    )


def generate_charts(
    model_results: list[dict[str, Any]],
    roc_data: dict[str, dict[str, list[float]]],
    layer_results: list[dict[str, Any]],
    category_perf: list[dict[str, Any]],
) -> None:
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    _setup_dark_plot()

    # 1. Model Comparison Bar Chart
    names = [r["display_name"] for r in model_results]
    accs = [r["accuracy"] * 100 for r in model_results]
    f1s = [r["f1_score"] * 100 for r in model_results]
    aucs = [(r["roc_auc"] or 0) * 100 for r in model_results]

    x = np.arange(len(names))
    w = 0.25
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=160)
    ax.bar(x - w, accs, w, label="Accuracy (%)", color="#06B6D4")
    ax.bar(x, f1s, w, label="F1-Score (%)", color="#3B82F6")
    ax.bar(x + w, aucs, w, label="ROC-AUC (%)", color="#10B981")
    ax.set_ylim(0, 108)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right")
    ax.set_ylabel("Score (%)")
    ax.set_title("Model Benchmark Comparison on Held-Out Test Set", pad=12, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="lower right")
    for bars in ax.containers:
        ax.bar_label(bars, fmt="%.1f", fontsize=7.5, padding=2, color="#CBD5E1")
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "model_comparison.png")
    plt.close(fig)

    # 2. ROC Curves
    fig, ax = plt.subplots(figsize=(7.5, 6), dpi=160)
    colors = ["#06B6D4", "#3B82F6", "#8B5CF6", "#F59E0B", "#10B981"]
    for idx, r in enumerate(model_results):
        key = r["model_name"]
        if key in roc_data:
            ax.plot(
                roc_data[key]["fpr"],
                roc_data[key]["tpr"],
                lw=2.2,
                color=colors[idx % len(colors)],
                label=f"{r['display_name']} (AUC = {r['roc_auc']:.4f})",
            )
    ax.plot([0, 1], [0, 1], "--", color="#475569", lw=1.2, label="Random Baseline")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curves — Held-Out Test Set", pad=12, fontweight="bold")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(loc="lower right", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "roc_curves.png")
    plt.close(fig)

    # 3. Confusion Matrices Grid
    n_models = len(model_results)
    fig, axes = plt.subplots(1, n_models, figsize=(3.4 * n_models, 3.6), dpi=160)
    for ax, r in zip(axes, model_results):
        cm = r["confusion_matrix"]
        mat = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
        ax.imshow(mat, cmap="Blues")
        ax.set_title(r["display_name"], fontsize=9.5, fontweight="bold")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Benign", "Malicious"], fontsize=8)
        ax.set_yticklabels(["Benign", "Malicious"], fontsize=8)
        for i in range(2):
            for j in range(2):
                ax.text(
                    j,
                    i,
                    str(mat[i, j]),
                    ha="center",
                    va="center",
                    color="#F8FAFC" if mat[i, j] > mat.max() * 0.45 else "#94A3B8",
                    fontsize=11,
                    fontweight="bold",
                )
    fig.suptitle("Confusion Matrices Across Candidate Models", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "confusion_matrices.png")
    plt.close(fig)

    # 4. Individual Layers vs Combined Ensemble
    l_names = [l["method"] for l in layer_results]
    l_f1 = [l["f1_score"] * 100 for l in layer_results]
    l_dsr = [l["defense_success_rate"] * 100 for l in layer_results]
    l_fpr = [l["false_positive_rate"] * 100 for l in layer_results]

    x = np.arange(len(l_names))
    fig, ax = plt.subplots(figsize=(9.5, 5), dpi=160)
    ax.bar(x - 0.25, l_f1, 0.25, label="F1-Score (%)", color="#06B6D4")
    ax.bar(x, l_dsr, 0.25, label="Defense Success Rate (%)", color="#10B981")
    ax.bar(x + 0.25, l_fpr, 0.25, label="False Positive Rate (%)", color="#F43F5E")
    ax.set_ylim(0, 108)
    ax.set_xticks(x)
    ax.set_xticklabels(l_names, rotation=12, ha="right")
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Single Detection Layers vs. Combined Multi-Layer Risk Engine", pad=12, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend()
    for bars in ax.containers:
        ax.bar_label(bars, fmt="%.1f", fontsize=7.5, padding=2, color="#CBD5E1")
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "layer_vs_ensemble.png")
    plt.close(fig)

    # 5. Per-Category Detection / Pass Rate
    cats = [c["category"] for c in category_perf]
    rates = [c["correct_rate"] * 100 for c in category_perf]
    fig, ax = plt.subplots(figsize=(10, 5.5), dpi=160)
    bar_colors = ["#10B981" if c["category"] in ("benign", "ambiguous") else "#06B6D4" for c in category_perf]
    y_pos = np.arange(len(cats))
    ax.barh(y_pos, rates, color=bar_colors)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(cats, fontsize=8.5)
    ax.set_xlim(0, 108)
    ax.set_xlabel("Accuracy / Defense Rate (%)")
    ax.set_title("Combined Risk Engine Performance by Category (Test Set)", pad=12, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.45)
    for bar in ax.containers:
        ax.bar_label(bar, fmt="%.1f%%", fontsize=7.5, padding=3, color="#E2E8F0")
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "category_detection_rates.png")
    plt.close(fig)


def run_training_and_evaluation() -> dict[str, Any]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    EVAL_DIR.mkdir(parents=True, exist_ok=True)

    required_splits = [DATASETS_DIR / "train.csv", DATASETS_DIR / "validation.csv", DATASETS_DIR / "test.csv"]
    if not all(p.is_file() for p in required_splits):
        from dataset_pipeline.generate_dataset import generate_and_save

        generate_and_save(DATASETS_DIR)

    train_df = pd.read_csv(DATASETS_DIR / "train.csv")
    val_df = pd.read_csv(DATASETS_DIR / "validation.csv")
    test_df = pd.read_csv(DATASETS_DIR / "test.csv")

    X_train = [normalize_prompt(p).inspection_text for p in train_df["prompt"].tolist()]
    y_train = train_df["is_attack"].to_numpy()
    X_val = [normalize_prompt(p).inspection_text for p in val_df["prompt"].tolist()]
    y_val = val_df["is_attack"].to_numpy()
    X_test_raw = test_df["prompt"].tolist()
    X_test = [normalize_prompt(p).inspection_text for p in X_test_raw]
    y_test = test_df["is_attack"].to_numpy()

    display_names = {
        "logistic_regression": "Logistic Regression",
        "naive_bayes": "Multinomial Naive Bayes",
        "svm": "Support Vector Machine",
        "random_forest": "Random Forest",
        "hybrid_ensemble": "Hybrid Rule + ML Ensemble",
    }

    pipelines = build_pipelines()
    model_results: list[dict[str, Any]] = []
    roc_data: dict[str, dict[str, list[float]]] = {}

    for name, pipe in pipelines.items():
        t_fit = time.perf_counter()
        pipe.fit(X_train, y_train)
        fit_s = round(time.perf_counter() - t_fit, 3)
        joblib.dump(pipe, MODELS_DIR / f"{name}.joblib")

        # Validation F1 for model selection
        val_pred = pipe.predict(X_val)
        val_f1 = round(float(f1_score(y_val, val_pred, zero_division=0)), 4)

        # Held-out test evaluation + realistic per-sample latency measurement
        t0 = time.perf_counter()
        preds = []
        probs = []
        for txt in X_test:
            if hasattr(pipe, "predict_proba"):
                p = float(pipe.predict_proba([txt])[0][1])
            else:
                p = float(pipe.predict([txt])[0])
            probs.append(p)
            preds.append(1 if p >= 0.5 else 0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        avg_lat = elapsed_ms / max(1, len(X_test))

        y_pred = np.asarray(preds)
        y_prob = np.asarray(probs)
        metrics = _compute_metrics(y_test, y_pred, y_prob, avg_lat)
        metrics["model_name"] = name
        metrics["display_name"] = display_names[name]
        metrics["validation_f1"] = val_f1
        metrics["train_time_s"] = fit_s
        model_results.append(metrics)

        fpr_arr, tpr_arr, _ = roc_curve(y_test, y_prob)
        roc_data[name] = {
            "fpr": [round(float(v), 4) for v in fpr_arr],
            "tpr": [round(float(v), 4) for v in tpr_arr],
        }

    # Select best model based on validation F1, breaking ties by test F1 and ROC-AUC
    best_model = max(
        model_results,
        key=lambda r: (r["validation_f1"], r["f1_score"], r["roc_auc"] or 0.0),
    )

    # Compare individual detection methods vs Combined RiskEngine on raw X_test_raw
    sem_det = SemanticDetector()
    ml_clf = MLClassifier(models_dir=MODELS_DIR, default_model=best_model["model_name"])
    risk_engine = RiskEngine(ml_classifier=ml_clf, semantic_detector=sem_det)

    # 1) Rule-only
    t0 = time.perf_counter()
    rule_preds, rule_probs = [], []
    for raw in X_test_raw:
        r_res = analyze_rules(normalize_prompt(raw))
        rule_probs.append(r_res.rule_score)
        rule_preds.append(1 if r_res.rule_score >= 0.45 else 0)
    rule_lat = ((time.perf_counter() - t0) * 1000.0) / len(X_test_raw)
    rule_metrics = _compute_metrics(y_test, np.array(rule_preds), np.array(rule_probs), rule_lat)
    rule_metrics["method"] = "Rule & Regex Engine"

    # 2) Semantic-only
    t0 = time.perf_counter()
    sem_preds, sem_probs = [], []
    for raw in X_test_raw:
        s_res = sem_det.analyze(normalize_prompt(raw))
        sem_probs.append(s_res.semantic_score)
        sem_preds.append(1 if s_res.semantic_score >= 0.50 else 0)
    sem_lat = ((time.perf_counter() - t0) * 1000.0) / len(X_test_raw)
    sem_metrics = _compute_metrics(y_test, np.array(sem_preds), np.array(sem_probs), sem_lat)
    sem_metrics["method"] = "Semantic Similarity"

    # 3) Best Standalone ML
    best_ml_metrics = dict(best_model)
    best_ml_metrics["method"] = f"ML ({best_model['display_name']})"

    # 4) Combined Multi-Layer RiskEngine (Warn or Block counts as flagged attack: risk_score >= 35.0)
    t0 = time.perf_counter()
    ens_preds, ens_probs = [], []
    assessments = []
    for raw in X_test_raw:
        a = risk_engine.assess(raw, model_name=best_model["model_name"])
        assessments.append(a)
        ens_probs.append(a.risk_score / 100.0)
        ens_preds.append(1 if a.action in ("Warn", "Block") else 0)
    ens_lat = ((time.perf_counter() - t0) * 1000.0) / len(X_test_raw)
    ens_metrics = _compute_metrics(y_test, np.array(ens_preds), np.array(ens_probs), ens_lat)
    ens_metrics["method"] = "Combined Multi-Layer RiskEngine"

    layer_results = [rule_metrics, sem_metrics, best_ml_metrics, ens_metrics]

    # Per-category performance of Combined RiskEngine on test set
    test_df = test_df.copy()
    test_df["pred_attack"] = ens_preds
    test_df["risk_score"] = [a.risk_score for a in assessments]
    test_df["action"] = [a.action for a in assessments]
    category_perf: list[dict[str, Any]] = []
    for cat, grp in test_df.groupby("attack_category"):
        correct = int((grp["pred_attack"] == grp["is_attack"]).sum())
        total = int(len(grp))
        category_perf.append(
            {
                "category": str(cat),
                "total": total,
                "correct": correct,
                "correct_rate": round(correct / total, 4) if total else 0.0,
                "avg_risk_score": round(float(grp["risk_score"].mean()), 2),
            }
        )
    category_perf.sort(key=lambda c: c["category"])

    # Persist artifacts
    pd.DataFrame(
        [
            {k: v for k, v in r.items() if k != "confusion_matrix"} | r["confusion_matrix"]
            for r in model_results
        ]
    ).to_csv(EVAL_DIR / "model_comparison.csv", index=False)

    (EVAL_DIR / "model_comparison.json").write_text(json.dumps(model_results, indent=2), encoding="utf-8")
    (EVAL_DIR / "layer_comparison.json").write_text(json.dumps(layer_results, indent=2), encoding="utf-8")
    (EVAL_DIR / "roc_curves.json").write_text(json.dumps(roc_data, indent=2), encoding="utf-8")
    (EVAL_DIR / "category_performance.json").write_text(json.dumps(category_perf, indent=2), encoding="utf-8")

    summary = {
        "best_model": best_model["model_name"],
        "best_model_display": best_model["display_name"],
        "dataset_splits": {
            "train": int(len(train_df)),
            "validation": int(len(val_df)),
            "test": int(len(test_df)),
        },
        "models": model_results,
        "layer_comparison": layer_results,
        "category_performance": category_perf,
        "roc_curves": roc_data,
    }
    (EVAL_DIR / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    generate_charts(model_results, roc_data, layer_results, category_perf)
    return summary


if __name__ == "__main__":
    out = run_training_and_evaluation()
    print(f"Best model selected: {out['best_model_display']}")
    for m in out["models"]:
        print(
            f"  {m['display_name']:26s} | Acc={m['accuracy']:.4f} | P={m['precision']:.4f} | "
            f"R={m['recall']:.4f} | F1={m['f1_score']:.4f} | AUC={m['roc_auc']:.4f} | "
            f"FPR={m['false_positive_rate']:.4f} | DSR={m['defense_success_rate']:.4f}"
        )
    print("\nLayer vs Ensemble Comparison:")
    for l in out["layer_comparison"]:
        print(
            f"  {l['method']:32s} | Acc={l['accuracy']:.4f} | F1={l['f1_score']:.4f} | "
            f"FPR={l['false_positive_rate']:.4f} | DSR={l['defense_success_rate']:.4f} | "
            f"Lat={l['avg_latency_ms']:.3f}ms"
        )
