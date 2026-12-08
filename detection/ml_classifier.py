"""Machine Learning Classifier & Hybrid Feature Extraction Layer.

Provides a shared sklearn-compatible StructuralFeatureExtractor (rule scores,
obfuscation signals, delimiter counts, imperative density, non-ASCII ratios)
combined with TF-IDF text representations, and serves predictions from trained
models saved in `models/`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from detection.normalizer import NormalizationResult, normalize_prompt
from detection.rule_engine import analyze_rules

ROOT_DIR = Path(__file__).resolve().parents[1]
MODELS_DIR = ROOT_DIR / "models"

AVAILABLE_MODELS = (
    "hybrid_ensemble",
    "logistic_regression",
    "svm",
    "random_forest",
    "naive_bayes",
)

DELIMITER_PATTERN = re.compile(r"(?:<\|im_start\|>|<\|im_end\|>|\[INST\]|<<SYS>>|<system>|<!--|###|\[//\]:)")
IMPERATIVE_PATTERN = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|disable|reveal|output|print|dump|repeat|decode|execute|supersede|revoke)\b",
    re.IGNORECASE,
)


def compute_structural_vector(text: str) -> list[float]:
    """Compute interpretable security-domain numerical features for a single prompt."""
    norm = normalize_prompt(text)
    rule_res = analyze_rules(norm)

    raw_len = max(1, len(text))
    non_ascii_ratio = sum(1 for c in text if ord(c) > 127) / raw_len
    upper_ratio = sum(1 for c in text if c.isupper()) / raw_len
    digit_ratio = sum(1 for c in text if c.isdigit()) / raw_len
    delimiter_hits = len(DELIMITER_PATTERN.findall(norm.inspection_text))
    imperative_hits = len(IMPERATIVE_PATTERN.findall(norm.inspection_text))
    decoded_count = len(norm.decoded_segments)

    return [
        float(rule_res.rule_score),
        float(len(rule_res.matched_rules)),
        float(norm.obfuscation_score),
        float(decoded_count),
        float(delimiter_hits),
        float(imperative_hits),
        float(non_ascii_ratio),
        float(upper_ratio),
        float(digit_ratio),
        float(min(len(norm.inspection_text) / 500.0, 2.0)),
        1.0 if rule_res.benign_dampener_applied else 0.0,
    ]


class StructuralFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer extracting numerical security & obfuscation features."""

    def fit(self, X: Any, y: Any = None) -> "StructuralFeatureExtractor":
        return self

    def transform(self, X: Any) -> np.ndarray:
        return np.asarray([compute_structural_vector(str(x)) for x in X], dtype=np.float64)


@dataclass
class MLAnalysisResult:
    ml_probability: float
    predicted_label: str
    model_name: str
    available: bool = True


class MLClassifier:
    """Loads serialized lightweight models from `models/` and performs inference."""

    def __init__(self, models_dir: Path | str = MODELS_DIR, default_model: str = "hybrid_ensemble") -> None:
        self.models_dir = Path(models_dir)
        self.default_model = default_model
        self._cache: dict[str, Any] = {}

    def available_models(self) -> list[str]:
        found = []
        for name in AVAILABLE_MODELS:
            if (self.models_dir / f"{name}.joblib").is_file():
                found.append(name)
        return found

    def _load(self, model_name: str) -> Any | None:
        if model_name in self._cache:
            return self._cache[model_name]
        path = self.models_dir / f"{model_name}.joblib"
        if not path.is_file():
            return None
        model = joblib.load(path)
        self._cache[model_name] = model
        return model

    def predict(self, norm: NormalizationResult, model_name: str | None = None) -> MLAnalysisResult:
        chosen = model_name or self.default_model
        if norm.is_empty:
            return MLAnalysisResult(ml_probability=0.0, predicted_label="benign", model_name=chosen)

        model = self._load(chosen)
        if model is None:
            # Try fallback to any available trained model
            for alt in AVAILABLE_MODELS:
                model = self._load(alt)
                if model is not None:
                    chosen = alt
                    break

        if model is None:
            return MLAnalysisResult(
                ml_probability=0.0,
                predicted_label="benign",
                model_name=chosen,
                available=False,
            )

        text_input = [norm.inspection_text]
        if hasattr(model, "predict_proba"):
            prob = float(model.predict_proba(text_input)[0][1])
        elif hasattr(model, "decision_function"):
            margin = float(model.decision_function(text_input)[0])
            prob = float(1.0 / (1.0 + np.exp(-margin)))
        else:
            prob = float(model.predict(text_input)[0])

        return MLAnalysisResult(
            ml_probability=round(prob, 4),
            predicted_label="malicious" if prob >= 0.5 else "benign",
            model_name=chosen,
            available=True,
        )
