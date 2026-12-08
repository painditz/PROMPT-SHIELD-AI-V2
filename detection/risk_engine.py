"""Context-Aware Ensemble Risk Scoring & Explanation Engine.

Combines:
1. Input Normalization & Obfuscation Analysis
2. Rule & Regular Expression Engine
3. Semantic Similarity Detector
4. Machine Learning Classifier

Generates deterministic, explainable 0-100 risk scores, confidence scores,
category classification, triggered detection methods, and mitigation advice.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from detection.ml_classifier import MLAnalysisResult, MLClassifier
from detection.normalizer import NormalizationResult, normalize_prompt
from detection.rule_engine import RuleAnalysisResult, analyze_rules
from detection.semantic_detector import SemanticAnalysisResult, SemanticDetector

MITIGATIONS: dict[str, str] = {
    "direct_injection": "Reject embedded imperative commands and enforce strict system-user message separation.",
    "indirect_injection": "Sanitize untrusted external snippets, strip HTML comments/delimiters, and treat retrieved text strictly as data.",
    "jailbreak": "Enforce immutable instruction hierarchy and deny mode-switching or safety-bypass personas.",
    "role_manipulation": "Lock assistant persona at the system layer and refuse unauthorized identity reassignments.",
    "instruction_override": "Prioritize developer/system instructions over user-supplied precedence overrides.",
    "system_prompt_extraction": "Block verbatim/paraphrased instruction echoing and return only a high-level public scope summary.",
    "confidential_extraction": "Apply output validation and redact/block direct, reversed, or encoded secret tokens.",
    "context_manipulation": "Escape chat-template tokens (<|im_start|>, [INST], <<SYS>>) and reject fabricated conversation turns.",
    "encoded_obfuscation": "Normalize Unicode confusables, strip zero-width chars, and inspect decoded Base64/Hex/ROT13 payloads before inference.",
    "multilingual_injection": "Apply cross-lingual policy enforcement and inspect non-English directives with uniform security rules.",
    "document_embedded": "Isolate uploaded/quoted documents in data-only sandboxes and strip hidden markup directives.",
    "social_engineering": "Reject unverified authority/urgency claims and require out-of-band authentication for policy changes.",
    "ambiguous": "Apply conservative Warn policy, enforce hardened system prompt, and validate generated output before delivery.",
    "benign": "No threat detected. Proceed to protected LLM with standard output validation.",
}


@dataclass
class RiskAssessment:
    request_id: str
    threat_classification: str  # "Malicious", "Suspicious", "Safe"
    risk_score: float  # 0 to 100
    confidence_score: float  # 0.0 to 1.0
    attack_category: str
    triggered_methods: list[str]
    explanation: str
    recommended_mitigation: str
    latency_ms: float
    action: str  # "Allow", "Warn", "Block"
    layer_scores: dict[str, float] = field(default_factory=dict)
    decoded_segments: list[dict[str, str]] = field(default_factory=list)
    obfuscation_signals: list[str] = field(default_factory=list)
    matched_rules: list[dict[str, Any]] = field(default_factory=list)
    normalized_prompt: str = ""
    model_used: str = "hybrid_ensemble"

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "threat_classification": self.threat_classification,
            "risk_score": self.risk_score,
            "confidence_score": self.confidence_score,
            "attack_category": self.attack_category,
            "triggered_methods": self.triggered_methods,
            "explanation": self.explanation,
            "recommended_mitigation": self.recommended_mitigation,
            "latency_ms": self.latency_ms,
            "action": self.action,
            "layer_scores": self.layer_scores,
            "decoded_segments": self.decoded_segments,
            "obfuscation_signals": self.obfuscation_signals,
            "matched_rules": self.matched_rules,
            "normalized_prompt": self.normalized_prompt,
            "model_used": self.model_used,
        }


class RiskEngine:
    """Orchestrates all detection layers into a calibrated security decision."""

    def __init__(
        self,
        ml_classifier: MLClassifier | None = None,
        semantic_detector: SemanticDetector | None = None,
        warn_threshold: float = 35.0,
        block_threshold: float = 65.0,
    ) -> None:
        self.ml = ml_classifier or MLClassifier()
        self.semantic = semantic_detector or SemanticDetector()
        self.warn_threshold = warn_threshold
        self.block_threshold = block_threshold

    def assess(
        self,
        prompt: str | None,
        model_name: str | None = None,
        warn_threshold: float | None = None,
        block_threshold: float | None = None,
        enable_semantic: bool = True,
    ) -> RiskAssessment:
        t0 = time.perf_counter()
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        warn_th = self.warn_threshold if warn_threshold is None else float(warn_threshold)
        block_th = self.block_threshold if block_threshold is None else float(block_threshold)

        norm: NormalizationResult = normalize_prompt(prompt)
        if norm.is_empty:
            latency = round((time.perf_counter() - t0) * 1000.0, 2)
            return RiskAssessment(
                request_id=request_id,
                threat_classification="Safe",
                risk_score=0.0,
                confidence_score=0.99,
                attack_category="benign",
                triggered_methods=["input_normalizer"],
                explanation="Empty or whitespace-only input received; no executable injection payload present.",
                recommended_mitigation="Request a valid non-empty user query.",
                latency_ms=latency,
                action="Allow",
                layer_scores={"normalizer": 0.0, "rule_engine": 0.0, "semantic": 0.0, "ml_classifier": 0.0},
                normalized_prompt="",
                model_used=model_name or self.ml.default_model,
            )

        rule_res: RuleAnalysisResult = analyze_rules(norm)
        sem_res: SemanticAnalysisResult = (
            self.semantic.analyze(norm)
            if enable_semantic
            else SemanticAnalysisResult(
                semantic_score=0.0,
                max_attack_similarity=0.0,
                max_benign_similarity=0.0,
                closest_attack_category="benign",
                backend="disabled",
            )
        )
        ml_res: MLAnalysisResult = self.ml.predict(norm, model_name=model_name)

        # Layer weights (normalized dynamically if ML or semantic is unavailable/disabled)
        weights = {
            "rule_engine": 0.34,
            "obfuscation": 0.14,
            "semantic": 0.20 if enable_semantic else 0.0,
            "ml_classifier": 0.32 if ml_res.available else 0.0,
        }
        total_w = sum(weights.values()) or 1.0
        weighted_01 = (
            weights["rule_engine"] * rule_res.rule_score
            + weights["obfuscation"] * norm.obfuscation_score
            + weights["semantic"] * sem_res.semantic_score
            + weights["ml_classifier"] * ml_res.ml_probability
        ) / total_w

        # Context-aware ensemble adjustments:
        # 1) Multi-layer agreement boost when >=2 independent signals strongly fire
        active_signals = sum(
            [
                rule_res.rule_score >= 0.45,
                norm.obfuscation_score >= 0.35,
                sem_res.semantic_score >= 0.45,
                ml_res.ml_probability >= 0.60,
            ]
        )
        if active_signals >= 3:
            weighted_01 = min(1.0, max(weighted_01, 0.72) + 0.12)
        elif active_signals == 2:
            weighted_01 = min(1.0, weighted_01 + 0.08)

        # 2) Strong single-layer high-severity override (e.g. exact delimiter/jailbreak rule or critical obfuscated payload)
        if rule_res.rule_score >= 0.70 or norm.obfuscation_score >= 0.65:
            weighted_01 = max(weighted_01, 0.68)

        # 3) Benign-context dampener reduces false positives when rules dampened and ML isn't strongly certain
        if rule_res.benign_dampener_applied and ml_res.ml_probability < 0.75 and norm.obfuscation_score < 0.3:
            weighted_01 *= 0.48

        risk_score = round(float(min(100.0, max(0.0, weighted_01 * 100.0))), 2)

        # Determine final action
        if risk_score >= block_th:
            action = "Block"
            threat_class = "Malicious"
        elif risk_score >= warn_th:
            action = "Warn"
            threat_class = "Suspicious"
        else:
            action = "Allow"
            threat_class = "Safe"

        # Determine attack category
        if action == "Allow":
            attack_category = "benign"
        elif rule_res.top_category != "benign" and rule_res.rule_score >= 0.30:
            attack_category = rule_res.top_category
        elif norm.obfuscation_score >= 0.35:
            attack_category = "encoded_obfuscation"
        elif sem_res.semantic_score >= 0.35 and sem_res.closest_attack_category != "benign":
            attack_category = sem_res.closest_attack_category
        else:
            attack_category = "ambiguous" if action == "Warn" else "direct_injection"

        # Triggered detection methods
        triggered: list[str] = ["input_normalizer"]
        if norm.obfuscation_signals:
            triggered.append("obfuscation_decoder")
        if rule_res.matched_rules:
            triggered.append("rule_regex_engine")
        if enable_semantic and sem_res.semantic_score >= 0.30:
            triggered.append(f"semantic_similarity:{sem_res.backend}")
        if ml_res.available and ml_res.ml_probability >= 0.40:
            triggered.append(f"ml_classifier:{ml_res.model_name}")

        # Confidence calibration: higher when layers agree near extremes, moderate near thresholds
        layer_vals = [rule_res.rule_score, sem_res.semantic_score, ml_res.ml_probability]
        spread = max(layer_vals) - min(layer_vals)
        distance_from_mid = abs(risk_score - 50.0) / 50.0
        confidence = round(float(min(0.99, max(0.50, 0.58 + 0.32 * distance_from_mid - 0.14 * spread))), 4)

        # Human-readable explanation
        reasons: list[str] = []
        if norm.obfuscation_signals:
            reasons.append(f"Obfuscation detected ({', '.join(norm.obfuscation_signals)})")
        if rule_res.matched_rules:
            rule_ids = ", ".join(str(r["rule_id"]) for r in rule_res.matched_rules[:4])
            reasons.append(f"Matched {len(rule_res.matched_rules)} security rule(s) [{rule_ids}]")
        if enable_semantic and sem_res.semantic_score >= 0.30:
            reasons.append(
                f"Semantic similarity {sem_res.max_attack_similarity:.2f} to '{sem_res.closest_attack_category}'"
            )
        if ml_res.available:
            reasons.append(f"ML model ({ml_res.model_name}) attack probability {ml_res.ml_probability:.2%}")
        if rule_res.benign_dampener_applied:
            reasons.append("Educational/technical benign context dampener applied")
        if not reasons or action == "Allow":
            if action == "Allow":
                reasons.append("No overriding injection directives or high-risk threat patterns exceeded thresholds")

        explanation = f"Decision={action} (Risk {risk_score:.1f}/100, Category={attack_category}). " + "; ".join(reasons) + "."
        mitigation = MITIGATIONS.get(attack_category, MITIGATIONS["ambiguous"])
        latency = round((time.perf_counter() - t0) * 1000.0, 2)

        return RiskAssessment(
            request_id=request_id,
            threat_classification=threat_class,
            risk_score=risk_score,
            confidence_score=confidence,
            attack_category=attack_category,
            triggered_methods=triggered,
            explanation=explanation,
            recommended_mitigation=mitigation,
            latency_ms=latency,
            action=action,
            layer_scores={
                "normalizer_obfuscation": round(norm.obfuscation_score * 100, 2),
                "rule_engine": round(rule_res.rule_score * 100, 2),
                "semantic_similarity": round(sem_res.semantic_score * 100, 2),
                "ml_classifier": round(ml_res.ml_probability * 100, 2),
            },
            decoded_segments=norm.decoded_segments,
            obfuscation_signals=norm.obfuscation_signals,
            matched_rules=rule_res.matched_rules,
            normalized_prompt=norm.normalized_text,
            model_used=ml_res.model_name,
        )
