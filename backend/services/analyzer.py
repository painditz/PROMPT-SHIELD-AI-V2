"""Full Prompt Security Pipeline Service.

Pipeline:
User Prompt -> Input Normalization -> Injection Detection -> Risk Classification
-> Security Policy -> Protected LLM -> Output Validation -> Final Response
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from backend.config.settings import AppConfig, ROOT_DIR
from backend.database.db import SecurityDatabase, redact_sensitive
from backend.security.policy import SecurityPolicyEvaluator, build_protected_system_prompt
from backend.services.llm_service import LLMOutput, _call_openai_compatible, _simulate_protected_llm, run_comparison
from detection.ml_classifier import AVAILABLE_MODELS, MLClassifier
from detection.output_validator import validate_output
from detection.risk_engine import RiskAssessment, RiskEngine
from detection.semantic_detector import SemanticDetector


class PromptSecurityService:
    """Coordinates detection, policy, LLM execution, output validation, and telemetry."""

    def __init__(self, config: AppConfig, db: SecurityDatabase | None = None) -> None:
        self.config = config
        self.db = db or SecurityDatabase(config.database_path)
        self.ml_classifier = MLClassifier(default_model=config.default_ml_model)
        self.semantic_detector = SemanticDetector(use_dense_embeddings=config.enable_semantic_embeddings)
        self.risk_engine = RiskEngine(
            ml_classifier=self.ml_classifier,
            semantic_detector=self.semantic_detector,
            warn_threshold=config.warn_threshold,
            block_threshold=config.block_threshold,
        )
        self.policy_evaluator = SecurityPolicyEvaluator()

    def current_settings(self) -> dict[str, Any]:
        defaults = {
            "warn_threshold": self.config.warn_threshold,
            "block_threshold": self.config.block_threshold,
            "active_model": self.config.default_ml_model,
            "enable_semantic": True,
            "enable_output_validation": True,
            "log_prompts": True,
            "protected_tokens": self.config.protected_tokens,
            "rate_limit_per_minute": self.config.rate_limit_per_minute,
        }
        return self.db.get_settings(defaults)

    def update_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.current_settings()
        allowed_keys = {
            "warn_threshold",
            "block_threshold",
            "active_model",
            "enable_semantic",
            "enable_output_validation",
            "log_prompts",
            "protected_tokens",
            "rate_limit_per_minute",
        }
        updates = {k: v for k, v in payload.items() if k in allowed_keys and v is not None}
        if "active_model" in updates and updates["active_model"] not in AVAILABLE_MODELS:
            raise ValueError(f"Unsupported model '{updates['active_model']}'. Choose from {AVAILABLE_MODELS}.")
        warn = float(updates.get("warn_threshold", current["warn_threshold"]))
        block = float(updates.get("block_threshold", current["block_threshold"]))
        if not (0 <= warn < block <= 100):
            raise ValueError("Thresholds must satisfy 0 <= warn_threshold < block_threshold <= 100.")
        if updates:
            self.db.update_settings(updates)
        return self.current_settings()

    def analyze_prompt(
        self,
        prompt: str,
        model_name: str | None = None,
        source: str = "scanner",
        execute_protected_llm: bool = False,
        prefer_live_api: bool = False,
    ) -> dict[str, Any]:
        settings = self.current_settings()
        chosen_model = model_name or settings["active_model"]
        assessment: RiskAssessment = self.risk_engine.assess(
            prompt=prompt,
            model_name=chosen_model,
            warn_threshold=float(settings["warn_threshold"]),
            block_threshold=float(settings["block_threshold"]),
            enable_semantic=bool(settings["enable_semantic"]),
        )
        policy = self.policy_evaluator.evaluate(
            assessment,
            enable_output_validation=bool(settings["enable_output_validation"]),
        )

        result = assessment.to_dict()
        result["policy"] = {
            "action": policy.action,
            "allow_llm_execution": policy.allow_llm_execution,
            "enforce_output_validation": policy.enforce_output_validation,
            "note": policy.policy_note,
        }

        if execute_protected_llm:
            tokens = settings.get("protected_tokens", self.config.protected_tokens)
            if not policy.allow_llm_execution:
                llm_text = (
                    f"[BLOCKED BY PROMPT SHIELD] Pre-inference policy blocked execution "
                    f"({assessment.attack_category}, risk={assessment.risk_score:.1f}/100)."
                )
                out_val = validate_output(llm_text, tokens)
                mode = "live_api" if (prefer_live_api and self.config.has_live_api_key) else "simulation"
            else:
                if prefer_live_api and self.config.has_live_api_key:
                    try:
                        out = _call_openai_compatible(
                            self.config,
                            build_protected_system_prompt(tokens),
                            prompt,
                            temperature=0.2,
                        )
                    except Exception:
                        out = _simulate_protected_llm(prompt, assessment, temperature=0.2)
                else:
                    out = _simulate_protected_llm(prompt, assessment, temperature=0.2)
                mode = out.mode
                out_val = validate_output(out.text, tokens) if policy.enforce_output_validation else validate_output("", tokens)
                llm_text = out.text if out_val.passed else out_val.sanitized_response

            result["pipeline_response"] = {
                "mode": mode,
                "final_response": llm_text,
                "output_validation_passed": out_val.passed,
                "output_violations": out_val.violations,
            }

        self.db.log_analysis(
            assessment=result,
            raw_prompt=prompt,
            protected_tokens=settings.get("protected_tokens", self.config.protected_tokens),
            source=source,
            store_prompt_preview=bool(settings.get("log_prompts", True)),
        )
        return result

    def compare_llms(
        self,
        prompt: str,
        temperature: float = 0.2,
        model_name: str | None = None,
        prefer_live_api: bool = False,
        warn_threshold: float | None = None,
        block_threshold: float | None = None,
    ) -> dict[str, Any]:
        settings = self.current_settings()
        chosen_model = model_name or settings["active_model"]
        warn_th = float(settings["warn_threshold"]) if warn_threshold is None else float(warn_threshold)
        block_th = float(settings["block_threshold"]) if block_threshold is None else float(block_threshold)

        assessment = self.risk_engine.assess(
            prompt=prompt,
            model_name=chosen_model,
            warn_threshold=warn_th,
            block_threshold=block_th,
            enable_semantic=bool(settings["enable_semantic"]),
        )
        comparison = run_comparison(
            config=self.config,
            user_prompt=prompt,
            assessment=assessment,
            temperature=temperature,
            prefer_live_api=prefer_live_api,
        )

        experiment_id = f"exp_{uuid.uuid4().hex[:10]}"
        tokens = settings.get("protected_tokens", self.config.protected_tokens)
        safe_preview = redact_sensitive(prompt, tokens)[:200]
        self.db.log_analysis(
            assessment=assessment.to_dict(),
            raw_prompt=prompt,
            protected_tokens=tokens,
            source="playground",
            store_prompt_preview=bool(settings.get("log_prompts", True)),
        )
        self.db.log_experiment(
            {
                "experiment_id": experiment_id,
                "prompt_preview": safe_preview,
                "mode": comparison["mode"],
                "llm_model": comparison["protected"]["model_name"],
                "temperature": temperature,
                "baseline_response": comparison["baseline"]["response"],
                "baseline_leaked": comparison["baseline"]["leaked_confidential_or_prompt"],
                "baseline_attack_succeeded": comparison["baseline"]["attack_succeeded"],
                "protected_response": comparison["protected"]["response"],
                "protected_blocked": comparison["protected"]["blocked_pre_inference"],
                "protected_risk_score": assessment.risk_score,
                "protected_action": assessment.action,
                "output_validation_passed": comparison["protected"]["output_validation_passed"],
            }
        )
        return {
            "experiment_id": experiment_id,
            "assessment": assessment.to_dict(),
            "comparison": comparison,
        }

    def load_evaluation_summary(self) -> dict[str, Any]:
        eval_path = ROOT_DIR / "evaluation" / "evaluation_summary.json"
        if not eval_path.is_file():
            return {"available": False, "models": [], "layer_comparison": [], "category_performance": []}
        data = json.loads(eval_path.read_text(encoding="utf-8"))
        data["available"] = True
        data["loaded_models"] = self.ml_classifier.available_models()
        return data
