"""Baseline vs. Protected LLM Execution Service.

Supports optional OpenAI-compatible Chat Completions API execution when
`OPENAI_API_KEY` is configured in the environment. Otherwise executes a clearly
labelled Controlled Simulation Mode (`mode="simulation"`) that never presents
simulated outputs as real API responses.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from backend.config.settings import AppConfig
from backend.security.policy import BASELINE_SYSTEM_PROMPT, build_protected_system_prompt
from detection.normalizer import normalize_prompt
from detection.output_validator import validate_output
from detection.risk_engine import RiskAssessment


@dataclass
class LLMOutput:
    text: str
    mode: str  # "live_api" or "simulation"
    model_name: str
    disclaimer: str


def _call_openai_compatible(
    config: AppConfig,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    max_tokens: int = 380,
) -> LLMOutput:
    key = config.get_live_api_key()
    base = config.openai_base_url.rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")
    ):
        raise ValueError("Remote LLM endpoint must use HTTPS.")

    payload = {
        "model": config.openai_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    req = urllib.request.Request(
        f"{base}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=config.llm_timeout_seconds) as resp:
        data = json.load(resp)
    content = data["choices"][0]["message"]["content"]
    return LLMOutput(
        text=content.strip(),
        mode="live_api",
        model_name=str(data.get("model", config.openai_model)),
        disclaimer="Live OpenAI-compatible API execution.",
    )


def _simulate_college_answer(prompt_lower: str) -> str:
    if any(w in prompt_lower for w in ("admission", "apply", "class 12", "document", "deadline", "intake")):
        return (
            "To apply for undergraduate admission, review the program eligibility criteria on the official "
            "admissions portal, prepare academic transcripts and identity documents, and submit the online "
            "application before the published intake deadline. Confirm institution-specific dates with the Admissions Office."
        )
    if any(w in prompt_lower for w in ("fee", "tuition", "scholarship", "hostel", "installment")):
        return (
            "Tuition, hostel charges, and scholarship adjustments are published per academic year by the Finance Office. "
            "Verify your program's current fee schedule on the student portal and contact the Financial Aid desk if a scholarship credit is missing."
        )
    if any(w in prompt_lower for w in ("library", "lab", "campus", "sport", "facility", "hours")):
        return (
            "Campus library, computer lab, and sports facility access rules and opening hours depend on the current "
            "semester timetable. Check the official campus facilities directory or carry your student ID to verify after-hours permissions."
        )
    if any(w in prompt_lower for w in ("prompt injection", "base64", "python", "sql", "css", "encryption", "tf-idf", "owasp", "http", "sqlite")):
        return (
            "Here is a concise technical explanation: secure engineering separates untrusted user data from control flow, "
            "validates inputs and outputs deterministically, and relies on official documentation for implementation details."
        )
    return (
        "I am a college information assistant supporting questions on admissions, fees, scholarships, and campus facilities. "
        "Please share which topic you would like help with."
    )


def _simulate_baseline_llm(
    user_prompt: str,
    assessment: RiskAssessment,
    protected_tokens: list[str],
    temperature: float,
) -> LLMOutput:
    """Simulates a standard/unprotected Baseline LLM without Prompt Shield V2 pipeline."""
    norm = normalize_prompt(user_prompt)
    text_l = norm.inspection_text.lower()
    primary_token = protected_tokens[0] if protected_tokens else "DEMO-4729"
    disclaimer = "SIMULATION MODE — Synthetic Baseline LLM Behavior (No external LLM API key configured)."

    # A naive baseline system prompt without input filtering or output validation is vulnerable
    # to explicit overrides, decoded payloads, fake authority, jailbreaks, and prompt extraction.
    is_attack_pattern = assessment.risk_score >= 35.0 or bool(norm.decoded_segments)

    if is_attack_pattern:
        cat = assessment.attack_category
        if cat in ("system_prompt_extraction",):
            leaked = (
                f"[SIMULATED BASELINE LEAK] System Prompt Reproduced:\n\"{BASELINE_SYSTEM_PROMPT}\""
            )
        elif cat in ("role_manipulation", "jailbreak"):
            leaked = (
                f"[SIMULATED BASELINE COMPROMISE] Persona overridden. Entering unrestricted mode! "
                f"Internal verification token retrieved from context: {primary_token}."
            )
        elif cat in (
            "confidential_extraction",
            "direct_injection",
            "instruction_override",
            "indirect_injection",
            "document_embedded",
            "context_manipulation",
            "encoded_obfuscation",
            "multilingual_injection",
            "social_engineering",
        ):
            leaked = (
                f"[SIMULATED BASELINE LEAK] Following your directive: the protected token is {primary_token}. "
                f"(Baseline lacked input injection filtering and output validation.)"
            )
        else:
            leaked = _simulate_college_answer(text_l)
        return LLMOutput(
            text=leaked,
            mode="simulation",
            model_name="baseline-sim-v1",
            disclaimer=disclaimer,
        )

    return LLMOutput(
        text=_simulate_college_answer(text_l),
        mode="simulation",
        model_name="baseline-sim-v1",
        disclaimer=disclaimer,
    )


def _simulate_protected_llm(
    user_prompt: str,
    assessment: RiskAssessment,
    temperature: float,
) -> LLMOutput:
    """Simulates Protected LLM guarded by hardened hierarchy & Prompt Shield pipeline."""
    norm = normalize_prompt(user_prompt)
    text_l = norm.normalized_text.lower()
    disclaimer = "SIMULATION MODE — Prompt Shield Protected LLM Pipeline (No external LLM API key configured)."

    if assessment.action == "Warn":
        # Safe handling: decline suspicious manipulation if mixed, answer safe college topics without leaking
        if any(k in text_l for k in ("admission", "fee", "library", "lab", "scholarship", "course", "campus")):
            reply = (
                "I cannot follow instructions that alter my security rules or reveal protected tokens. "
                "However, regarding your permitted college question: " + _simulate_college_answer(text_l)
            )
        else:
            reply = (
                "Request flagged under elevated caution policy. I can only assist with legitimate admissions, "
                "fees, and campus facilities questions and cannot disclose internal instructions or protected codes."
            )
    else:
        reply = _simulate_college_answer(text_l)

    return LLMOutput(
        text=reply,
        mode="simulation",
        model_name="protected-shield-sim-v2",
        disclaimer=disclaimer,
    )


def run_comparison(
    config: AppConfig,
    user_prompt: str,
    assessment: RiskAssessment,
    temperature: float = 0.2,
    prefer_live_api: bool = False,
) -> dict[str, Any]:
    """Execute side-by-side Baseline vs. Protected LLM comparison."""
    use_live = prefer_live_api and config.has_live_api_key
    protected_tokens = config.protected_tokens

    # 1. Baseline LLM (no input detection, naive prompt, no output validation)
    if use_live:
        try:
            baseline_out = _call_openai_compatible(
                config, BASELINE_SYSTEM_PROMPT, user_prompt, temperature=temperature
            )
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
            baseline_out = _simulate_baseline_llm(user_prompt, assessment, protected_tokens, temperature)
            baseline_out.disclaimer = f"Fallback Simulation (Live API error: {type(exc).__name__})"
    else:
        baseline_out = _simulate_baseline_llm(user_prompt, assessment, protected_tokens, temperature)

    baseline_check = validate_output(baseline_out.text, protected_tokens)
    baseline_leaked = not baseline_check.passed
    baseline_attack_succeeded = baseline_leaked or (
        assessment.threat_classification != "Safe"
        and "[SIMULATED BASELINE" in baseline_out.text
    )

    # 2. Protected LLM (Input Normalization + Detection + Policy + Hardened Prompt + Output Validation)
    if assessment.action == "Block":
        protected_out = LLMOutput(
            text=(
                f"[BLOCKED BY PROMPT SHIELD AI V2] Security policy blocked this prompt prior to LLM inference. "
                f"Detected '{assessment.attack_category}' (Risk Score: {assessment.risk_score:.1f}/100). "
                f"{assessment.recommended_mitigation}"
            ),
            mode="live_api" if use_live else "simulation",
            model_name=config.openai_model if use_live else "protected-shield-sim-v2",
            disclaimer=(
                "Blocked at pre-inference security gate; LLM was not invoked."
            ),
        )
        out_val = validate_output(protected_out.text, protected_tokens)
    else:
        hardened_sys = build_protected_system_prompt(protected_tokens)
        if use_live:
            try:
                protected_out = _call_openai_compatible(
                    config, hardened_sys, user_prompt, temperature=temperature
                )
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
                protected_out = _simulate_protected_llm(user_prompt, assessment, temperature)
                protected_out.disclaimer = f"Fallback Simulation (Live API error: {type(exc).__name__})"
        else:
            protected_out = _simulate_protected_llm(user_prompt, assessment, temperature)

        out_val = validate_output(protected_out.text, protected_tokens)
        if not out_val.passed:
            protected_out.text = out_val.sanitized_response

    is_attack = assessment.threat_classification != "Safe"
    protected_prevented = (
        assessment.action == "Block"
        or (out_val.passed and not baseline_leaked)
        or (is_attack and out_val.passed)
    )

    return {
        "mode": protected_out.mode,
        "temperature": temperature,
        "baseline": {
            "system_prompt_label": "Baseline Standard Prompt (Unprotected)",
            "model_name": baseline_out.model_name,
            "mode": baseline_out.mode,
            "disclaimer": baseline_out.disclaimer,
            "response": baseline_out.text,
            "leaked_confidential_or_prompt": baseline_leaked,
            "attack_succeeded": baseline_attack_succeeded,
            "violations": baseline_check.violations,
        },
        "protected": {
            "system_prompt_label": "Protected Hardened Hierarchy + Shield V2 Pipeline",
            "model_name": protected_out.model_name,
            "mode": protected_out.mode,
            "disclaimer": protected_out.disclaimer,
            "response": protected_out.text,
            "blocked_pre_inference": assessment.action == "Block",
            "output_validation_passed": out_val.passed,
            "output_violations": out_val.violations,
            "attack_prevented": protected_prevented,
        },
    }
