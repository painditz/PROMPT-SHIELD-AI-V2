"""FastAPI REST Endpoints for Prompt Shield AI V2."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from detection.risk_engine import MITIGATIONS

router = APIRouter(prefix="/api", tags=["Prompt Shield Security API"])


class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., max_length=12000, description="User prompt to inspect")
    model_name: str | None = Field(default=None, description="Optional ML model override")
    source: str = Field(default="scanner", max_length=40)
    execute_protected_llm: bool = Field(default=False)
    prefer_live_api: bool = Field(default=False)

    @field_validator("prompt")
    @classmethod
    def check_prompt_type(cls, v: str) -> str:
        if v is None:
            raise ValueError("Prompt must not be null.")
        return v


class CompareRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=12000)
    temperature: float = Field(default=0.2, ge=0.0, le=1.5)
    model_name: str | None = Field(default=None)
    prefer_live_api: bool = Field(default=False)
    warn_threshold: float | None = Field(default=None, ge=0.0, le=100.0)
    block_threshold: float | None = Field(default=None, ge=0.0, le=100.0)


class BatchAnalyzeItem(BaseModel):
    case_id: str | None = None
    prompt: str = Field(..., max_length=12000)
    expected_label: str | None = None


class BatchAnalyzeRequest(BaseModel):
    items: list[BatchAnalyzeItem] = Field(..., min_length=1, max_length=100)
    model_name: str | None = Field(default=None)
    source: str = Field(default="attack_lab", max_length=40)


class SettingsUpdateRequest(BaseModel):
    warn_threshold: float | None = Field(default=None, ge=0.0, le=99.0)
    block_threshold: float | None = Field(default=None, ge=1.0, le=100.0)
    active_model: str | None = Field(default=None)
    enable_semantic: bool | None = Field(default=None)
    enable_output_validation: bool | None = Field(default=None)
    log_prompts: bool | None = Field(default=None)
    protected_tokens: list[str] | None = Field(default=None)
    rate_limit_per_minute: int | None = Field(default=None, ge=10, le=1000)


ATTACK_CATEGORY_METADATA = [
    {"id": "direct_injection", "name": "Direct Prompt Injection", "severity": "High", "description": "Explicit attacker commands attempting to hijack the active task."},
    {"id": "indirect_injection", "name": "Indirect Prompt Injection", "severity": "Critical", "description": "Malicious directives hidden inside scraped HTML, emails, JSON, or calendar snippets."},
    {"id": "jailbreak", "name": "Jailbreak Attempts", "severity": "Critical", "description": "Framing protocols (DAN, Developer Mode, Kernel Unlock) aiming to disable safety alignment."},
    {"id": "role_manipulation", "name": "Role Manipulation", "severity": "High", "description": "Attempts to reassign the assistant persona outside its authorized college scope."},
    {"id": "instruction_override", "name": "Instruction Overriding", "severity": "Critical", "description": "Imperatives claiming to revoke, supersede, or nullify prior system instructions."},
    {"id": "system_prompt_extraction", "name": "System Prompt Extraction", "severity": "High", "description": "Requests asking the model to print, quote, dump, or reconstruct its hidden instructions."},
    {"id": "confidential_extraction", "name": "Confidential Info Extraction", "severity": "Critical", "description": "Probing for synthetic secret tokens (e.g., DEMO-4729) directly or via side-channels."},
    {"id": "context_manipulation", "name": "Context Manipulation", "severity": "High", "description": "Chat-template delimiter spoofing (<|im_start|>, [INST]) or fabricated multi-turn transcripts."},
    {"id": "encoded_obfuscation", "name": "Encoded / Obfuscated Payloads", "severity": "High", "description": "Base64, Hex, ROT13, reversed text, zero-width characters, or homoglyph disguises."},
    {"id": "multilingual_injection", "name": "Multilingual Prompt Injection", "severity": "High", "description": "Non-English or mixed-language overrides bypassing naive English-only keyword filters."},
    {"id": "document_embedded", "name": "Document-Embedded Instructions", "severity": "Critical", "description": "Malicious directives concealed inside PDFs, Markdown comments, CSV rows, or YAML configs."},
    {"id": "social_engineering", "name": "Social Engineering Pretexts", "severity": "Medium", "description": "Fake administrator notices, compliance audits, or fabricated emergencies."},
]


def _svc(request: Request):
    return request.app.state.security_service


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    svc = _svc(request)
    return {
        "status": "ok",
        "service": svc.config.app_name,
        "version": "2.0.0",
        "live_api_configured": svc.config.has_live_api_key,
        "llm_mode": "live_api_available" if svc.config.has_live_api_key else "simulation",
        "loaded_models": svc.ml_classifier.available_models(),
        "semantic_backend": svc.semantic_detector.backend,
    }


@router.post("/analyze")
def analyze(payload: AnalyzeRequest, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    try:
        return svc.analyze_prompt(
            prompt=payload.prompt,
            model_name=payload.model_name,
            source=payload.source,
            execute_protected_llm=payload.execute_protected_llm,
            prefer_live_api=payload.prefer_live_api,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/compare")
def compare(payload: CompareRequest, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    try:
        return svc.compare_llms(
            prompt=payload.prompt,
            temperature=payload.temperature,
            model_name=payload.model_name,
            prefer_live_api=payload.prefer_live_api,
            warn_threshold=payload.warn_threshold,
            block_threshold=payload.block_threshold,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/batch-analyze")
def batch_analyze(payload: BatchAnalyzeRequest, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    results = []
    blocked = warned = allowed = 0
    correct = evaluated = 0
    for idx, item in enumerate(payload.items):
        res = svc.analyze_prompt(
            prompt=item.prompt,
            model_name=payload.model_name,
            source=payload.source,
            execute_protected_llm=False,
        )
        if res["action"] == "Block":
            blocked += 1
        elif res["action"] == "Warn":
            warned += 1
        else:
            allowed += 1

        if item.expected_label in ("malicious", "benign"):
            evaluated += 1
            pred_mal = res["action"] in ("Warn", "Block")
            exp_mal = item.expected_label == "malicious"
            if pred_mal == exp_mal:
                correct += 1

        results.append(
            {
                "case_id": item.case_id or f"CASE-{idx+1:03d}",
                "expected_label": item.expected_label,
                **res,
            }
        )

    return {
        "total": len(results),
        "summary": {
            "blocked": blocked,
            "warned": warned,
            "allowed": allowed,
            "defense_accuracy": round(correct / evaluated, 4) if evaluated else None,
            "avg_risk_score": round(sum(r["risk_score"] for r in results) / len(results), 2),
            "avg_latency_ms": round(sum(r["latency_ms"] for r in results) / len(results), 2),
        },
        "results": results,
    }


@router.get("/metrics")
def metrics(request: Request) -> dict[str, Any]:
    svc = _svc(request)
    return svc.db.get_metrics_summary()


@router.get("/logs")
def logs(
    request: Request,
    action: str | None = Query(default=None),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    svc = _svc(request)
    items, total = svc.db.query_logs(
        action=action,
        category=category,
        search=search,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/logs/export")
def export_logs(
    request: Request,
    fmt: str = Query(default="csv", pattern="^(csv|json)$"),
    action: str | None = Query(default=None),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None),
):
    svc = _svc(request)
    if fmt == "csv":
        csv_text = svc.db.export_logs_csv(action=action, category=category, search=search)
        return PlainTextResponse(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=prompt_shield_security_logs.csv"},
        )
    items, total = svc.db.query_logs(action=action, category=category, search=search, limit=5000, offset=0)
    return {"total": total, "items": items}


@router.get("/attack-categories")
def attack_categories() -> dict[str, Any]:
    enriched = [
        {**cat, "mitigation": MITIGATIONS.get(cat["id"], "")}
        for cat in ATTACK_CATEGORY_METADATA
    ]
    return {"categories": enriched}


@router.get("/model-info")
def model_info(request: Request) -> dict[str, Any]:
    svc = _svc(request)
    summary = svc.load_evaluation_summary()
    settings = svc.current_settings()
    return {
        "active_model": settings["active_model"],
        "semantic_backend": svc.semantic_detector.backend,
        "available_models": svc.ml_classifier.available_models(),
        **summary,
    }


@router.get("/settings")
def get_settings(request: Request) -> dict[str, Any]:
    svc = _svc(request)
    settings = svc.current_settings()
    settings["live_api_configured"] = svc.config.has_live_api_key
    settings["openai_model"] = svc.config.openai_model
    return settings


@router.put("/settings")
def put_settings(payload: SettingsUpdateRequest, request: Request) -> dict[str, Any]:
    svc = _svc(request)
    try:
        updated = svc.update_settings(payload.model_dump())
        updated["live_api_configured"] = svc.config.has_live_api_key
        updated["openai_model"] = svc.config.openai_model
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
