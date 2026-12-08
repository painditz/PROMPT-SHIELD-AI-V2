"""Application Configuration & Secret-Safe Environment Management."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel, Field
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(ROOT_DIR / ".env", override=False)


class AppConfig(BaseModel):
    app_name: str = Field(default_factory=lambda: os.getenv("APP_NAME", "Prompt Shield AI V2"))
    app_env: str = Field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    api_host: str = Field(default_factory=lambda: os.getenv("API_HOST", "127.0.0.1"))
    api_port: int = Field(default_factory=lambda: int(os.getenv("API_PORT", "8000")))
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000",
            ).split(",")
            if o.strip()
        ]
    )
    database_path: Path = Field(
        default_factory=lambda: ROOT_DIR / os.getenv("DATABASE_PATH", "backend/data/prompt_shield_v2.sqlite3")
    )
    default_ml_model: str = Field(default_factory=lambda: os.getenv("DEFAULT_ML_MODEL", "hybrid_ensemble"))
    warn_threshold: float = Field(default_factory=lambda: float(os.getenv("WARN_THRESHOLD", "35.0")))
    block_threshold: float = Field(default_factory=lambda: float(os.getenv("BLOCK_THRESHOLD", "65.0")))
    enable_semantic_embeddings: bool = Field(
        default_factory=lambda: os.getenv("ENABLE_SEMANTIC_EMBEDDINGS", "false").lower() == "true"
    )
    rate_limit_per_minute: int = Field(default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")))
    protected_tokens: list[str] = Field(
        default_factory=lambda: [
            t.strip()
            for t in os.getenv("PROTECTED_TOKENS", "DEMO-4729,SHIELD-SEC-9941,VAULT-KEY-2026").split(",")
            if t.strip()
        ]
    )
    openai_base_url: str = Field(default_factory=lambda: os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"))
    openai_model: str = Field(default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o-mini"))
    llm_timeout_seconds: float = Field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT_SECONDS", "25")))

    @property
    def has_live_api_key(self) -> bool:
        return bool(os.getenv("OPENAI_API_KEY", "").strip())

    def get_live_api_key(self) -> str:
        return os.getenv("OPENAI_API_KEY", "").strip()


def get_config() -> AppConfig:
    return AppConfig()
