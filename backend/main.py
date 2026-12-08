"""FastAPI Application Entrypoint for Prompt Shield AI V2."""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router
from backend.config.settings import AppConfig, ROOT_DIR, get_config
from backend.services.analyzer import PromptSecurityService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("prompt_shield_v2")


class InMemoryRateLimiter:
    """Sliding-window per-client IP rate limiter."""

    def __init__(self, max_per_minute: int = 120) -> None:
        self.max_per_minute = max_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client_ip: str, limit_override: int | None = None) -> bool:
        limit = limit_override or self.max_per_minute
        now = time.time()
        window_start = now - 60.0
        q = self._hits[client_ip]
        while q and q[0] < window_start:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or get_config()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logger.info("Starting %s (env=%s, live_api=%s)", cfg.app_name, cfg.app_env, cfg.has_live_api_key)
        yield
        logger.info("Shutting down %s", cfg.app_name)

    app = FastAPI(
        title="Prompt Shield AI V2 API",
        description="Multi-Layer Prompt Injection Detection, Risk Classification & LLM Security Platform",
        version="2.0.0",
        lifespan=lifespan,
    )

    app.state.config = cfg
    app.state.security_service = PromptSecurityService(cfg)
    app.state.rate_limiter = InMemoryRateLimiter(max_per_minute=cfg.rate_limit_per_minute)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        if request.url.path.startswith("/api/") and request.url.path != "/api/health":
            client_ip = request.client.host if request.client else "unknown"
            limiter: InMemoryRateLimiter = request.app.state.rate_limiter
            current_limit = int(
                request.app.state.security_service.current_settings().get(
                    "rate_limit_per_minute", cfg.rate_limit_per_minute
                )
            )
            if not limiter.allow(client_ip, limit_override=current_limit):
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Try again in a few seconds."},
                )
        t0 = time.perf_counter()
        response = await call_next(request)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        response.headers["X-Process-Time-Ms"] = str(ms)
        return response

    app.include_router(router)

    # Serve pre-built frontend SPA if available
    dist_dir = ROOT_DIR / "frontend" / "dist"
    if dist_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend")

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    cfg = get_config()
    uvicorn.run("backend.main:app", host=cfg.api_host, port=cfg.api_port, reload=False)
