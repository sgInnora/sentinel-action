"""Sentinel SaaS API — MVP with API Key auth.

Run: uvicorn src.api.saas_app:app --port 8000 --reload

Public routes (no auth): /, /health, /docs
Protected routes (X-API-Key required): /v1/scans/*, /v1/saas/files/*, /v1/me/*
"""

import logging
import time
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from src.core.config import get_cors_origins

from .routers.saas_files import router as files_router
from .routers.saas_quota import router as quota_router
from .routers.saas_scans import router as scans_router
from .services.saas_auth import verify_api_key


logger = logging.getLogger(__name__)
app = FastAPI(title="Sentinel API", version="0.8.0-mvp", docs_url="/docs")
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def timing(request: Request, call_next: Any) -> Any:
    s = time.time()
    r = await call_next(request)
    r.headers["X-Response-Time"] = f"{time.time() - s:.3f}s"
    return r


# Protected routers: require valid X-API-Key header
app.include_router(scans_router, dependencies=[Depends(verify_api_key)])
app.include_router(files_router, dependencies=[Depends(verify_api_key)])
# Quota router has per-endpoint API-key authentication.
app.include_router(quota_router)


@app.on_event("startup")
async def validate_startup_secrets() -> None:
    """Refuse to start in production if SECRET_KEY etc missing/insecure.

    Single source of truth shared with src.api.main.startup_event so both
    deployment entries (Dockerfile uses main.py; future SaaS uses saas_app)
    get the same gate. Lazy import to avoid circular dep at module load.
    """
    from .services.startup_validation import StartupValidationError, validate_production_secrets

    try:
        validate_production_secrets()
    except StartupValidationError:
        logger.critical("[saas_app] Startup validation failed — refusing to start")
        raise


@app.get("/", tags=["system"])
async def root() -> Any:
    return {"service": "Sentinel", "version": "0.8.0-mvp", "docs": "/docs"}


@app.get("/health", tags=["system"])
async def health() -> Any:
    return {"status": "ok"}
