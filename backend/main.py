"""FastAPI entrypoint for CrawlSage."""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from engine import audit_site
from scanners.url_security import (
    PRODUCTION_SSRF_POLICY,
    UnsafeURLError,
    validate_target_url_async,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


class AuditRequest(BaseModel):
    """Existing frontend-to-backend request contract."""

    domain: str


def _load_local_env_file() -> None:
    """Load key=value pairs from local .env at app startup without overwriting existing env vars."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, val)
    except Exception as exc:
        logger.warning("Failed to read local .env file: %s", exc)


def proactor_loop_factory() -> asyncio.AbstractEventLoop:
    """Return a Windows ProactorEventLoop so Playwright subprocesses work under Uvicorn --reload."""
    if sys.platform == "win32":
        return asyncio.ProactorEventLoop()
    return asyncio.new_event_loop()


@asynccontextmanager
async def lifespan(_: FastAPI):
    _load_local_env_file()
    loop_name = type(asyncio.get_running_loop()).__name__
    logger.info("CrawlSage API starting up (event_loop=%s).", loop_name)
    if sys.platform == "win32" and not isinstance(
        asyncio.get_running_loop(), asyncio.ProactorEventLoop
    ):
        logger.warning(
            "Uvicorn started with %s on Windows; Playwright crawls will use a ProactorEventLoop worker. "
            "For native ProactorEventLoop execution with --reload, pass --loop main:proactor_loop_factory.",
            loop_name,
        )
    yield
    logger.info("CrawlSage API shutting down.")


app = FastAPI(title="CrawlSage Privacy Auditing API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _scrub_target_for_log(raw: str, max_len: int = 120) -> str:
    """Redact credentials, queries, fragments, and control chars before logging raw input."""
    cleaned = raw.replace("\r", " ").replace("\n", " ").strip()
    cleaned = cleaned.split("#", 1)[0].split("?", 1)[0]
    if "@" in cleaned:
        if "://" in cleaned:
            scheme, rest = cleaned.split("://", 1)
            if "@" in rest.split("/", 1)[0]:
                rest = rest.split("@", 1)[-1]
            cleaned = f"{scheme}://{rest}"
        else:
            cleaned = cleaned.split("@", 1)[-1]
    return cleaned[:max_len]


@app.post("/audit")
async def run_audit_endpoint(request_data: AuditRequest, request: Request):
    """Run an in-memory privacy scan and Act 843 check for a validated target URL."""
    client_host = request.client.host if request.client else "unknown"
    raw_domain = request_data.domain.strip()
    safe_target = _scrub_target_for_log(raw_domain)
    logger.info("Received audit request for '%s' from %s", safe_target, client_host)

    try:
        normalized_url = await validate_target_url_async(raw_domain, PRODUCTION_SSRF_POLICY)
    except UnsafeURLError as exc:
        logger.warning("Rejected unsafe/invalid audit target '%s': %s", safe_target, exc)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        report = await audit_site(normalized_url)
        logger.info("Completed audit for '%s'", _scrub_target_for_log(normalized_url))
        return report
    except Exception as exc:
        logger.error(
            "Audit failed unexpectedly for '%s': %s",
            _scrub_target_for_log(normalized_url),
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected internal error occurred while running the audit.",
        ) from exc


@app.get("/health")
async def health_check_endpoint(request: Request):
    client_host = request.client.host if request.client else "unknown"
    logger.info("Health check from %s", client_host)
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("UVICORN_RELOAD", "false").lower() == "true",
        loop="main:proactor_loop_factory",
    )
