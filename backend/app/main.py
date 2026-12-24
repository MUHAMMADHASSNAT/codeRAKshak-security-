from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import models  # noqa: F401 - registers tables
from app.api import auth, projects, scans
from app.config import BACKEND_DIR, get_settings
from app.db import init_engine
from app.jobs import recover_after_restart
from app.middleware import BodySizeLimitMiddleware

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("coderakshak")


def run_migrations(database_url: str) -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    cfg.attributes["configure_logger"] = False  # keep uvicorn's logging setup
    command.upgrade(cfg, "head")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    if settings.database_url.startswith("sqlite:///"):
        Path(settings.database_url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    run_migrations(settings.database_url)
    init_engine(settings.database_url)
    recover_after_restart(settings)
    if settings.sandbox_mode != "docker":
        log.warning("SANDBOX MODE IS %s: scans are NOT isolated. Development only.", settings.sandbox_mode)
    yield


_settings = get_settings()
app = FastAPI(title="CodeRakshak API", version="0.2.0", lifespan=lifespan)
# The last middleware added runs first. CORS must be outermost so that even a 413 from the
# size limit carries CORS headers and the browser can show the message.
# 1 MB headroom above the ZIP limit for the multipart wrapper.
app.add_middleware(BodySizeLimitMiddleware, max_bytes=(_settings.max_upload_mb + 1) * 1024 * 1024)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.cors_origins,
    allow_credentials=True,  # the session cookie
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)
app.include_router(auth.router)
app.include_router(projects.router)
app.include_router(scans.router)


@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "sandbox_mode": get_settings().sandbox_mode}
