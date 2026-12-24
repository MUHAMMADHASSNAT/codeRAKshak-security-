from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import models  # noqa: F401 - registers tables
from app.api import scans
from app.config import get_settings
from app.db import Base, init_engine
from app.jobs import recover_after_restart

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    if settings.database_url.startswith("sqlite:///"):
        from pathlib import Path

        Path(settings.database_url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    engine = init_engine(settings.database_url)
    Base.metadata.create_all(engine)
    recover_after_restart(settings)
    if settings.sandbox_mode != "docker":
        logging.getLogger("coderakshak").warning(
            "SANDBOX MODE IS %s: scans are NOT isolated. Development only.", settings.sandbox_mode
        )
    yield


app = FastAPI(title="CodeRakshak API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
app.include_router(scans.router)


@app.get("/api/v1/health")
def health() -> dict:
    s = get_settings()
    return {"status": "ok", "sandbox_mode": s.sandbox_mode}
