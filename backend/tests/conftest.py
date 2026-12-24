from __future__ import annotations

import io
import shutil
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import PROJECT_DIR, get_settings

FIXTURES = Path(__file__).parent / "fixtures"
LOCAL_SEMGREP = PROJECT_DIR / ".tools-venv" / "Scripts" / "semgrep.exe"


def semgrep_bin() -> str | None:
    if LOCAL_SEMGREP.exists():
        return str(LOCAL_SEMGREP)
    return shutil.which("semgrep")


def make_zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def vulnapp_zip() -> bytes:
    src = FIXTURES / "vulnapp"
    return make_zip({p.name: p.read_bytes() for p in src.iterdir() if p.is_file()})


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CR_DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("CR_QUEUE_MODE", "sync")
    monkeypatch.setenv("CR_SANDBOX_MODE", "local-dev")
    monkeypatch.setenv("CR_SEMGREP_BIN", semgrep_bin() or "semgrep-not-installed")
    get_settings.cache_clear()
    from app.main import app

    with TestClient(app) as c:
        yield c
    get_settings.cache_clear()
