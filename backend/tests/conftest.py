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
PASSWORD = "correct-horse-battery"


TOOLS_BIN = Path.home() / ".coderakshak" / "tools" / "bin"
OSV_DB = Path.home() / ".coderakshak" / "tools" / "osv-db"


def semgrep_bin() -> str | None:
    if LOCAL_SEMGREP.exists():
        return str(LOCAL_SEMGREP)
    return shutil.which("semgrep")


def tool_bin(name: str) -> str | None:
    p = TOOLS_BIN / f"{name}.exe"
    return str(p) if p.exists() else shutil.which(name)


def all_tools_installed() -> bool:
    return bool(semgrep_bin() and tool_bin("gitleaks") and tool_bin("osv-scanner")
                and (OSV_DB / "osv-scalibr").exists())


def make_zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def vulnapp_zip() -> bytes:
    src = FIXTURES / "vulnapp"
    return make_zip({p.name: p.read_bytes() for p in src.iterdir() if p.is_file()})


class User:
    """A logged-in test user with their own cookie jar and CSRF token."""

    def __init__(self, client: TestClient, email: str) -> None:
        self.c = client
        r = client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "name": "Test"})
        assert r.status_code == 201, r.text
        self.csrf = r.json()["csrf_token"]

    @property
    def h(self) -> dict:
        return {"X-CSRF-Token": self.csrf}

    def project(self, name: str = "My shop", keep_code: bool = False) -> str:
        r = self.c.post("/api/v1/projects", json={"name": name, "keep_code": keep_code}, headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def upload(self, project_id: str, data: bytes, confirmed: bool = True, name: str = "site.zip"):
        return self.c.post(
            f"/api/v1/projects/{project_id}/scans/zip",
            files={"file": (name, data, "application/zip")},
            data={"ownership_confirmed": "true" if confirmed else "false"},
            headers=self.h,
        )


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("CR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CR_DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("CR_QUEUE_MODE", "sync")
    monkeypatch.setenv("CR_SANDBOX_MODE", "local-dev")
    monkeypatch.setenv("CR_SEMGREP_BIN", semgrep_bin() or "semgrep-not-installed")
    monkeypatch.setenv("CR_GITLEAKS_BIN", tool_bin("gitleaks") or "gitleaks-not-installed")
    monkeypatch.setenv("CR_OSV_SCANNER_BIN", tool_bin("osv-scanner") or "osv-scanner-not-installed")
    monkeypatch.setenv("CR_OSV_DB_DIR", str(OSV_DB))
    get_settings.cache_clear()
    from app.security import limiter

    limiter.reset()
    yield
    get_settings.cache_clear()
    limiter.reset()


@pytest.fixture
def client(app_env):
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def new_client(client):
    """Another browser: separate cookies, same running app."""
    from app.main import app

    def make() -> TestClient:
        return TestClient(app)

    return make


@pytest.fixture
def user(client) -> User:
    return User(client, "owner@example.com")
