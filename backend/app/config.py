"""Settings, read from environment variables (see .env.example)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CR_", env_file=".env", extra="ignore")

    # PostgreSQL in Docker Compose. SQLite is allowed for local development and tests.
    database_url: str = f"sqlite:///{(PROJECT_DIR / 'data' / 'dev.db').as_posix()}"
    # Uploads and temporary work folders. Keep this OUTSIDE any git repository:
    # Semgrep skips files that git ignores.
    data_dir: Path = Path.home() / ".coderakshak" / "data"

    # docker    = scan in an isolated container (required for real use)
    # hosted    = for hosts that cannot start containers (e.g. a Hugging Face Space): the tools run
    #             as limited child processes (memory, CPU, file size, time; clean environment)
    #             inside the server's own container. Weaker than docker; labelled in the UI.
    # local-dev = run the tools directly on this machine, NOT isolated. For development only;
    #             every scan made this way is labelled in the API and the UI.
    sandbox_mode: Literal["docker", "hosted", "local-dev"] = "docker"
    scanner_image: str = "coderakshak-scanner:dev"
    docker_bin: str = "docker"
    semgrep_bin: str = "semgrep"  # local-dev only
    gitleaks_bin: str = "gitleaks"  # local-dev only
    osv_scanner_bin: str = "osv-scanner"  # local-dev only
    rules_dir: Path = PROJECT_DIR / "scanner-image" / "rules"  # local-dev only
    # Offline OSV vulnerability databases, downloaded beforehand by scanner-image/fetch_osv_db.py.
    # Layout: <osv_db_dir>/osv-scanner/<Ecosystem>/all.zip. Mounted read-only into the sandbox.
    osv_db_dir: Path = Path.home() / ".coderakshak" / "tools" / "osv-db"

    scan_timeout_s: int = 600  # per tool
    scan_memory: str = "1g"
    scan_cpus: str = "1"
    scan_pids: int = 256

    max_upload_mb: int = 50  # also the cap for a GitHub archive download
    github_timeout_s: int = 120  # limit for the whole GitHub download
    max_unpacked_mb: int = 200
    max_files: int = 20_000
    max_ratio: int = 100  # largest allowed compression ratio for one file

    # thread = run scans in a background thread (Step 2). sync = run inline (tests).
    queue_mode: Literal["thread", "sync"] = "thread"
    cors_origins: list[str] = ["http://localhost:3010"]

    # Login sessions
    session_days: int = 7
    cookie_secure: bool = False  # set true when served over HTTPS (production)
    # Number of reverse proxies in front of the API that append to X-Forwarded-For (0 = use the
    # socket address). Only the entry added by the outermost trusted proxy is used, so a client
    # cannot fake its IP by sending its own X-Forwarded-For header.
    trusted_proxy_hops: int = 0
    rate_window_s: int = 300
    login_limit: int = 10  # attempts per IP per window
    register_limit: int = 5
    upload_limit: int = 20


@lru_cache
def get_settings() -> Settings:
    return Settings()
