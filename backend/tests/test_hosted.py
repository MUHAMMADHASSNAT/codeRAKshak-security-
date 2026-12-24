"""Hosted mode (no Docker available, e.g. a Hugging Face Space) and proxy-aware client IPs."""
from __future__ import annotations

import os
import sys

import pytest
from starlette.requests import Request

from app.config import get_settings
from app.scanning.sandbox import ToolSpec, hosted_env, parse_size, run_tool
from app.security import client_ip


def test_parse_size():
    assert parse_size("1g") == 1024**3
    assert parse_size("512m") == 512 * 1024**2
    assert parse_size("64k") == 64 * 1024
    assert parse_size("100") == 100
    with pytest.raises(ValueError):
        parse_size("lots")


def test_hosted_env_does_not_pass_server_secrets(monkeypatch):
    monkeypatch.setenv("CR_DATABASE_URL", "postgresql://user:secret@db/app")
    monkeypatch.setenv("HF_TOKEN", "hf_should_not_leak")
    env = hosted_env({"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/opt/osv-db"})
    assert "CR_DATABASE_URL" not in env and "HF_TOKEN" not in env
    assert env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == "/opt/osv-db"
    assert env["HOME"] == "/tmp" and "PATH" in env


def _request(xff: str | None, peer: str = "10.0.0.9") -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    return Request({"type": "http", "headers": headers, "client": (peer, 1234)})


@pytest.fixture
def hops(monkeypatch):
    def set_hops(n: int):
        monkeypatch.setenv("CR_TRUSTED_PROXY_HOPS", str(n))
        get_settings.cache_clear()
    yield set_hops
    get_settings.cache_clear()


def test_client_ip_ignores_forwarded_for_by_default(hops):
    hops(0)
    assert client_ip(_request("1.2.3.4")) == "10.0.0.9"


def test_client_ip_uses_entry_of_outermost_trusted_proxy(hops):
    hops(1)
    # the client sent a fake "6.6.6.6"; our one trusted proxy appended the real address
    assert client_ip(_request("6.6.6.6, 203.0.113.7")) == "203.0.113.7"
    hops(2)
    assert client_ip(_request("6.6.6.6, 198.51.100.4, 203.0.113.7")) == "198.51.100.4"
    # fewer entries than trusted proxies: fall back to the socket address
    assert client_ip(_request("203.0.113.7")) == "10.0.0.9"
    assert client_ip(_request(None)) == "10.0.0.9"


@pytest.mark.skipif(sys.platform == "win32", reason="hosted mode uses POSIX resource limits")
def test_hosted_run_applies_limits_and_clean_env(tmp_path, monkeypatch):
    monkeypatch.setenv("CR_SANDBOX_MODE", "hosted")
    monkeypatch.setenv("CR_SEMGREP_BIN", sys.executable)
    monkeypatch.setenv("CR_SCAN_MEMORY", "1g")
    monkeypatch.setenv("CR_SECRET_FOR_TEST", "x")
    get_settings.cache_clear()
    code = "import os,resource;print(resource.getrlimit(resource.RLIMIT_AS)[0], 'CR_SECRET_FOR_TEST' in os.environ, os.getpgrp()==os.getpid())"
    spec = ToolSpec("semgrep", ["-c", code])
    run = run_tool(get_settings(), spec, tmp_path, tmp_path / "out")
    get_settings.cache_clear()
    assert run.returncode == 0, run.stderr
    assert run.stdout.split() == [str(1024**3), "False", "True"]


@pytest.mark.skipif(sys.platform == "win32", reason="hosted mode uses POSIX process groups")
def test_hosted_timeout_kills_process_group(tmp_path, monkeypatch):
    from app.scanning.sandbox import ScanError

    monkeypatch.setenv("CR_SANDBOX_MODE", "hosted")
    monkeypatch.setenv("CR_SEMGREP_BIN", sys.executable)
    monkeypatch.setenv("CR_SCAN_TIMEOUT_S", "2")
    get_settings.cache_clear()
    marker = tmp_path / "child.pid"
    code = ("import subprocess,sys,time;"
            f"p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);open(r'{marker}','w').write(str(p.pid));time.sleep(60)")
    with pytest.raises(ScanError, match="time limit"):
        run_tool(get_settings(), ToolSpec("semgrep", ["-c", code]), tmp_path, tmp_path / "out")
    get_settings.cache_clear()
    child = int(marker.read_text())
    import time
    time.sleep(0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)  # the grandchild was killed with the group
