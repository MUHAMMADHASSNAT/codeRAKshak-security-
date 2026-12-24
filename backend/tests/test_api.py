from __future__ import annotations

import pytest

from app.config import get_settings
from tests.conftest import make_zip, semgrep_bin, vulnapp_zip


def upload(client, data: bytes, confirmed: bool = True, name: str = "site.zip"):
    return client.post(
        "/api/v1/scans",
        files={"file": (name, data, "application/zip")},
        data={"ownership_confirmed": "true" if confirmed else "false"},
    )


def uploads(client):
    d = get_settings().data_dir / "uploads"
    return list(d.iterdir()) if d.exists() else []


def test_ownership_confirmation_required(client):
    r = upload(client, vulnapp_zip(), confirmed=False)
    assert r.status_code == 400
    assert "permission" in r.json()["detail"]


def test_non_zip_rejected_and_not_kept(client):
    r = upload(client, b"<?php echo 1;", name="x.zip")
    assert r.status_code == 400
    assert uploads(client) == []


def test_upload_size_limit(client, monkeypatch):
    monkeypatch.setenv("CR_MAX_UPLOAD_MB", "1")
    get_settings.cache_clear()
    r = upload(client, b"PK" + b"x" * (1024 * 1024 + 10))
    assert r.status_code == 413
    assert uploads(client) == []


def test_unsafe_zip_fails_scan_and_upload_is_deleted(client):
    r = upload(client, make_zip({"../../evil.php": "<?php"}))
    assert r.status_code == 202
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["status"] == "failed"
    assert "'..'" in scan["error"]
    assert scan["created_at"].endswith(("Z", "+00:00"))  # times are sent as UTC
    assert scan["code_deleted"] is True
    assert uploads(client) == []


def test_unknown_scan_404(client):
    assert client.get("/api/v1/scans/nope").status_code == 404


def test_missing_scanner_reports_failure(client, monkeypatch):
    monkeypatch.setenv("CR_SEMGREP_BIN", "definitely-not-a-program")
    get_settings.cache_clear()
    r = upload(client, vulnapp_zip())
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["status"] == "failed"
    assert "not found" in scan["error"]


@pytest.mark.slow
@pytest.mark.skipif(semgrep_bin() is None, reason="Semgrep is not installed")
def test_full_flow_with_real_semgrep(client):
    """Upload ZIP -> real Semgrep scan (local-dev mode) -> results. Takes about a minute on Windows."""
    r = upload(client, vulnapp_zip())
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]

    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "done", scan["error"]
    assert scan["sandbox_mode"] == "local-dev"
    assert scan["files_scanned"] == 3
    assert scan["code_deleted"] is True
    assert scan["tool_versions"]["semgrep"]
    assert scan["counts"]["critical"] >= 2

    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    cats = {f["category"] for f in findings}
    assert {"sql_injection", "xss", "path_traversal"} <= cats
    assert not [f for f in findings if f["file_path"] == "safe.js"]
    assert uploads(client) == []
    assert client.get("/api/v1/scans").json()[0]["id"] == scan_id
