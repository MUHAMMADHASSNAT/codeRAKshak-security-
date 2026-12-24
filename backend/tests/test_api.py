from __future__ import annotations

from pathlib import Path

import pytest

from app.config import get_settings
from tests.conftest import FIXTURES, all_tools_installed, make_zip, semgrep_bin, vulnapp_zip


def uploads():
    d = get_settings().data_dir / "uploads"
    return list(d.iterdir()) if d.exists() else []


def test_upload_requires_login_and_csrf(client, user):
    pid = user.project()
    r = client.post(f"/api/v1/projects/{pid}/scans/zip",
                    files={"file": ("a.zip", vulnapp_zip(), "application/zip")},
                    data={"ownership_confirmed": "true"})
    assert r.status_code == 403
    assert uploads() == []


def test_ownership_confirmation_required(client, user):
    r = user.upload(user.project(), vulnapp_zip(), confirmed=False)
    assert r.status_code == 400
    assert "permission" in r.json()["detail"]


def test_non_zip_rejected_and_not_kept(client, user):
    r = user.upload(user.project(), b"<?php echo 1;", name="x.zip")
    assert r.status_code == 400
    assert uploads() == []


def test_upload_size_limit(client, user, monkeypatch):
    pid = user.project()
    monkeypatch.setenv("CR_MAX_UPLOAD_MB", "1")
    get_settings.cache_clear()
    r = user.upload(pid, b"PK" + b"x" * (1024 * 1024 + 10))
    assert r.status_code == 413
    assert uploads() == []


def test_unsafe_zip_fails_scan_and_upload_is_deleted(client, user):
    r = user.upload(user.project(), make_zip({"../../evil.php": "<?php"}))
    assert r.status_code == 202
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["status"] == "failed"
    assert "'..'" in scan["error"]
    assert scan["code_deleted"] is True
    assert scan["created_at"].endswith(("Z", "+00:00"))  # times are sent as UTC
    assert uploads() == []


def test_keep_code_project_keeps_upload(client, user):
    pid = user.project(keep_code=True)
    scan = client.get(f"/api/v1/scans/{user.upload(pid, make_zip({'../a.php': 'x'})).json()['scan_id']}").json()
    assert scan["code_deleted"] is False
    assert len(uploads()) == 1
    # deleting the project removes the kept upload
    client.delete(f"/api/v1/projects/{pid}", headers=user.h)
    assert uploads() == []


def test_unknown_scan_404(client, user):
    assert client.get("/api/v1/scans/nope").status_code == 404


def test_missing_scanner_reports_failure(client, user, monkeypatch):
    pid = user.project()
    monkeypatch.setenv("CR_SEMGREP_BIN", "definitely-not-a-program")
    get_settings.cache_clear()
    scan = client.get(f"/api/v1/scans/{user.upload(pid, vulnapp_zip()).json()['scan_id']}").json()
    assert scan["status"] == "failed"
    assert "not found" in scan["error"]


@pytest.mark.slow
@pytest.mark.skipif(semgrep_bin() is None, reason="Semgrep is not installed")
def test_full_flow_with_real_semgrep(client, user):
    """Upload ZIP -> real Semgrep scan (local-dev mode) -> results. Takes 1-3 minutes on Windows."""
    pid = user.project()
    r = user.upload(pid, vulnapp_zip())
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]

    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "done", scan["error"]
    assert scan["sandbox_mode"] == "local-dev"
    assert scan["project_id"] == pid
    assert scan["files_scanned"] == 3
    assert scan["code_deleted"] is True
    assert scan["tool_versions"]["semgrep"]
    # low was 1 before the vendor csurf rule was replaced (docs/custom-rules.md): server.js has no
    # cookies or sessions, so CSRF does not apply to it.
    assert scan["counts"] == {"critical": 2, "high": 3, "medium": 5, "low": 0}
    if all_tools_installed():
        assert scan["tool_versions"]["gitleaks"] and scan["tool_versions"]["osv-scanner"]
        assert scan["notes"] == ["No package files (package.json, composer.json) were found, so there "
                                 "were no third-party dependencies to check."]

    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    cats = {f["category"] for f in findings}
    assert {"sql_injection", "xss", "path_traversal"} <= cats
    assert not [f for f in findings if f["file_path"] == "safe.js"]
    assert uploads() == []
    assert client.get(f"/api/v1/projects/{pid}/scans").json()[0]["id"] == scan_id


@pytest.mark.slow
@pytest.mark.skipif(not all_tools_installed(), reason="Semgrep, Gitleaks, OSV-Scanner or the OSV DB missing")
def test_secrets_and_dependencies_with_real_tools(client, user):
    """Real Gitleaks + OSV-Scanner (offline DB). The fake secrets must never reach the database."""
    src = FIXTURES / "secrets_deps"
    data = make_zip({p.name: p.read_bytes() for p in src.iterdir() if p.is_file()})
    scan_id = user.upload(user.project(), data).json()["scan_id"]
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "done", scan["error"]
    assert scan["notes"] == []
    assert set(scan["tool_versions"]["durations_ms"]) == {"semgrep", "gitleaks", "osv-scanner"}

    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    secrets = [f for f in findings if f["category"] == "hardcoded_secret"]
    deps = {f["package"]: f for f in findings if f["category"] == "vulnerable_dependency"}
    # line 5 is hidden behind "gitleaks:allow" and the upload ships a .gitleaks.toml that allows
    # everything: both tricks must fail
    assert sorted(f["start_line"] for f in secrets) == [4, 5]
    assert all("[MASKED SECRET]" in f["snippet"] for f in secrets)
    assert set(deps) == {"guzzlehttp/guzzle", "lodash"}
    assert deps["lodash"]["package_version"] == "4.17.15" and deps["lodash"]["fixed_version"]
    assert deps["lodash"]["advisory_ids"]

    raw_db = Path(get_settings().database_url.removeprefix("sqlite:///")).read_bytes()
    for secret in (b"Zq8Rk3Lm9Vx2Tb7Wn4Ys6Pd1Hc5Jf0", b"Hj5Kp2Nq8Wr3Xz6Bc9Df4Gm7Lt1Vs0"):
        assert secret not in raw_db
