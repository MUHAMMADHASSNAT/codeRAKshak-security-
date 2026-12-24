"""GitHub link scans through the API and the job (the download itself is faked; no network)."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from app.config import get_settings
from app.ingest.github import DownloadError
from app.scanning.pipeline import PipelineResult
from tests.conftest import FIXTURES, User, all_tools_installed

SHA = "3f2a9c1b7d4e5f60718293a4b5c6d7e8f9012345"
REPO = "https://github.com/someone/shop"


def uploads():
    d = get_settings().data_dir / "uploads"
    return list(d.iterdir()) if d.exists() else []


def github_zip(files: dict[str, str], comment: str = SHA, top: str = "shop-3f2a9c1") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{top}/", "")
        for name, data in files.items():
            zf.writestr(f"{top}/{name}", data)
        zf.comment = comment.encode()
    return buf.getvalue()


@pytest.fixture
def fake_github(monkeypatch):
    """Replace the network download; record what was asked for."""
    calls: list = []
    state = {"body": github_zip({"index.php": "<?php echo 1;"}), "error": None}

    def fake_download(ref, dest, max_bytes, timeout_s, opener=None):
        calls.append(ref)
        if state["error"]:
            raise state["error"]
        dest.write_bytes(state["body"])
        return len(state["body"])

    monkeypatch.setattr("app.jobs.download_archive", fake_download)
    return calls, state


@pytest.fixture
def fake_pipeline(monkeypatch):
    seen: dict = {}

    def run_all(settings, code_dir, out_dir):
        seen["root"] = Path(code_dir)
        seen["files"] = sorted(p.relative_to(code_dir).as_posix() for p in Path(code_dir).rglob("*") if p.is_file())
        return PipelineResult(findings=[], files_scanned=len(seen["files"]))

    monkeypatch.setattr("app.jobs.pipeline.run_all", run_all)
    return seen


def post(user: User, pid: str, url: str = REPO, confirmed: bool = True, branch: str | None = None, headers=None):
    return user.c.post(f"/api/v1/projects/{pid}/scans/github",
                       json={"url": url, "branch": branch, "ownership_confirmed": confirmed},
                       headers=user.h if headers is None else headers)


def test_github_scan_downloads_extracts_and_records_commit(client, user, fake_github, fake_pipeline):
    calls, _ = fake_github
    r = post(user, user.project())
    assert r.status_code == 202, r.text
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["status"] == "done", scan
    assert scan["source_kind"] == "github"
    assert scan["original_filename"] == "github.com/someone/shop"
    assert scan["repo_url"] == REPO and scan["repo_branch"] is None
    assert scan["commit_sha"] == SHA
    assert (calls[0].owner, calls[0].repo) == ("someone", "shop")
    # the single "<repo>-<commit>" folder is removed from paths
    assert fake_pipeline["files"] == ["index.php"]
    assert scan["code_deleted"] is True and uploads() == []


def test_branch_is_passed_on(client, user, fake_github, fake_pipeline):
    calls, _ = fake_github
    r = post(user, user.project(), branch="dev")
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["status"] == "done" and scan["repo_branch"] == "dev"
    assert calls[0].branch == "dev"


def test_no_sha_comment_means_no_commit(client, user, fake_github, fake_pipeline):
    _, state = fake_github
    state["body"] = github_zip({"a.js": "1"}, comment="not a sha")
    scan = client.get(f"/api/v1/scans/{post(user, user.project()).json()['scan_id']}").json()
    assert scan["status"] == "done" and scan["commit_sha"] is None


@pytest.mark.parametrize("url", [
    "http://github.com/a/b", "https://169.254.169.254/latest/meta-data", "https://gitlab.com/a/b",
    "https://github.com/a/b/tree/main", "https://github.com@evil.example/a/b",
])
def test_bad_links_refused_before_anything_is_queued(client, user, fake_github, url):
    calls, _ = fake_github
    pid = user.project()
    r = post(user, pid, url=url)
    assert r.status_code == 400
    assert client.get(f"/api/v1/projects/{pid}/scans").json() == []
    assert calls == []


def test_ownership_csrf_and_owner_checks(client, user, new_client, fake_github):
    calls, _ = fake_github
    pid = user.project()
    assert post(user, pid, confirmed=False).status_code == 400
    assert post(user, pid, headers={}).status_code == 403
    other = User(new_client(), "other@example.com")
    assert post(other, pid).status_code == 404
    assert calls == []


def test_download_error_fails_scan_with_message(client, user, fake_github):
    _, state = fake_github
    state["error"] = DownloadError("The repository was not found. Only public repositories can be scanned by link.")
    scan = client.get(f"/api/v1/scans/{post(user, user.project(keep_code=True)).json()['scan_id']}").json()
    assert scan["status"] == "failed"
    assert "Only public repositories" in scan["error"]
    assert scan["code_deleted"] is True and uploads() == []


def test_unsafe_archive_from_github_is_refused(client, user, fake_github, fake_pipeline):
    _, state = fake_github
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("shop/../../evil.php", "<?php")
    state["body"] = buf.getvalue()
    scan = client.get(f"/api/v1/scans/{post(user, user.project()).json()['scan_id']}").json()
    assert scan["status"] == "failed" and "'..'" in scan["error"]
    assert "root" not in fake_pipeline


def test_not_a_zip_from_github(client, user, fake_github):
    _, state = fake_github
    state["body"] = b"<html>rate limited</html>"
    scan = client.get(f"/api/v1/scans/{post(user, user.project()).json()['scan_id']}").json()
    assert scan["status"] == "failed" and "valid ZIP" in scan["error"]


def test_keep_code_keeps_downloaded_archive(client, user, fake_github, fake_pipeline):
    scan = client.get(f"/api/v1/scans/{post(user, user.project(keep_code=True)).json()['scan_id']}").json()
    assert scan["status"] == "done" and scan["code_deleted"] is False
    assert len(uploads()) == 1


@pytest.mark.slow
@pytest.mark.skipif(not all_tools_installed(), reason="scanners not installed")
def test_github_scan_with_real_tools(client, user, fake_github):
    """The fixture app, wrapped the way GitHub wraps archives, scanned by the real tools."""
    _, state = fake_github
    src = FIXTURES / "vulnapp"
    state["body"] = github_zip({p.name: p.read_text(encoding="utf-8") for p in src.iterdir() if p.is_file()})
    scan_id = post(user, user.project()).json()["scan_id"]
    scan = client.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["status"] == "done", scan
    findings = client.get(f"/api/v1/scans/{scan_id}/findings").json()
    assert findings and all("/" not in f["file_path"] for f in findings)  # no "shop-3f2a9c1/" prefix
    assert {f["file_path"] for f in findings} <= {"login.php", "server.js"}
