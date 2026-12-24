"""GitHub link input: URL checks (SSRF) and the capped, redirect-free download."""
from __future__ import annotations

import email.message
import io
import urllib.error
import urllib.request

import pytest

from app.ingest.github import (
    CODELOAD_HOST,
    DownloadError,
    RepoRef,
    RepoUrlError,
    _NoRedirect,
    download_archive,
    parse_repo_url,
)


@pytest.mark.parametrize("url, owner, repo", [
    ("https://github.com/digininja/DVWA", "digininja", "DVWA"),
    ("https://github.com/OWASP/NodeGoat/", "OWASP", "NodeGoat"),
    ("https://github.com/owner/repo.git", "owner", "repo"),
    ("  https://www.github.com/a-b/c.d_e  ", "a-b", "c.d_e"),
    ("https://GitHub.com/x/y", "x", "y"),
])
def test_accepts_plain_repo_links(url, owner, repo):
    ref = parse_repo_url(url)
    assert (ref.owner, ref.repo, ref.branch) == (owner, repo, None)
    assert ref.archive_url == f"https://{CODELOAD_HOST}/{owner}/{repo}/zip/HEAD"


@pytest.mark.parametrize("url", [
    "http://github.com/a/b",                       # not https
    "https://github.com.evil.example/a/b",         # look-alike host
    "https://evil.example/github.com/a/b",
    "https://github.com@169.254.169.254/a/b",      # userinfo trick
    "https://user:pw@github.com/a/b",
    "https://github.com:8443/a/b",                 # port
    "https://127.0.0.1/a/b",
    "https://localhost/a/b",
    "https://gist.github.com/a/b",
    "https://raw.githubusercontent.com/a/b",
    "file:///etc/passwd",
    "ftp://github.com/a/b",
    "https://github.com/a",                        # no repo
    "https://github.com/a/b/tree/main",            # extra path
    "https://github.com/a/b?x=1",
    "https://github.com/a/b#readme",
    "https://github.com/../b",
    "https://github.com/a/..",
    "https://github.com/-bad/b",
    "https://github.com/a/b%2F..%2Fc",
    "https://github.com/a/b c",
    "",
    "https://github.com/" + "a" * 40 + "/b",
])
def test_refuses_everything_else(url):
    with pytest.raises(RepoUrlError):
        parse_repo_url(url)


def test_branch_is_checked_and_quoted():
    ref = parse_repo_url("https://github.com/a/b", branch="feature/login-fix")
    assert ref.archive_url == f"https://{CODELOAD_HOST}/a/b/zip/refs/heads/feature/login-fix"
    for bad in ["../x", "-x", "a..b", "a b", "x?y", "x#y", "x/", "x.lock", "a//b", "x%2e"]:
        with pytest.raises(RepoUrlError):
            parse_repo_url("https://github.com/a/b", branch=bad)


class FakeResp(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200, length: str | None = None):
        super().__init__(body)
        self.status = status
        self.headers = email.message.Message()
        if length is not None:
            self.headers["Content-Length"] = length


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.urls: list[str] = []

    def open(self, req, timeout):
        self.urls.append(req.full_url)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


REF = RepoRef("owner", "repo")


def test_download_writes_file_and_only_contacts_codeload(tmp_path):
    opener = FakeOpener(FakeResp(b"PK" + b"x" * 1000))
    dest = tmp_path / "a.zip"
    assert download_archive(REF, dest, max_bytes=10_000, opener=opener) == 1002
    assert dest.read_bytes().startswith(b"PK")
    assert opener.urls == [f"https://{CODELOAD_HOST}/owner/repo/zip/HEAD"]


def test_download_size_cap_while_streaming(tmp_path):
    dest = tmp_path / "a.zip"
    with pytest.raises(DownloadError, match="larger than"):
        download_archive(REF, dest, max_bytes=100, opener=FakeOpener(FakeResp(b"x" * 1000)))
    assert not dest.exists()


def test_download_size_cap_from_header(tmp_path):
    dest = tmp_path / "a.zip"
    resp = FakeResp(b"x", length=str(10 * 1024 * 1024))
    with pytest.raises(DownloadError, match="larger than"):
        download_archive(REF, dest, max_bytes=1024, opener=FakeOpener(resp))
    assert not dest.exists()


def _http_error(code):
    return urllib.error.HTTPError("https://x", code, "msg", email.message.Message(), None)


def test_download_not_found_is_explained(tmp_path):
    with pytest.raises(DownloadError, match="Only public repositories"):
        download_archive(REF, tmp_path / "a.zip", 1000, opener=FakeOpener(_http_error(404)))


def test_download_redirect_refused(tmp_path):
    with pytest.raises(DownloadError, match="redirect"):
        download_archive(REF, tmp_path / "a.zip", 1000, opener=FakeOpener(_http_error(302)))


def test_network_error_message(tmp_path):
    with pytest.raises(DownloadError, match="network error"):
        download_archive(REF, tmp_path / "a.zip", 1000, opener=FakeOpener(urllib.error.URLError("down")))


def test_existing_file_is_never_deleted(tmp_path):
    dest = tmp_path / "a.zip"
    dest.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        download_archive(REF, dest, 1000, opener=FakeOpener(FakeResp(b"new")))
    assert dest.read_bytes() == b"keep"


def test_real_opener_does_not_follow_redirects():
    handler = _NoRedirect()
    req = urllib.request.Request(f"https://{CODELOAD_HOST}/a/b/zip/HEAD")
    assert handler.redirect_request(req, None, 302, "Found", {}, "http://169.254.169.254/") is None


def test_download_total_deadline(tmp_path, monkeypatch):
    import app.ingest.github as gh
    clock = iter([0.0, 0.0, 500.0, 500.0, 500.0])
    monkeypatch.setattr(gh.time, "monotonic", lambda: next(clock))
    dest = tmp_path / "a.zip"
    body = b"x" * (gh.CHUNK * 3)
    with pytest.raises(DownloadError, match="longer than 120 seconds"):
        download_archive(REF, dest, max_bytes=10 * gh.CHUNK, timeout_s=120, opener=FakeOpener(FakeResp(body)))
    assert not dest.exists()
