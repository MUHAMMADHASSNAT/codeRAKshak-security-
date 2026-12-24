"""Download a public GitHub repository as a ZIP, without SSRF.

The user only chooses an owner and a repository name (and optionally a branch). Both are checked
against GitHub's own naming rules. The URL that is fetched is always built by us:

    https://codeload.github.com/<owner>/<repo>/zip/<ref>

so the host is fixed and cannot be pointed at an internal address. Redirects are refused (codeload
answers public archives directly), the TLS certificate is verified, and the body is counted while it
streams so a huge repository cannot fill the disk. The archive is then extracted by
app.ingest.zip_safe like any uploaded ZIP; nothing in it is run.
"""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

CODELOAD_HOST = "codeload.github.com"
CHUNK = 64 * 1024
# GitHub: owner 1-39 chars, letters/digits/hyphens, not starting or ending with a hyphen.
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
# Branch names: a conservative subset of git's rules (no "..", no leading "-", no special chars).
REF_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)(?!.*\.lock$)[A-Za-z0-9._/-]{1,200}(?<![/.])$")


class RepoUrlError(ValueError):
    """The URL was refused. The message is safe to show to the user."""


class DownloadError(Exception):
    """The download failed. The message is safe to show to the user."""


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str
    branch: str | None = None

    @property
    def display(self) -> str:
        base = f"github.com/{self.owner}/{self.repo}"
        return f"{base} (branch {self.branch})" if self.branch else base

    @property
    def archive_url(self) -> str:
        ref = f"refs/heads/{self.branch}" if self.branch else "HEAD"
        q = urllib.parse.quote
        return f"https://{CODELOAD_HOST}/{q(self.owner)}/{q(self.repo)}/zip/{q(ref, safe='/')}"


def parse_repo_url(url: str, branch: str | None = None) -> RepoRef:
    """Accept only https://github.com/<owner>/<repo> (optionally .git or a trailing slash)."""
    url = (url or "").strip()
    if len(url) > 300:
        raise RepoUrlError("The link is too long.")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise RepoUrlError("This is not a valid link.") from None
    if parts.scheme != "https":
        raise RepoUrlError("Only https:// GitHub links are accepted.")
    # Reject user:password@, ports and anything but the exact host. .hostname lower-cases.
    if parts.netloc.lower() not in ("github.com", "www.github.com"):
        raise RepoUrlError("Only links to github.com are accepted.")
    if parts.query or parts.fragment:
        raise RepoUrlError("Remove the part after '?' or '#' from the link.")
    segs = [s for s in parts.path.split("/") if s]
    if len(segs) != 2:
        raise RepoUrlError("Use the repository's main link: https://github.com/owner/repository")
    owner, repo = segs
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not OWNER_RE.match(owner) or not REPO_RE.match(repo) or repo in (".", ".."):
        raise RepoUrlError("The owner or repository name is not valid.")
    branch = (branch or "").strip() or None
    if branch is not None and not REF_RE.match(branch):
        raise RepoUrlError("The branch name is not valid.")
    return RepoRef(owner=owner, repo=repo, branch=branch)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # urllib then raises HTTPError for the 3xx response


def _opener() -> urllib.request.OpenerDirector:
    # ProxyHandler({}) ignores proxy settings from the environment, so the fixed host really is
    # the host that is contacted.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


READ_TIMEOUT_S = 30


def download_archive(ref: RepoRef, dest: Path, max_bytes: int, timeout_s: float = 120,
                     opener: urllib.request.OpenerDirector | None = None) -> int:
    """Stream the repository ZIP to dest (must not exist). Returns the size in bytes.

    timeout_s limits the whole download; each network read also times out after 30 s.
    """
    deadline = time.monotonic() + timeout_s
    url = ref.archive_url
    assert urllib.parse.urlsplit(url).hostname == CODELOAD_HOST
    req = urllib.request.Request(url, headers={"User-Agent": "CodeRakshak-scanner"})
    opener = opener or _opener()
    written = 0
    try:
        with opener.open(req, timeout=min(READ_TIMEOUT_S, timeout_s)) as resp:
            if resp.status != 200:
                raise DownloadError(f"GitHub answered with status {resp.status}.")
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > max_bytes:
                raise DownloadError(_too_big(max_bytes))
            with open(dest, "xb") as out:
                while chunk := resp.read(CHUNK):
                    written += len(chunk)
                    if written > max_bytes:
                        raise DownloadError(_too_big(max_bytes))
                    if time.monotonic() > deadline:
                        raise DownloadError(f"The download took longer than {int(timeout_s)} seconds.")
                    out.write(chunk)
    except urllib.error.HTTPError as e:
        dest.unlink(missing_ok=True)
        if e.code == 404:
            what = "branch" if ref.branch else "repository"
            raise DownloadError(
                f"The {what} was not found. Only public repositories can be scanned by link; "
                "for a private one, download it as a ZIP and upload that."
            ) from None
        if 300 <= e.code < 400:
            raise DownloadError("GitHub tried to redirect the download, which is not allowed. "
                                "Check that the link is the repository's current address.") from None
        raise DownloadError(f"GitHub answered with status {e.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        if isinstance(e, FileExistsError):
            raise  # never delete a file this call did not create
        dest.unlink(missing_ok=True)
        raise DownloadError("Could not download the repository from GitHub (network error or timeout).") from None
    except DownloadError:
        dest.unlink(missing_ok=True)
        raise
    return written


def _too_big(max_bytes: int) -> str:
    return f"The repository archive is larger than {max_bytes // (1024 * 1024)} MB."
