from __future__ import annotations

import hashlib
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.projects import owned_project
from app.config import Settings, get_settings
from app.db import get_db
from app.ingest.github import RepoUrlError, parse_repo_url
from app.jobs import enqueue_scan, uploads_dir
from app.models import Finding, Scan, Source, User, UserSession, utcnow
from app.security import audit, current_user, rate_limit, require_csrf

router = APIRouter(prefix="/api/v1", tags=["scans"])
CHUNK = 1024 * 1024


class ScanCreated(BaseModel):
    scan_id: str
    status: str


class GithubScanIn(BaseModel):
    url: str
    branch: str | None = None
    ownership_confirmed: bool = False


class ScanOut(BaseModel):
    id: str
    project_id: str
    project_name: str
    status: str
    error: str | None
    sandbox_mode: str
    source_kind: str
    original_filename: str | None
    repo_url: str | None
    repo_branch: str | None
    commit_sha: str | None
    file_count: int | None
    files_scanned: int | None
    scanner_errors: int | None
    duration_ms: int | None
    tool_versions: dict
    notes: list[str]
    code_deleted: bool
    created_at: datetime
    finished_at: datetime | None
    counts: dict[str, int]


class FindingOut(BaseModel):
    id: str
    tool: str
    category: str
    cwe: str | None
    severity: str
    file_path: str
    start_line: int
    end_line: int
    message: str
    snippet: str
    rule_ids: list[str]
    fingerprint: str
    package: str | None
    package_version: str | None
    fixed_version: str | None
    advisory_ids: list[str]


def scan_out(scan: Scan) -> ScanOut:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in scan.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return ScanOut(
        id=scan.id, project_id=scan.project_id, project_name=scan.project.name,
        status=scan.status, error=scan.error, sandbox_mode=scan.sandbox_mode,
        source_kind=scan.source.kind, original_filename=scan.source.original_filename,
        repo_url=scan.source.repo_url, repo_branch=scan.source.repo_branch,
        commit_sha=scan.source.commit_sha, file_count=scan.source.file_count,
        files_scanned=scan.files_scanned, scanner_errors=scan.scanner_errors,
        duration_ms=scan.duration_ms, tool_versions=scan.tool_versions or {}, notes=scan.notes or [],
        code_deleted=scan.source.storage_path is None, created_at=scan.created_at,
        finished_at=scan.finished_at, counts=counts,
    )


def _display_name(name: str | None) -> str | None:
    if not name:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(ch for ch in base if ch.isprintable())[:255] or None


@router.post(
    "/projects/{project_id}/scans/zip",
    response_model=ScanCreated,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit("upload", "upload_limit"))],
)
async def create_zip_scan(
    project_id: str,
    request: Request,
    file: UploadFile = File(...),
    ownership_confirmed: bool = Form(False),
    sess: UserSession = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanCreated:
    project = owned_project(db, project_id, sess.user)
    if not ownership_confirmed:
        raise HTTPException(400, "Please confirm that you own this code or have permission to scan it.")

    up_dir = uploads_dir(settings)
    up_dir.mkdir(parents=True, exist_ok=True)
    source_id = str(uuid.uuid4())
    dest = up_dir / f"{source_id}.zip"  # never use the uploaded name on disk
    limit = settings.max_upload_mb * 1024 * 1024
    sha, size = hashlib.sha256(), 0
    try:
        with open(dest, "xb") as out:
            while chunk := await file.read(CHUNK):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"The ZIP is larger than {settings.max_upload_mb} MB.")
                sha.update(chunk)
                out.write(chunk)
        if size == 0 or not zipfile.is_zipfile(dest):
            raise HTTPException(400, "The file is not a valid ZIP archive.")
    except HTTPException:
        Path(dest).unlink(missing_ok=True)
        raise

    source = Source(
        id=source_id, project_id=project.id, kind="zip",
        original_filename=_display_name(file.filename), sha256=sha.hexdigest(), size_bytes=size,
        storage_path=str(dest), ownership_confirmed_at=utcnow(),
    )
    scan = Scan(project_id=project.id, source=source, status="queued", sandbox_mode=settings.sandbox_mode)
    db.add_all([source, scan])
    db.flush()
    audit(db, request, "scan_create", sess.user_id, scan.id)
    db.commit()
    enqueue_scan(settings, scan.id)
    db.refresh(scan)
    return ScanCreated(scan_id=scan.id, status=scan.status)


@router.post(
    "/projects/{project_id}/scans/github",
    response_model=ScanCreated,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit("upload", "upload_limit"))],
)
def create_github_scan(
    project_id: str,
    body: GithubScanIn,
    request: Request,
    sess: UserSession = Depends(require_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanCreated:
    """Queue a scan of a public GitHub repository. The download happens in the job."""
    project = owned_project(db, project_id, sess.user)
    if not body.ownership_confirmed:
        raise HTTPException(400, "Please confirm that you own this code or have permission to scan it.")
    try:
        ref = parse_repo_url(body.url, body.branch)
    except RepoUrlError as e:
        raise HTTPException(400, str(e)) from None

    source_id = str(uuid.uuid4())
    source = Source(
        id=source_id, project_id=project.id, kind="github", original_filename=ref.display,
        repo_url=f"https://github.com/{ref.owner}/{ref.repo}", repo_branch=ref.branch,
        storage_path=str(uploads_dir(settings) / f"{source_id}.zip"), ownership_confirmed_at=utcnow(),
    )
    scan = Scan(project_id=project.id, source=source, status="queued", sandbox_mode=settings.sandbox_mode)
    db.add_all([source, scan])
    db.flush()
    audit(db, request, "scan_create_github", sess.user_id, scan.id)
    db.commit()
    enqueue_scan(settings, scan.id)
    db.refresh(scan)
    return ScanCreated(scan_id=scan.id, status=scan.status)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def project_scans(project_id: str, user: User = Depends(current_user),
                  db: Session = Depends(get_db)) -> list[ScanOut]:
    project = owned_project(db, project_id, user)
    return [scan_out(s) for s in project.scans]


def owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.project.owner_id != user.id:
        raise HTTPException(404, "Scan not found.")
    return scan


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> ScanOut:
    return scan_out(owned_scan(db, scan_id, user))


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def get_findings(scan_id: str, user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> list[FindingOut]:
    owned_scan(db, scan_id, user)
    rows = db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.position))
    return [FindingOut.model_validate(r, from_attributes=True) for r in rows]
