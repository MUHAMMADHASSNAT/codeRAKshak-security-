from __future__ import annotations

import hashlib
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.jobs import enqueue_scan, uploads_dir
from app.models import Finding, Scan, Source, utcnow

router = APIRouter(prefix="/api/v1", tags=["scans"])
CHUNK = 1024 * 1024


class ScanCreated(BaseModel):
    scan_id: str
    status: str


class ScanOut(BaseModel):
    id: str
    status: str
    error: str | None
    sandbox_mode: str
    original_filename: str | None
    file_count: int | None
    files_scanned: int | None
    scanner_errors: int | None
    duration_ms: int | None
    tool_versions: dict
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


def _utc(dt: datetime | None) -> datetime | None:
    """SQLite drops the timezone; every time we store is UTC."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _scan_out(scan: Scan) -> ScanOut:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in scan.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return ScanOut(
        id=scan.id, status=scan.status, error=scan.error, sandbox_mode=scan.sandbox_mode,
        original_filename=scan.source.original_filename, file_count=scan.source.file_count,
        files_scanned=scan.files_scanned, scanner_errors=scan.scanner_errors,
        duration_ms=scan.duration_ms, tool_versions=scan.tool_versions or {},
        code_deleted=scan.source.storage_path is None, created_at=_utc(scan.created_at),
        finished_at=_utc(scan.finished_at), counts=counts,
    )


def _display_name(name: str | None) -> str | None:
    if not name:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(ch for ch in base if ch.isprintable())[:255] or None


@router.post("/scans", response_model=ScanCreated, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    file: UploadFile = File(...),
    ownership_confirmed: bool = Form(False),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanCreated:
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
        id=source_id, kind="zip", original_filename=_display_name(file.filename),
        sha256=sha.hexdigest(), size_bytes=size, storage_path=str(dest),
        ownership_confirmed_at=utcnow(),
    )
    scan = Scan(source=source, status="queued", sandbox_mode=settings.sandbox_mode)
    db.add_all([source, scan])
    db.commit()
    enqueue_scan(settings, scan.id)
    db.refresh(scan)
    return ScanCreated(scan_id=scan.id, status=scan.status)


@router.get("/scans", response_model=list[ScanOut])
def list_scans(db: Session = Depends(get_db)) -> list[ScanOut]:
    scans = db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(50)).all()
    return [_scan_out(s) for s in scans]


def _get_scan(db: Session, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return scan


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanOut:
    return _scan_out(_get_scan(db, scan_id))


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def get_findings(scan_id: str, db: Session = Depends(get_db)) -> list[FindingOut]:
    _get_scan(db, scan_id)
    rows = db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.position))
    return [FindingOut.model_validate(r, from_attributes=True) for r in rows]
