"""The scan job: safe extract -> Semgrep (sandboxed) -> normalize -> save -> delete code."""
from __future__ import annotations

import logging
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import session_factory
from app.ingest.zip_safe import Limits, UnsafeArchive, extract_zip
from app.models import Finding, Scan, utcnow
from app.scanning import normalize
from app.scanning.sandbox import ScanError, run_semgrep

log = logging.getLogger("coderakshak.jobs")
_executor: ThreadPoolExecutor | None = None
ACTIVE = ("queued", "extracting", "scanning")


def uploads_dir(settings: Settings) -> Path:
    return settings.data_dir / "uploads"


def work_dir(settings: Settings, scan_id: str) -> Path:
    return settings.data_dir / "work" / scan_id


def rules_commit(settings: Settings) -> str | None:
    f = settings.rules_dir / "vendor" / "COMMIT"
    return f.read_text(encoding="utf-8").strip() if f.exists() else None


def enqueue_scan(settings: Settings, scan_id: str) -> None:
    global _executor
    if settings.queue_mode == "sync":
        run_scan(settings, scan_id)
        return
    if _executor is None:
        # One scan at a time: this PC has 8 GB RAM. The Redis/RQ worker replaces this
        # once Docker is installed (see README, "Known gaps").
        _executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
    _executor.submit(run_scan, settings, scan_id)


def _set(db: Session, scan: Scan, **fields) -> None:
    for k, v in fields.items():
        setattr(scan, k, v)
    db.commit()


def run_scan(settings: Settings, scan_id: str) -> None:
    db = session_factory()()
    scan = db.get(Scan, scan_id)
    if scan is None:
        db.close()
        return
    work = work_dir(settings, scan_id)
    code_dir, out_dir = work / "src", work / "out"
    try:
        _set(db, scan, status="extracting", started_at=utcnow())
        limits = Limits(
            max_files=settings.max_files,
            max_unpacked_bytes=settings.max_unpacked_mb * 1024 * 1024,
            max_ratio=settings.max_ratio,
        )
        result = extract_zip(Path(scan.source.storage_path), code_dir, limits)
        scan.source.file_count = result.file_count

        _set(db, scan, status="scanning")
        run = run_semgrep(settings, code_dir, out_dir)
        findings = normalize.from_semgrep(run.report, code_dir)

        for pos, f in enumerate(findings):
            db.add(Finding(
                scan_id=scan.id, position=pos, tool=f.tool, fingerprint=f.fingerprint,
                category=f.category, cwe=f.cwe, severity=f.severity, file_path=f.file_path,
                start_line=f.start_line, end_line=f.end_line, message=f.message,
                snippet=f.snippet, rule_ids=f.rule_ids,
            ))
        _set(
            db, scan,
            status="done",
            duration_ms=run.duration_ms,
            files_scanned=len([
                p for p in run.report.get("paths", {}).get("scanned", [])
                if p.replace("\\", "/").rsplit("/", 1)[-1] != ".semgrepignore"  # our own file
            ]),
            scanner_errors=len(run.report.get("errors", [])),
            tool_versions={"semgrep": run.report.get("version"), "rules": rules_commit(settings)},
            finished_at=utcnow(),
        )
    except (UnsafeArchive, ScanError) as exc:
        db.rollback()
        _set(db, scan, status="failed", error=str(exc), finished_at=utcnow())
    except Exception:  # noqa: BLE001 - never leave a scan stuck in "scanning"
        log.exception("scan %s crashed", scan_id)
        db.rollback()
        _set(db, scan, status="failed", error="Internal error during the scan.", finished_at=utcnow())
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _delete_upload_unless_kept(settings, db, scan)
        db.close()


def _delete_upload_unless_kept(settings: Settings, db: Session, scan: Scan) -> None:
    if scan.project.keep_code or scan.source.storage_path is None:
        return
    Path(scan.source.storage_path).unlink(missing_ok=True)
    scan.source.storage_path = None
    scan.source.deleted_at = utcnow()
    db.commit()


def recover_after_restart(settings: Settings) -> None:
    """In-memory queue: scans that were running when the server stopped cannot resume."""
    db = session_factory()()
    try:
        for scan in db.scalars(select(Scan).where(Scan.status.in_(ACTIVE))).all():
            scan.status, scan.error = "failed", "The server restarted during this scan. Please scan again."
            scan.finished_at = utcnow()
            db.commit()
            _delete_upload_unless_kept(settings, db, scan)
    finally:
        db.close()
    shutil.rmtree(settings.data_dir / "work", ignore_errors=True)
