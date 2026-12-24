from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.jobs import ACTIVE
from app.models import Project, User, UserSession
from app.security import audit, current_user, require_csrf

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    keep_code: bool = False


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    keep_code: bool | None = None


class ProjectOut(BaseModel):
    id: str
    name: str
    keep_code: bool
    created_at: datetime
    scan_count: int
    last_scan_status: str | None
    last_scan_at: datetime | None


def project_out(p: Project) -> ProjectOut:
    last = p.scans[0] if p.scans else None
    return ProjectOut(
        id=p.id, name=p.name, keep_code=p.keep_code, created_at=p.created_at,
        scan_count=len(p.scans), last_scan_status=last.status if last else None,
        last_scan_at=last.created_at if last else None,
    )


def owned_project(db: Session, project_id: str, user: User) -> Project:
    """404 (not 403) for other people's projects, so their existence is not revealed."""
    p = db.get(Project, project_id)
    if p is None or p.owner_id != user.id:
        raise HTTPException(404, "Project not found.")
    return p


@router.get("", response_model=list[ProjectOut])
def list_projects(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[ProjectOut]:
    rows = db.scalars(select(Project).where(Project.owner_id == user.id).order_by(Project.created_at.desc()))
    return [project_out(p) for p in rows]


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, request: Request, sess: UserSession = Depends(require_csrf),
                   db: Session = Depends(get_db)) -> ProjectOut:
    p = Project(owner_id=sess.user_id, name=body.name.strip(), keep_code=body.keep_code)
    db.add(p)
    db.flush()
    audit(db, request, "project_create", sess.user_id, p.id)
    db.commit()
    db.refresh(p)
    return project_out(p)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> ProjectOut:
    return project_out(owned_project(db, project_id, user))


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(project_id: str, body: ProjectPatch, sess: UserSession = Depends(require_csrf),
                   db: Session = Depends(get_db)) -> ProjectOut:
    p = owned_project(db, project_id, sess.user)
    if body.name is not None:
        p.name = body.name.strip()
    if body.keep_code is not None:
        p.keep_code = body.keep_code
    db.commit()
    return project_out(p)


@router.delete("/{project_id}", status_code=204)
def delete_project(project_id: str, request: Request, sess: UserSession = Depends(require_csrf),
                   db: Session = Depends(get_db)) -> Response:
    p = owned_project(db, project_id, sess.user)
    if any(s.status in ACTIVE for s in p.scans):
        raise HTTPException(409, "A scan is still running in this project. Try again when it finishes.")
    for s in p.scans:  # remove any kept uploads from disk
        if s.source and s.source.storage_path:
            Path(s.source.storage_path).unlink(missing_ok=True)
    audit(db, request, "project_delete", sess.user_id, p.id)
    db.delete(p)
    db.commit()
    return Response(status_code=204)
