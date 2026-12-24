from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.models import User, UserSession
from app.security import (
    audit, current_session, end_session, hash_password, optional_session, password_problem,
    rate_limit, require_csrf, start_session, verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)
    name: str = Field(min_length=1, max_length=100)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)


class Me(BaseModel):
    id: str
    email: str
    name: str
    preferred_lang: str
    created_at: datetime
    csrf_token: str


def _me(sess: UserSession) -> Me:
    u = sess.user
    return Me(id=u.id, email=u.email, name=u.name, preferred_lang=u.preferred_lang,
              created_at=u.created_at, csrf_token=sess.csrf_token)


@router.post("/register", response_model=Me, status_code=201,
             dependencies=[Depends(rate_limit("register", "register_limit"))])
def register(body: RegisterIn, request: Request, response: Response,
             db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> Me:
    email = body.email.lower()
    if problem := password_problem(body.password, email):
        raise HTTPException(400, problem)
    user = User(email=email, password_hash=hash_password(body.password), name=body.name.strip())
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with this e-mail already exists.") from None
    sess = start_session(db, response, user, settings)
    audit(db, request, "register", user.id)
    db.commit()
    return _me(sess)


@router.post("/login", response_model=Me, dependencies=[Depends(rate_limit("login", "login_limit"))])
def login(body: LoginIn, request: Request, response: Response,
          db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> Me:
    email = body.email.lower()
    user = db.scalar(select(User).where(User.email == email))
    if not verify_password(user.password_hash if user else None, body.password):
        audit(db, request, "login_failed", user.id if user else None, target=email[:100])
        db.commit()
        raise HTTPException(401, "E-mail or password is wrong.")
    sess = start_session(db, response, user, settings)
    audit(db, request, "login", user.id)
    db.commit()
    return _me(sess)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, sess: UserSession = Depends(require_csrf),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> Response:
    audit(db, request, "logout", sess.user_id)
    end_session(db, response, db.merge(sess), settings)
    db.commit()
    response.status_code = 204
    return response


@router.get("/me", response_model=Me)
def me(sess: UserSession = Depends(current_session)) -> Me:
    return _me(sess)


@router.get("/session")
def session_state(sess: UserSession | None = Depends(optional_session)) -> dict:
    """For the web app: tells whether someone is logged in without returning a 401."""
    return {"logged_in": sess is not None, "me": _me(sess).model_dump(mode="json") if sess else None}
