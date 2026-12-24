"""Passwords, sessions, CSRF and rate limiting.

- Passwords: argon2id (argon2-cffi defaults). Unknown e-mails are checked against a dummy hash
  so a login takes about the same time whether or not the account exists.
- Sessions: random 256-bit token in an httpOnly, SameSite=Lax cookie. Only its sha256 is stored.
- CSRF: each session has a random token. Every POST/PATCH/DELETE must send it in the
  X-CSRF-Token header. A page on another site cannot read it, so it cannot forge requests.
- Rate limits: in memory, per process. Enough for one API process; move to Redis with RQ.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.models import AuditLog, User, UserSession, utcnow

COOKIE = "cr_session"
CSRF_HEADER = "X-CSRF-Token"
_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing")

COMMON_PASSWORDS = {
    "password123", "1234567890", "qwertyuiop", "pakistan123", "password1234",
    "12345678910", "iloveyou123", "admin12345", "letmein1234", "welcome123",
}


def password_problem(password: str, email: str) -> str | None:
    if len(password) < 10:
        return "Password must be at least 10 characters."
    if len(password) > 128:
        return "Password must be at most 128 characters."
    if password.lower() in COMMON_PASSWORDS or password.lower() == email.lower():
        return "This password is too easy to guess. Please choose another."
    return None


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash or _DUMMY_HASH, password) and stored_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str:
    hops = get_settings().trusted_proxy_hops
    if hops > 0:
        chain = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        # Each trusted proxy appends the address it saw; the client controls only entries further left.
        if len(chain) >= hops:
            return chain[-hops][:64]
    return request.client.host if request.client else "unknown"


def audit(db: Session, request: Request, action: str, user_id: str | None = None, target: str | None = None) -> None:
    db.add(AuditLog(user_id=user_id, action=action, target=target, ip=client_ip(request)))


# ---- sessions -------------------------------------------------------------------------------

def start_session(db: Session, response: Response, user: User, settings: Settings) -> UserSession:
    token = secrets.token_urlsafe(32)
    sess = UserSession(
        user_id=user.id,
        token_hash=_sha256(token),
        csrf_token=secrets.token_urlsafe(32),
        expires_at=utcnow() + timedelta(days=settings.session_days),
    )
    db.add(sess)
    response.set_cookie(
        COOKIE, token, max_age=settings.session_days * 86400, httponly=True,
        secure=settings.cookie_secure, samesite="lax", path="/",
    )
    return sess


def end_session(db: Session, response: Response, sess: UserSession | None, settings: Settings) -> None:
    if sess is not None:
        db.delete(sess)
    response.delete_cookie(COOKIE, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax")


def _aware(dt):
    from datetime import timezone

    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def optional_session(request: Request, db: Session = Depends(get_db)) -> UserSession | None:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == _sha256(token)))
    if sess is None:
        return None
    if _aware(sess.expires_at) <= utcnow():
        db.delete(sess)
        db.commit()
        return None
    return sess


def current_session(sess: UserSession | None = Depends(optional_session)) -> UserSession:
    if sess is None:
        raise HTTPException(401, "Please log in.")
    return sess


def current_user(sess: UserSession = Depends(current_session)) -> User:
    return sess.user


def require_csrf(request: Request, sess: UserSession = Depends(current_session)) -> UserSession:
    sent = request.headers.get(CSRF_HEADER, "")
    if not sent or not hmac.compare_digest(sent, sess.csrf_token):
        raise HTTPException(403, "Security check failed (CSRF token missing or wrong). Reload the page.")
    return sess


# ---- rate limiting --------------------------------------------------------------------------

class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_s: int) -> bool:
        """Record one attempt. Returns False if the key is over its limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def rate_limit(action: str, limit_attr: str):
    def dep(request: Request, settings: Settings = Depends(get_settings)) -> None:
        limit = getattr(settings, limit_attr)
        if not limiter.hit(f"{action}:{client_ip(request)}", limit, settings.rate_window_s):
            raise HTTPException(429, "Too many attempts. Please wait a few minutes and try again.")
    return dep
