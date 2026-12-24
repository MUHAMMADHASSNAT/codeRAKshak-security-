from __future__ import annotations

from sqlalchemy import select

from app.db import session_factory
from app.models import AuditLog, User as UserRow, UserSession
from app.security import COOKIE
from tests.conftest import PASSWORD, User


def reg(client, email="a@example.com", password=PASSWORD):
    return client.post("/api/v1/auth/register", json={"email": email, "password": password, "name": "A"})


def test_register_sets_httponly_cookie_and_returns_csrf(client):
    r = reg(client)
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == "a@example.com" and len(body["csrf_token"]) > 30
    set_cookie = r.headers["set-cookie"]
    assert COOKIE in set_cookie and "HttpOnly" in set_cookie and "SameSite=lax" in set_cookie
    assert client.get("/api/v1/auth/me").json()["id"] == body["id"]


def test_password_stored_as_argon2id_not_plaintext(client):
    reg(client)
    with session_factory()() as db:
        u = db.scalar(select(UserRow))
        assert u.password_hash.startswith("$argon2id$")
        assert PASSWORD not in u.password_hash
        # only a hash of the session token is stored
        s = db.scalar(select(UserSession))
        assert client.cookies.get(COOKIE) not in (s.token_hash, None)


def test_email_is_case_insensitive_and_unique(client, new_client):
    assert reg(client, "Shop@Example.com").status_code == 201
    r = reg(new_client(), "shop@example.COM")
    assert r.status_code == 409


def test_weak_passwords_rejected(client):
    assert reg(client, password="short").status_code == 400
    assert reg(client, password="password123").status_code == 400
    assert reg(client, email="x@example.com", password="x@example.com").status_code == 400


def test_bad_email_rejected(client):
    assert reg(client, email="not-an-email").status_code == 422


def test_login_logout_flow(client, new_client):
    reg(client)
    other = new_client()
    assert other.get("/api/v1/auth/me").status_code == 401
    bad = other.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "wrong-password!"})
    assert bad.status_code == 401
    unknown = other.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": PASSWORD})
    assert unknown.status_code == 401
    assert bad.json()["detail"] == unknown.json()["detail"]  # does not reveal which accounts exist

    ok = other.post("/api/v1/auth/login", json={"email": "A@example.com", "password": PASSWORD})
    assert ok.status_code == 200
    csrf = ok.json()["csrf_token"]
    assert other.get("/api/v1/auth/me").status_code == 200

    assert other.post("/api/v1/auth/logout").status_code == 403  # CSRF token required
    assert other.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    assert other.get("/api/v1/auth/me").status_code == 401


def test_stolen_cookie_useless_after_logout(client, new_client):
    r = reg(client)
    token = client.cookies.get(COOKIE)
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": r.json()["csrf_token"]})
    attacker = new_client()
    attacker.cookies.set(COOKIE, token)
    assert attacker.get("/api/v1/auth/me").status_code == 401


def test_session_endpoint_never_401(client):
    assert client.get("/api/v1/auth/session").json() == {"logged_in": False, "me": None}
    reg(client)
    assert client.get("/api/v1/auth/session").json()["logged_in"] is True


def test_login_rate_limited(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("CR_LOGIN_LIMIT", "3")
    get_settings.cache_clear()
    codes = [
        client.post("/api/v1/auth/login", json={"email": "z@example.com", "password": "whatever-123"}).status_code
        for _ in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]


def test_audit_log_records_logins(client, new_client):
    User(client, "a@example.com")
    new_client().post("/api/v1/auth/login", json={"email": "a@example.com", "password": "nope-nope-nope"})
    with session_factory()() as db:
        actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert actions == ["register", "login_failed"]
