from __future__ import annotations

from tests.conftest import User, make_zip


def test_projects_require_login(client):
    assert client.get("/api/v1/projects").status_code == 401
    assert client.post("/api/v1/projects", json={"name": "x"}).status_code == 401


def test_create_requires_csrf(client, user):
    assert client.post("/api/v1/projects", json={"name": "x"}).status_code == 403
    assert client.post("/api/v1/projects", json={"name": "x"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403


def test_crud(client, user):
    pid = user.project("Bakery site")
    [p] = client.get("/api/v1/projects").json()
    assert p["name"] == "Bakery site" and p["scan_count"] == 0 and p["keep_code"] is False
    assert p["created_at"].endswith(("Z", "+00:00"))
    r = client.patch(f"/api/v1/projects/{pid}", json={"name": "Bakery", "keep_code": True}, headers=user.h)
    assert r.json()["name"] == "Bakery" and r.json()["keep_code"] is True
    assert client.delete(f"/api/v1/projects/{pid}", headers=user.h).status_code == 204
    assert client.get("/api/v1/projects").json() == []


def test_other_users_cannot_see_or_touch_projects_or_scans(client, new_client, user):
    pid = user.project()
    scan_id = user.upload(pid, make_zip({"../x.php": "<?php"})).json()["scan_id"]

    intruder = User(new_client(), "intruder@example.com")
    c = intruder.c
    assert c.get("/api/v1/projects").json() == []
    assert c.get(f"/api/v1/projects/{pid}").status_code == 404
    assert c.patch(f"/api/v1/projects/{pid}", json={"name": "pwned"}, headers=intruder.h).status_code == 404
    assert c.delete(f"/api/v1/projects/{pid}", headers=intruder.h).status_code == 404
    assert c.get(f"/api/v1/projects/{pid}/scans").status_code == 404
    assert c.get(f"/api/v1/scans/{scan_id}").status_code == 404
    assert c.get(f"/api/v1/scans/{scan_id}/findings").status_code == 404
    assert intruder.upload(pid, make_zip({"a.php": "<?php"})).status_code == 404
    # still intact for the owner
    assert client.get(f"/api/v1/projects/{pid}").json()["name"] == "My shop"


def test_scan_history_newest_first(client, user):
    pid = user.project()
    first = user.upload(pid, make_zip({"../a.php": "x"}), name="first.zip").json()["scan_id"]
    second = user.upload(pid, make_zip({"../b.php": "x"}), name="second.zip").json()["scan_id"]
    history = client.get(f"/api/v1/projects/{pid}/scans").json()
    assert [s["id"] for s in history] == [second, first]
    assert client.get("/api/v1/projects").json()[0]["scan_count"] == 2


def test_delete_project_removes_scans(client, user):
    pid = user.project()
    scan_id = user.upload(pid, make_zip({"../a.php": "x"})).json()["scan_id"]
    client.delete(f"/api/v1/projects/{pid}", headers=user.h)
    assert client.get(f"/api/v1/scans/{scan_id}").status_code == 404
