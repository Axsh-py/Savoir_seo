"""User disable/enable, password reset and change, session revocation, persistent login
throttling, expired-session cleanup, last-owner protection and project archiving."""
from conftest import PASSWORD, Browser, make_project
from savoir_dashboard import db, jobs, maintenance, models

NEW_PASSWORD = "another-long-password-42"


def _logged_out(browser):
    r = browser.get("/", follow_redirects=False)
    return r.status_code == 303 and r.headers["location"] == "/login"


def test_disable_revokes_sessions_and_blocks_login(browser_for, app_client, conn, users):
    vera, admin = browser_for("vera"), browser_for("admin")
    assert not _logged_out(vera)
    r = admin.post(f"/admin/users/{users['vera']}/status", {"action": "disable"}, page="/admin/users")
    assert r.status_code == 303
    assert _logged_out(vera)
    assert conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (users["vera"],)).fetchone()[0] == 0
    r = app_client.post("/login", data={"email": "vera@test.invalid", "password": PASSWORD})
    assert r.status_code == 401
    admin.post(f"/admin/users/{users['vera']}/status", {"action": "enable"}, page="/admin/users")
    assert browser_for("vera")  # can sign in again


def test_cannot_disable_self_last_admin_or_sole_owner(browser_for, conn, users):
    admin = browser_for("admin")
    r = admin.post(f"/admin/users/{users['admin']}/status", {"action": "disable"}, page="/admin/users")
    assert r.status_code == 409 and "own account" in r.text
    pid = make_project(conn, users, "alice")
    r = admin.post(f"/admin/users/{users['alice']}/status", {"action": "disable"}, page="/admin/users")
    assert r.status_code == 409 and "only active owner" in r.text
    models.set_member(conn, pid, users["bob"], "owner")
    r = admin.post(f"/admin/users/{users['alice']}/status", {"action": "disable"}, page="/admin/users")
    assert r.status_code == 303
    second_admin = models.create_user(conn, "root2@test.invalid", "Root2", PASSWORD, True)
    models.set_disabled(conn, models.user_by_id(conn, second_admin), users["admin"], True)  # another admin may
    try:
        models.set_disabled(conn, models.any_user_by_id(conn, users["admin"]), second_admin, True)
        raise AssertionError("disabling the last active administrator must be refused")
    except ValueError as exc:
        assert "last active administrator" in str(exc) or "own account" in str(exc)


def test_admin_password_reset_revokes_sessions(browser_for, app_client, users):
    bob, admin = browser_for("bob"), browser_for("admin")
    r = admin.post(f"/admin/users/{users['bob']}/password", {"password": "short"}, page="/admin/users")
    assert r.status_code == 400
    r = admin.post(f"/admin/users/{users['bob']}/password", {"password": NEW_PASSWORD}, page="/admin/users")
    assert r.status_code == 303
    assert _logged_out(bob)
    assert app_client.post("/login", data={"email": "bob@test.invalid", "password": PASSWORD}).status_code == 401
    from fastapi.testclient import TestClient
    from savoir_dashboard.app import app

    with TestClient(app, base_url="http://testserver") as c:
        Browser(c, "bob@test.invalid", NEW_PASSWORD)


def test_self_password_change_keeps_current_session_only(browser_for, users):
    first, second = browser_for("alice"), browser_for("alice")
    r = first.post("/account/password", {"current_password": "wrong", "new_password": NEW_PASSWORD,
                                         "repeat_password": NEW_PASSWORD}, page="/account")
    assert r.status_code == 400
    r = first.post("/account/password", {"current_password": PASSWORD, "new_password": NEW_PASSWORD,
                                         "repeat_password": NEW_PASSWORD}, page="/account")
    assert r.status_code == 303
    assert not _logged_out(first) and _logged_out(second)


def test_login_throttle_is_persistent(app_client, conn, users):
    for _ in range(models.LOGIN_MAX_PER_EMAIL):
        assert app_client.post("/login", data={"email": "alice@test.invalid", "password": "wrong-password!"}).status_code == 401
    # Stored in the database: a fresh process (new client, reloaded settings) still refuses, even the right password.
    from savoir_dashboard import config

    config.reset_settings()
    from fastapi.testclient import TestClient
    from savoir_dashboard.app import app

    with TestClient(app, base_url="http://testserver") as fresh:
        r = fresh.post("/login", data={"email": "alice@test.invalid", "password": PASSWORD})
        assert r.status_code == 429
    assert conn.execute("SELECT COUNT(*) FROM login_attempts WHERE key='email:alice@test.invalid'").fetchone()[0] >= 8
    # Expires: entries older than the window no longer count.
    conn.execute("UPDATE login_attempts SET ts = ts - ?", (models.LOGIN_WINDOW_S + 1,))
    assert app_client.post("/login", data={"email": "alice@test.invalid", "password": PASSWORD}, follow_redirects=False).status_code == 303


def test_ip_throttle_covers_many_emails(app_client, users):
    for i in range(models.LOGIN_MAX_PER_IP):
        app_client.post("/login", data={"email": f"nobody{i}@test.invalid", "password": "x" * 12})
    assert app_client.post("/login", data={"email": "alice@test.invalid", "password": PASSWORD}).status_code == 429


def test_expired_sessions_are_purged(conn, users, browser_for):
    browser_for("alice")
    conn.execute("UPDATE sessions SET expires_at=?", (db.now() - 1,))
    conn.execute("INSERT INTO login_attempts(key, ts) VALUES ('email:old', ?)", (db.now() - 2 * 86400,))
    assert maintenance.purge_sessions(conn) == 1
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM login_attempts WHERE key='email:old'").fetchone()[0] == 0


def test_last_active_owner_cannot_be_removed(browser_for, conn, users):
    pid = make_project(conn, users, "alice")
    admin = browser_for("admin")
    for role in ("remove", "editor", "viewer"):
        r = admin.post(f"/projects/{pid}/settings/members", {"user_id": str(users["alice"]), "role": role},
                       page=f"/projects/{pid}/settings")
        assert r.status_code == 400 and "at least one active owner" in r.text
    # A disabled second owner does not count as active.
    models.set_member(conn, pid, users["bob"], "owner")
    conn.execute("UPDATE users SET disabled=1 WHERE id=?", (users["bob"],))
    r = admin.post(f"/projects/{pid}/settings/members", {"user_id": str(users["alice"]), "role": "remove"},
                   page=f"/projects/{pid}/settings")
    assert r.status_code == 400
    conn.execute("UPDATE users SET disabled=0 WHERE id=?", (users["bob"],))
    r = admin.post(f"/projects/{pid}/settings/members", {"user_id": str(users["alice"]), "role": "remove"},
                   page=f"/projects/{pid}/settings")
    assert r.status_code == 303


def test_archive_and_restore(browser_for, conn, users):
    pid = make_project(conn, users, "alice")
    queued = jobs.enqueue(conn, pid, "audit", {}, users["alice"])
    alice, admin = browser_for("alice"), browser_for("admin")
    assert alice.post(f"/projects/{pid}/archive", {"confirm": "wrong"}, page=f"/projects/{pid}/settings").status_code == 400
    assert alice.post(f"/projects/{pid}/archive", {"confirm": "Site A"}, page=f"/projects/{pid}/settings").status_code == 303
    assert jobs.job_for(conn, pid, queued)["status"] == "cancelled"
    assert alice.get(f"/projects/{pid}").status_code == 404 and "Site A" not in alice.get("/").text
    assert conn.execute("SELECT COUNT(*) FROM runs WHERE project_id=?", (pid,)).fetchone()[0] == 0  # nothing deleted
    assert "Site A" in admin.get("/admin/projects").text
    assert alice.post(f"/admin/projects/{pid}/restore", {}, page="/").status_code == 403
    assert admin.post(f"/admin/projects/{pid}/restore", {}, page="/admin/projects").status_code == 303
    assert alice.get(f"/projects/{pid}").status_code == 200


def test_archive_refused_while_a_job_runs(browser_for, conn, users):
    pid = make_project(conn, users, "alice")
    jobs.enqueue(conn, pid, "audit", {}, users["alice"])
    jobs.claim(conn, "w")
    r = browser_for("alice").post(f"/projects/{pid}/archive", {"confirm": "Site A"}, page=f"/projects/{pid}/settings")
    assert r.status_code == 409
