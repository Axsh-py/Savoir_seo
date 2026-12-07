"""Authentication, CSRF, server-side permissions and per-project isolation."""
import re

from savoir_dashboard import db, models


def _project(conn, users, owner="alice", name="Site A", url="https://www.example.com/"):
    user = models.user_by_id(conn, users[owner])
    return models.create_project(conn, user, name, url)


def test_pages_require_login(app_client):
    for path in ["/", "/projects/1", "/admin/users"]:
        r = app_client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
    assert app_client.get("/api/projects/1/jobs/1", follow_redirects=False).status_code == 303


def test_security_headers_and_health(app_client):
    r = app_client.get("/login")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["x-frame-options"] == "DENY"
    h = app_client.get("/healthz").json()
    assert h["database"] == "ok" and h["status"] in ("ok", "degraded")


def test_bad_login_and_rate_limit(app_client, users):
    for _ in range(8):
        r = app_client.post("/login", data={"email": "alice@test.invalid", "password": "wrong-password!"})
        assert r.status_code == 401
    r = app_client.post("/login", data={"email": "alice@test.invalid", "password": "wrong-password!"})
    assert r.status_code == 429


def test_csrf_required(browser_for):
    alice = browser_for("alice")
    r = alice.post("/projects", {"name": "X", "base_url": "https://www.example.com/", "csrf": "forged"})
    assert r.status_code == 403
    r = alice.post("/projects", {"name": "X", "base_url": "https://www.example.com/"})
    assert r.status_code == 303


def test_cross_origin_post_refused(app_client, users):
    r = app_client.post("/login", data={"email": "alice@test.invalid", "password": "x"},
                        headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_project_isolation(browser_for, conn, users):
    pid_a = _project(conn, users, "alice", "Savoir", "https://www.example.com/")
    pid_b = _project(conn, users, "bob", "Other", "https://www.example.org/")
    alice, bob = browser_for("alice"), browser_for("bob")
    assert "Savoir" in alice.get("/").text and "Other" not in alice.get("/").text
    # Bob cannot read, audit, fix, configure or download anything of Alice's project.
    for path in [f"/projects/{pid_a}", f"/projects/{pid_a}/settings", f"/projects/{pid_a}/runs/1",
                 f"/projects/{pid_a}/runs/1/report.html", f"/projects/{pid_a}/fixes/1"]:
        assert bob.get(path).status_code == 404, path
    assert bob.get(f"/api/projects/{pid_a}/jobs/1").status_code == 404
    r = bob.post(f"/projects/{pid_a}/audits", {"mode": "page", "url": "https://www.example.com/"}, page=f"/projects/{pid_b}")
    assert r.status_code == 404
    r = bob.post(f"/projects/{pid_a}/settings/connection", {"kind": "git", "repo": "x"}, page=f"/projects/{pid_b}")
    assert r.status_code == 404
    assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0


def test_viewer_cannot_change_anything(browser_for, conn, users):
    pid = _project(conn, users)
    models.set_member(conn, pid, users["vera"], "viewer")
    vera = browser_for("vera")
    assert vera.get(f"/projects/{pid}").status_code == 200
    assert vera.post(f"/projects/{pid}/audits", {"mode": "page"}, page=f"/projects/{pid}").status_code == 403
    assert vera.post(f"/projects/{pid}/fixes", {"finding_id": "1"}, page=f"/projects/{pid}").status_code in (403, 404)
    assert vera.get(f"/projects/{pid}/settings").status_code == 403
    assert vera.get("/admin/users").status_code == 403


def test_audit_must_stay_on_project_origin(browser_for, conn, users):
    pid = _project(conn, users)
    alice = browser_for("alice")
    r = alice.post(f"/projects/{pid}/audits", {"mode": "page", "url": "https://attacker.example/"}, page=f"/projects/{pid}")
    assert r.status_code == 400
    r = alice.post(f"/projects/{pid}/audits", {"mode": "site", "url": "https://www.example.com/", "max_pages": "10"}, page=f"/projects/{pid}")
    assert r.status_code == 303
    job = conn.execute("SELECT * FROM jobs").fetchone()
    assert job["project_id"] == pid and job["kind"] == "audit"


def test_private_targets_need_admin_allowlist(browser_for, conn, users):
    alice = browser_for("alice")
    r = alice.post("/projects", {"name": "Local", "base_url": "http://127.0.0.1:9/"})
    pid = int(re.search(r"/projects/(\d+)", r.headers["location"]).group(1)) if r.status_code == 303 else None
    if pid:
        # Non-admins cannot set a local target, so the audit is refused by the URL safety checks later.
        alice.post(f"/projects/{pid}/settings/project", {"name": "Local", "base_url": "http://127.0.0.1:9/", "local_target": "127.0.0.1:9"},
                   page=f"/projects/{pid}/settings")
        assert conn.execute("SELECT local_target FROM projects WHERE id=?", (pid,)).fetchone()[0] is None


def test_secrets_never_reach_the_browser(browser_for, conn, users):
    pid = _project(conn, users)
    alice = browser_for("alice")
    secret = "ghp_" + "Z" * 36
    r = alice.post(f"/projects/{pid}/settings/connection", {"kind": "git", "repo": "https://github.com/example/site.git",
                   "base_branch": "main", "build_command": "npm run build", "output_dir": "dist", "git_token": secret},
                   page=f"/projects/{pid}/settings")
    assert r.status_code == 303
    psi = "AIza" + "Q" * 35
    alice.post(f"/projects/{pid}/settings/integration/pagespeed", {"enabled": "on", "api_key": psi, "strategy": "mobile"},
               page=f"/projects/{pid}/settings")
    for path in [f"/projects/{pid}/settings", f"/projects/{pid}"]:
        html = alice.get(path).text
        assert secret not in html and psi not in html
    row = conn.execute("SELECT * FROM connections WHERE project_id=?", (pid,)).fetchone()
    assert secret not in row["secret_enc"] and secret not in row["config_json"]
    assert models.connection(conn, pid, with_secrets=True)["secrets"]["git_token"] == secret
    # Saving again with an empty token keeps the stored one.
    alice.post(f"/projects/{pid}/settings/connection", {"kind": "git", "repo": "https://github.com/example/site.git",
               "build_command": "npm run build", "output_dir": "dist", "git_token": ""}, page=f"/projects/{pid}/settings")
    assert models.connection(conn, pid, with_secrets=True)["secrets"]["git_token"] == secret
    log = " ".join(r["detail"] or "" for r in conn.execute("SELECT detail FROM audit_log"))
    assert secret not in log and psi not in log


def test_push_requires_owner_and_typed_confirmation(browser_for, conn, users):
    pid = _project(conn, users)
    models.set_member(conn, pid, users["bob"], "editor")
    jid = conn.execute("INSERT INTO jobs(project_id, kind, status, params_json, created_at, progress, stage, message, attempts) "
                       "VALUES (?, 'fix', 'succeeded', '{}', ?, 1, 'done', '', 1)", (pid, db.now())).lastrowid
    bob, alice = browser_for("bob"), browser_for("alice")
    assert bob.post(f"/projects/{pid}/fixes/{jid}/push", {"confirm": f"savoir-seo/fix-{jid}"}, page=f"/projects/{pid}").status_code == 403
    assert alice.post(f"/projects/{pid}/fixes/{jid}/push", {"confirm": "yes"}, page=f"/projects/{pid}").status_code == 400
    # Correct confirmation but nothing committed: refused, nothing pushed.
    assert alice.post(f"/projects/{pid}/fixes/{jid}/push", {"confirm": f"savoir-seo/fix-{jid}"}, page=f"/projects/{pid}").status_code == 409
