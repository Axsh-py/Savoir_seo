"""Shared fixtures: an isolated data directory, app client and users per test."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

DASHBOARD = Path(__file__).resolve().parents[1]
if str(DASHBOARD) not in sys.path:
    sys.path.insert(0, str(DASHBOARD))

PASSWORD = "correct-horse-battery-1"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SAVOIR_SEO_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SAVOIR_SEO_SECRET_KEY", "test-secret-key-" + "x" * 40)
    monkeypatch.delenv("SAVOIR_SEO_ALLOW_LOCAL_TARGETS", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    for var in ("SAVOIR_SEO_OPENAI_API_KEY", "OPENAI_API_KEY", "SAVOIR_SEO_OPENAI_BASE_URL", "SAVOIR_SEO_AGENT_MODEL",
                "SAVOIR_SEO_AGENT_MODELS", "SAVOIR_SEO_AGENT_DAILY_TOKEN_LIMIT", "SAVOIR_SEO_AGENT_AUDIT_TOKEN_LIMIT"):
        monkeypatch.delenv(var, raising=False)
    for var in ("SAVOIR_SEO_SANDBOX_URL", "SAVOIR_SEO_SANDBOX_ROOT", "SAVOIR_SEO_ALLOW_LOCAL_REPOS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SAVOIR_SEO_SANDBOX_TOKEN_FILE", str(tmp_path / "control" / "token"))
    from savoir_dashboard import config, db

    config.reset_settings()
    db.init_db()
    yield tmp_path
    config.reset_settings()


@pytest.fixture()
def conn(env):
    from savoir_dashboard import db

    c = db.connect()
    yield c
    c.close()


@pytest.fixture()
def users(conn):
    from savoir_dashboard import models

    ids = {
        "admin": models.create_user(conn, "admin@test.invalid", "Admin", PASSWORD, True),
        "alice": models.create_user(conn, "alice@test.invalid", "Alice", PASSWORD),
        "bob": models.create_user(conn, "bob@test.invalid", "Bob", PASSWORD),
        "vera": models.create_user(conn, "vera@test.invalid", "Vera", PASSWORD),
    }
    return ids


def make_project(conn, users, owner="alice", name="Site A", url="https://www.example.com/"):
    """Administrators add websites; ``owner`` becomes the project's owner."""
    from savoir_dashboard import models

    admin = models.user_by_id(conn, users["admin"])
    pid = models.create_project(conn, admin, name, url)
    if owner != "admin":
        models.set_member(conn, pid, users[owner], "owner")
        models.set_member(conn, pid, users["admin"], None)
    return pid


class Browser:
    """TestClient wrapper that logs in and sends the page's CSRF token."""

    def __init__(self, client, email, password=PASSWORD):
        self.c = client
        r = client.post("/login", data={"email": email, "password": password}, follow_redirects=False)
        assert r.status_code == 303, r.text

    def csrf(self, page="/"):
        m = re.search(r'name="csrf" value="([^"]+)"', self.c.get(page).text)
        return m.group(1) if m else ""

    def get(self, path, **kw):
        return self.c.get(path, **kw)

    def post(self, path, data=None, page="/", **kw):
        data = dict(data or {})
        data.setdefault("csrf", self.csrf(page))
        kw.setdefault("follow_redirects", False)
        return self.c.post(path, data=data, **kw)


@pytest.fixture()
def app_client(env):
    from fastapi.testclient import TestClient
    from savoir_dashboard.app import app

    with TestClient(app, base_url="http://testserver") as client:
        yield client


@pytest.fixture()
def browser_for(app_client, users, env):
    from fastapi.testclient import TestClient
    from savoir_dashboard.app import app

    clients = []

    def make(name):
        client = TestClient(app, base_url="http://testserver")
        clients.append(client)
        return Browser(client, f"{name}@test.invalid")

    yield make
    for c in clients:
        c.close()
