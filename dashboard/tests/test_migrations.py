"""Versioned migrations: a populated 1.0.0 (schema v1) database upgrades in place, keeps every
row, gets a pre-migration snapshot, and refuses a database from a newer release."""
import sqlite3

import pytest
from savoir_dashboard import db
from savoir_dashboard.security import encrypt_json, hash_password


def _v1_database(path):
    """A database exactly as Savoir SEO 1.0.0 left it, with data in every table."""
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(db.SCHEMA_V1)
    conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '1')")
    conn.execute("INSERT INTO meta(key, value) VALUES ('worker_heartbeat:x', '1')")
    conn.execute("INSERT INTO users(id, email, name, password_hash, is_admin, created_at) VALUES (1, 'a@x.invalid', 'A', ?, 1, 1)",
                 (hash_password("correct-horse-battery-1"),))
    conn.execute("INSERT INTO sessions VALUES ('h', 1, 'c', 1, 9999999999)")
    conn.execute("INSERT INTO projects(id, name, base_url, created_by, created_at, local_target) "
                 "VALUES (1, 'Demo', 'http://127.0.0.1:4810/', 1, 1, '127.0.0.1:4810')")
    conn.execute("INSERT INTO memberships VALUES (1, 1, 'owner')")
    conn.execute("INSERT INTO connections(project_id, kind, config_json, secret_enc, updated_at) VALUES (1, 'git', ?, ?, 1)",
                 ('{"repo": "/repos/demo", "install_command": "npm ci", "build_command": "npm run build", "output_dir": "build/client"}',
                  encrypt_json({"git_token": "ghp_" + "A" * 36})))
    conn.execute("INSERT INTO jobs(id, project_id, kind, status, params_json, created_by, created_at, attempts) "
                 "VALUES (1, 1, 'audit', 'succeeded', '{}', 1, 1, 1), (2, 1, 'fix', 'succeeded', '{\"finding_ids\": [1]}', 1, 2, 1)")
    conn.execute("INSERT INTO job_events(job_id, ts, level, message) VALUES (1, 1, 'info', 'x'), (2, 2, 'info', 'y')")
    conn.execute("INSERT INTO runs(id, project_id, job_id, mode, url, status, started_at, result_path) "
                 "VALUES (1, 1, 1, 'site', 'u', 'succeeded', 1, '/data/runs/project-1/run-1/result.json')")
    conn.execute("INSERT INTO findings(id, run_id, project_id, fingerprint, check_id, category, severity, title, message, fix_policy) "
                 "VALUES (1, 1, 1, 'fp', 'c', 'Technical', 'High', 't', 'm', 'auto')")
    conn.execute("INSERT INTO fix_items(job_id, project_id, finding_id, state, diff_text, updated_at) VALUES (2, 1, 1, 'verified', 'diff', 3)")
    conn.execute("INSERT INTO reports(run_id, project_id, format, path, created_at) VALUES (1, 1, 'pdf', '/data/runs/x.pdf', 1)")
    conn.execute("INSERT INTO audit_log(ts, user_id, project_id, action, detail) VALUES (1, 1, 1, 'login', '')")
    conn.close()


TABLES = ["users", "sessions", "projects", "memberships", "connections", "jobs", "job_events", "runs", "findings",
          "fix_items", "reports", "audit_log"]


def _counts(path):
    c = sqlite3.connect(str(path))
    try:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}
    finally:
        c.close()


def test_v1_database_upgrades_and_keeps_data(env, tmp_path):
    path = tmp_path / "old" / "savoir-seo.sqlite3"
    path.parent.mkdir()
    _v1_database(path)
    before = _counts(path)
    applied = db.init_db(path)
    assert applied == ["schema v1 -> v2", "schema v2 -> v3"]
    assert _counts(path) == before
    conn = db.connect(path)
    try:
        assert db.schema_version(conn) == 3
        # v3: findings from 1.0/1.1 are Python-check findings; agent_runs exists and is empty.
        assert {r["source"] for r in conn.execute("SELECT source FROM findings")} == {"python"}
        assert conn.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0] == 0
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        job = conn.execute("SELECT * FROM jobs WHERE id=2").fetchone()
        assert job["kind"] == "fix" and job["params_json"] == '{"finding_ids": [1]}' and job["workspace_cleaned_at"] is None
        conn.execute("INSERT INTO jobs(project_id, kind, status, created_at) VALUES (1, 'push', 'queued', 1)")
        assert conn.execute("SELECT password_changed_at, email FROM users").fetchone()["email"] == "a@x.invalid"
        assert {r[1] for r in conn.execute("PRAGMA index_list('jobs')")} >= {"jobs_status", "jobs_project"}
        # Foreign keys still point at the rebuilt jobs table: a job with a run cannot be deleted,
        # and deleting the fix job cascades to its events and fix items.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM jobs WHERE id=1")
        conn.execute("DELETE FROM jobs WHERE id=2")
        assert conn.execute("SELECT COUNT(*) FROM job_events WHERE job_id=2").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM fix_items").fetchone()[0] == 0
    finally:
        conn.close()
    snaps = list((path.parent / "backups").glob("pre-migration-v1-*.sqlite3"))
    assert len(snaps) == 1 and _counts(snaps[0]) == before
    assert db.init_db(path) == []  # idempotent


def test_fresh_database_is_created_at_latest_version(env, tmp_path):
    path = tmp_path / "new.sqlite3"
    db.init_db(path)
    conn = db.connect(path)
    try:
        assert db.schema_version(conn) == db.SCHEMA_VERSION
    finally:
        conn.close()
    assert not (tmp_path / "backups").exists()  # nothing to back up


def test_newer_schema_is_refused(env, tmp_path):
    path = tmp_path / "future.sqlite3"
    db.init_db(path)
    conn = db.connect(path)
    conn.execute("UPDATE meta SET value='99' WHERE key='schema_version'")
    conn.close()
    with pytest.raises(db.MigrationError, match="newer than this release"):
        db.init_db(path)


def test_failed_migration_rolls_back(env, tmp_path, monkeypatch):
    path = tmp_path / "old.sqlite3"
    _v1_database(path)
    before = _counts(path)
    monkeypatch.setitem(db.MIGRATIONS, 2, db.MIGRATIONS[2] + ["THIS IS NOT SQL"])
    with pytest.raises(sqlite3.OperationalError):
        db.init_db(path)
    conn = db.connect(path)
    try:
        assert db.schema_version(conn) == 1
        assert "workspace_cleaned_at" not in [r[1] for r in conn.execute("PRAGMA table_info(jobs)")]
    finally:
        conn.close()
    assert _counts(path) == before
