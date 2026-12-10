"""SQLite persistence: schema, versioned migrations and a connection helper.

SQLite in WAL mode serves one web process and several worker threads or
processes on the same host. Every connection sets a busy timeout so short
write contention waits instead of failing.

Schema versions: ``SCHEMA_V1`` is the 1.0.0 schema and is never edited. Each later
version is a list of statements in ``MIGRATIONS``. ``init_db`` creates version 1 if
the file is new, then applies every pending migration in one ``BEGIN IMMEDIATE``
transaction (so the web app and the worker cannot migrate at the same time), after
taking a consistent snapshot to ``<data>/backups/pre-migration-v<N>-<time>.sqlite3``.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import settings

SCHEMA_VERSION = 3

# Version 1 (Savoir SEO 1.0.0). Frozen: change the schema with a migration instead.
SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    stack TEXT,
    stack_evidence TEXT,
    local_target TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at REAL NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS memberships (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'owner')),
    PRIMARY KEY (project_id, user_id)
);

CREATE TABLE IF NOT EXISTS connections (
    project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('none', 'git', 'wordpress', 'shopify')),
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc TEXT,
    updated_by INTEGER REFERENCES users(id),
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS integrations (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    paid_opt_in INTEGER NOT NULL DEFAULT 0,
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc TEXT,
    updated_by INTEGER REFERENCES users(id),
    updated_at REAL NOT NULL,
    PRIMARY KEY (project_id, provider)
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('audit', 'fix')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    params_json TEXT NOT NULL DEFAULT '{}',
    progress REAL NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT 'queued',
    message TEXT NOT NULL DEFAULT '',
    created_by INTEGER REFERENCES users(id),
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    heartbeat_at REAL,
    attempts INTEGER NOT NULL DEFAULT 0,
    worker_id TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, created_at);
CREATE INDEX IF NOT EXISTS jobs_project ON jobs(project_id, created_at);

CREATE TABLE IF NOT EXISTS job_events (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    job_id INTEGER REFERENCES jobs(id),
    mode TEXT NOT NULL,
    url TEXT NOT NULL,
    status TEXT NOT NULL,
    stack TEXT,
    started_at REAL NOT NULL,
    finished_at REAL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    limits_json TEXT NOT NULL DEFAULT '{}',
    result_path TEXT
);
CREATE INDEX IF NOT EXISTS runs_project ON runs(project_id, started_at);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    check_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    recommendation TEXT NOT NULL DEFAULT '',
    urls_json TEXT NOT NULL DEFAULT '[]',
    evidence_json TEXT NOT NULL DEFAULT '{}',
    fix_policy TEXT NOT NULL,
    policy_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);

CREATE TABLE IF NOT EXISTS fix_items (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'running', 'verified', 'needs_review', 'blocked', 'failed')),
    message TEXT NOT NULL DEFAULT '',
    branch TEXT,
    base_commit TEXT,
    commit_sha TEXT,
    diff_text TEXT,
    files_json TEXT NOT NULL DEFAULT '[]',
    affected_urls_json TEXT NOT NULL DEFAULT '[]',
    root_cause TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL DEFAULT '',
    before_json TEXT NOT NULL DEFAULT '{}',
    after_json TEXT NOT NULL DEFAULT '{}',
    build_log TEXT NOT NULL DEFAULT '',
    ai_summary TEXT NOT NULL DEFAULT '',
    approved_by INTEGER REFERENCES users(id),
    approved_at REAL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS fix_items_project ON fix_items(project_id, updated_at);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_by INTEGER REFERENCES users(id),
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    user_id INTEGER,
    project_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


def connect(path: Path | None = None) -> sqlite3.Connection:
    db_path = path or settings().db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


@contextmanager
def tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE transaction: takes the write lock up front."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


# Version 2 (1.1.0): push jobs, persistent login rate limiting, project archiving,
# password-change tracking, workspace cleanup bookkeeping, missing indexes.
_JOBS_V2 = """
CREATE TABLE jobs_v2 (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('audit', 'fix', 'push')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    params_json TEXT NOT NULL DEFAULT '{}',
    progress REAL NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT 'queued',
    message TEXT NOT NULL DEFAULT '',
    created_by INTEGER REFERENCES users(id),
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    heartbeat_at REAL,
    attempts INTEGER NOT NULL DEFAULT 0,
    worker_id TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    workspace_cleaned_at REAL
)"""
_JOB_COLUMNS_V1 = ("id, project_id, kind, status, params_json, progress, stage, message, created_by, created_at, "
                   "started_at, finished_at, heartbeat_at, attempts, worker_id, cancel_requested")

MIGRATIONS: dict[int, list[str]] = {
    2: [
        _JOBS_V2,
        f"INSERT INTO jobs_v2({_JOB_COLUMNS_V1}) SELECT {_JOB_COLUMNS_V1} FROM jobs",
        "DROP TABLE jobs",
        "ALTER TABLE jobs_v2 RENAME TO jobs",
        "CREATE INDEX jobs_status ON jobs(status, created_at)",
        "CREATE INDEX jobs_project ON jobs(project_id, created_at)",
        "ALTER TABLE users ADD COLUMN password_changed_at REAL",
        "ALTER TABLE projects ADD COLUMN archived_at REAL",
        "ALTER TABLE projects ADD COLUMN archived_by INTEGER REFERENCES users(id)",
        "CREATE TABLE login_attempts (id INTEGER PRIMARY KEY, key TEXT NOT NULL, ts REAL NOT NULL)",
        "CREATE INDEX login_attempts_key ON login_attempts(key, ts)",
        "CREATE INDEX sessions_expires ON sessions(expires_at)",
        "CREATE INDEX sessions_user ON sessions(user_id)",
        "CREATE INDEX job_events_job ON job_events(job_id, id)",
        "CREATE INDEX fix_items_job ON fix_items(job_id)",
        "CREATE INDEX findings_project ON findings(project_id, fingerprint)",
    ],
    # Version 3 (1.2.0): AI specialist agents in audits. Each finding records where it came from
    # ('python' check or 'ai' agent); agent_runs tracks every planned agent of a run.
    3: [
        "ALTER TABLE findings ADD COLUMN source TEXT NOT NULL DEFAULT 'python'",
        "ALTER TABLE findings ADD COLUMN agent TEXT",
        """CREATE TABLE agent_runs (
            id INTEGER PRIMARY KEY,
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            job_id INTEGER REFERENCES jobs(id),
            agent TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'skipped', 'cancelled')),
            reason TEXT NOT NULL DEFAULT '',
            model TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            input_tokens INTEGER,
            output_tokens INTEGER,
            finding_count INTEGER NOT NULL DEFAULT 0,
            dropped_count INTEGER NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            started_at REAL,
            finished_at REAL
        )""",
        "CREATE INDEX agent_runs_run ON agent_runs(run_id, id)",
        "CREATE INDEX findings_source ON findings(run_id, source)",
    ],
}
assert max(MIGRATIONS) == SCHEMA_VERSION


class MigrationError(RuntimeError):
    pass


def schema_version(conn: sqlite3.Connection) -> int:
    has_meta = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").fetchone()
    if not has_meta:
        return 0
    row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    return int(row[0]) if row else 0


def snapshot(conn: sqlite3.Connection, dest: Path) -> Path:
    """Consistent copy of a live database (SQLite online backup API)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    target = sqlite3.connect(str(dest))
    try:
        conn.backup(target)
    finally:
        target.close()
    return dest


def init_db(path: Path | None = None) -> list[str]:
    """Create or upgrade the database. Returns a description of each migration applied."""
    db_path = path or settings().db_path
    conn = connect(db_path)
    applied: list[str] = []
    try:
        version = schema_version(conn)
        if version == 0:
            conn.executescript(SCHEMA_V1)
            conn.execute("INSERT INTO meta(key, value) VALUES('schema_version', '1') "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            version = 1
        if version > SCHEMA_VERSION:
            raise MigrationError(f"Database schema v{version} is newer than this release (v{SCHEMA_VERSION}). "
                                 "Run the matching release or restore a backup.")
        if version == SCHEMA_VERSION:
            return applied
        has_data = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0
        if has_data:
            stamp = time.strftime("%Y%m%dT%H%M%S")
            snapshot(conn, db_path.parent / "backups" / f"pre-migration-v{version}-{stamp}.sqlite3")
        conn.execute("PRAGMA foreign_keys=OFF")  # table rebuilds; must be set outside a transaction
        conn.execute("BEGIN IMMEDIATE")
        try:
            current = schema_version(conn)  # another process may have migrated meanwhile
            for target in range(current + 1, SCHEMA_VERSION + 1):
                for statement in MIGRATIONS[target]:
                    conn.execute(statement)
                conn.execute("UPDATE meta SET value=? WHERE key='schema_version'", (str(target),))
                applied.append(f"schema v{target - 1} -> v{target}")
            problems = conn.execute("PRAGMA foreign_key_check").fetchall()
            if problems:
                raise MigrationError(f"Foreign key check failed after migration: {[tuple(p) for p in problems[:5]]}")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
        conn.execute("PRAGMA foreign_keys=ON")
    finally:
        conn.close()
    return applied


def now() -> float:
    return time.time()


def loads(value: str | None, default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def log_action(conn: sqlite3.Connection, user_id: int | None, project_id: int | None,
               action: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log(ts, user_id, project_id, action, detail) VALUES (?,?,?,?,?)",
        (now(), user_id, project_id, action, detail[:2000]),
    )
