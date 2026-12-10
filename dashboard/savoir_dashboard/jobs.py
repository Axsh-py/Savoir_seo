"""Persistent job queue on SQLite.

States: queued -> running -> succeeded | failed | cancelled.

Workers claim one job atomically (UPDATE ... RETURNING), refresh a heartbeat
while it runs, and record progress, stage and events in the database, so the
dashboard shows the same state whatever process ran the job.

Recovery: a running job whose heartbeat is older than SAVOIR_SEO_HEARTBEAT_STALE
belongs to a worker that died. Audit jobs are re-queued (they are idempotent)
until SAVOIR_SEO_MAX_ATTEMPTS; fix jobs are marked failed with their unfinished
items, because a half-applied fix must be looked at, not silently repeated; push
jobs are marked failed (the owner can push again).

Fix and push jobs of one project never run at the same time (they share the
project's repository mirror). Jobs of archived projects are never claimed.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from . import db
from .security import redact

ACTIVE = ("queued", "running")


class JobConflict(Exception):
    pass


def enqueue(conn: sqlite3.Connection, project_id: int, kind: str, params: dict[str, Any], user_id: Optional[int]) -> int:
    with db.tx(conn):
        if kind in ("fix", "push"):
            busy = conn.execute(
                "SELECT id, kind FROM jobs WHERE project_id=? AND kind IN ('fix','push') AND status IN ('queued','running')",
                (project_id,),
            ).fetchone()
            if busy:
                raise JobConflict(f"{busy['kind'].capitalize()} job #{busy['id']} is still queued or running for this project.")
        cur = conn.execute(
            "INSERT INTO jobs(project_id, kind, status, params_json, created_by, created_at, stage, message) "
            "VALUES (?,?, 'queued', ?,?,?, 'queued', 'Waiting for a worker')",
            (project_id, kind, db.dumps(params), user_id, db.now()),
        )
        job_id = int(cur.lastrowid)
        db.log_action(conn, user_id, project_id, f"job.{kind}.enqueue", f"job {job_id}")
    event(conn, job_id, "info", f"{kind} job queued")
    return job_id


def claim(conn: sqlite3.Connection, worker_id: str) -> Optional[sqlite3.Row]:
    with db.tx(conn):
        row = conn.execute(
            "UPDATE jobs SET status='running', worker_id=?, started_at=COALESCE(started_at, ?), heartbeat_at=?, "
            "attempts=attempts+1, stage='starting', message='Started' "
            "WHERE id = (SELECT j.id FROM jobs j JOIN projects p ON p.id=j.project_id "
            "  WHERE j.status='queued' AND p.archived=0 AND NOT (j.kind IN ('fix','push') AND EXISTS ("
            "  SELECT 1 FROM jobs r WHERE r.project_id=j.project_id AND r.kind IN ('fix','push') AND r.status='running'))"
            "  ORDER BY j.created_at, j.id LIMIT 1) RETURNING *",
            (worker_id, db.now(), db.now()),
        ).fetchone()
    return row


def heartbeat(conn: sqlite3.Connection, job_id: int) -> bool:
    """Refresh the heartbeat; returns True when cancellation was requested."""
    conn.execute("UPDATE jobs SET heartbeat_at=? WHERE id=? AND status='running'", (db.now(), job_id))
    row = conn.execute("SELECT cancel_requested FROM jobs WHERE id=?", (job_id,)).fetchone()
    return bool(row and row["cancel_requested"])


def progress(conn: sqlite3.Connection, job_id: int, fraction: float, stage: str, message: str) -> None:
    conn.execute(
        "UPDATE jobs SET progress=MAX(progress, ?), stage=?, message=?, heartbeat_at=? WHERE id=? AND status='running'",
        (max(0.0, min(1.0, fraction)), stage[:40], redact(message)[:500], db.now(), job_id),
    )


def event(conn: sqlite3.Connection, job_id: int, level: str, message: str) -> None:
    conn.execute("INSERT INTO job_events(job_id, ts, level, message) VALUES (?,?,?,?)",
                 (job_id, db.now(), level, redact(message)[:4000]))


def finish(conn: sqlite3.Connection, job_id: int, status: str, message: str) -> None:
    assert status in ("succeeded", "failed", "cancelled")
    conn.execute(
        "UPDATE jobs SET status=?, message=?, finished_at=?, progress=CASE WHEN ?='succeeded' THEN 1 ELSE progress END, "
        "stage=? WHERE id=?",
        (status, redact(message)[:1000], db.now(), status, status, job_id),
    )
    event(conn, job_id, "info" if status == "succeeded" else "error", f"Job {status}: {message}")


def request_cancel(conn: sqlite3.Connection, job_id: int) -> None:
    conn.execute("UPDATE jobs SET cancel_requested=1 WHERE id=? AND status IN ('queued','running')", (job_id,))
    cur = conn.execute("UPDATE jobs SET status='cancelled', finished_at=?, stage='cancelled', message='Cancelled before start' "
                       "WHERE id=? AND status='queued'", (db.now(), job_id))
    if cur.rowcount:
        event(conn, job_id, "info", "Cancelled before a worker started it.")
    else:
        event(conn, job_id, "info", "Cancellation requested; the worker stops the job within a few seconds.")


def latest_push(conn: sqlite3.Connection, project_id: int, fix_job_id: int) -> Optional[sqlite3.Row]:
    """The most recent push job for a fix job (params are stored as canonical JSON)."""
    return conn.execute(
        "SELECT * FROM jobs WHERE project_id=? AND kind='push' AND params_json=? ORDER BY id DESC LIMIT 1",
        (project_id, db.dumps({"fix_job_id": fix_job_id})),
    ).fetchone()


def recover_stale(conn: sqlite3.Connection, stale_after_s: int, max_attempts: int) -> list[str]:
    actions = []
    cutoff = db.now() - stale_after_s
    stale = conn.execute(
        "SELECT * FROM jobs WHERE status='running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)", (cutoff,)
    ).fetchall()
    for job in stale:
        conn.execute("UPDATE runs SET status='failed', finished_at=?, summary_json=? WHERE job_id=? AND status='running'",
                     (db.now(), db.dumps({"error": "Interrupted: the worker stopped during this run."}), job["id"]))
        if job["kind"] == "audit" and job["attempts"] < max_attempts:
            conn.execute("UPDATE jobs SET status='queued', worker_id=NULL, stage='queued', "
                         "message='Re-queued: the previous worker stopped during this job' WHERE id=?", (job["id"],))
            event(conn, job["id"], "warning", f"Worker {job['worker_id']} stopped responding; audit re-queued (attempt {job['attempts']} of {max_attempts}).")
            actions.append(f"requeued audit job {job['id']}")
        else:
            reason = {
                "fix": "the worker stopped during a fix job; partial changes stay on the fix branch for review",
                "push": "the worker stopped during the push; check the repository, then push again",
            }.get(job["kind"], f"the worker stopped {job['attempts']} time(s) during this audit")
            finish(conn, job["id"], "failed", f"Interrupted: {reason}.")
            conn.execute("UPDATE fix_items SET state='failed', message='Interrupted: the worker stopped before this item finished. Not fixed.', "
                         "updated_at=? WHERE job_id=? AND state IN ('pending','running')", (db.now(), job["id"]))
            actions.append(f"failed {job['kind']} job {job['id']}")
    return actions


def job_for(conn: sqlite3.Connection, project_id: int, job_id: int) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM jobs WHERE id=? AND project_id=?", (job_id, project_id)).fetchone()


def events(conn: sqlite3.Connection, job_id: int, limit: int = 200) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM job_events WHERE job_id=? ORDER BY id DESC LIMIT ?", (job_id, limit)).fetchall()
