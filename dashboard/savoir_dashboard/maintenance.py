"""Housekeeping run by the worker: expired sessions, old login attempts, and fix
checkouts past their retention period.

What workspace cleanup removes: the job's checkout directory (sources, node_modules,
build output) and its temporary re-check files. What it keeps: everything shown as
evidence (diff, files, build log, before/after, AI summary are in the database), the
fix branch and its commits (refs live in the project's repository mirror, so the
branch can still be pushed), and the repository mirror itself. Jobs that are queued
or running, and projects with a queued or running fix or push job, are never touched.
"""

from __future__ import annotations

import shutil
import sqlite3
import time
from pathlib import Path

from . import db, jobs
from .config import settings

LOGIN_ATTEMPT_RETENTION_S = 86400


def purge_sessions(conn: sqlite3.Connection) -> int:
    cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (db.now(),))
    conn.execute("DELETE FROM login_attempts WHERE ts < ?", (db.now() - LOGIN_ATTEMPT_RETENTION_S,))
    return cur.rowcount or 0


def _workspace_paths(project_id: int, job_id: int) -> list[Path]:
    s = settings()
    return [
        s.checkouts_dir / f"p{project_id}" / f"j{job_id}",                          # 1.1 checkouts (sandbox volume)
        s.workspaces_dir / f"project-{project_id}" / "worktrees" / f"job-{job_id}",  # 1.0 layout
    ]


def cleanup_workspaces(conn: sqlite3.Connection, retention_h: int | None = None) -> list[int]:
    from .engine.fix import git

    s = settings()
    retention_s = (retention_h if retention_h is not None else s.workspace_retention_h) * 3600
    cutoff = db.now() - retention_s
    busy_projects = {r["project_id"] for r in conn.execute(
        "SELECT DISTINCT project_id FROM jobs WHERE kind IN ('fix','push') AND status IN ('queued','running')")}
    rows = conn.execute(
        "SELECT id, project_id FROM jobs WHERE kind='fix' AND status IN ('succeeded','failed','cancelled') "
        "AND finished_at IS NOT NULL AND finished_at < ? AND workspace_cleaned_at IS NULL", (cutoff,)).fetchall()
    cleaned = []
    for job in rows:
        if job["project_id"] in busy_projects:
            continue
        mirror = s.workspaces_dir / f"project-{job['project_id']}" / "repo"
        for path in _workspace_paths(job["project_id"], job["id"]):
            if path.exists():
                if (mirror / ".git").exists():
                    try:
                        git(["worktree", "remove", "--force", str(path)], mirror, check=False, timeout=120)
                    except Exception:
                        pass
                shutil.rmtree(path, ignore_errors=True)
        tmp = s.workspaces_dir / f"project-{job['project_id']}" / "tmp"
        if tmp.is_dir():
            for f in tmp.glob(f"recheck-{job['id']}-*"):
                f.unlink(missing_ok=True)
        if (mirror / ".git").exists():
            try:
                git(["worktree", "prune"], mirror, check=False, timeout=60)
            except Exception:
                pass
        conn.execute("UPDATE jobs SET workspace_cleaned_at=? WHERE id=?", (db.now(), job["id"]))
        jobs.event(conn, job["id"], "info",
                   f"Checkout removed after {retention_s // 3600} h retention. Diff, build log and before/after evidence "
                   f"are kept; branch savoir-seo/fix-{job['id']} and its commits stay in the repository mirror.")
        cleaned.append(job["id"])
    return cleaned


class Scheduler:
    """Runs each task at most once per interval, from the worker's main loop."""

    def __init__(self) -> None:
        self.last: dict[str, float] = {}

    def due(self, name: str, every_s: float) -> bool:
        now = time.monotonic()
        if now - self.last.get(name, -1e12) >= every_s:
            self.last[name] = now
            return True
        return False
