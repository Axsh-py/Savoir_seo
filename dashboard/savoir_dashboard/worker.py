"""Background worker: runs audit and fix jobs from the SQLite queue.

    savoir-seo-dashboard worker            # SAVOIR_SEO_WORKERS threads (default 2)

Audits run in a child process (engine/runner.py) with a hard time limit.
Fix jobs run in a worker thread and start their own child processes for
installs, builds, the AI agent and re-checks, each with its own time limit.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import db, jobs, models
from .config import settings
from .security import redact

_stop = threading.Event()


def _local_targets_env(project: Any) -> str:
    """The url_safety allowlist for one job: the project's local target, if the operator allows it."""
    target = (project["local_target"] or "").strip()
    if not target:
        return ""
    if target not in settings().allowed_local_targets:
        raise RuntimeError(
            f"The project targets a local address ({target}) that the operator has not allowed. "
            "Add it to SAVOIR_SEO_ALLOW_LOCAL_TARGETS on the worker to permit it."
        )
    return target


def _run_dir(project_id: int, run_id: int) -> Path:
    d = settings().runs_dir / f"project-{project_id}" / f"run-{run_id}"
    d.mkdir(parents=True, exist_ok=True)
    return d


class Heartbeat:
    def __init__(self, job_id: int):
        self.job_id = job_id
        self.cancelled = False
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        conn = db.connect()
        try:
            while not self._stop.wait(10):
                self.cancelled = jobs.heartbeat(conn, self.job_id) or self.cancelled
        finally:
            conn.close()

    def __enter__(self) -> "Heartbeat":
        self._t.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._stop.set()


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def execute_audit(conn: Any, job: Any) -> None:
    s = settings()
    params = db.loads(job["params_json"], {})
    project = conn.execute("SELECT * FROM projects WHERE id=?", (job["project_id"],)).fetchone()
    integ = models.integrations(conn, project["id"], with_secrets=True)
    psi = integ.get("pagespeed", {})
    psi_key = psi.get("secrets", {}).get("api_key", "") if psi.get("enabled") else ""
    local_env = _local_targets_env(project)
    mode = "page" if params.get("mode") == "page" else "site"
    url = params.get("url") or project["base_url"]
    max_pages = max(1, min(int(params.get("max_pages") or 50), s.max_pages_ceiling))
    options = {
        "url": url, "mode": mode, "expected_origin": models.origin_of(project["base_url"]),
        "max_pages": max_pages, "max_depth": int(params.get("max_depth") or 3), "timeout": 15,
        "budget_s": s.audit_timeout_s - 30, "render": bool(params.get("render", True)),
        "transport": True, "local_target": bool(local_env), "pagespeed_key": psi_key,
        "pagespeed_strategy": psi.get("config", {}).get("strategy", "mobile") or "mobile",
    }
    cur = conn.execute(
        "INSERT INTO runs(project_id, job_id, mode, url, status, started_at) VALUES (?,?,?,?, 'running', ?)",
        (project["id"], job["id"], mode, url, db.now()),
    )
    run_id = int(cur.lastrowid)
    run_dir = _run_dir(project["id"], run_id)
    inp, out = run_dir / "input.json", run_dir / "result.json"
    inp.write_text(json.dumps({"options": options}), encoding="utf-8")
    try:
        inp.chmod(0o600)
    except OSError:
        pass
    jobs.event(conn, job["id"], "info", f"Audit started: {mode} audit of {url}, up to {max_pages} page(s)")
    env = dict(os.environ)
    env.update({"PYTHONIOENCODING": "utf-8", "SAVOIR_SEO_LOCAL_TARGETS": local_env})
    dashboard_dir = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = str(dashboard_dir) + os.pathsep + env.get("PYTHONPATH", "")
    if params.get("simulate_missing_browser"):
        env["PLAYWRIGHT_BROWSERS_PATH"] = str(run_dir / "no-browsers")
    proc = subprocess.Popen(
        [s.python_exe, "-m", "savoir_dashboard.engine.runner", "audit", "--input", str(inp), "--output", str(out)],
        cwd=str(dashboard_dir), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace",
    )
    last_error = ""
    deadline = time.monotonic() + s.audit_timeout_s
    timed_out = False

    def watchdog() -> None:
        nonlocal timed_out
        while proc.poll() is None:
            if time.monotonic() > deadline:
                timed_out = True
                proc.kill()
                return
            time.sleep(1)

    threading.Thread(target=watchdog, daemon=True).start()
    with Heartbeat(job["id"]) as hb:
        assert proc.stdout is not None
        for line in proc.stdout:
            if hb.cancelled and proc.poll() is None:
                proc.kill()
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "error" in msg:
                last_error = str(msg["error"])
            elif "progress" in msg:
                jobs.progress(conn, job["id"], float(msg["progress"]) * 0.95, msg.get("stage", ""), msg.get("message", ""))
        proc.wait()
        stderr_tail = (proc.stderr.read() if proc.stderr else "")[-1500:]
        cancelled = hb.cancelled
    if cancelled:
        conn.execute("UPDATE runs SET status='cancelled', finished_at=? WHERE id=?", (db.now(), run_id))
        jobs.finish(conn, job["id"], "cancelled", "Cancelled by a user.")
        return
    if timed_out:
        conn.execute("UPDATE runs SET status='failed', finished_at=?, summary_json=? WHERE id=?",
                     (db.now(), db.dumps({"error": "timeout"}), run_id))
        raise RuntimeError(f"The audit exceeded the {s.audit_timeout_s}s time limit and was stopped. Reduce the page limit or try again.")
    if proc.returncode != 0 or not out.is_file():
        conn.execute("UPDATE runs SET status='failed', finished_at=?, summary_json=? WHERE id=?",
                     (db.now(), db.dumps({"error": last_error or "engine error"}), run_id))
        raise RuntimeError(last_error or f"The audit engine stopped unexpectedly: {redact(stderr_tail)[-400:]}")
    result = json.loads(out.read_text(encoding="utf-8"))
    store_audit_result(conn, project, job["id"], run_id, result, out)
    n = len(result["findings"])
    jobs.finish(conn, job["id"], "succeeded", f"{n} finding(s) on {result['limits'].get('pages_crawled')} page(s); health {result['scores']['health']}")


def store_audit_result(conn: Any, project: Any, job_id: int, run_id: int, result: dict, path: Path) -> None:
    summary = {"scores": result["scores"], "stack": result["stack"], "stack_evidence": result["stack_evidence"],
               "data_sources": result["data_sources"], "finding_count": len(result["findings"]),
               "pages_checked": len(result["checked_urls"])}
    with db.tx(conn):
        conn.execute(
            "UPDATE runs SET status='succeeded', finished_at=?, stack=?, summary_json=?, limits_json=?, result_path=? WHERE id=?",
            (db.now(), result["stack"], db.dumps(summary), db.dumps(result["limits"]), str(path), run_id),
        )
        for f in result["findings"]:
            conn.execute(
                "INSERT INTO findings(run_id, project_id, fingerprint, check_id, category, severity, title, message, "
                "recommendation, urls_json, evidence_json, fix_policy, policy_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, project["id"], f["fingerprint"], f["check_id"], f["category"], f["severity"], f["title"],
                 f["message"], f.get("recommendation", ""), db.dumps(f["urls"]), db.dumps(f["evidence"]),
                 f["fix_policy"], f.get("policy_reason", "")),
            )
        conn.execute("UPDATE projects SET stack=?, stack_evidence=? WHERE id=?",
                     (result["stack"], "; ".join(result["stack_evidence"]), project["id"]))
    jobs.event(conn, job_id, "info", f"Stored run {run_id}")


# ---------------------------------------------------------------------------
# Fix
# ---------------------------------------------------------------------------


def execute_fix(conn: Any, job: Any) -> None:
    from .engine import fix as fix_engine

    s = settings()
    params = db.loads(job["params_json"], {})
    project = conn.execute("SELECT * FROM projects WHERE id=?", (job["project_id"],)).fetchone()
    finding_ids = [int(x) for x in params.get("finding_ids", [])]
    findings = [models.finding_for(conn, project["id"], fid) for fid in finding_ids]
    for f in findings:
        conn.execute(
            "INSERT INTO fix_items(job_id, project_id, finding_id, state, message, affected_urls_json, updated_at) "
            "VALUES (?,?,?, 'pending', 'Queued', ?, ?)",
            (job["id"], project["id"], f["id"], db.dumps(f["urls"]), db.now()),
        )
    conn_info = models.connection(conn, project["id"], with_secrets=True)

    def report(finding_id: int, **fields: Any) -> None:
        cols, vals = [], []
        mapping = {"files": "files_json", "affected_urls": "affected_urls_json", "before": "before_json", "after": "after_json"}
        for k, v in fields.items():
            col = mapping.get(k, k)
            if col.endswith("_json"):
                v = db.dumps(v)
            elif isinstance(v, str):
                v = redact(v)
            cols.append(f"{col}=?")
            vals.append(v)
        cols.append("updated_at=?")
        vals.append(db.now())
        conn.execute(f"UPDATE fix_items SET {', '.join(cols)} WHERE job_id=? AND finding_id=?", (*vals, job["id"], finding_id))
        if "state" in fields and fields["state"] not in ("running", "pending"):
            jobs.event(conn, job["id"], "info", f"Finding {finding_id}: {fields['state']}: {fields.get('message', '')}")

    if conn_info["kind"] != "git":
        need = {
            "none": "No edit connection is configured. Add a git connection (repository, base branch, build command, output directory) in the project settings.",
            "wordpress": "WordPress has no supported edit connector yet. Apply the proposal in the WordPress admin (theme or SEO plugin settings) or connect the theme repository as a git connection.",
            "shopify": "Shopify has no supported edit connector yet. Apply the proposal in the theme code editor or connect the theme repository (Shopify GitHub integration) as a git connection.",
        }.get(conn_info["kind"], "Unsupported connection.")
        for f in findings:
            report(f["id"], state="blocked", origin="no_connector",
                   message=f"{need} Proposed fix: {f.get('recommendation') or f['message']}")
        jobs.finish(conn, job["id"], "succeeded", "No edit connection: proposals recorded, nothing changed.")
        return

    ai_key = ""
    try:
        local_env = _local_targets_env(project)
    except RuntimeError as exc:
        for f in findings:
            report(f["id"], state="blocked", message=str(exc))
        raise
    with Heartbeat(job["id"]) as hb:
        ctx = fix_engine.FixContext(
            job_id=job["id"],
            project={"id": project["id"], "name": project["name"], "expected_origin": models.origin_of(project["base_url"]),
                     "stack": project["stack"], "local_target": project["local_target"]},
            connection=conn_info,
            findings=findings,
            workspace=s.workspaces_dir / f"project-{project['id']}",
            ai_api_key=ai_key,
            local_targets_env=local_env,
            max_pages=int(params.get("max_pages") or 50),
            report=report,
            progress=lambda f, st, m: jobs.progress(conn, job["id"], f, st, m),
            cancelled=lambda: hb.cancelled,
        )
        try:
            out = fix_engine.run_fix(ctx)
        except fix_engine.FixError as exc:
            conn.execute("UPDATE fix_items SET state='failed', message=?, updated_at=? WHERE job_id=? AND state IN ('pending','running')",
                         (redact(str(exc))[:4000], db.now(), job["id"]))
            raise RuntimeError(str(exc)) from None
    states = [st for _, st in out.get("items", [])]
    summary = ", ".join(f"{states.count(x)} {x}" for x in ("verified", "needs_review", "blocked", "failed") if states.count(x))
    jobs.event(conn, job["id"], "info", f"Branch {out.get('branch')} head {str(out.get('head_commit'))[:10]}")
    jobs.finish(conn, job["id"], "succeeded", f"Fix job finished: {summary or out.get('summary', 'no changes')}")


# ---------------------------------------------------------------------------
# Loop
# ---------------------------------------------------------------------------


def run_one(conn: Any, job: Any) -> None:
    try:
        if job["kind"] == "audit":
            execute_audit(conn, job)
        else:
            execute_fix(conn, job)
    except Exception as exc:
        row = conn.execute("SELECT status FROM jobs WHERE id=?", (job["id"],)).fetchone()
        if row and row["status"] == "running":
            jobs.finish(conn, job["id"], "failed", redact(str(exc))[:900])


def beat(conn: Any, worker_id: str) -> None:
    conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (f"worker_heartbeat:{worker_id}", str(time.time())))


def worker_thread(worker_id: str, poll_s: float) -> None:
    conn = db.connect()
    try:
        while not _stop.is_set():
            job = jobs.claim(conn, worker_id)
            if job is None:
                _stop.wait(poll_s)
                continue
            run_one(conn, job)
    finally:
        conn.close()


def main(threads: int | None = None, poll_s: float = 2.0, once: bool = False) -> int:
    s = settings()
    db.init_db()
    base_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
    conn = db.connect()
    for action in jobs.recover_stale(conn, s.heartbeat_stale_s, s.max_attempts):
        print(f"[recovery] {action}", flush=True)
    n = threads or s.workers
    print(f"Savoir SEO worker {base_id}: {n} thread(s), data {s.data_dir}", flush=True)
    conn.execute("DELETE FROM meta WHERE key LIKE 'worker_heartbeat:%' AND CAST(value AS REAL) < ?", (time.time() - 86400,))
    beat(conn, base_id)
    if once:
        job = jobs.claim(conn, base_id)
        if job is not None:
            run_one(conn, job)
        conn.close()
        return 0

    def stop(*_: Any) -> None:
        _stop.set()

    signal.signal(signal.SIGINT, stop)
    try:
        signal.signal(signal.SIGTERM, stop)
    except (AttributeError, ValueError):
        pass
    pool = [threading.Thread(target=worker_thread, args=(f"{base_id}-t{i}", poll_s), daemon=True) for i in range(n)]
    for t in pool:
        t.start()
    while not _stop.wait(30):
        beat(conn, base_id)
        for action in jobs.recover_stale(conn, s.heartbeat_stale_s, s.max_attempts):
            print(f"[recovery] {action}", flush=True)
    for t in pool:
        t.join(timeout=5)
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
