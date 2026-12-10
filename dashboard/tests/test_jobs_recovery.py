"""Background job queue: conflicts, claiming and recovery after a worker dies."""
import pytest
from savoir_dashboard import db, jobs, models


def _pid(conn, users):
    return models.create_project(conn, models.user_by_id(conn, users["admin"]), "A", "https://www.example.com/")


def test_one_active_fix_per_project(conn, users):
    pid = _pid(conn, users)
    jobs.enqueue(conn, pid, "fix", {"finding_ids": [1]}, users["alice"])
    with pytest.raises(jobs.JobConflict):
        jobs.enqueue(conn, pid, "fix", {"finding_ids": [2]}, users["alice"])
    # A push for the same project waits for the fix (they share the repository mirror).
    with pytest.raises(jobs.JobConflict):
        jobs.enqueue(conn, pid, "push", {"fix_job_id": 1}, users["alice"])
    # Audits are not limited.
    jobs.enqueue(conn, pid, "audit", {}, users["alice"])
    jobs.enqueue(conn, pid, "audit", {}, users["alice"])


def test_archived_projects_jobs_are_not_claimed(conn, users):
    pid = _pid(conn, users)
    jid = jobs.enqueue(conn, pid, "audit", {}, None)
    conn.execute("UPDATE projects SET archived=1 WHERE id=?", (pid,))
    assert jobs.claim(conn, "w") is None
    conn.execute("UPDATE projects SET archived=0 WHERE id=?", (pid,))
    assert jobs.claim(conn, "w")["id"] == jid


def test_claim_is_exclusive_and_ordered(conn, users):
    pid = _pid(conn, users)
    a = jobs.enqueue(conn, pid, "audit", {}, None)
    b = jobs.enqueue(conn, pid, "audit", {}, None)
    first, second = jobs.claim(conn, "w1"), jobs.claim(conn, "w2")
    assert (first["id"], second["id"]) == (a, b)
    assert jobs.claim(conn, "w3") is None


def _stale(conn, job_id):
    conn.execute("UPDATE jobs SET heartbeat_at=? WHERE id=?", (db.now() - 10_000, job_id))


def test_stale_audit_is_requeued_then_failed(conn, users):
    pid = _pid(conn, users)
    jid = jobs.enqueue(conn, pid, "audit", {}, None)
    jobs.claim(conn, "dead-worker")
    run = conn.execute("INSERT INTO runs(project_id, job_id, mode, url, status, started_at) VALUES (?,?, 'site', 'u', 'running', ?)",
                       (pid, jid, db.now())).lastrowid
    _stale(conn, jid)
    assert jobs.recover_stale(conn, 90, 2) == [f"requeued audit job {jid}"]
    assert conn.execute("SELECT status FROM runs WHERE id=?", (run,)).fetchone()[0] == "failed"
    assert jobs.job_for(conn, pid, jid)["status"] == "queued"
    jobs.claim(conn, "dead-again")
    _stale(conn, jid)
    assert jobs.recover_stale(conn, 90, 2) == [f"failed audit job {jid}"]
    job = jobs.job_for(conn, pid, jid)
    assert job["status"] == "failed" and "Interrupted" in job["message"]


def test_stale_fix_fails_and_marks_items_not_fixed(conn, users):
    pid = _pid(conn, users)
    run = conn.execute("INSERT INTO runs(project_id, mode, url, status, started_at) VALUES (?, 'site', 'u', 'succeeded', ?)",
                       (pid, db.now())).lastrowid
    fid = conn.execute("INSERT INTO findings(run_id, project_id, fingerprint, check_id, category, severity, title, message, fix_policy) "
                       "VALUES (?,?,'fp','missing-canonical','Technical','High','t','m','auto')", (run, pid)).lastrowid
    jid = jobs.enqueue(conn, pid, "fix", {"finding_ids": [fid]}, None)
    conn.execute("INSERT INTO fix_items(job_id, project_id, finding_id, state, updated_at) VALUES (?,?,?, 'running', ?)",
                 (jid, pid, fid, db.now()))
    jobs.claim(conn, "dead")
    _stale(conn, jid)
    jobs.recover_stale(conn, 90, 2)
    assert jobs.job_for(conn, pid, jid)["status"] == "failed"
    item = models.fix_items(conn, pid, job_id=jid)[0]
    assert item["state"] == "failed" and "Not fixed" in item["message"]


def test_stale_push_fails_without_retry(conn, users):
    pid = _pid(conn, users)
    jid = jobs.enqueue(conn, pid, "push", {"fix_job_id": 1}, None)
    jobs.claim(conn, "dead")
    _stale(conn, jid)
    assert jobs.recover_stale(conn, 90, 2) == [f"failed push job {jid}"]
    assert "push again" in jobs.job_for(conn, pid, jid)["message"]


def test_cancel_flag_reaches_heartbeat(conn, users):
    pid = _pid(conn, users)
    jid = jobs.enqueue(conn, pid, "audit", {}, None)
    jobs.claim(conn, "w")
    assert jobs.heartbeat(conn, jid) is False
    jobs.request_cancel(conn, jid)
    assert jobs.heartbeat(conn, jid) is True
