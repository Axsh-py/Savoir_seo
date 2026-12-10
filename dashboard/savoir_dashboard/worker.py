"""Background worker: runs audit, fix and push jobs from the SQLite queue.

    savoir-seo-dashboard worker            # SAVOIR_SEO_WORKERS threads (default 2)

Audits run in a child process (engine/runner.py) with a hard time limit.
Fix jobs run in a worker thread: git and re-checks in the worker, dependency
installs, builds and the AI agent in sandbox containers (sandboxd). Push jobs
push an authorised fix branch with a time limit.

Every job passes ``policy.check_job`` when it is claimed, so jobs queued by an
earlier release or written to the database directly obey the current rules.
The main loop also publishes the sandbox status, recovers stale jobs and runs
housekeeping (sessions, login attempts, expired fix checkouts).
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

from . import db, jobs, maintenance, models, policy
from .config import settings
from .engine import agents as agent_runner
from .engine.catalog import SEVERITY_ORDER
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
    """Refreshes the job heartbeat every 10 s and picks up cancellation within 2 s."""

    def __init__(self, job_id: int, on_cancel: Any = None):
        self.job_id = job_id
        self.cancelled = False
        self.on_cancel = on_cancel
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        conn = db.connect()
        last_beat = 0.0
        try:
            while not self._stop.wait(2):
                if time.monotonic() - last_beat >= 10:
                    jobs.heartbeat(conn, self.job_id)
                    last_beat = time.monotonic()
                row = conn.execute("SELECT cancel_requested FROM jobs WHERE id=?", (self.job_id,)).fetchone()
                if row and row["cancel_requested"] and not self.cancelled:
                    self.cancelled = True
                    if self.on_cancel:
                        try:
                            self.on_cancel()
                        except Exception:
                            pass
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


def execute_audit(conn: Any, job: Any, params: dict[str, Any]) -> None:
    s = settings()
    project = conn.execute("SELECT * FROM projects WHERE id=?", (job["project_id"],)).fetchone()
    integ = models.integrations(conn, project["id"], with_secrets=True)
    psi = integ.get("pagespeed", {})
    psi_key = psi.get("secrets", {}).get("api_key", "") if psi.get("enabled") else ""
    local_env = _local_targets_env(project)
    mode = "page" if params.get("mode") == "page" else "site"
    url = params.get("url") or project["base_url"]
    max_pages = max(1, min(int(params.get("max_pages") or 50), s.max_pages_ceiling))
    want_agents = bool(params.get("ai_agents")) and s.agents_configured
    options = {
        "url": url, "mode": mode, "expected_origin": models.origin_of(project["base_url"]),
        "max_pages": max_pages, "max_depth": int(params.get("max_depth") or 3), "timeout": 15,
        "budget_s": s.audit_timeout_s - 30, "render": bool(params.get("render", True)),
        "transport": True, "local_target": bool(local_env), "pagespeed_key": psi_key,
        "pagespeed_strategy": psi.get("config", {}).get("strategy", "mobile") or "mobile",
        "agent_evidence": want_agents,
        "render_pages": s.render_pages,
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

    with Heartbeat(job["id"]) as hb:

        def watchdog() -> None:
            # Cancellation and the time limit are enforced here, every second, even while
            # the audit prints nothing (a long fetch or render).
            nonlocal timed_out
            while proc.poll() is None:
                if hb.cancelled:
                    proc.kill()
                    return
                if time.monotonic() > deadline:
                    timed_out = True
                    proc.kill()
                    return
                time.sleep(1)

        threading.Thread(target=watchdog, daemon=True).start()
        assert proc.stdout is not None
        for line in proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "error" in msg:
                last_error = str(msg["error"])
            elif "progress" in msg:
                jobs.progress(conn, job["id"], float(msg["progress"]) * (0.6 if want_agents else 0.95),
                              msg.get("stage", ""), msg.get("message", ""))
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
    if not s.agents_configured:  # checked first: without a key nobody could choose the agents
        analysis = agent_runner.python_only_summary("not_configured")
    elif not params.get("ai_agents"):
        analysis = agent_runner.python_only_summary("not_requested")
    elif not result.get("agent_evidence"):
        analysis = agent_runner.python_only_summary("no_evidence")
    else:
        analysis = {"mode": "ai_agents", "status": "running", "label": "AI specialist agents are running."}
    store_audit_result(conn, project, job["id"], run_id, result, out, analysis)
    n = len(result["findings"])
    done = f"{n} Python finding(s) on {result['limits'].get('pages_crawled')} page(s); health {result['scores']['health']}"
    if analysis["status"] != "running":
        jobs.event(conn, job["id"], "info", analysis["label"])
        jobs.finish(conn, job["id"], "succeeded", f"{done}. {analysis['label']}")
        return
    final = run_audit_agents(conn, project, job, run_id, result, out, params)
    status = "cancelled" if final["status"] == "cancelled" else "succeeded"
    jobs.finish(conn, job["id"], status, f"{done}. {final['label']} {final.get('ai_findings', 0)} AI finding(s).")


# ---------------------------------------------------------------------------
# AI specialist agents (engine/agents.py), after the Python audit of the same run
# ---------------------------------------------------------------------------


def _daily_key() -> str:
    return "agent_tokens:" + time.strftime("%Y-%m-%d", time.gmtime())


def daily_tokens_used(conn: Any = None) -> int:
    own = conn is None
    conn = conn or db.connect()
    try:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (_daily_key(),)).fetchone()
        return int(float(row["value"])) if row else 0
    finally:
        if own:
            conn.close()


def api_host() -> str:
    """Host of the configured OpenAI-compatible endpoint: usage is accounted per host."""
    from urllib.parse import urlsplit

    return (urlsplit(settings().openai_base_url).hostname or "unknown").lower()


def _daily_add(n: int) -> None:
    """Add to today's total (which the daily limit reads) and to today's total for this API host,
    so usage against a test or proxy endpoint is never mistaken for usage of the real API."""
    conn = db.connect()
    try:
        for key in (_daily_key(), f"{_daily_key()}@{api_host()}"):
            conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET "
                         "value = CAST(CAST(value AS INTEGER) + CAST(excluded.value AS INTEGER) AS TEXT)",
                         (key, str(int(n))))
    finally:
        conn.close()


def usage_report(conn: Any) -> dict[str, Any]:
    """Token use per UTC day and API host (ledger) and per run (agent_runs), with how they reconcile."""
    days: dict[str, dict[str, Any]] = {}
    for row in conn.execute("SELECT key, value FROM meta WHERE key LIKE 'agent_tokens:%'"):
        day, _, host = row["key"].removeprefix("agent_tokens:").partition("@")
        entry = days.setdefault(day, {"total": 0, "by_host": {}})
        if host:
            entry["by_host"][host] = int(float(row["value"]))
        else:
            entry["total"] = int(float(row["value"]))
    for entry in days.values():
        entry["unattributed"] = entry["total"] - sum(entry["by_host"].values())
    runs = []
    for row in conn.execute("SELECT run_id, MIN(started_at) AS t, SUM(COALESCE(input_tokens,0)) AS i, "
                            "SUM(COALESCE(output_tokens,0)) AS o, GROUP_CONCAT(DISTINCT model) AS models "
                            "FROM agent_runs WHERE started_at IS NOT NULL GROUP BY run_id ORDER BY run_id"):
        summ = conn.execute("SELECT summary_json FROM runs WHERE id=?", (row["run_id"],)).fetchone()
        analysis = (db.loads(summ["summary_json"], {}) or {}).get("analysis", {}) if summ else {}
        runs.append({"run": row["run_id"], "day": time.strftime("%Y-%m-%d", time.gmtime(row["t"])),
                     "input_tokens": row["i"], "output_tokens": row["o"], "models": row["models"],
                     "api_host": analysis.get("api_host", "not recorded (before 1.2.0 usage accounting)")})
    return {"days": days, "runs": runs,
            "note": "'unattributed' is usage recorded before per-host accounting; compare it with the runs of that day."}


def agent_limits() -> "agent_runner.Limits":
    s = settings()
    return agent_runner.Limits(concurrency=s.agent_concurrency, timeout_s=s.agent_timeout_s,
                               max_retries=s.agent_max_retries, max_output_tokens=s.agent_max_output_tokens,
                               max_input_chars=s.agent_max_input_chars, audit_token_limit=s.agent_audit_token_limit,
                               reasoning_effort=s.agent_reasoning_effort)


def run_audit_agents(conn: Any, project: Any, job: Any, run_id: int, result: dict, out: Path,
                     params: dict[str, Any], session: Any = None) -> dict[str, Any]:
    """Plan, run and store the AI specialist agents of one audit run. Returns the analysis summary."""
    s = settings()
    model = params.get("ai_model") or s.agent_model
    plan = agent_runner.plan(result["mode"], result.get("agent_evidence"), has_pagespeed="pagespeed" in result["data_sources"],
                             stack=result.get("stack", ""), agents_dir=s.agents_dir)
    with db.tx(conn):
        for item in plan:
            conn.execute("INSERT INTO agent_runs(run_id, project_id, job_id, agent, status, reason, model, created_at) "
                         "VALUES (?,?,?,?,?,?,?,?)", (run_id, project["id"], job["id"], item["agent"], item["status"],
                                                      item["reason"], model if item["status"] == "queued" else None, db.now()))
    queued = [i["agent"] for i in plan if i["status"] == "queued"]
    jobs.event(conn, job["id"], "info", f"AI specialist agents ({model}): {len(queued)} queued: {', '.join(queued) or 'none'}; "
               f"{len(plan) - len(queued)} skipped (see the run page for reasons)")
    if not queued:
        analysis = agent_runner.python_only_summary("none_applicable")
        _store_agent_results(conn, project, run_id, result, out, [], analysis)
        return analysis
    cancel = threading.Event()
    lock = threading.Lock()
    finished: list[str] = []

    def on_update(agent: str, upd: dict[str, Any]) -> None:
        c = db.connect()
        try:
            if upd.get("finished"):
                o = upd["outcome"]
                c.execute("UPDATE agent_runs SET status=?, attempts=?, model=?, input_tokens=?, output_tokens=?, finding_count=?, "
                          "dropped_count=?, summary=?, error=?, finished_at=? WHERE run_id=? AND agent=?",
                          (o.status, o.attempts, o.model or model, o.input_tokens, o.output_tokens, len(o.findings), o.dropped,
                           o.summary, redact(o.error)[:900], db.now(), run_id, agent))
                with lock:
                    finished.append(agent)
                    k = len(finished)
                jobs.event(c, job["id"], "info" if o.status == "completed" else "warning",
                           f"Agent {agent}: {o.status}" + (f", {len(o.findings)} finding(s)" if o.status == "completed" else
                                                           f": {redact(o.error)[:300]}"))
                jobs.progress(c, job["id"], 0.6 + 0.38 * k / len(queued), "agents",
                              f"{k} of {len(queued)} AI agents finished ({agent}: {o.status})")
                return
            cols, vals = ["status=?"], [upd.get("status", "running")]
            for key in ("attempts", "model", "started_at"):
                if upd.get(key) is not None:
                    cols.append(f"{key}=?")
                    vals.append(upd[key])
            if upd.get("error"):
                cols.append("error=?")
                vals.append(redact(str(upd["error"]))[:900])
            c.execute(f"UPDATE agent_runs SET {', '.join(cols)} WHERE run_id=? AND agent=?", (*vals, run_id, agent))
            with lock:
                k = len(finished)
            jobs.progress(c, job["id"], 0.6 + 0.38 * k / len(queued), "agents",
                          f"{k} of {len(queued)} AI agents finished; running {agent}")
        finally:
            c.close()

    budget = agent_runner.TokenBudget(s.agent_audit_token_limit, daily_tokens_used, _daily_add, s.agent_daily_token_limit)
    jobs.progress(conn, job["id"], 0.6, "agents", f"Running {len(queued)} AI specialist agents ({model})")
    with Heartbeat(job["id"], on_cancel=cancel.set) as hb:
        outcomes = agent_runner.run_all(
            queued, origin=result["expected_origin"], mode=result["mode"], bundle=result["agent_evidence"],
            python_findings=result["findings"], api_key=s.openai_api_key, base_url=s.openai_base_url, model=model,
            limits=agent_limits(), budget=budget, agents_dir=s.agents_dir, skills_dir=s.skills_dir, cancel=cancel,
            on_update=on_update, session=session)
        cancelled = hb.cancelled or cancel.is_set()
    analysis = agent_runner.analysis_summary(len(queued), outcomes, model, cancelled)
    analysis["api_host"] = api_host()
    _store_agent_results(conn, project, run_id, result, out, outcomes, analysis)
    jobs.event(conn, job["id"], "info", analysis["label"])
    return analysis


def _store_agent_results(conn: Any, project: Any, run_id: int, result: dict, out: Path,
                         outcomes: list, analysis: dict[str, Any]) -> None:
    reported = [f for o in outcomes if o.status == "completed" for f in o.findings]
    python_checks: dict[str, dict[str, Any]] = {}
    for f in result.get("findings", []):
        entry = python_checks.setdefault(f["check_id"], {"severity": f["severity"], "urls": []})
        if SEVERITY_ORDER.get(f["severity"], 9) < SEVERITY_ORDER.get(entry["severity"], 9):
            entry["severity"] = f["severity"]
        entry["urls"].extend(f.get("urls") or [])
    findings = agent_runner.merge_findings(reported, python_checks)
    if analysis.get("mode") == "ai_agents":
        analysis["ai_findings"] = len(findings)
        analysis["ai_findings_reported"] = len(reported)
        analysis["ai_findings_new"] = sum(1 for f in findings if not f["evidence"].get("python_checks"))
        analysis["ai_claims_contradicted"] = sum(len(getattr(o, "contradicted", [])) for o in outcomes)
        analysis["conclusions"] = {c: sum(1 for f in findings if f["evidence"].get("conclusion") == c)
                                   for c in ("confirmed_by_python", "checked", "partly_checked", "not_checked")}
    agents_info = [{"agent": o.agent, "status": o.status, "summary": o.summary, "score": o.score,
                    "not_assessed": o.not_assessed, "strengths": getattr(o, "strengths", []),
                    "contradicted": getattr(o, "contradicted", []), "error": o.error,
                    "findings": len(o.findings), "dropped": o.dropped,
                    "model": o.model, "input_tokens": o.input_tokens, "output_tokens": o.output_tokens}
                   for o in outcomes]
    with db.tx(conn):
        for f in findings:
            conn.execute(
                "INSERT INTO findings(run_id, project_id, fingerprint, check_id, category, severity, title, message, "
                "recommendation, urls_json, evidence_json, fix_policy, policy_reason, source, agent) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?, 'ai', ?)",
                (run_id, project["id"], f["fingerprint"], f["check_id"], f["category"], f["severity"], redact(f["title"]),
                 redact(f["message"]), redact(f["recommendation"]), db.dumps(f["urls"]), db.dumps(f["evidence"]),
                 f["fix_policy"], f["policy_reason"], f["agent"]),
            )
        row = conn.execute("SELECT summary_json FROM runs WHERE id=?", (run_id,)).fetchone()
        summary = db.loads(row["summary_json"], {}) if row else {}
        summary["analysis"] = analysis
        conn.execute("UPDATE runs SET summary_json=? WHERE id=?", (db.dumps(summary), run_id))
        conn.execute("DELETE FROM reports WHERE run_id=?", (run_id,))  # reports made earlier lack the AI findings
    result["ai_analysis"] = {**analysis, "agents": agents_info, "findings": findings}
    out.write_text(json.dumps(result, ensure_ascii=False, default=str), encoding="utf-8")


def store_audit_result(conn: Any, project: Any, job_id: int, run_id: int, result: dict, path: Path,
                       analysis: dict[str, Any] | None = None) -> None:
    summary = {"scores": result["scores"], "stack": result["stack"], "stack_evidence": result["stack_evidence"],
               "data_sources": result["data_sources"], "finding_count": len(result["findings"]),
               "pages_checked": len(result["checked_urls"]),
               "analysis": analysis or agent_runner.python_only_summary("not_requested")}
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


def execute_fix(conn: Any, job: Any, params: dict[str, Any]) -> None:
    from . import presets
    from .engine import fix as fix_engine
    from .sandbox.client import SandboxClient

    s = settings()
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

    def block_all(message: str, origin: str = "") -> None:
        for f in findings:
            report(f["id"], state="blocked", origin=origin, message=message)

    if conn_info["kind"] != "git":
        need = {
            "none": "No edit connection is configured. An administrator can add a git connection (repository, base branch, build preset, output directory) in the project settings.",
            "wordpress": "WordPress has no supported edit connector yet. Apply the proposal in the WordPress admin (theme or SEO plugin settings) or connect the theme repository as a git connection.",
            "shopify": "Shopify has no supported edit connector yet. Apply the proposal in the theme code editor or connect the theme repository (Shopify GitHub integration) as a git connection.",
        }.get(conn_info["kind"], "Unsupported connection.")
        for f in findings:
            report(f["id"], state="blocked", origin="no_connector",
                   message=f"{need} Proposed fix: {f.get('recommendation') or f['message']}")
        jobs.finish(conn, job["id"], "succeeded", "No edit connection: proposals recorded, nothing changed.")
        return
    try:
        git_conn = presets.git_connection(conn_info, s.allowed_local_repos)
    except presets.ConnectionSettingError as exc:
        block_all(f"Not run: {exc}", origin="policy")
        raise RuntimeError(str(exc)) from None
    try:
        local_env = _local_targets_env(project)
    except RuntimeError as exc:
        block_all(str(exc))
        raise
    sandbox = SandboxClient()
    with Heartbeat(job["id"], on_cancel=lambda: sandbox.cancel(job["id"])) as hb:
        ctx = fix_engine.FixContext(
            job_id=job["id"],
            project={"id": project["id"], "name": project["name"], "expected_origin": models.origin_of(project["base_url"]),
                     "stack": project["stack"], "local_target": project["local_target"]},
            connection=conn_info,
            findings=findings,
            workspace=s.workspaces_dir / f"project-{project['id']}",
            git_conn=git_conn,
            sandbox=sandbox,
            checkouts_dir=s.checkouts_dir,
            local_targets_env=local_env,
            max_pages=int(params.get("max_pages") or 50),
            report=report,
            progress=lambda f, st, m: jobs.progress(conn, job["id"], f, st, m),
            cancelled=lambda: hb.cancelled,
        )
        try:
            out = fix_engine.run_fix(ctx)
        except fix_engine.Cancelled:
            conn.execute("UPDATE fix_items SET state='failed', message='Cancelled before this item finished. Not fixed.', "
                         "updated_at=? WHERE job_id=? AND state IN ('pending','running')", (db.now(), job["id"]))
            jobs.finish(conn, job["id"], "cancelled", "Cancelled by a user. Commits made before the cancellation stay on the fix branch.")
            return
        except fix_engine.FixError as exc:
            conn.execute("UPDATE fix_items SET state='failed', message=?, updated_at=? WHERE job_id=? AND state IN ('pending','running')",
                         (redact(str(exc))[:4000], db.now(), job["id"]))
            raise RuntimeError(str(exc)) from None
        finally:
            sandbox.forget(job["id"])
    if hb.cancelled:
        jobs.finish(conn, job["id"], "cancelled", "Cancelled by a user. Commits made before the cancellation stay on the fix branch.")
        return
    states = [st for _, st in out.get("items", [])]
    summary = ", ".join(f"{states.count(x)} {x}" for x in ("verified", "needs_review", "blocked", "failed") if states.count(x))
    if out.get("branch"):
        jobs.event(conn, job["id"], "info", f"Branch {out.get('branch')} head {str(out.get('head_commit'))[:10]}")
    jobs.finish(conn, job["id"], "succeeded", f"Fix job finished: {summary or out.get('summary', 'no changes')}")


# ---------------------------------------------------------------------------
# Push
# ---------------------------------------------------------------------------


def execute_push(conn: Any, job: Any, params: dict[str, Any]) -> None:
    from . import presets
    from .engine import fix as fix_engine

    s = settings()
    fix_job_id = int(params["fix_job_id"])
    project_id = job["project_id"]
    good = [i for i in models.fix_items(conn, project_id, job_id=fix_job_id)
            if i["state"] in ("verified", "needs_review") and i["commit_sha"]]
    if not good:
        raise RuntimeError("This fix job has no committed changes to push.")
    conn_info = models.connection(conn, project_id, with_secrets=True)
    try:
        git_conn = presets.git_connection(conn_info, s.allowed_local_repos)
    except presets.ConnectionSettingError as exc:
        raise RuntimeError(str(exc)) from None
    jobs.progress(conn, job["id"], 0.1, "push", f"Pushing savoir-seo/fix-{fix_job_id} to the connected repository")
    with Heartbeat(job["id"]) as hb:
        try:
            branch = fix_engine.push_branch(s.workspaces_dir / f"project-{project_id}", fix_job_id, git_conn,
                                            conn_info.get("secrets", {}).get("git_token", ""),
                                            timeout=s.push_timeout_s, cancelled=lambda: hb.cancelled)
        except fix_engine.Cancelled:
            jobs.finish(conn, job["id"], "cancelled", "Push cancelled by a user.")
            return
        except fix_engine.FixError as exc:
            raise RuntimeError(str(exc)) from None
    db.log_action(conn, job["created_by"], project_id, "fix.push", f"job {fix_job_id} branch {branch} (push job {job['id']})")
    jobs.finish(conn, job["id"], "succeeded", f"Pushed {branch}. Open a pull request in the repository to review and merge.")


# ---------------------------------------------------------------------------
# Loop
# ---------------------------------------------------------------------------


def run_one(conn: Any, job: Any) -> None:
    try:
        try:
            params = policy.check_job(conn, job)
        except policy.PolicyError as exc:
            if job["kind"] == "fix":
                ids = (db.loads(job["params_json"], {}) or {}).get("finding_ids") or []
                for fid in ids if isinstance(ids, list) else []:
                    if isinstance(fid, int) and conn.execute("SELECT 1 FROM findings WHERE id=? AND project_id=?",
                                                             (fid, job["project_id"])).fetchone():
                        conn.execute("INSERT INTO fix_items(job_id, project_id, finding_id, state, message, origin, updated_at) "
                                     "VALUES (?,?,?, 'blocked', ?, 'policy', ?)",
                                     (job["id"], job["project_id"], fid, f"Not run: {exc}", db.now()))
            jobs.event(conn, job["id"], "error", f"Refused by policy: {exc}")
            raise RuntimeError(f"Refused by policy: {exc}") from None
        if job["kind"] == "audit":
            execute_audit(conn, job, params)
        elif job["kind"] == "fix":
            execute_fix(conn, job, params)
        else:
            execute_push(conn, job, params)
    except Exception as exc:
        row = conn.execute("SELECT status FROM jobs WHERE id=?", (job["id"],)).fetchone()
        if row and row["status"] == "running":
            jobs.finish(conn, job["id"], "failed", redact(str(exc))[:900])


def beat(conn: Any, worker_id: str) -> None:
    conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (f"worker_heartbeat:{worker_id}", str(time.time())))


def publish_sandbox_status(conn: Any) -> dict[str, Any]:
    """Ask sandboxd for its status and publish it for the web app (which never talks to sandboxd)."""
    from .engine import ai_runtime
    from .sandbox.client import SandboxClient, SandboxUnavailable

    client = SandboxClient()
    value: dict[str, Any] = {"at": time.time(), "configured": client.configured}
    if client.configured:
        try:
            value["sandbox"] = client.status()
        except SandboxUnavailable as exc:
            value["sandbox"], value["error"] = {"ok": False}, str(exc)
    ai_runtime.publish(conn, ai_runtime.STATUS_KEY, value)
    return value


AGENTS_STATUS_KEY = "agents_status"


def publish_agents_status(conn: Any) -> dict[str, Any]:
    """What the web app may know about the AI agents: whether a key is configured, never the key."""
    s = settings()
    installed = sorted(p.stem for p in s.agents_dir.glob("seo-*.md")) if s.agents_dir.is_dir() else []
    value = {"at": time.time(), "configured": s.agents_configured, "model": s.agent_model,
             "models": list(s.allowed_agent_models), "installed": installed,
             "limits": {"concurrency": s.agent_concurrency, "timeout_s": s.agent_timeout_s,
                        "max_retries": s.agent_max_retries, "max_output_tokens": s.agent_max_output_tokens,
                        "audit_token_limit": s.agent_audit_token_limit, "daily_token_limit": s.agent_daily_token_limit},
             "daily_tokens_used": daily_tokens_used(conn)}
    conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (AGENTS_STATUS_KEY, db.dumps(value)))
    return value


def housekeeping(conn: Any, sched: maintenance.Scheduler) -> None:
    s = settings()
    if sched.due("agents", 60):
        try:
            publish_agents_status(conn)
        except Exception as exc:
            print(f"[agents] status failed: {exc}", flush=True)
    if sched.due("sandbox", 60):
        try:
            publish_sandbox_status(conn)
        except Exception as exc:  # status is informative; never stop the worker for it
            print(f"[sandbox] status failed: {exc}", flush=True)
    if sched.due("sessions", 600):
        n = maintenance.purge_sessions(conn)
        if n:
            print(f"[maintenance] removed {n} expired session(s)", flush=True)
    if sched.due("workspaces", 3600):
        cleaned = maintenance.cleanup_workspaces(conn, s.workspace_retention_h)
        if cleaned:
            print(f"[maintenance] removed checkouts of fix job(s) {cleaned}", flush=True)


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
    for line in db.init_db():
        print(f"[migration] {line}", flush=True)
    base_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
    conn = db.connect()
    for action in jobs.recover_stale(conn, s.heartbeat_stale_s, s.max_attempts):
        print(f"[recovery] {action}", flush=True)
    n = threads or s.workers
    print(f"Savoir SEO worker {base_id}: {n} thread(s), data {s.data_dir}, sandbox "
          f"{s.sandbox_url or 'not configured (AI Fix off)'}, AI agents "
          f"{('on (' + s.agent_model + ')') if s.agents_configured else 'off (no OpenAI API key)'}", flush=True)
    conn.execute("DELETE FROM meta WHERE key LIKE 'worker_heartbeat:%' AND CAST(value AS REAL) < ?", (time.time() - 86400,))
    beat(conn, base_id)
    sched = maintenance.Scheduler()
    housekeeping(conn, sched)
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
        try:
            housekeeping(conn, sched)
        except Exception as exc:
            print(f"[maintenance] {type(exc).__name__}: {exc}", flush=True)
    for t in pool:
        t.join(timeout=5)
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
