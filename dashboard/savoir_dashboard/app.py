"""Savoir SEO dashboard web application (FastAPI, server-rendered).

Flow: Add website -> Run audit -> Open a finding -> Fix selected issues ->
re-test (part of the fix job) -> Review the verified change -> Export report.

Security model
- Sessions: random token in an HttpOnly, SameSite=Lax cookie (Secure when
  SAVOIR_SEO_COOKIE_SECURE=1); only its hash is stored.
- CSRF: every POST carries the session's CSRF token.
- Authorization: every project route resolves the project through
  models.project_for(), which checks the user's role server-side. Adding
  websites and changing a website's repository/build settings is for
  administrators only (enforced again in models and in the worker).
- Secrets: provider and repository credentials are write-only in the UI.
- Login throttling is stored in the database (per email and per client IP), so it
  survives restarts and applies across web processes.
- Push, merge and deploy: pushing a fix branch is a queued job an owner
  authorises by typing the branch name. Savoir SEO never merges or deploys.
"""

from __future__ import annotations

import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import PRODUCT, __version__, db, jobs, maintenance, models, presets
from .config import PACKAGE_DIR, settings
from .engine import ai_runtime
from .engine.catalog import AUTO, PROPOSAL, REVIEW
from .policy import fix_block_reason
from .security import (
    MIN_PASSWORD_LEN,
    new_token,
    token_hash,
    verify_password,
    verify_password_or_dummy,
)

SESSION_COOKIE = "savoir_seo_session"
@asynccontextmanager
async def _lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title=PRODUCT, version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan)
app.mount("/static", StaticFiles(directory=str(PACKAGE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))
templates.env.globals.update(PRODUCT=PRODUCT, VERSION=__version__, AUTO=AUTO, REVIEW=REVIEW, PROPOSAL=PROPOSAL)
templates.env.filters["ts"] = lambda v: time.strftime("%Y-%m-%d %H:%M", time.localtime(v)) if v else "—"
templates.env.filters["pct"] = lambda v: f"{round((v or 0) * 100)}%"
templates.env.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, ensure_ascii=False, default=str)
templates.env.globals.update(BUILD_PRESETS=presets.BUILD_PRESETS, MIN_PASSWORD_LEN=MIN_PASSWORD_LEN)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.method == "POST":
        # Cross-site form posts (including login CSRF) are refused when the browser
        # names a different origin; per-session CSRF tokens cover the rest.
        origin = request.headers.get("origin") or ""
        if origin and origin != "null":
            host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
            if origin.split("://", 1)[-1].rstrip("/") != host:
                return JSONResponse({"error": "Cross-origin request refused."}, status_code=403)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = response.headers.get("Cache-Control", "no-store")
    if settings().cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


# ---------------------------------------------------------------------------
# Session helpers
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, conn, user, session):
        self.conn, self.user, self.session = conn, user, session

    @property
    def csrf(self) -> str:
        return self.session["csrf"]


def _session(request: Request, conn) -> Optional[Any]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    row = conn.execute("SELECT * FROM sessions WHERE token_hash=? AND expires_at>?", (token_hash(token), db.now())).fetchone()
    return row


def ctx_for(request: Request) -> Ctx:
    conn = db.connect()
    sess = _session(request, conn)
    user = models.user_by_id(conn, sess["user_id"]) if sess else None
    if not sess or not user:
        conn.close()
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return Ctx(conn, user, sess)


async def form_with_csrf(request: Request, ctx: Ctx) -> dict[str, Any]:
    form = await request.form()
    from .security import constant_time_equals

    if not constant_time_equals(str(form.get("csrf", "")), ctx.csrf):
        ctx.conn.close()
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token. Reload the page and try again.")
    return {k: form.getlist(k) if len(form.getlist(k)) > 1 else form.get(k) for k in form.keys()} | {"_raw": form}


def render(request: Request, ctx: Optional[Ctx], name: str, status_code: int = 200, **values: Any) -> HTMLResponse:
    values.update(request=request, user=ctx.user if ctx else None, csrf=ctx.csrf if ctx else "")
    resp = templates.TemplateResponse(request, name, values, status_code=status_code)
    return resp


AGENTS_STATUS_STALE_S = 180
LEGACY_ANALYSIS = {"mode": "python_only", "status": "legacy",
                   "label": "Python checks only: this run was made before AI specialist agents were available."}


def agents_status(conn) -> dict[str, Any]:
    """AI specialist agent availability as the worker last published it. The web app never has the key."""
    st = ai_runtime.read(conn, "agents_status")
    if not st:
        return {"configured": False, "models": [], "reason": "The worker has not reported its AI agent settings yet."}
    if time.time() - float(st.get("at", 0)) > AGENTS_STATUS_STALE_S:
        return {**st, "configured": False, "reason": "No recent status from the worker."}
    if not st.get("configured"):
        return {**st, "reason": "No OpenAI API key is configured on the worker (SAVOIR_SEO_OPENAI_API_KEY in .env.openai). "
                                "Audits run the Python checks only."}
    return st


def agent_runs_for(conn, run_id: int) -> list[dict[str, Any]]:
    order = {"running": 0, "queued": 1, "completed": 2, "failed": 3, "cancelled": 4, "skipped": 5}
    rows = [dict(r) for r in conn.execute("SELECT * FROM agent_runs WHERE run_id=? ORDER BY id", (run_id,))]
    return sorted(rows, key=lambda r: (order.get(r["status"], 9), r["id"]))


def project_or_error(ctx: Ctx, project_id: int, need: str = "viewer"):
    try:
        return models.project_for(ctx.conn, ctx.user, project_id, need)
    except models.NotFound:
        raise HTTPException(status_code=404, detail="Project not found.") from None
    except models.PermissionDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


def require_admin(ctx: Ctx) -> None:
    if not ctx.user["is_admin"]:
        raise HTTPException(403, "Administrators only.")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], status_code=303)
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
    return templates.TemplateResponse(request, "error.html", {"request": request, "user": None, "csrf": "",
                                      "status": exc.status_code, "detail": exc.detail}, status_code=exc.status_code)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, None, "login.html", error=None)


@app.post("/login")
async def login(request: Request, email: str = Form(...), password: str = Form(...)):
    ip = _client_ip(request)
    conn = db.connect()
    try:
        if models.login_blocked(conn, email, ip):
            return render(request, None, "login.html", status_code=429, error="Too many failed attempts. Try again in 15 minutes.")
        user = models.user_by_email(conn, email)
        if not verify_password_or_dummy(password, user["password_hash"] if user else None) or not user:
            models.record_login_failure(conn, email, ip)
            return render(request, None, "login.html", status_code=401, error="Email or password is incorrect.")
        models.clear_login_failures(conn, email)
        maintenance.purge_sessions(conn)
        token = new_token()
        conn.execute("INSERT INTO sessions(token_hash, user_id, csrf, created_at, expires_at) VALUES (?,?,?,?,?)",
                     (token_hash(token), user["id"], new_token(), db.now(), db.now() + settings().session_hours * 3600))
        db.log_action(conn, user["id"], None, "login", "")
    finally:
        conn.close()
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=settings().cookie_secure,
                    max_age=settings().session_hours * 3600, path="/")
    return resp


@app.post("/logout")
async def logout(request: Request):
    ctx = ctx_for(request)
    await form_with_csrf(request, ctx)
    ctx.conn.execute("DELETE FROM sessions WHERE token_hash=?", (ctx.session["token_hash"],))
    ctx.conn.close()
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/healthz")
def healthz():
    try:
        conn = db.connect()
        conn.execute("SELECT 1").fetchone()
        last = conn.execute("SELECT MAX(value) AS v FROM meta WHERE key LIKE 'worker_heartbeat:%'").fetchone()["v"]
        queued = conn.execute("SELECT COUNT(*) AS n FROM jobs WHERE status='queued'").fetchone()["n"]
        conn.close()
    except Exception as exc:
        return JSONResponse({"status": "error", "database": f"unavailable: {type(exc).__name__}"}, status_code=503)
    worker_age = (time.time() - float(last)) if last else None
    limit = max(75, settings().heartbeat_stale_s)
    worker_ok = worker_age is not None and worker_age < limit
    return {"status": "ok" if worker_ok else "degraded", "database": "ok", "version": __version__,
            "worker_last_seen_s": round(worker_age, 1) if worker_age is not None else None,
            "worker": "ok" if worker_ok else f"not seen in the last {limit}s", "queued_jobs": queued}


# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    ctx = ctx_for(request)
    try:
        projects = []
        for p in models.projects_for(ctx.conn, ctx.user):
            last = ctx.conn.execute("SELECT * FROM runs WHERE project_id=? AND status='succeeded' ORDER BY started_at DESC LIMIT 1", (p["id"],)).fetchone()
            active = ctx.conn.execute("SELECT COUNT(*) AS n FROM jobs WHERE project_id=? AND status IN ('queued','running')", (p["id"],)).fetchone()["n"]
            projects.append({"p": p, "last": last, "summary": db.loads(last["summary_json"], {}) if last else {}, "active": active})
        return render(request, ctx, "home.html", projects=projects, ai=ai_runtime.status(ctx.conn), error=None)
    finally:
        ctx.conn.close()


@app.post("/projects")
async def create_project(request: Request):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        require_admin(ctx)
        try:
            pid = models.create_project(ctx.conn, ctx.user, str(form.get("name", "")), str(form.get("base_url", "")))
        except ValueError as exc:
            projects = [{"p": p, "last": None, "summary": {}, "active": 0} for p in models.projects_for(ctx.conn, ctx.user)]
            return render(request, ctx, "home.html", status_code=400, projects=projects, ai=ai_runtime.status(ctx.conn), error=str(exc))
        return RedirectResponse(f"/projects/{pid}", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}", response_class=HTMLResponse)
def project_page(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        role = models.role_on(ctx.conn, ctx.user, project_id)
        runs = [dict(r) | {"summary": db.loads(r["summary_json"], {})} for r in models.runs(ctx.conn, project_id)]
        job_rows = ctx.conn.execute("SELECT * FROM jobs WHERE project_id=? ORDER BY created_at DESC LIMIT 15", (project_id,)).fetchall()
        integ = models.integrations(ctx.conn, project_id)
        conn_info = models.connection(ctx.conn, project_id)
        return render(request, ctx, "project.html", project=project, role=role, runs=runs, jobs=job_rows,
                      integrations=integ, connection=conn_info, ai=ai_runtime.status(ctx.conn),
                      agents=agents_status(ctx.conn), max_pages=settings().max_pages_ceiling)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/audits")
async def start_audit(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project = project_or_error(ctx, project_id, "editor")
        mode = "page" if form.get("mode") == "page" else "site"
        url = str(form.get("url") or "").strip() or project["base_url"]
        try:
            url = models.normalize_site_url(url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        if models.origin_of(url) != models.origin_of(project["base_url"]):
            raise HTTPException(400, "The audit URL must be on the project's website origin.")
        try:
            max_pages = max(1, min(int(form.get("max_pages") or 50), settings().max_pages_ceiling))
        except ValueError:
            raise HTTPException(400, "Max pages must be a number.") from None
        params = {"mode": mode, "url": url, "max_pages": max_pages, "max_depth": 3, "render": form.get("render") == "on"}
        agents = agents_status(ctx.conn)
        params["ai_agents"] = bool(agents.get("configured")) and form.get("ai_agents") == "on"
        if params["ai_agents"]:
            model = str(form.get("ai_model") or "").strip() or agents.get("model")
            if model not in (agents.get("models") or []):
                raise HTTPException(400, "That AI model is not allowed on this server.")
            params["ai_model"] = model
        if ctx.user["is_admin"] and form.get("simulate_missing_browser") == "on":
            params["simulate_missing_browser"] = True
        job_id = jobs.enqueue(ctx.conn, project_id, "audit", params, ctx.user["id"])
        return RedirectResponse(f"/projects/{project_id}/jobs/{job_id}", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}/jobs/{job_id}", response_class=HTMLResponse)
def job_page(request: Request, project_id: int, job_id: int):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        job = jobs.job_for(ctx.conn, project_id, job_id)
        if job is None:
            raise HTTPException(404, "Job not found.")
        if job["kind"] == "fix":
            return RedirectResponse(f"/projects/{project_id}/fixes/{job_id}", status_code=303)
        if job["kind"] == "push":
            fix_id = (db.loads(job["params_json"], {}) or {}).get("fix_job_id")
            return RedirectResponse(f"/projects/{project_id}/fixes/{fix_id}", status_code=303)
        run = ctx.conn.execute("SELECT * FROM runs WHERE job_id=?", (job_id,)).fetchone()
        params = db.loads(job["params_json"], {}) or {}
        return render(request, ctx, "job.html", project=project, job=job, run=run, events=jobs.events(ctx.conn, job_id),
                      params=params, agent_runs=agent_runs_for(ctx.conn, run["id"]) if run else [],
                      analysis=(db.loads(run["summary_json"], {}) or {}).get("analysis") if run else None)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/jobs/{job_id}/cancel")
async def cancel_job(request: Request, project_id: int, job_id: int):
    ctx = ctx_for(request)
    try:
        await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "editor")
        if jobs.job_for(ctx.conn, project_id, job_id) is None:
            raise HTTPException(404, "Job not found.")
        jobs.request_cancel(ctx.conn, job_id)
        return RedirectResponse(f"/projects/{project_id}/jobs/{job_id}", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/api/projects/{project_id}/jobs/{job_id}")
def job_api(request: Request, project_id: int, job_id: int):
    ctx = ctx_for(request)
    try:
        project_or_error(ctx, project_id)
        job = jobs.job_for(ctx.conn, project_id, job_id)
        if job is None:
            raise HTTPException(404, "Job not found.")
        run = ctx.conn.execute("SELECT id FROM runs WHERE job_id=?", (job_id,)).fetchone()
        agents = [{"agent": a["agent"], "status": a["status"], "attempts": a["attempts"], "findings": a["finding_count"],
                   "error": a["error"][:300]} for a in agent_runs_for(ctx.conn, run["id"])] if run else []
        items = []
        if job["kind"] == "fix":
            items = [{"id": i["id"], "finding": i["title"], "state": i["state"], "message": i["message"]}
                     for i in models.fix_items(ctx.conn, project_id, job_id=job_id)]
        return {"id": job["id"], "kind": job["kind"], "status": job["status"], "progress": job["progress"],
                "stage": job["stage"], "message": job["message"], "run_id": run["id"] if run else None, "items": items,
                "agents": agents}
    finally:
        ctx.conn.close()


# ---------------------------------------------------------------------------
# Runs and findings
# ---------------------------------------------------------------------------


def _load_result(run) -> dict[str, Any]:
    path = Path(run["result_path"] or "")
    if not run["result_path"] or not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


@app.get("/projects/{project_id}/runs/{run_id}", response_class=HTMLResponse)
def run_page(request: Request, project_id: int, run_id: int, severity: str = "", category: str = "", policy: str = "",
             source: str = ""):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        role = models.role_on(ctx.conn, ctx.user, project_id)
        try:
            run = models.run_for(ctx.conn, project_id, run_id)
        except models.NotFound:
            raise HTTPException(404, "Run not found.") from None
        findings = models.findings_for(ctx.conn, run_id)
        cats = sorted({f["category"] for f in findings})
        shown = [f for f in findings if (not severity or f["severity"] == severity) and (not category or f["category"] == category)
                 and (not policy or f["fix_policy"] == policy) and (not source or f.get("source", "python") == source)]
        summary = db.loads(run["summary_json"], {}) or {}
        analysis = summary.get("analysis") or LEGACY_ANALYSIS
        source_counts = {"python": sum(1 for f in findings if f.get("source", "python") == "python"),
                         "ai": sum(1 for f in findings if f.get("source") == "ai")}
        # Severity cards: Python findings plus AI issues no Python check already covers.
        severity_cards = {}
        for sev in ("Critical", "High", "Medium", "Low"):
            py_n = sum(1 for f in findings if f.get("source", "python") == "python" and f["severity"] == sev)
            ai_n = sum(1 for f in findings if f.get("source") == "ai" and f["severity"] == sev
                       and not (f.get("evidence") or {}).get("python_checks"))
            severity_cards[sev] = {"total": py_n + ai_n, "python": py_n, "ai": ai_n}
        latest_fix = {}
        for item in models.fix_items(ctx.conn, project_id):
            latest_fix.setdefault(item["fingerprint"], item)
        other_runs = [r for r in models.runs(ctx.conn, project_id) if r["id"] != run_id and r["status"] == "succeeded"]
        result = _load_result(run)
        conn_info = models.connection(ctx.conn, project_id)
        return render(request, ctx, "run.html", project=project, role=role, run=run, summary=summary,
                      limits=db.loads(run["limits_json"], {}), findings=shown, all_count=len(findings), categories=cats,
                      filters={"severity": severity, "category": category, "policy": policy, "source": source},
                      latest_fix=latest_fix, analysis=analysis, source_counts=source_counts, severity_cards=severity_cards,
                      agent_runs=agent_runs_for(ctx.conn, run_id), ai_details=result.get("ai_analysis", {}),
                      other_runs=other_runs, checked_urls=result.get("checked_urls", []), metrics=result.get("metrics", {}),
                      connection=conn_info, robots=result.get("robots", {}),
                      fix_block=fix_block_reason(ctx.conn, ctx.user, project_id))
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}/runs/{run_id}/findings/{finding_id}", response_class=HTMLResponse)
def finding_page(request: Request, project_id: int, run_id: int, finding_id: int):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        role = models.role_on(ctx.conn, ctx.user, project_id)
        try:
            run = models.run_for(ctx.conn, project_id, run_id)
            finding = models.finding_for(ctx.conn, project_id, finding_id)
        except models.NotFound:
            raise HTTPException(404, "Finding not found.") from None
        if finding["run_id"] != run_id:
            raise HTTPException(404, "Finding not found.")
        history = models.fix_items(ctx.conn, project_id, finding_fingerprint=finding["fingerprint"], limit=20)
        result = _load_result(run)
        excerpts = {u: result.get("page_excerpts", {}).get(u) for u in finding["urls"][:3] if result.get("page_excerpts", {}).get(u)}
        observations = {u: result.get("observations", {}).get(u) for u in finding["urls"][:10] if result.get("observations", {}).get(u)}
        return render(request, ctx, "finding.html", project=project, role=role, run=run, finding=finding, history=history,
                      excerpts=excerpts, observations=observations, connection=models.connection(ctx.conn, project_id),
                      fix_block=fix_block_reason(ctx.conn, ctx.user, project_id))
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}/compare", response_class=HTMLResponse)
def compare_page(request: Request, project_id: int, a: int, b: int):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        try:
            ra, rb = models.run_for(ctx.conn, project_id, a), models.run_for(ctx.conn, project_id, b)
        except models.NotFound:
            raise HTTPException(404, "Run not found.") from None
        older, newer = (ra, rb) if ra["started_at"] <= rb["started_at"] else (rb, ra)
        diff = models.compare_runs(ctx.conn, older["id"], newer["id"])
        return render(request, ctx, "compare.html", project=project, older=older, newer=newer, diff=diff,
                      s_old=db.loads(older["summary_json"], {}), s_new=db.loads(newer["summary_json"], {}))
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}/runs/{run_id}/report.{fmt}")
def report_download(request: Request, project_id: int, run_id: int, fmt: str):
    from .engine import report as report_engine

    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        if fmt not in report_engine.FORMATS:
            raise HTTPException(404, "Unknown report format.")
        try:
            run = models.run_for(ctx.conn, project_id, run_id)
        except models.NotFound:
            raise HTTPException(404, "Run not found.") from None
        if run["status"] != "succeeded":
            raise HTTPException(409, "This run did not finish, so there is no report.")
        if ((db.loads(run["summary_json"], {}) or {}).get("analysis") or {}).get("status") == "running":
            raise HTTPException(409, "The AI specialist agents of this run are still running. The report is available when they finish.")
        cached = ctx.conn.execute("SELECT * FROM reports WHERE run_id=? AND format=? ORDER BY created_at DESC LIMIT 1", (run_id, fmt)).fetchone()
        path = Path(cached["path"]) if cached and Path(cached["path"]).is_file() else None
        if path is None:
            result = _load_result(run)
            out_dir = Path(run["result_path"]).parent / "reports" / fmt
            fixes = models.fix_items(ctx.conn, project_id)
            try:
                path = report_engine.generate(dict(project), {"date": time.strftime("%Y-%m-%d", time.localtime(run["started_at"]))},
                                              result, fmt, out_dir, fixes)
            except Exception as exc:
                raise HTTPException(500, f"Report generation failed: {str(exc)[:400]}") from None
            ctx.conn.execute("INSERT INTO reports(run_id, project_id, format, path, created_by, created_at) VALUES (?,?,?,?,?,?)",
                             (run_id, project_id, fmt, str(path), ctx.user["id"], db.now()))
        db.log_action(ctx.conn, ctx.user["id"], project_id, "report.download", f"run {run_id} {fmt}")
        host = models.origin_of(project["base_url"]).split("//")[-1].replace(":", "-")
        filename = f"savoir-seo-{host}-run{run_id}.{fmt}"
        media = {"pdf": "application/pdf", "html": "text/html",
                 "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}[fmt]
        return FileResponse(path, media_type=media, filename=filename, headers={"Cache-Control": "no-store"})
    finally:
        ctx.conn.close()


# ---------------------------------------------------------------------------
# Fixes
# ---------------------------------------------------------------------------


@app.post("/projects/{project_id}/fixes")
async def start_fix(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "editor")
        reason = fix_block_reason(ctx.conn, ctx.user, project_id)
        if reason:
            raise HTTPException(403, reason)
        raw_ids = form["_raw"].getlist("finding_id")
        if not raw_ids:
            raise HTTPException(400, "Select at least one finding to fix.")
        ids = []
        for raw in raw_ids[:20]:
            try:
                f = models.finding_for(ctx.conn, project_id, int(raw))
            except (ValueError, models.NotFound):
                raise HTTPException(404, "Finding not found.") from None
            if f.get("source") == "ai":
                raise HTTPException(400, f"'{f['title']}' was found by an AI specialist agent. AI Fix does not act on "
                                         "AI-agent findings: confirm it and apply the recommendation by hand.")
            ids.append(f["id"])
        try:
            job_id = jobs.enqueue(ctx.conn, project_id, "fix", {"finding_ids": ids}, ctx.user["id"])
        except jobs.JobConflict as exc:
            raise HTTPException(409, str(exc)) from None
        return RedirectResponse(f"/projects/{project_id}/fixes/{job_id}", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/projects/{project_id}/fixes/{job_id}", response_class=HTMLResponse)
def fix_page(request: Request, project_id: int, job_id: int):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id)
        role = models.role_on(ctx.conn, ctx.user, project_id)
        job = jobs.job_for(ctx.conn, project_id, job_id)
        if job is None or job["kind"] != "fix":
            raise HTTPException(404, "Fix job not found.")
        items = models.fix_items(ctx.conn, project_id, job_id=job_id)
        push = jobs.latest_push(ctx.conn, project_id, job_id)
        return render(request, ctx, "fix.html", project=project, role=role, job=job, items=items,
                      events=jobs.events(ctx.conn, job_id), connection=models.connection(ctx.conn, project_id), push=push,
                      push_events=jobs.events(ctx.conn, push["id"], 20) if push else [])
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/fixes/{job_id}/push")
async def push_fix(request: Request, project_id: int, job_id: int):
    """Explicitly authorised: queue a push job for the fix branch. Never merges or deploys."""
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "owner")
        job = jobs.job_for(ctx.conn, project_id, job_id)
        if job is None or job["kind"] != "fix" or job["status"] != "succeeded":
            raise HTTPException(409, "Only a finished fix job's branch can be pushed.")
        if str(form.get("confirm", "")).strip() != f"savoir-seo/fix-{job_id}":
            raise HTTPException(400, f"Type the branch name savoir-seo/fix-{job_id} to confirm the push.")
        good = [i for i in models.fix_items(ctx.conn, project_id, job_id=job_id) if i["state"] in ("verified", "needs_review") and i["commit_sha"]]
        if not good:
            raise HTTPException(409, "This fix job has no committed changes to push.")
        try:
            push_id = jobs.enqueue(ctx.conn, project_id, "push", {"fix_job_id": job_id}, ctx.user["id"])
        except jobs.JobConflict as exc:
            raise HTTPException(409, str(exc)) from None
        db.log_action(ctx.conn, ctx.user["id"], project_id, "fix.push.authorize", f"job {job_id} push job {push_id}")
        return RedirectResponse(f"/projects/{project_id}/fixes/{job_id}", status_code=303)
    finally:
        ctx.conn.close()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@app.get("/projects/{project_id}/settings", response_class=HTMLResponse)
def settings_page(request: Request, project_id: int, saved: str = ""):
    ctx = ctx_for(request)
    try:
        project = project_or_error(ctx, project_id, "owner")
        users = ctx.conn.execute("SELECT id, email, name FROM users WHERE disabled=0 ORDER BY email").fetchall() if ctx.user["is_admin"] else []
        connection = models.connection(ctx.conn, project_id)
        return render(request, ctx, "settings.html", project=project, connection=connection,
                      legacy=presets.legacy_commands(connection),
                      integrations=models.integrations(ctx.conn, project_id), members=models.members(ctx.conn, project_id),
                      users=users, saved=saved, allowed_local=settings().allowed_local_targets,
                      allowed_repos=settings().allowed_local_repos)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/settings/connection")
async def save_connection(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "owner")
        require_admin(ctx)
        kind = str(form.get("kind", "none"))
        try:
            config = presets.clean_connection_form(kind, form, settings().allowed_local_repos)
        except presets.ConnectionSettingError as exc:
            raise HTTPException(400, str(exc)) from None
        token = "__clear__" if form.get("clear_token") == "on" else str(form.get("git_token", "")).strip()
        models.save_connection(ctx.conn, ctx.user, project_id, kind, config, {"git_token": token})
        return RedirectResponse(f"/projects/{project_id}/settings?saved=connection", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/settings/integration/{provider}")
async def save_integration(request: Request, project_id: int, provider: str):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "owner")
        if provider not in models.INTEGRATIONS:
            raise HTTPException(404, "Unknown integration.")
        spec = models.INTEGRATIONS[provider]
        secrets = {f: str(form.get(f, "")).strip() for f in spec["secret_fields"]}
        if form.get("clear") == "on":
            secrets = {f: "__clear__" for f in spec["secret_fields"]}
        config = {f: str(form.get(f, "")).strip()[:200] for f in spec["config_fields"]}
        models.save_integration(ctx.conn, ctx.user, project_id, provider, enabled=form.get("enabled") == "on",
                                paid_opt_in=form.get("paid_opt_in") == "on", config=config, secret_updates=secrets)
        return RedirectResponse(f"/projects/{project_id}/settings?saved={provider}", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/settings/project")
async def save_project(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project = project_or_error(ctx, project_id, "owner")
        name = str(form.get("name", "")).strip()[:120] or project["name"]
        try:
            base_url = models.normalize_site_url(str(form.get("base_url", project["base_url"])))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        local_target = project["local_target"]
        if ctx.user["is_admin"]:
            local_target = str(form.get("local_target", "")).strip() or None
        ctx.conn.execute("UPDATE projects SET name=?, base_url=?, local_target=? WHERE id=?", (name, base_url, local_target, project_id))
        db.log_action(ctx.conn, ctx.user["id"], project_id, "project.update", base_url)
        return RedirectResponse(f"/projects/{project_id}/settings?saved=project", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/settings/members")
async def save_member(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project_or_error(ctx, project_id, "owner")
        try:
            user_id = int(form.get("user_id", 0))
        except ValueError:
            raise HTTPException(400, "Unknown user.") from None
        if not models.user_by_id(ctx.conn, user_id):
            raise HTTPException(400, "Unknown user.")
        role = str(form.get("role", ""))
        try:
            models.set_member(ctx.conn, project_id, user_id, None if role == "remove" else role)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        db.log_action(ctx.conn, ctx.user["id"], project_id, "member.update", f"user {user_id} {role}")
        return RedirectResponse(f"/projects/{project_id}/settings?saved=members", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/projects/{project_id}/archive")
async def archive_project(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        project = project_or_error(ctx, project_id, "owner")
        if str(form.get("confirm", "")).strip() != project["name"]:
            raise HTTPException(400, "Type the website name exactly to confirm archiving.")
        try:
            models.archive_project(ctx.conn, ctx.user, project_id)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        return RedirectResponse("/", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/admin/projects", response_class=HTMLResponse)
def archived_page(request: Request):
    ctx = ctx_for(request)
    try:
        require_admin(ctx)
        return render(request, ctx, "archived.html", projects=models.archived_projects(ctx.conn))
    finally:
        ctx.conn.close()


@app.post("/admin/projects/{project_id}/restore")
async def restore_project(request: Request, project_id: int):
    ctx = ctx_for(request)
    try:
        await form_with_csrf(request, ctx)
        require_admin(ctx)
        models.restore_project(ctx.conn, ctx.user, project_id)
        return RedirectResponse(f"/projects/{project_id}", status_code=303)
    finally:
        ctx.conn.close()


def _users_page(request: Request, ctx: Ctx, *, saved: str = "", error: Optional[str] = None, status_code: int = 200):
    users = ctx.conn.execute("SELECT id, email, name, is_admin, disabled, created_at, password_changed_at FROM users "
                             "ORDER BY email").fetchall()
    return render(request, ctx, "users.html", status_code=status_code, users=users, saved=saved, error=error,
                  check=ai_runtime.isolation_check(ctx.conn), ai=ai_runtime.status(ctx.conn))


@app.get("/admin/users", response_class=HTMLResponse)
def users_page(request: Request, saved: str = ""):
    ctx = ctx_for(request)
    try:
        require_admin(ctx)
        return _users_page(request, ctx, saved=saved)
    finally:
        ctx.conn.close()


@app.post("/admin/users/{user_id}/status")
async def set_user_status(request: Request, user_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        require_admin(ctx)
        disable = form.get("action") == "disable"
        try:
            models.set_disabled(ctx.conn, ctx.user, user_id, disable)
        except models.NotFound:
            raise HTTPException(404, "User not found.") from None
        except ValueError as exc:
            return _users_page(request, ctx, error=str(exc), status_code=409)
        db.log_action(ctx.conn, ctx.user["id"], None, "user.disable" if disable else "user.enable", f"user {user_id}")
        return RedirectResponse(f"/admin/users?saved={'disabled' if disable else 'enabled'}", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/admin/users/{user_id}/password")
async def reset_user_password(request: Request, user_id: int):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        require_admin(ctx)
        if models.any_user_by_id(ctx.conn, user_id) is None:
            raise HTTPException(404, "User not found.")
        try:
            n = models.set_password(ctx.conn, user_id, str(form.get("password", "")))
        except ValueError as exc:
            return _users_page(request, ctx, error=str(exc), status_code=400)
        db.log_action(ctx.conn, ctx.user["id"], None, "user.password_reset", f"user {user_id}; {n} session(s) revoked")
        return RedirectResponse("/admin/users?saved=password", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/account", response_class=HTMLResponse)
def account_page(request: Request, saved: str = ""):
    ctx = ctx_for(request)
    try:
        return render(request, ctx, "account.html", saved=saved, error=None)
    finally:
        ctx.conn.close()


@app.post("/account/password")
async def change_own_password(request: Request):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        if not verify_password(str(form.get("current_password", "")), ctx.user["password_hash"]):
            return render(request, ctx, "account.html", status_code=400, saved="", error="Your current password is incorrect.")
        if str(form.get("new_password", "")) != str(form.get("repeat_password", "")):
            return render(request, ctx, "account.html", status_code=400, saved="", error="The new passwords differ.")
        try:
            n = models.set_password(ctx.conn, ctx.user["id"], str(form.get("new_password", "")),
                                    keep_token_hash=ctx.session["token_hash"])
        except ValueError as exc:
            return render(request, ctx, "account.html", status_code=400, saved="", error=str(exc))
        db.log_action(ctx.conn, ctx.user["id"], None, "user.password_change", f"{n} other session(s) revoked")
        return RedirectResponse("/account?saved=1", status_code=303)
    finally:
        ctx.conn.close()


@app.post("/admin/users")
async def create_user(request: Request):
    ctx = ctx_for(request)
    try:
        form = await form_with_csrf(request, ctx)
        require_admin(ctx)
        password = str(form.get("password", ""))
        if len(password) < MIN_PASSWORD_LEN:
            raise HTTPException(400, f"Passwords need at least {MIN_PASSWORD_LEN} characters.")
        try:
            models.create_user(ctx.conn, str(form.get("email", "")), str(form.get("name", "")), password, form.get("is_admin") == "on")
        except Exception:
            raise HTTPException(400, "Could not create the user (is the email already registered?).") from None
        return RedirectResponse("/admin/users?saved=1", status_code=303)
    finally:
        ctx.conn.close()


@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)
