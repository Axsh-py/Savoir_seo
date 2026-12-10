"""Who may run what. Checked by the web app when a job is requested and again by the
worker when it runs, so a job queued by an older release, or written to the database
directly, still has to pass the current rules.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from . import models
from .config import settings
from .engine import ai_runtime

AUDIT_PARAMS = {"mode", "url", "max_pages", "max_depth", "render", "simulate_missing_browser", "ai_agents", "ai_model"}
FIX_PARAMS = {"finding_ids", "max_pages"}
PUSH_PARAMS = {"fix_job_id"}
MAX_FINDINGS_PER_FIX = 20


class PolicyError(Exception):
    pass


def _user(conn: sqlite3.Connection, user_id: Optional[int]) -> Optional[sqlite3.Row]:
    return models.user_by_id(conn, user_id) if user_id else None


def ai_fix_gate(conn: sqlite3.Connection, user: Optional[sqlite3.Row]) -> None:
    """AI Fix needs the sandbox; team users (non-administrators) also need a passing isolation check.

    The worker knows its own sandbox setting; the web app has no sandbox setting (it never talks to
    sandboxd) and relies on the status the worker publishes."""
    published = bool(ai_runtime.read(conn, ai_runtime.STATUS_KEY).get("configured"))
    if not (settings().sandbox_configured or published):
        raise PolicyError("AI Fix is off on this server: fix jobs run only in the isolated sandbox (sandboxd), "
                          "and no sandbox is configured.")
    if user is None:
        raise PolicyError("The user who requested this fix job no longer exists or is disabled.")
    if not user["is_admin"] and not ai_runtime.isolation_check(conn).get("current"):
        raise PolicyError("AI Fix is disabled for team users until an administrator runs the sandbox isolation "
                          "check (savoir-seo-dashboard sandbox-check) and it passes for this release.")


def fix_block_reason(conn: sqlite3.Connection, user: Optional[sqlite3.Row], project_id: int) -> Optional[str]:
    """Why this user cannot start a fix job on this project now (None: allowed).
    Without a git connection a fix job only records proposals and runs nothing, so no sandbox is needed."""
    if models.connection(conn, project_id)["kind"] != "git":
        return None
    try:
        ai_fix_gate(conn, user)
    except PolicyError as exc:
        return str(exc)
    st = ai_runtime.status(conn)
    if not st.get("available"):
        return "AI Fix is unavailable: " + str(st.get("reason", ""))
    return None


def check_job(conn: sqlite3.Connection, job: Any) -> dict[str, Any]:
    """Validate a claimed job before it runs. Returns its parameters."""
    from . import db

    params = db.loads(job["params_json"], None)
    if not isinstance(params, dict):
        raise PolicyError("Job parameters are not readable.")
    project = conn.execute("SELECT * FROM projects WHERE id=?", (job["project_id"],)).fetchone()
    if project is None or project["archived"]:
        raise PolicyError("The project is archived or no longer exists.")
    user = _user(conn, job["created_by"])
    kind = job["kind"]
    if kind == "audit":
        extra = set(params) - AUDIT_PARAMS
        if extra:
            raise PolicyError(f"Audit job has parameters this release does not accept: {sorted(extra)}.")
        if params.get("simulate_missing_browser") and not (user and user["is_admin"]):
            raise PolicyError("Only administrators may run test audits.")
        url = params.get("url") or project["base_url"]
        if models.origin_of(url) != models.origin_of(project["base_url"]):
            raise PolicyError("The audit URL is not on the project's website origin.")
        if "ai_agents" in params and not isinstance(params["ai_agents"], bool):
            raise PolicyError("Audit job parameter ai_agents must be true or false.")
        model = params.get("ai_model")
        if model is not None:
            if not isinstance(model, str) or not model:
                raise PolicyError("Audit job parameter ai_model must be a model name.")
            # Only the worker knows the configured models (the web app checks the list the worker publishes).
            if settings().agents_configured and model not in settings().allowed_agent_models:
                raise PolicyError(f"The AI model {model!r} is not allowed on this server "
                                  f"(allowed: {', '.join(settings().allowed_agent_models)}; SAVOIR_SEO_AGENT_MODELS).")
        return params
    if kind == "fix":
        extra = set(params) - FIX_PARAMS
        if extra:
            raise PolicyError(f"Fix job has parameters this release does not accept: {sorted(extra)}. "
                              "Commands are never taken from jobs; builds use the connection's preset.")
        ids = params.get("finding_ids")
        if not isinstance(ids, list) or not ids or len(ids) > MAX_FINDINGS_PER_FIX or not all(isinstance(i, int) for i in ids):
            raise PolicyError("Fix job needs 1 to 20 finding ids.")
        marks = ",".join("?" * len(ids))
        ai = conn.execute(f"SELECT COUNT(*) FROM findings WHERE project_id=? AND id IN ({marks}) AND source='ai'",
                          (project["id"], *ids)).fetchone()[0]
        if ai:
            raise PolicyError("AI Fix does not act on findings from the AI specialist agents; a person must confirm "
                              "and apply those.")
        if user is None or (not user["is_admin"] and models.role_on(conn, user, project["id"]) not in ("editor", "owner")):
            raise PolicyError("The user who requested this fix job is no longer an editor of the project.")
        if models.connection(conn, project["id"])["kind"] == "git":
            ai_fix_gate(conn, user)
        return params
    if kind == "push":
        if set(params) != PUSH_PARAMS or not isinstance(params.get("fix_job_id"), int):
            raise PolicyError("Push job needs exactly one fix job id.")
        if user is None or models.role_on(conn, user, project["id"]) != "owner":
            raise PolicyError("Only a project owner may push a fix branch, and the requester is no longer one.")
        fix_job = conn.execute("SELECT * FROM jobs WHERE id=? AND project_id=? AND kind='fix'",
                               (params["fix_job_id"], project["id"])).fetchone()
        if fix_job is None or fix_job["status"] != "succeeded":
            raise PolicyError("Only a finished fix job's branch can be pushed.")
        return params
    raise PolicyError(f"Unknown job kind {kind!r}.")
