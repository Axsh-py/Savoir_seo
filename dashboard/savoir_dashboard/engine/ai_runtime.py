"""AI runtime for fixes: headless Claude Code, run by sandboxd in an isolated container.

The agent runs in the job's sandbox container (see ``sandbox/spec.py``): it sees only
the job's checkout at /work, has file tools only (Read, Edit, Write, Glob, Grep: no
shell, no web), no MCP servers, no settings, no session persistence. It never receives
repository, CMS, provider or dashboard credentials; the only credential in its
container is the Claude credential sandboxd holds (ANTHROPIC_API_KEY,
CLAUDE_CODE_OAUTH_TOKEN, or the access token of a Claude Code login). The worker does
git, sends builds to the sandbox and re-tests.

This module parses the agent's output and reports availability. Availability is
published by the worker (it polls sandboxd) into the ``meta`` table, so the web app
never talks to sandboxd.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any, Optional

from .. import db
from ..config import settings
from ..security import redact

STATUS_KEY = "sandbox_status"
CHECK_KEY = "sandbox_check"
STATUS_STALE_S = 180


@dataclass
class AgentResult:
    ok: bool
    text: str
    parsed: Optional[dict[str, Any]]
    cost_usd: Optional[float]
    duration_s: float
    error: str = ""


def extract_json(text: str) -> Optional[dict[str, Any]]:
    """The last top-level JSON object in the agent's final message."""
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text or "", re.S)
    candidates = fenced[::-1] or []
    if not candidates:
        depth, start, found = 0, None, []
        for i, ch in enumerate(text or ""):
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}" and depth:
                depth -= 1
                if depth == 0 and start is not None:
                    found.append(text[start:i + 1])
        candidates = found[::-1]
    for cand in candidates:
        try:
            obj = json.loads(cand)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def parse_agent_output(stdout: str, *, exit_ok: bool, error: str, duration_s: float) -> AgentResult:
    """Interpret ``claude -p --output-format json`` output returned by the sandbox."""
    try:
        envelope = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else None
    except (ValueError, IndexError):
        envelope = None
    if not isinstance(envelope, dict):
        detail = redact((error or stdout or "")[-1500:])
        return AgentResult(False, "", None, None, duration_s, f"AI runtime produced no result: {detail}")
    text = redact(str(envelope.get("result") or ""))
    cost = envelope.get("total_cost_usd")
    if envelope.get("is_error") or not exit_ok:
        msg = text or str(envelope.get("subtype") or error or "error")
        return AgentResult(False, text, None, cost, duration_s, f"AI runtime reported an error: {msg[:500]}")
    return AgentResult(True, text, extract_json(text), cost, duration_s)


# --- availability (published by the worker, read by the web app) -------------


def publish(conn: sqlite3.Connection, key: str, value: dict[str, Any]) -> None:
    conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, db.dumps(value)))


def read(conn: sqlite3.Connection, key: str) -> dict[str, Any]:
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return db.loads(row["value"] if row else None, {}) or {}


def isolation_check(conn: sqlite3.Connection) -> dict[str, Any]:
    """Latest sandbox isolation check. ``current`` is true only for a pass on the sandbox profile
    the launcher reports now (same image content and the same container spec)."""
    check = read(conn, CHECK_KEY)
    sandbox = read(conn, STATUS_KEY).get("sandbox") or {}
    image = sandbox.get("image")
    check["current"] = bool(check.get("passed") and image and check.get("image") == image
                            and check.get("profile") == sandbox.get("profile"))
    return check


def status(conn: Optional[sqlite3.Connection] = None) -> dict[str, Any]:
    """AI Fix availability as last seen by the worker."""
    own = conn is None
    conn = conn or db.connect()
    try:
        st = read(conn, STATUS_KEY)
        check = isolation_check(conn)
    finally:
        if own:
            conn.close()
    if not st:
        return {"available": False, "auth": None, "reason": "The worker has not reported a sandbox yet. "
                "AI Fix needs the sandbox service (sandboxd); audits and reports still work.", "check": check}
    import time

    if time.time() - float(st.get("at", 0)) > STATUS_STALE_S:
        return {"available": False, "auth": None, "reason": "No recent sandbox status from the worker.", "check": check}
    sb = st.get("sandbox") or {}
    if not st.get("configured"):
        return {"available": False, "auth": None, "check": check,
                "reason": "AI Fix is off: no sandbox is configured for the worker (SAVOIR_SEO_SANDBOX_URL)."}
    if not sb.get("ok"):
        return {"available": False, "auth": None, "check": check,
                "reason": f"The sandbox is not ready: {st.get('error') or sb.get('docker') or 'image or volume missing'}."}
    ai = sb.get("ai") or {}
    if not ai.get("available"):
        return {"available": False, "auth": None, "reason": ai.get("reason") or "No Claude credential.", "check": check}
    return {"available": True, "auth": ai.get("auth"), "model": settings().ai_model or "CLI default",
            "image": sb.get("image"), "check": check}
