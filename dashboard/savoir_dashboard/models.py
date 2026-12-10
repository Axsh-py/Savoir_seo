"""Data access with server-side permission checks.

Every read or write of project data goes through ``project_for(user, id, role)``,
which returns the project only when the user holds at least that role on it
(admins hold every role). Callers never trust an id from the browser alone.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from . import db
from .security import decrypt_json, encrypt_json, hash_password

ROLE_RANK = {"viewer": 1, "editor": 2, "owner": 3}
INTEGRATIONS = {
    "pagespeed": {"label": "PageSpeed Insights / CrUX", "secret_fields": ["api_key"], "config_fields": ["strategy"], "paid": False},
    "gsc": {"label": "Google Search Console", "secret_fields": ["service_account_json"], "config_fields": ["property"], "paid": False},
    "ga4": {"label": "Google Analytics 4", "secret_fields": ["service_account_json"], "config_fields": ["property_id"], "paid": False},
    "moz": {"label": "Moz Links API (backlinks)", "secret_fields": ["api_token"], "config_fields": [], "paid": True},
    "dataforseo": {"label": "DataForSEO", "secret_fields": ["login", "password"], "config_fields": [], "paid": True},
}


class PermissionDenied(Exception):
    pass


class NotFound(Exception):
    pass


def normalize_site_url(raw: str) -> str:
    raw = (raw or "").strip()
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Enter an absolute http:// or https:// URL, for example https://www.example.com/")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, "", ""))


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", "")).rstrip("/")


# --- users -----------------------------------------------------------------


def create_user(conn: sqlite3.Connection, email: str, name: str, password: str, is_admin: bool = False) -> int:
    cur = conn.execute(
        "INSERT INTO users(email, name, password_hash, is_admin, created_at) VALUES (?,?,?,?,?)",
        (email.strip().lower(), name.strip() or email, hash_password(password), int(is_admin), db.now()),
    )
    return int(cur.lastrowid)


def user_by_email(conn: sqlite3.Connection, email: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM users WHERE email = ? AND disabled = 0", (email.strip().lower(),)).fetchone()


def user_by_id(conn: sqlite3.Connection, user_id: int) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM users WHERE id = ? AND disabled = 0", (user_id,)).fetchone()


def any_user_by_id(conn: sqlite3.Connection, user_id: int) -> Optional[sqlite3.Row]:
    """Including disabled users (administration pages only)."""
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def revoke_sessions(conn: sqlite3.Connection, user_id: int, keep_token_hash: Optional[str] = None) -> int:
    if keep_token_hash:
        cur = conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, keep_token_hash))
    else:
        cur = conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount or 0


def set_password(conn: sqlite3.Connection, user_id: int, password: str, *, keep_token_hash: Optional[str] = None) -> int:
    """Change a password and sign the user out everywhere (except, optionally, the current session)."""
    from .security import MIN_PASSWORD_LEN

    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Passwords need at least {MIN_PASSWORD_LEN} characters.")
    with db.tx(conn):
        conn.execute("UPDATE users SET password_hash=?, password_changed_at=? WHERE id=?",
                     (hash_password(password), db.now(), user_id))
        n = revoke_sessions(conn, user_id, keep_token_hash)
    conn.execute("DELETE FROM login_attempts WHERE key=?",
                 (f"email:{(any_user_by_id(conn, user_id) or {'email': ''})['email']}",))
    return n


def sole_owner_projects(conn: sqlite3.Connection, user_id: int) -> list[sqlite3.Row]:
    """Active projects where this user is the only active owner."""
    return conn.execute(
        "SELECT p.id, p.name FROM projects p JOIN memberships m ON m.project_id=p.id AND m.user_id=? AND m.role='owner' "
        "WHERE p.archived=0 AND NOT EXISTS (SELECT 1 FROM memberships m2 JOIN users u ON u.id=m2.user_id "
        "  WHERE m2.project_id=p.id AND m2.role='owner' AND m2.user_id<>? AND u.disabled=0) ORDER BY p.name",
        (user_id, user_id)).fetchall()


def set_disabled(conn: sqlite3.Connection, actor: sqlite3.Row, user_id: int, disabled: bool) -> None:
    target = any_user_by_id(conn, user_id)
    if target is None:
        raise NotFound("User not found.")
    if disabled:
        if target["id"] == actor["id"]:
            raise ValueError("You cannot disable your own account.")
        if target["is_admin"]:
            others = conn.execute("SELECT COUNT(*) FROM users WHERE is_admin=1 AND disabled=0 AND id<>?", (user_id,)).fetchone()[0]
            if others == 0:
                raise ValueError("This is the last active administrator.")
        sole = sole_owner_projects(conn, user_id)
        if sole:
            names = ", ".join(r["name"] for r in sole[:5])
            raise ValueError(f"This user is the only active owner of: {names}. Make someone else an owner first, "
                             "or archive those websites.")
    with db.tx(conn):
        conn.execute("UPDATE users SET disabled=? WHERE id=?", (int(disabled), user_id))
        if disabled:
            revoke_sessions(conn, user_id)


# --- login throttling (persistent, shared by every web process) -------------

LOGIN_WINDOW_S = 900
LOGIN_MAX_PER_EMAIL = 8
LOGIN_MAX_PER_IP = 40


def login_blocked(conn: sqlite3.Connection, email: str, ip: str) -> bool:
    since = db.now() - LOGIN_WINDOW_S
    count = lambda key: conn.execute("SELECT COUNT(*) FROM login_attempts WHERE key=? AND ts>?", (key, since)).fetchone()[0]  # noqa: E731
    return count(f"email:{email.strip().lower()}") >= LOGIN_MAX_PER_EMAIL or (bool(ip) and count(f"ip:{ip}") >= LOGIN_MAX_PER_IP)


def record_login_failure(conn: sqlite3.Connection, email: str, ip: str) -> None:
    now = db.now()
    conn.execute("INSERT INTO login_attempts(key, ts) VALUES (?, ?)", (f"email:{email.strip().lower()}", now))
    if ip:
        conn.execute("INSERT INTO login_attempts(key, ts) VALUES (?, ?)", (f"ip:{ip}", now))


def clear_login_failures(conn: sqlite3.Connection, email: str) -> None:
    conn.execute("DELETE FROM login_attempts WHERE key=?", (f"email:{email.strip().lower()}",))


# --- projects and permissions ----------------------------------------------


def role_on(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int) -> Optional[str]:
    if user["is_admin"]:
        return "owner"
    row = conn.execute("SELECT role FROM memberships WHERE project_id=? AND user_id=?", (project_id, user["id"])).fetchone()
    return row["role"] if row else None


def project_for(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int, need: str = "viewer") -> sqlite3.Row:
    project = conn.execute("SELECT * FROM projects WHERE id=? AND archived=0", (project_id,)).fetchone()
    role = role_on(conn, user, project_id) if project else None
    if project is None or role is None:
        raise NotFound("Project not found.")  # same answer for "missing" and "not yours"
    if ROLE_RANK[role] < ROLE_RANK[need]:
        raise PermissionDenied(f"This action needs the {need} role on the project.")
    return project


def projects_for(conn: sqlite3.Connection, user: sqlite3.Row) -> list[sqlite3.Row]:
    if user["is_admin"]:
        return conn.execute("SELECT p.*, 'owner' AS role FROM projects p WHERE archived=0 ORDER BY name").fetchall()
    return conn.execute(
        "SELECT p.*, m.role FROM projects p JOIN memberships m ON m.project_id=p.id "
        "WHERE m.user_id=? AND p.archived=0 ORDER BY p.name",
        (user["id"],),
    ).fetchall()


def create_project(conn: sqlite3.Connection, user: sqlite3.Row, name: str, base_url: str) -> int:
    if not user["is_admin"]:
        raise PermissionDenied("Only administrators can add websites.")
    url = normalize_site_url(base_url)
    cur = conn.execute(
        "INSERT INTO projects(name, base_url, created_by, created_at) VALUES (?,?,?,?)",
        (name.strip()[:120] or urlsplit(url).hostname, url, user["id"], db.now()),
    )
    pid = int(cur.lastrowid)
    conn.execute("INSERT INTO memberships(project_id, user_id, role) VALUES (?,?, 'owner')", (pid, user["id"]))
    conn.execute("INSERT INTO connections(project_id, kind, updated_at) VALUES (?, 'none', ?)", (pid, db.now()))
    db.log_action(conn, user["id"], pid, "project.create", url)
    return pid


def set_member(conn: sqlite3.Connection, project_id: int, user_id: int, role: Optional[str]) -> None:
    """Add, change or remove a member. A project always keeps at least one active owner."""
    if role is not None and role not in ROLE_RANK:
        raise ValueError("Unknown role")
    with db.tx(conn):
        current = conn.execute("SELECT role FROM memberships WHERE project_id=? AND user_id=?", (project_id, user_id)).fetchone()
        if current and current["role"] == "owner" and role != "owner":
            others = conn.execute(
                "SELECT COUNT(*) FROM memberships m JOIN users u ON u.id=m.user_id "
                "WHERE m.project_id=? AND m.role='owner' AND m.user_id<>? AND u.disabled=0", (project_id, user_id)).fetchone()[0]
            if others == 0:
                raise ValueError("A website needs at least one active owner. Make someone else an owner first.")
        if role is None:
            conn.execute("DELETE FROM memberships WHERE project_id=? AND user_id=?", (project_id, user_id))
        else:
            conn.execute(
                "INSERT INTO memberships(project_id, user_id, role) VALUES (?,?,?) "
                "ON CONFLICT(project_id, user_id) DO UPDATE SET role=excluded.role",
                (project_id, user_id, role),
            )


def archive_project(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int) -> int:
    """Hide a website and cancel its queued jobs. Data is kept. Refused while a job is running."""
    with db.tx(conn):
        running = conn.execute("SELECT COUNT(*) FROM jobs WHERE project_id=? AND status='running'", (project_id,)).fetchone()[0]
        if running:
            raise ValueError("A job is running for this website. Wait for it or cancel it, then archive.")
        cur = conn.execute("UPDATE jobs SET status='cancelled', cancel_requested=1, finished_at=?, stage='cancelled', "
                           "message='Cancelled: website archived' WHERE project_id=? AND status='queued'", (db.now(), project_id))
        conn.execute("UPDATE projects SET archived=1, archived_at=?, archived_by=? WHERE id=?", (db.now(), user["id"], project_id))
        db.log_action(conn, user["id"], project_id, "project.archive", f"{cur.rowcount or 0} queued job(s) cancelled")
    return cur.rowcount or 0


def restore_project(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int) -> None:
    if not user["is_admin"]:
        raise PermissionDenied("Only administrators can restore archived websites.")
    conn.execute("UPDATE projects SET archived=0, archived_at=NULL, archived_by=NULL WHERE id=?", (project_id,))
    db.log_action(conn, user["id"], project_id, "project.restore", "")


def archived_projects(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT p.*, u.email AS archived_by_email FROM projects p LEFT JOIN users u ON u.id=p.archived_by "
                        "WHERE p.archived=1 ORDER BY p.archived_at DESC").fetchall()


def members(conn: sqlite3.Connection, project_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT u.id, u.email, u.name, m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY u.email",
        (project_id,),
    ).fetchall()


# --- connections and integrations (secrets stay server-side) ---------------


def connection(conn: sqlite3.Connection, project_id: int, *, with_secrets: bool = False) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM connections WHERE project_id=?", (project_id,)).fetchone()
    if row is None:
        return {"kind": "none", "config": {}, "has_secret": False}
    out = {"kind": row["kind"], "config": db.loads(row["config_json"], {}), "has_secret": bool(row["secret_enc"]),
           "updated_at": row["updated_at"]}
    if with_secrets:
        out["secrets"] = decrypt_json(row["secret_enc"])
    return out


def save_connection(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int, kind: str,
                    config: dict[str, Any], secret_updates: dict[str, str]) -> None:
    """Store a connection. ``config`` must come from presets.clean_connection_form (administrators only)."""
    if not user["is_admin"]:
        raise PermissionDenied("Only administrators can change a website's repository and build settings.")
    current = conn.execute("SELECT secret_enc FROM connections WHERE project_id=?", (project_id,)).fetchone()
    secrets = decrypt_json(current["secret_enc"]) if current else {}
    for k, v in secret_updates.items():
        if v == "__clear__":
            secrets.pop(k, None)
        elif v:
            secrets[k] = v
    conn.execute(
        "INSERT INTO connections(project_id, kind, config_json, secret_enc, updated_by, updated_at) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(project_id) DO UPDATE SET kind=excluded.kind, config_json=excluded.config_json, "
        "secret_enc=excluded.secret_enc, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (project_id, kind, db.dumps(config), encrypt_json(secrets) if secrets else None, user["id"], db.now()),
    )
    db.log_action(conn, user["id"], project_id, "connection.update", kind)


def integrations(conn: sqlite3.Connection, project_id: int, *, with_secrets: bool = False) -> dict[str, dict[str, Any]]:
    rows = {r["provider"]: r for r in conn.execute("SELECT * FROM integrations WHERE project_id=?", (project_id,))}
    out = {}
    for key, spec in INTEGRATIONS.items():
        r = rows.get(key)
        secrets = decrypt_json(r["secret_enc"]) if (r and with_secrets) else {}
        has = decrypt_json(r["secret_enc"]) if r else {}
        out[key] = {
            "label": spec["label"],
            "paid": spec["paid"],
            "enabled": bool(r and r["enabled"]),
            "paid_opt_in": bool(r and r["paid_opt_in"]),
            "config": db.loads(r["config_json"], {}) if r else {},
            "secret_fields": spec["secret_fields"],
            "config_fields": spec["config_fields"],
            "configured_fields": sorted(k for k, v in has.items() if v),
            "missing": [f for f in spec["secret_fields"] if not has.get(f)],
        }
        if with_secrets:
            out[key]["secrets"] = secrets
    return out


def save_integration(conn: sqlite3.Connection, user: sqlite3.Row, project_id: int, provider: str, *,
                     enabled: bool, paid_opt_in: bool, config: dict[str, Any], secret_updates: dict[str, str]) -> None:
    if provider not in INTEGRATIONS:
        raise ValueError("Unknown provider")
    row = conn.execute("SELECT secret_enc FROM integrations WHERE project_id=? AND provider=?", (project_id, provider)).fetchone()
    secrets = decrypt_json(row["secret_enc"]) if row else {}
    for k, v in secret_updates.items():
        if k not in INTEGRATIONS[provider]["secret_fields"]:
            continue
        if v == "__clear__":
            secrets.pop(k, None)
        elif v:
            secrets[k] = v
    conn.execute(
        "INSERT INTO integrations(project_id, provider, enabled, paid_opt_in, config_json, secret_enc, updated_by, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(project_id, provider) DO UPDATE SET enabled=excluded.enabled, "
        "paid_opt_in=excluded.paid_opt_in, config_json=excluded.config_json, secret_enc=excluded.secret_enc, "
        "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (project_id, provider, int(enabled), int(paid_opt_in), db.dumps(config),
         encrypt_json(secrets) if secrets else None, user["id"], db.now()),
    )
    db.log_action(conn, user["id"], project_id, "integration.update", provider)


# --- runs, findings, fixes --------------------------------------------------


def runs(conn: sqlite3.Connection, project_id: int, limit: int = 50) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM runs WHERE project_id=? ORDER BY started_at DESC LIMIT ?", (project_id, limit)).fetchall()


def run_for(conn: sqlite3.Connection, project_id: int, run_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM runs WHERE id=? AND project_id=?", (run_id, project_id)).fetchone()
    if row is None:
        raise NotFound("Run not found.")
    return row


def findings_for(conn: sqlite3.Connection, run_id: int) -> list[dict[str, Any]]:
    out = []
    for r in conn.execute("SELECT * FROM findings WHERE run_id=?", (run_id,)):
        d = dict(r)
        d["urls"] = db.loads(r["urls_json"], [])
        d["evidence"] = db.loads(r["evidence_json"], {})
        out.append(d)
    from .engine.catalog import SEVERITY_ORDER

    out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["category"], f["check_id"]))
    return out


def finding_for(conn: sqlite3.Connection, project_id: int, finding_id: int) -> dict[str, Any]:
    r = conn.execute("SELECT * FROM findings WHERE id=? AND project_id=?", (finding_id, project_id)).fetchone()
    if r is None:
        raise NotFound("Finding not found.")
    d = dict(r)
    d["urls"] = db.loads(r["urls_json"], [])
    d["evidence"] = db.loads(r["evidence_json"], {})
    return d


def fix_items(conn: sqlite3.Connection, project_id: int, *, job_id: Optional[int] = None,
              finding_fingerprint: Optional[str] = None, limit: int = 200) -> list[dict[str, Any]]:
    sql = ("SELECT fi.*, f.title, f.check_id, f.fingerprint, f.severity, f.fix_policy, f.run_id FROM fix_items fi "
           "JOIN findings f ON f.id = fi.finding_id WHERE fi.project_id=?")
    args: list[Any] = [project_id]
    if job_id is not None:
        sql += " AND fi.job_id=?"
        args.append(job_id)
    if finding_fingerprint is not None:
        sql += " AND f.fingerprint=?"
        args.append(finding_fingerprint)
    sql += " ORDER BY fi.updated_at DESC LIMIT ?"
    args.append(limit)
    out = []
    for r in conn.execute(sql, args):
        d = dict(r)
        for k in ("files_json", "affected_urls_json", "before_json", "after_json"):
            d[k[:-5]] = db.loads(r[k], [] if k in ("files_json", "affected_urls_json") else {})
        out.append(d)
    return out


def compare_runs(conn: sqlite3.Connection, older_id: int, newer_id: int) -> dict[str, list[dict[str, Any]]]:
    # Deterministic checks only: AI-agent findings are worded differently on every run, so they have no
    # stable identity to compare.
    old = {f["fingerprint"]: f for f in findings_for(conn, older_id) if f.get("source", "python") == "python"}
    new = {f["fingerprint"]: f for f in findings_for(conn, newer_id) if f.get("source", "python") == "python"}
    return {
        "new": [new[k] for k in new if k not in old],
        "resolved": [old[k] for k in old if k not in new],
        "persisting": [new[k] for k in new if k in old],
    }
