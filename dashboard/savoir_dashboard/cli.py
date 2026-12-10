"""Savoir SEO dashboard command line.

    savoir-seo-dashboard init-db
    savoir-seo-dashboard create-user EMAIL [--name NAME] [--admin] [--password-env VAR]
    savoir-seo-dashboard serve [--host 127.0.0.1] [--port 8080]
    savoir-seo-dashboard worker [--threads N] [--once]
    savoir-seo-dashboard audit URL [--mode page|site] [--max-pages N] [--no-render] [--output FILE]
    savoir-seo-dashboard check
    savoir-seo-dashboard reset-password EMAIL --password-env VAR    # signs the user out everywhere
    savoir-seo-dashboard sandboxd                                   # sandbox launcher (Docker access)
    savoir-seo-dashboard sandbox-check [--with-ai]                  # isolation check (run in the worker)
    savoir-seo-dashboard backup --out DIR [--keep N] [--include-workspaces]
    savoir-seo-dashboard restore ARCHIVE [--force] [--allow-key-mismatch]
    savoir-seo-dashboard verify-key

Passwords are read from an environment variable or an interactive prompt, never
from the command line (process lists and shell history would expose them).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import PRODUCT, __version__


def _init_db(_: argparse.Namespace) -> int:
    from . import db
    from .config import settings

    for line in db.init_db():
        print(f"Migrated: {line}")
    print(f"Database ready: {settings().db_path} (schema v{db.SCHEMA_VERSION})")
    return 0


def _read_password(var: str) -> str | None:
    from .security import MIN_PASSWORD_LEN

    if var:
        password = os.environ.get(var, "")
        if not password:
            print(f"Environment variable {var} is empty.", file=sys.stderr)
            return None
    elif sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            print("Passwords differ.", file=sys.stderr)
            return None
    else:
        print("No terminal: pass --password-env VAR.", file=sys.stderr)
        return None
    if len(password) < MIN_PASSWORD_LEN:
        print(f"Passwords need at least {MIN_PASSWORD_LEN} characters.", file=sys.stderr)
        return None
    return password


def _reset_password(args: argparse.Namespace) -> int:
    from . import db, models

    password = _read_password(args.password_env)
    if password is None:
        return 2
    db.init_db()
    conn = db.connect()
    try:
        row = conn.execute("SELECT id FROM users WHERE email=?", (args.email.strip().lower(),)).fetchone()
        if row is None:
            print(f"No user {args.email}.", file=sys.stderr)
            return 1
        n = models.set_password(conn, row["id"], password)
        db.log_action(conn, None, None, "user.password_reset", f"user {row['id']} via CLI; {n} session(s) revoked")
    finally:
        conn.close()
    print(f"Password reset for {args.email}; {n} session(s) revoked.")
    return 0


def _sandboxd(_: argparse.Namespace) -> int:
    from .sandbox.server import main

    return main()


def _sandbox_check(args: argparse.Namespace) -> int:
    from . import db
    from .sandbox.check import run_check

    db.init_db()
    record = run_check(with_ai=args.with_ai)
    for r in record["results"]:
        print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['name']}: {r['detail']}")
    print(f"Sandbox isolation check {'PASSED' if record['passed'] else 'FAILED'} on image {record['image']}.")
    return 0 if record["passed"] else 1


def _backup(args: argparse.Namespace) -> int:
    from .backup import BackupError, create_backup

    try:
        out = create_backup(Path(args.out), include_workspaces=args.include_workspaces, keep=args.keep)
    except BackupError as exc:
        print(f"Backup failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _restore(args: argparse.Namespace) -> int:
    from .backup import BackupError, restore_backup

    try:
        out = restore_backup(Path(args.archive), force=args.force, allow_key_mismatch=args.allow_key_mismatch)
    except BackupError as exc:
        print(f"Restore refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _verify_key(_: argparse.Namespace) -> int:
    from .backup import verify_key
    from .security import key_fingerprint

    out = verify_key() | {"key_fingerprint": key_fingerprint()}
    print(json.dumps(out, indent=2))
    return 0 if out["not_decryptable"] == 0 else 1


def _usage(_: argparse.Namespace) -> int:
    from . import db, worker

    conn = db.connect()
    try:
        print(json.dumps(worker.usage_report(conn), indent=2))
    finally:
        conn.close()
    return 0


def _create_user(args: argparse.Namespace) -> int:
    from . import db, models

    password = _read_password(args.password_env)
    if password is None:
        return 2
    db.init_db()
    conn = db.connect()
    try:
        if models.user_by_email(conn, args.email):
            print(f"User {args.email} already exists.", file=sys.stderr)
            return 1
        uid = models.create_user(conn, args.email, args.name or args.email.split("@")[0], password, args.admin)
    finally:
        conn.close()
    print(f"Created {'administrator' if args.admin else 'user'} {args.email} (id {uid}).")
    return 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from . import db
    from .config import settings

    for line in db.init_db():
        print(f"[migration] {line}", flush=True)
    if settings().secret_key_is_ephemeral:
        print("WARNING: SAVOIR_SEO_SECRET_KEY is not set; using a key file in the data directory (development only).", file=sys.stderr)
    uvicorn.run("savoir_dashboard.app:app", host=args.host, port=args.port, proxy_headers=True,
                forwarded_allow_ips=os.environ.get("SAVOIR_SEO_TRUSTED_PROXIES", "127.0.0.1"), log_level="info")
    return 0


def _worker(args: argparse.Namespace) -> int:
    from .worker import main

    return main(threads=args.threads, once=args.once)


def _audit(args: argparse.Namespace) -> int:
    """Run one audit with the dashboard engine, outside the dashboard (same checks, JSON output)."""
    from .config import settings
    from .engine import audit as audit_engine
    from .engine import ensure_scripts_on_path

    ensure_scripts_on_path()
    s = settings()
    opts = audit_engine.AuditOptions(url=args.url, mode=args.mode, expected_origin="",
                                     max_pages=min(args.max_pages, s.max_pages_ceiling), max_depth=args.max_depth,
                                     timeout=15, budget_s=min(args.budget, s.audit_timeout_s), render=not args.no_render,
                                     transport=not args.no_transport)

    def progress(frac: float, stage: str, msg: str) -> None:
        print(f"[{round(frac * 100):3d}%] {stage}: {msg}", file=sys.stderr, flush=True)

    try:
        result = audit_engine.run_audit(opts, progress=progress)
    except audit_engine.AuditError as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2, ensure_ascii=False, default=str)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        print(text)
    sc = result["scores"]
    print(f"Health {sc['health']} · {len(result['findings'])} finding(s) · stack {result['stack']} · "
          f"{result['limits'].get('pages_crawled')} page(s)", file=sys.stderr)
    return 0


def _check(_: argparse.Namespace) -> int:
    """Print the effective configuration (no secret values) and runtime availability."""
    from .config import settings
    from .engine import ai_runtime

    s = settings()
    info = {
        "product": PRODUCT, "version": __version__, "data_dir": str(s.data_dir), "scripts_dir": str(s.scripts_dir),
        "secret_key": "ephemeral key file (development)" if s.secret_key_is_ephemeral else "set",
        "cookie_secure": s.cookie_secure, "workers": s.workers, "max_pages_ceiling": s.max_pages_ceiling,
        "allowed_local_targets": list(s.allowed_local_targets), "allowed_local_repos": list(s.allowed_local_repos),
        "sandbox_url": s.sandbox_url or "not configured (AI Fix off)", "checkouts_dir": str(s.checkouts_dir),
    }
    try:
        info["ai_runtime"] = ai_runtime.status()
    except Exception as exc:
        info["ai_runtime"] = f"unknown: {type(exc).__name__}"
    try:
        import playwright  # noqa: F401
        info["playwright"] = "installed"
    except ImportError:
        info["playwright"] = "missing (rendered evidence unavailable)"
    try:
        import weasyprint  # noqa: F401
        info["pdf"] = "available"
    except Exception as exc:  # WeasyPrint raises OSError when system libraries are missing
        info["pdf"] = f"unavailable: {type(exc).__name__}"
    print(json.dumps(info, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="savoir-seo-dashboard", description=f"{PRODUCT} dashboard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db").set_defaults(fn=_init_db)
    cu = sub.add_parser("create-user")
    cu.add_argument("email")
    cu.add_argument("--name", default="")
    cu.add_argument("--admin", action="store_true")
    cu.add_argument("--password-env", default="", help="Read the password from this environment variable")
    cu.set_defaults(fn=_create_user)
    sv = sub.add_parser("serve")
    sv.add_argument("--host", default=os.environ.get("SAVOIR_SEO_HOST", "127.0.0.1"))
    sv.add_argument("--port", type=int, default=int(os.environ.get("SAVOIR_SEO_PORT", "8080")))
    sv.set_defaults(fn=_serve)
    wk = sub.add_parser("worker")
    wk.add_argument("--threads", type=int, default=None)
    wk.add_argument("--once", action="store_true")
    wk.set_defaults(fn=_worker)
    au = sub.add_parser("audit")
    au.add_argument("url")
    au.add_argument("--mode", choices=["page", "site"], default="site")
    au.add_argument("--max-pages", type=int, default=25)
    au.add_argument("--max-depth", type=int, default=3)
    au.add_argument("--budget", type=int, default=300, help="Time budget in seconds")
    au.add_argument("--no-render", action="store_true")
    au.add_argument("--no-transport", action="store_true")
    au.add_argument("--output", default="")
    au.set_defaults(fn=_audit)
    sub.add_parser("check").set_defaults(fn=_check)
    rp = sub.add_parser("reset-password")
    rp.add_argument("email")
    rp.add_argument("--password-env", default="")
    rp.set_defaults(fn=_reset_password)
    sub.add_parser("sandboxd").set_defaults(fn=_sandboxd)
    sc = sub.add_parser("sandbox-check")
    sc.add_argument("--with-ai", action="store_true", help="Also run the AI agent escape probe (uses a few cents of credit)")
    sc.set_defaults(fn=_sandbox_check)
    bk = sub.add_parser("backup")
    bk.add_argument("--out", required=True, help="Directory outside the data volume")
    bk.add_argument("--keep", type=int, default=0, help="Keep only the newest N backups in --out")
    bk.add_argument("--include-workspaces", action="store_true", help="Also back up repository mirrors (unpushed fix branches)")
    bk.set_defaults(fn=_backup)
    rs = sub.add_parser("restore")
    rs.add_argument("archive")
    rs.add_argument("--force", action="store_true")
    rs.add_argument("--allow-key-mismatch", action="store_true")
    rs.set_defaults(fn=_restore)
    sub.add_parser("verify-key").set_defaults(fn=_verify_key)
    sub.add_parser("usage", help="AI agent token use per day, API host and run").set_defaults(fn=_usage)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
