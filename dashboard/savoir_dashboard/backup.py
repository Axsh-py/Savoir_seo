"""Backups and restores of the dashboard's own data (outside the Docker volume).

    savoir-seo-dashboard backup --out /backups [--keep 14] [--include-workspaces]
    savoir-seo-dashboard restore /backups/savoir-seo-backup-<time>.tar.gz [--force]
    savoir-seo-dashboard verify-key

A backup is one .tar.gz with:
  manifest.json        version, schema version, row counts, SHA-256 of every file, and a
                       fingerprint of SAVOIR_SEO_SECRET_KEY (an HMAC; never the key itself)
  savoir-seo.sqlite3   consistent snapshot (SQLite online backup API; no downtime)
  runs/                audit results and generated reports (retained audit artefacts)
  workspaces/          repository mirrors, only with --include-workspaces (unpushed fix
                       branches live there; checkouts are re-creatable and never included)

The encryption key is NOT in the backup. Without the same SAVOIR_SEO_SECRET_KEY the
stored credentials (git tokens, API keys) cannot be decrypted. Keep the key in a
password manager or secrets vault, separate from the backups. ``restore`` refuses an
archive whose key fingerprint does not match the configured key (unless
--allow-key-mismatch, after which every credential must be re-entered).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

from . import __version__, db
from .config import settings
from .security import key_fingerprint

FORMAT = 1
COUNTED_TABLES = ("users", "projects", "memberships", "connections", "integrations", "jobs", "runs", "findings",
                  "fix_items", "reports", "audit_log")


class BackupError(RuntimeError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _counts(conn: sqlite3.Connection) -> dict[str, int]:
    out = {}
    for t in COUNTED_TABLES:
        try:
            out[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        except sqlite3.OperationalError:
            out[t] = -1
    return out


def create_backup(out_dir: Path, *, include_workspaces: bool = False, keep: int = 0) -> dict[str, Any]:
    s = settings()
    if not s.db_path.is_file():
        raise BackupError(f"No database at {s.db_path}.")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    final = out_dir / f"savoir-seo-backup-{stamp}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="savoir-backup-") as tmp:
        snap = Path(tmp) / "savoir-seo.sqlite3"
        src = db.connect()
        try:
            db.snapshot(src, snap)
        finally:
            src.close()
        check = sqlite3.connect(str(snap))
        try:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError("The database snapshot failed its integrity check.")
            schema = int(check.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0])
            counts = _counts(check)
        finally:
            check.close()
        members: list[tuple[str, Path]] = [("savoir-seo.sqlite3", snap)]
        roots = [("runs", s.runs_dir)] + ([("workspaces", s.workspaces_dir)] if include_workspaces else [])
        for prefix, root in roots:
            if root.is_dir():
                for f in sorted(root.rglob("*")):
                    if f.is_file() and not f.is_symlink():
                        if prefix == "workspaces" and "worktrees" in f.relative_to(root).parts:
                            continue
                        members.append((f"{prefix}/{f.relative_to(root).as_posix()}", f))
        manifest = {
            "format": FORMAT, "product": "Savoir SEO", "version": __version__, "schema_version": schema,
            "created_at": time.time(), "created_at_utc": stamp, "source_data_dir": str(s.data_dir),
            "key_fingerprint": key_fingerprint(), "counts": counts, "include_workspaces": include_workspaces,
            "files": {name: {"sha256": _sha256(path), "size": path.stat().st_size} for name, path in members},
        }
        partial = out_dir / f".{final.name}.partial"
        with tarfile.open(partial, "w:gz") as tar:
            data = json.dumps(manifest, indent=2).encode("utf-8")
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o600
            tar.addfile(info, io.BytesIO(data))
            for name, path in members:
                tar.add(str(path), arcname=name, recursive=False)
        os.replace(partial, final)
    (out_dir / (final.name + ".sha256")).write_text(f"{_sha256(final)}  {final.name}\n", encoding="utf-8")
    pruned = _prune(out_dir, keep) if keep else []
    return {"file": str(final), "size": final.stat().st_size, "schema_version": schema, "counts": counts,
            "files": len(members), "key_fingerprint": manifest["key_fingerprint"], "pruned": pruned}


def _prune(out_dir: Path, keep: int) -> list[str]:
    archives = sorted(out_dir.glob("savoir-seo-backup-*.tar.gz"))
    removed = []
    for old in archives[:-keep]:
        old.unlink(missing_ok=True)
        (out_dir / (old.name + ".sha256")).unlink(missing_ok=True)
        removed.append(old.name)
    return removed


def _safe_name(name: str) -> str:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise BackupError(f"Unsafe path in archive: {name!r}")
    if p.parts[0] not in ("manifest.json", "savoir-seo.sqlite3", "runs", "workspaces"):
        raise BackupError(f"Unexpected entry in archive: {name!r}")
    return p.as_posix()


def read_manifest(archive: Path) -> dict[str, Any]:
    with tarfile.open(archive, "r:gz") as tar:
        try:
            fh = tar.extractfile("manifest.json")
        except KeyError:
            raise BackupError("Not a Savoir SEO backup: manifest.json is missing.") from None
        manifest = json.loads(fh.read()) if fh else {}
    if manifest.get("format") != FORMAT or manifest.get("product") != "Savoir SEO":
        raise BackupError("Not a Savoir SEO backup (unknown manifest format).")
    return manifest


def restore_backup(archive: Path, *, force: bool = False, allow_key_mismatch: bool = False) -> dict[str, Any]:
    s = settings()
    manifest = read_manifest(archive)
    if manifest["schema_version"] > db.SCHEMA_VERSION:
        raise BackupError(f"The backup has schema v{manifest['schema_version']}; this release supports up to "
                          f"v{db.SCHEMA_VERSION}. Restore it with a newer release.")
    if manifest["key_fingerprint"] != key_fingerprint() and not allow_key_mismatch:
        raise BackupError("SAVOIR_SEO_SECRET_KEY does not match the key this backup was made with, so its stored "
                          "credentials could not be decrypted. Configure the original key (from your secrets vault) and "
                          "retry, or pass --allow-key-mismatch and re-enter every credential afterwards.")
    if s.db_path.exists() and not force:
        raise BackupError(f"A database already exists at {s.db_path}. Restore into an empty data volume, or pass --force "
                          "(the current database is kept as backups/replaced-<time>.sqlite3).")
    s.data_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".restore-", dir=str(s.data_dir)))
    try:
        expected = manifest["files"]
        seen = set()
        with tarfile.open(archive, "r:gz") as tar:
            for m in tar.getmembers():
                name = _safe_name(m.name)
                if name == "manifest.json":
                    continue
                if not m.isfile():
                    raise BackupError(f"Archive entry is not a regular file: {name}")
                if name not in expected:
                    raise BackupError(f"Archive entry not listed in the manifest: {name}")
                dest = staging / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(m)
                with dest.open("wb") as out:
                    shutil.copyfileobj(src, out)
                if _sha256(dest) != expected[name]["sha256"]:
                    raise BackupError(f"Checksum mismatch for {name}: the archive is damaged.")
                seen.add(name)
        missing = set(expected) - seen
        if missing:
            raise BackupError(f"Archive is missing {len(missing)} file(s) listed in its manifest.")
        replaced = None
        if s.db_path.exists():
            replaced = s.data_dir / "backups" / f"replaced-{time.strftime('%Y%m%dT%H%M%S')}.sqlite3"
            live = db.connect()
            try:
                db.snapshot(live, replaced)
            finally:
                live.close()
        for suffix in ("", "-wal", "-shm"):
            Path(str(s.db_path) + suffix).unlink(missing_ok=True)
        os.replace(staging / "savoir-seo.sqlite3", s.db_path)
        for prefix in ("runs", "workspaces"):
            src_root = staging / prefix
            if src_root.is_dir():
                for f in src_root.rglob("*"):
                    if f.is_file():
                        target = s.data_dir / prefix / f.relative_to(src_root)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(f, target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    migrations = db.init_db()
    conn = db.connect()
    try:
        old_root = manifest.get("source_data_dir") or ""
        if old_root and old_root != str(s.data_dir):
            for table, col in (("runs", "result_path"), ("reports", "path")):
                conn.execute(f"UPDATE {table} SET {col} = ? || substr({col}, ?) WHERE {col} LIKE ? || '%'",
                             (str(s.data_dir), len(old_root) + 1, old_root))
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        counts = _counts(conn)
        keys = verify_key(conn)
    finally:
        conn.close()
    if integrity != "ok":
        raise BackupError(f"Restored database failed its integrity check: {integrity}")
    return {"restored": str(archive), "migrations": migrations, "integrity": integrity, "counts": counts,
            "expected_counts": manifest["counts"], "credentials": keys, "replaced_database": str(replaced) if replaced else None}


def verify_key(conn: sqlite3.Connection | None = None) -> dict[str, int]:
    """How many stored credentials the configured key can decrypt."""
    from cryptography.fernet import InvalidToken

    from .security import _fernet

    own = conn is None
    conn = conn or db.connect()
    ok = bad = 0
    try:
        f = _fernet()
        for table in ("connections", "integrations"):
            for (blob,) in conn.execute(f"SELECT secret_enc FROM {table} WHERE secret_enc IS NOT NULL"):
                try:
                    f.decrypt(blob.encode("ascii"))
                    ok += 1
                except (InvalidToken, ValueError):
                    bad += 1
    finally:
        if own:
            conn.close()
    return {"decryptable": ok, "not_decryptable": bad}
