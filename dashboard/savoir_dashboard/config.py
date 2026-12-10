"""Runtime configuration, read from SAVOIR_SEO_* environment variables.

Every value has a safe default for local use. Production deployments set
them in the environment file described in docs/OPERATIONS.md.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
DASHBOARD_DIR = PACKAGE_DIR.parent
REPO_ROOT = DASHBOARD_DIR.parent


def _int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name, "")
    try:
        value = int(raw) if raw.strip() else default
    except ValueError:
        value = default
    return max(low, min(high, value))


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "")
    return tuple(p.strip() for p in raw.split(",") if p.strip())


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    secret_key: str
    secret_key_is_ephemeral: bool
    scripts_dir: Path
    cookie_secure: bool
    session_hours: int
    workers: int
    max_pages_ceiling: int
    audit_timeout_s: int
    fix_timeout_s: int
    build_timeout_s: int
    ai_timeout_s: int
    heartbeat_stale_s: int
    max_attempts: int
    claude_bin: str
    ai_model: str
    ai_max_turns: int
    allowed_local_targets: tuple[str, ...] = field(default_factory=tuple)
    python_exe: str = ""
    allowed_local_repos: tuple[str, ...] = field(default_factory=tuple)
    push_timeout_s: int = 300
    workspace_retention_h: int = 72
    sandbox_url: str = ""
    sandbox_token_file: str = ""
    sandbox_root: str = ""

    @property
    def db_path(self) -> Path:
        return self.data_dir / "savoir-seo.sqlite3"

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    @property
    def workspaces_dir(self) -> Path:
        return self.data_dir / "workspaces"

    @property
    def checkouts_dir(self) -> Path:
        """Fix checkouts the sandbox containers see (one sub-path per job). Outside the data volume."""
        return Path(self.sandbox_root) if self.sandbox_root else self.data_dir / "sandbox-work"

    @property
    def sandbox_configured(self) -> bool:
        return bool(self.sandbox_url)


def _find_claude_bin() -> str:
    explicit = os.environ.get("SAVOIR_SEO_CLAUDE_BIN", "").strip()
    if explicit:
        return explicit
    from shutil import which

    found = which("claude")
    return found or ""


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("SAVOIR_SEO_DATA_DIR") or (REPO_ROOT / ".savoir-seo-data")).resolve()
    secret = os.environ.get("SAVOIR_SEO_SECRET_KEY", "").strip()
    ephemeral = False
    if not secret:
        # Local development only: a per-data-dir key so restarts keep sessions
        # and encrypted credentials readable. Production must set the variable.
        key_file = data_dir / ".secret_key"
        data_dir.mkdir(parents=True, exist_ok=True)
        if key_file.is_file():
            secret = key_file.read_text(encoding="utf-8").strip()
        else:
            secret = secrets.token_urlsafe(48)
            key_file.write_text(secret, encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        ephemeral = True
    import sys

    return Settings(
        data_dir=data_dir,
        secret_key=secret,
        secret_key_is_ephemeral=ephemeral,
        scripts_dir=Path(os.environ.get("SAVOIR_SEO_SCRIPTS_DIR") or (REPO_ROOT / "scripts")).resolve(),
        cookie_secure=_bool("SAVOIR_SEO_COOKIE_SECURE", False),
        session_hours=_int("SAVOIR_SEO_SESSION_HOURS", 12, 1, 24 * 14),
        workers=_int("SAVOIR_SEO_WORKERS", 2, 1, 16),
        max_pages_ceiling=_int("SAVOIR_SEO_MAX_PAGES", 200, 1, 500),
        audit_timeout_s=_int("SAVOIR_SEO_AUDIT_TIMEOUT", 900, 30, 7200),
        fix_timeout_s=_int("SAVOIR_SEO_FIX_TIMEOUT", 1800, 60, 7200),
        build_timeout_s=_int("SAVOIR_SEO_BUILD_TIMEOUT", 600, 10, 3600),
        ai_timeout_s=_int("SAVOIR_SEO_AI_TIMEOUT", 900, 30, 3600),
        heartbeat_stale_s=_int("SAVOIR_SEO_HEARTBEAT_STALE", 90, 15, 3600),
        max_attempts=_int("SAVOIR_SEO_MAX_ATTEMPTS", 2, 1, 5),
        claude_bin=_find_claude_bin(),
        ai_model=os.environ.get("SAVOIR_SEO_AI_MODEL", "").strip(),
        ai_max_turns=_int("SAVOIR_SEO_AI_MAX_TURNS", 40, 5, 200),
        allowed_local_targets=_list("SAVOIR_SEO_ALLOW_LOCAL_TARGETS"),
        python_exe=os.environ.get("SAVOIR_SEO_ENGINE_PYTHON", "").strip() or sys.executable,
        allowed_local_repos=_list("SAVOIR_SEO_ALLOW_LOCAL_REPOS"),
        push_timeout_s=_int("SAVOIR_SEO_PUSH_TIMEOUT", 300, 30, 1800),
        workspace_retention_h=_int("SAVOIR_SEO_WORKSPACE_RETENTION_HOURS", 72, 1, 24 * 90),
        sandbox_url=os.environ.get("SAVOIR_SEO_SANDBOX_URL", "").strip().rstrip("/"),
        sandbox_token_file=os.environ.get("SAVOIR_SEO_SANDBOX_TOKEN_FILE", "/control/token").strip(),
        sandbox_root=os.environ.get("SAVOIR_SEO_SANDBOX_ROOT", "").strip(),
    )


_settings: Settings | None = None


def settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def reset_settings() -> None:
    """Forget cached settings (tests change the environment between cases)."""
    global _settings
    _settings = None
