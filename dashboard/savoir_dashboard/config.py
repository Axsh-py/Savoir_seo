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
    # AI specialist agents for audits (OpenAI API, worker only: the web app never has the key)
    openai_api_key: str = field(default="", repr=False)
    openai_base_url: str = "https://api.openai.com/v1"
    agent_model: str = "gpt-5-mini"
    agent_models: tuple[str, ...] = field(default_factory=tuple)
    agent_concurrency: int = 3
    agent_timeout_s: int = 180
    agent_max_retries: int = 2
    agent_max_output_tokens: int = 8000
    agent_max_input_chars: int = 120000
    agent_audit_token_limit: int = 600000
    agent_daily_token_limit: int = 3000000
    agent_reasoning_effort: str = ""
    render_pages: int = 30
    agents_dir: Path = REPO_ROOT / "agents"
    skills_dir: Path = REPO_ROOT / "skills"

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

    @property
    def agents_configured(self) -> bool:
        return bool(self.openai_api_key)

    @property
    def allowed_agent_models(self) -> tuple[str, ...]:
        """The models an audit may select: the default first, then SAVOIR_SEO_AGENT_MODELS."""
        out = [self.agent_model]
        out += [m for m in self.agent_models if m not in out]
        return tuple(out)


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
        openai_api_key=(os.environ.get("SAVOIR_SEO_OPENAI_API_KEY") or os.environ.get("OPENAI_API_KEY") or "").strip(),
        openai_base_url=(os.environ.get("SAVOIR_SEO_OPENAI_BASE_URL", "").strip().rstrip("/")
                         or "https://api.openai.com/v1"),
        agent_model=os.environ.get("SAVOIR_SEO_AGENT_MODEL", "").strip() or "gpt-5-mini",
        agent_models=_list("SAVOIR_SEO_AGENT_MODELS"),
        agent_concurrency=_int("SAVOIR_SEO_AGENT_CONCURRENCY", 3, 1, 8),
        agent_timeout_s=_int("SAVOIR_SEO_AGENT_TIMEOUT", 180, 10, 900),
        agent_max_retries=_int("SAVOIR_SEO_AGENT_MAX_RETRIES", 2, 0, 5),
        agent_max_output_tokens=_int("SAVOIR_SEO_AGENT_MAX_OUTPUT_TOKENS", 8000, 1000, 64000),
        agent_max_input_chars=_int("SAVOIR_SEO_AGENT_MAX_INPUT_CHARS", 120000, 20000, 600000),
        agent_audit_token_limit=_int("SAVOIR_SEO_AGENT_AUDIT_TOKEN_LIMIT", 600000, 10000, 10000000),
        agent_daily_token_limit=_int("SAVOIR_SEO_AGENT_DAILY_TOKEN_LIMIT", 3000000, 0, 1000000000),
        agent_reasoning_effort=os.environ.get("SAVOIR_SEO_AGENT_REASONING_EFFORT", "").strip().lower(),
        render_pages=_int("SAVOIR_SEO_RENDER_PAGES", _int("SAVOIR_SEO_AGENT_RENDER_PAGES", 30, 1, 100), 1, 100),
        agents_dir=Path(os.environ.get("SAVOIR_SEO_AGENTS_DIR") or (REPO_ROOT / "agents")).resolve(),
        skills_dir=Path(os.environ.get("SAVOIR_SEO_SKILLS_DIR") or (REPO_ROOT / "skills")).resolve(),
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
