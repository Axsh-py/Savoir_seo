"""Source connections: supported build presets and validation of every field.

Install and build steps run only as one of the fixed argument lists below, in the
isolated sandbox (see ``sandbox/``). There is no free-text command and no shell.
The same validation runs when an administrator saves a connection and again in the
worker before every fix or push job, so a value stored by an older release (the
legacy ``install_command`` / ``build_command`` fields) can never be executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Optional
from urllib.parse import urlsplit

KINDS = ("none", "git", "wordpress", "shopify")
LEGACY_COMMAND_KEYS = ("install_command", "build_command")

# Argument lists, never parsed by a shell. Lifecycle scripts in the repository still run
# (npm runs them), which is why every step runs in the sandbox.
BUILD_PRESETS: dict[str, dict[str, Any]] = {
    "npm": {
        "label": "npm: npm ci, then npm run build (package-lock.json required)",
        "install": ["npm", "ci", "--no-audit", "--no-fund"],
        "build": ["npm", "run", "build"],
    },
    "npm-install": {
        "label": "npm without a lockfile: npm install, then npm run build",
        "install": ["npm", "install", "--no-audit", "--no-fund", "--no-package-lock"],
        "build": ["npm", "run", "build"],
    },
    "static": {
        "label": "Static files in the repository (no install, no build)",
        "install": None,
        "build": None,
    },
}

_BRANCH = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)(?!.*@\{)[A-Za-z0-9._/-]{1,100}(?<![./])$")
_OUTPUT_DIR = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_FORBIDDEN_OUTPUT = {".git", "node_modules"}


class ConnectionSettingError(ValueError):
    """A connection setting is invalid or no longer supported."""


@dataclass(frozen=True)
class GitConnection:
    repo: str
    base_branch: str
    preset: str
    output_dir: str
    local_repo: bool

    @property
    def install(self) -> Optional[list[str]]:
        cmd = BUILD_PRESETS[self.preset]["install"]
        return list(cmd) if cmd else None

    @property
    def build(self) -> Optional[list[str]]:
        cmd = BUILD_PRESETS[self.preset]["build"]
        return list(cmd) if cmd else None


def validate_branch(value: str) -> str:
    value = (value or "").strip() or "main"
    if not _BRANCH.match(value) or value.endswith(".lock"):
        raise ConnectionSettingError("Base branch: use letters, digits, '.', '_', '-' and '/' only (for example main).")
    return value


def validate_output_dir(value: str) -> str:
    raw = (value or "").strip().replace("\\", "/")
    if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
        raise ConnectionSettingError("Output directory must be a relative path inside the repository, not an absolute path.")
    raw = raw.strip("/") or "."
    if raw != "." and (not _OUTPUT_DIR.match(raw) or raw.startswith("-")):
        raise ConnectionSettingError("Output directory: a relative path inside the repository, for example build/client.")
    parts = PurePosixPath(raw).parts
    if any(p == ".." for p in parts) or (parts and parts[0] in _FORBIDDEN_OUTPUT) or any(p == ".git" for p in parts):
        raise ConnectionSettingError("Output directory must stay inside the repository and cannot be .git or node_modules.")
    return raw


def validate_preset(value: str) -> str:
    value = (value or "").strip()
    if value not in BUILD_PRESETS:
        raise ConnectionSettingError("Choose one of the supported build presets.")
    return value


def validate_repo(value: str, allowed_local_repos: tuple[str, ...] = ()) -> tuple[str, bool]:
    """Return (repo, is_local). HTTPS repositories on public hosts, or an allow-listed local path."""
    repo = (value or "").strip()
    if not repo:
        raise ConnectionSettingError("Repository URL is required for a git connection.")
    if repo in allowed_local_repos:
        return repo, True
    parts = urlsplit(repo)
    if parts.scheme != "https" or not parts.hostname:
        raise ConnectionSettingError("Repository must be an https:// URL (for example https://github.com/org/site.git). "
                               "Local repositories must be allowed by the operator (SAVOIR_SEO_ALLOW_LOCAL_REPOS).")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectionSettingError("Put the access token in the token field, not in the repository URL.")
    from .engine import ensure_scripts_on_path

    ensure_scripts_on_path()
    import url_safety  # noqa: E402  (upstream scripts/url_safety.py)

    if not url_safety.validate_url(repo):
        raise ConnectionSettingError("Repository host is a private, loopback or metadata address.")
    return repo, False


def validate_cms_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ConnectionSettingError("CMS admin URL must be an http(s) URL without credentials.")
    return value[:500]


def clean_connection_form(kind: str, form: dict[str, Any], allowed_local_repos: tuple[str, ...]) -> dict[str, Any]:
    """Validate an administrator's form submission into the stored config (no secrets)."""
    if kind not in KINDS:
        raise ConnectionSettingError("Unknown connection type.")
    config: dict[str, Any] = {"cms_url": validate_cms_url(str(form.get("cms_url", "")))}
    if kind == "git":
        repo, _local = validate_repo(str(form.get("repo", "")), allowed_local_repos)
        config.update(
            repo=repo,
            base_branch=validate_branch(str(form.get("base_branch", ""))),
            preset=validate_preset(str(form.get("preset", ""))),
            output_dir=validate_output_dir(str(form.get("output_dir", ""))),
        )
    return config


def git_connection(conn_info: dict[str, Any], allowed_local_repos: tuple[str, ...]) -> GitConnection:
    """Re-validate a stored connection at execution time (worker). Legacy commands are refused."""
    if conn_info.get("kind") != "git":
        raise ConnectionSettingError("No git connection is configured.")
    cfg = conn_info.get("config") or {}
    if not cfg.get("preset"):
        if any(cfg.get(k) for k in LEGACY_COMMAND_KEYS):
            raise ConnectionSettingError(
                "This connection still uses free-text install/build commands from an earlier release. "
                "They are no longer run. An administrator must choose a build preset in the project settings.")
        raise ConnectionSettingError("The git connection has no build preset. An administrator must choose one in the project settings.")
    repo, local = validate_repo(str(cfg.get("repo", "")), allowed_local_repos)
    return GitConnection(repo=repo, base_branch=validate_branch(str(cfg.get("base_branch", ""))),
                         preset=validate_preset(str(cfg["preset"])),
                         output_dir=validate_output_dir(str(cfg.get("output_dir", ""))), local_repo=local)


def legacy_commands(conn_info: dict[str, Any]) -> dict[str, str]:
    """Free-text commands left by an earlier release (shown to administrators, never run)."""
    cfg = conn_info.get("config") or {}
    return {k: str(cfg[k]) for k in LEGACY_COMMAND_KEYS if cfg.get(k)}
