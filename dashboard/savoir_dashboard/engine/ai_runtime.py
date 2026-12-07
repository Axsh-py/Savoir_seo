"""AI runtime for fixes: headless Claude Code with scoped tools.

The agent runs inside the fix worktree with file tools only (Read, Edit,
Write, Glob, Grep): no shell, no web access, no MCP servers, no user or
project settings, no session persistence. It never receives repository,
CMS or provider credentials; the platform does git, builds and re-tests.

Authentication, in order:
  1. ANTHROPIC_API_KEY (dashboard setting or environment): runs with --bare,
     the hosted/production mode.
  2. CLAUDE_CODE_OAUTH_TOKEN in the environment.
  3. An existing Claude Code login for the account running the worker
     (local and staging use).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ..config import settings
from ..security import redact

ALLOWED_TOOLS = "Read,Edit,Write,Glob,Grep"
_PASSTHROUGH_ENV = (
    "PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "CLAUDE_CONFIG_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
)


class AIRuntimeUnavailable(Exception):
    pass


@dataclass
class AgentResult:
    ok: bool
    text: str
    parsed: Optional[dict[str, Any]]
    cost_usd: Optional[float]
    duration_s: float
    error: str = ""


def status(api_key: str = "") -> dict[str, Any]:
    s = settings()
    binary = s.claude_bin
    if not binary or not Path(binary).exists():
        return {"available": False, "reason": "Claude Code CLI not found. Set SAVOIR_SEO_CLAUDE_BIN or install @anthropic-ai/claude-code.", "auth": None}
    if api_key or os.environ.get("ANTHROPIC_API_KEY"):
        auth = "api_key"
    elif os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        auth = "oauth_token"
    elif _has_local_login():
        auth = "local_login"
    else:
        return {"available": False, "auth": None,
                "reason": "No Claude credentials: set ANTHROPIC_API_KEY (or CLAUDE_CODE_OAUTH_TOKEN) for the worker."}
    return {"available": True, "binary": Path(binary).name, "auth": auth, "model": s.ai_model or "CLI default"}


def _has_local_login() -> bool:
    """A Claude Code login on this machine. Linux keeps it in ~/.claude/.credentials.json;
    macOS and Windows may use the OS keychain, which cannot be inspected, so a config dir counts."""
    home = Path.home() / ".claude"
    if (home / ".credentials.json").is_file():
        return True
    return sys.platform in ("darwin", "win32") and home.is_dir()


def _env(api_key: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _PASSTHROUGH_ENV}
    key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
    if key:
        env["ANTHROPIC_API_KEY"] = key
    elif os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        env["CLAUDE_CODE_OAUTH_TOKEN"] = os.environ["CLAUDE_CODE_OAUTH_TOKEN"]
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env["DISABLE_AUTOUPDATER"] = "1"
    return env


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


def run_agent(worktree: Path, prompt: str, *, api_key: str = "", timeout_s: Optional[int] = None,
              max_budget_usd: float = 5.0) -> AgentResult:
    s = settings()
    st = status(api_key)
    if not st["available"]:
        raise AIRuntimeUnavailable(st["reason"])
    cmd = [
        s.claude_bin, "-p",
        "--output-format", "json",
        "--tools", ALLOWED_TOOLS,
        "--allowedTools", ALLOWED_TOOLS,
        "--permission-mode", "acceptEdits",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--max-budget-usd", f"{max_budget_usd:.2f}",
    ]
    if st["auth"] == "api_key":
        cmd.append("--bare")
    else:
        cmd += ["--setting-sources", ""]
    if s.ai_model:
        cmd += ["--model", s.ai_model]
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, input=prompt, cwd=str(worktree), env=_env(api_key), capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout_s or s.ai_timeout_s,
        )
    except subprocess.TimeoutExpired:
        return AgentResult(False, "", None, None, time.monotonic() - started, "AI runtime timed out.")
    except OSError as exc:
        raise AIRuntimeUnavailable(f"Could not start the AI runtime: {exc}") from None
    duration = time.monotonic() - started
    secrets = [api_key] if api_key else []
    try:
        envelope = json.loads(proc.stdout)
    except ValueError:
        err = redact((proc.stderr or proc.stdout or "")[-1500:], secrets)
        return AgentResult(False, "", None, None, duration, f"AI runtime exited {proc.returncode}: {err}")
    text = redact(str(envelope.get("result") or ""), secrets)
    cost = envelope.get("total_cost_usd")
    if envelope.get("is_error") or proc.returncode != 0:
        msg = text or str(envelope.get("subtype") or "error")
        return AgentResult(False, text, None, cost, duration, f"AI runtime reported an error: {msg[:500]}")
    return AgentResult(True, text, extract_json(text), cost, duration)
