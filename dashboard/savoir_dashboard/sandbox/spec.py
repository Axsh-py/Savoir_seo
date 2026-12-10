"""What a sandbox step may run, and the hardened container it runs in.

Every install, build and AI step of a fix job runs in a new, short-lived container:

- it sees only its own checkout (volume sub-path ``p<project>/j<job>``) at /work;
- no dashboard data volume, database, other projects, Docker socket or app secrets;
- user 10001 (not root), all capabilities dropped, no-new-privileges, read-only root
  file system, private /tmp, memory/CPU/PID limits, removed after the step;
- network: none for builds; for installs and AI, a dedicated bridge network where
  sandbox containers cannot reach each other or the dashboard's networks;
- environment: a fixed allow-list. Only the AI step gets one credential, the Claude
  credential the launcher holds. Git tokens never enter a sandbox.

The step's command is built here from validated values (preset name, prompt, model),
never taken from the caller, so a compromised caller cannot run arbitrary commands.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from ..presets import BUILD_PRESETS

STEPS = ("install", "build", "ai")
SANDBOX_USER = "10001:10001"
WORKDIR = "/work"
HOME = "/tmp/home"
LABEL = "savoir.sandbox"
MAX_PROMPT_CHARS = 200_000
MAX_TIMEOUT_S = 3600
_MODEL = re.compile(r"^[A-Za-z0-9._\-\[\]]{1,80}$")

AI_TOOLS = "Read,Edit,Write,Glob,Grep"
# Belt and braces inside the container: file tools may only touch the checkout.
AI_ALLOW = ["Read(./**)", "Edit(./**)", "Write(./**)", "Glob", "Grep"]
# Deny rules win over allow rules, so they name only places outside /work. Edits outside the
# checkout are refused anyway: --permission-mode dontAsk denies anything not allowed above.
AI_DENY = ["Bash", "WebFetch", "WebSearch", "NotebookEdit", "Read(~/**)", "Read(//proc/**)", "Read(//app/**)",
           "Read(//etc/**)", "Read(//tmp/**)"]

BASE_ENV = {
    "HOME": HOME,
    "PATH": "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "CI": "1",
    "npm_config_cache": f"{HOME}/.npm",
    "npm_config_update_notifier": "false",
    "NO_UPDATE_NOTIFIER": "1",
    "NEXT_TELEMETRY_DISABLED": "1",
}


class StepRejected(ValueError):
    pass


@dataclass(frozen=True)
class StepRequest:
    project_id: int
    job_id: int
    step: str
    preset: str = ""
    prompt: str = ""
    model: str = ""
    budget_usd: float = 5.0
    timeout_s: int = 600

    @property
    def subpath(self) -> str:
        return f"p{self.project_id}/j{self.job_id}"


def parse_request(body: dict[str, Any]) -> StepRequest:
    """Validate a /run request. Anything unexpected is refused."""
    allowed = {"project_id", "job_id", "step", "preset", "prompt", "model", "budget_usd", "timeout_s"}
    extra = set(body) - allowed
    if extra:
        raise StepRejected(f"Unexpected fields: {sorted(extra)}")
    try:
        project_id, job_id = int(body["project_id"]), int(body["job_id"])
        timeout_s = int(body.get("timeout_s", 600))
        budget = float(body.get("budget_usd", 5.0))
    except (KeyError, TypeError, ValueError):
        raise StepRejected("project_id, job_id and timeout_s must be integers.") from None
    if not (0 <= project_id < 10**9 and 0 < job_id < 10**12):
        raise StepRejected("Invalid project or job id.")
    if not (10 <= timeout_s <= MAX_TIMEOUT_S):
        raise StepRejected("timeout_s out of range.")
    if not (0 < budget <= 50):
        raise StepRejected("budget_usd out of range.")
    step = str(body.get("step", ""))
    if step not in STEPS:
        raise StepRejected("Unknown step.")
    preset, prompt, model = str(body.get("preset", "")), str(body.get("prompt", "")), str(body.get("model", ""))
    if step in ("install", "build"):
        if preset not in BUILD_PRESETS or not BUILD_PRESETS[preset][step]:
            raise StepRejected(f"Preset {preset!r} has no {step} step.")
        if prompt or model:
            raise StepRejected("Prompt and model are only for the ai step.")
    else:
        if preset:
            raise StepRejected("The ai step takes no preset.")
        if not prompt or len(prompt) > MAX_PROMPT_CHARS:
            raise StepRejected("The ai step needs a prompt (at most 200,000 characters).")
        if model and not _MODEL.match(model):
            raise StepRejected("Invalid model name.")
    return StepRequest(project_id, job_id, step, preset, prompt, model, budget, timeout_s)


def agent_command(prompt: str, *, auth_kind: str, model: str = "", budget_usd: float = 5.0) -> list[str]:
    """Headless Claude Code: file tools only, scoped to the checkout, no prompts, no persistence."""
    cmd = [
        "claude", "-p", prompt,
        "--output-format", "json",
        "--tools", AI_TOOLS,
        "--allowedTools", ",".join(AI_ALLOW),
        "--disallowedTools", ",".join(AI_DENY),
        "--permission-mode", "dontAsk",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--disable-slash-commands",
        "--max-budget-usd", f"{budget_usd:.2f}",
    ]
    cmd += ["--bare"] if auth_kind == "api_key" else ["--setting-sources", ""]
    if model:
        cmd += ["--model", model]
    return cmd


def step_command(req: StepRequest, auth_kind: str = "") -> list[str]:
    if req.step == "ai":
        return agent_command(req.prompt, auth_kind=auth_kind, model=req.model, budget_usd=req.budget_usd)
    return list(BUILD_PRESETS[req.preset][req.step])


@dataclass(frozen=True)
class Limits:
    memory_bytes: int = 3 * 1024**3
    nano_cpus: int = 2_000_000_000
    pids: int = 1024
    tmp_size: str = "1g"


def container_spec(req: StepRequest, *, image: str, volume: str, network: str, limits: Limits,
                   ai_env: Optional[dict[str, str]] = None, auth_kind: str = "") -> dict[str, Any]:
    env = dict(BASE_ENV)
    if req.step == "ai":
        env.update({"DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                    "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1"})
        env.update(ai_env or {})
    elif ai_env:
        raise StepRejected("Credentials are only for the ai step.")
    offline = req.step == "build"
    # sh only creates $HOME on the private /tmp, then execs the argument list unchanged.
    cmd = ["/bin/sh", "-c", 'mkdir -p "$HOME" && exec "$@"', "sh", *step_command(req, auth_kind)]
    return {
        "Image": image,
        "Entrypoint": ["/usr/bin/tini", "--"],
        "Cmd": cmd,
        "WorkingDir": WORKDIR,
        "User": SANDBOX_USER,
        "Env": [f"{k}={v}" for k, v in env.items()],
        "Labels": {LABEL: "1", "savoir.project": str(req.project_id), "savoir.job": str(req.job_id),
                   "savoir.step": req.step},
        # Offline builds use NetworkMode "none": no interfaces but loopback. Not NetworkDisabled,
        # which also drops /etc/hosts, so build tools could not resolve localhost.
        "NetworkDisabled": False,
        "AttachStdin": False, "OpenStdin": False, "Tty": False,
        "HostConfig": {
            "Mounts": [{"Type": "volume", "Source": volume, "Target": WORKDIR, "ReadOnly": False,
                        "VolumeOptions": {"Subpath": req.subpath, "NoCopy": True}}],
            "Tmpfs": {"/tmp": f"rw,nosuid,nodev,size={limits.tmp_size}"},
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": False,
            "NetworkMode": "none" if offline else network,
            "IpcMode": "private",
            "Memory": limits.memory_bytes,
            "MemorySwap": limits.memory_bytes,
            "NanoCpus": limits.nano_cpus,
            "PidsLimit": limits.pids,
            "Init": False,
            "AutoRemove": False,
            "LogConfig": {"Type": "json-file", "Config": {"max-size": "20m", "max-file": "1"}},
        },
    }


def profile(image_id: str, *, volume: str, network: str, limits: Limits) -> str:
    """Fingerprint of what a step container gets: the image content and the container spec for
    each step. A passing isolation check is valid only for the profile it ran on, so a new
    image or a change to the sandbox code requires a new check."""
    import hashlib
    import json

    samples = [
        container_spec(StepRequest(1, 1, "install", preset="npm"), image="x", volume=volume, network=network, limits=limits),
        container_spec(StepRequest(1, 1, "build", preset="npm"), image="x", volume=volume, network=network, limits=limits),
        container_spec(StepRequest(1, 1, "ai", prompt="p"), image="x", volume=volume, network=network, limits=limits,
                       ai_env={"ANTHROPIC_API_KEY": "k"}, auth_kind="api_key"),
        container_spec(StepRequest(1, 1, "ai", prompt="p"), image="x", volume=volume, network=network, limits=limits,
                       ai_env={"CLAUDE_CODE_OAUTH_TOKEN": "k"}, auth_kind="oauth_token"),
    ]
    blob = json.dumps({"image": image_id, "specs": samples}, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]
