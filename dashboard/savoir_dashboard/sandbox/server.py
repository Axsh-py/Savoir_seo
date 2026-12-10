"""sandboxd: the only Savoir SEO process with Docker access.

    python -m savoir_dashboard sandboxd

The worker asks it to run one fix-job step (install, build or AI) for one checkout;
sandboxd validates the request, builds the hardened container itself (``spec.py``),
runs it with a time limit and returns the exit code and output. It has no access to
the dashboard data volume or database and holds the only copy of the Claude
credential, which it passes to AI steps only.

API (JSON over HTTP on the private control network, ``Authorization: Bearer <token>``;
the token is generated on first start into SAVOIR_SEO_SANDBOX_TOKEN_FILE, a volume
shared with the worker only):

    GET  /status                    readiness, image, AI credential availability
    POST /run     {project_id, job_id, step, preset | prompt, model, budget_usd, timeout_s}
    POST /cancel  {job_id}          kill that job's running containers
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from ..security import constant_time_equals, redact
from . import spec
from .docker_api import DockerAPI, DockerError

MAX_BODY = 512 * 1024


@dataclass
class Config:
    image: str
    volume: str
    network: str
    token_file: Path
    host: str
    port: int
    socket: str
    max_concurrent: int
    limits: spec.Limits
    credentials_file: Path

    @classmethod
    def from_env(cls) -> "Config":
        def need(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise SystemExit(f"sandboxd: {name} must be set.")
            return value

        mem = int(os.environ.get("SAVOIR_SEO_SANDBOX_MEMORY_MB", "3072") or 3072)
        cpus = float(os.environ.get("SAVOIR_SEO_SANDBOX_CPUS", "2") or 2)
        return cls(
            image=need("SAVOIR_SEO_SANDBOX_IMAGE"),
            volume=need("SAVOIR_SEO_SANDBOX_VOLUME"),
            network=os.environ.get("SAVOIR_SEO_SANDBOX_NETWORK", "savoir-seo-sandbox").strip() or "savoir-seo-sandbox",
            token_file=Path(os.environ.get("SAVOIR_SEO_SANDBOX_TOKEN_FILE", "/control/token")),
            host=os.environ.get("SAVOIR_SEO_SANDBOX_HOST", "0.0.0.0"),
            port=int(os.environ.get("SAVOIR_SEO_SANDBOX_PORT", "8765")),
            socket=os.environ.get("SAVOIR_SEO_DOCKER_SOCKET", "/var/run/docker.sock"),
            max_concurrent=max(1, min(8, int(os.environ.get("SAVOIR_SEO_SANDBOX_MAX_CONCURRENT", "2") or 2))),
            limits=spec.Limits(memory_bytes=max(512, min(mem, 16384)) * 1024**2, nano_cpus=int(max(0.5, min(cpus, 8)) * 1e9),
                               pids=int(os.environ.get("SAVOIR_SEO_SANDBOX_PIDS", "1024") or 1024)),
            credentials_file=Path(os.environ.get("SAVOIR_SEO_CLAUDE_CREDENTIALS_FILE", "/secrets/claude-credentials.json")),
        )


def ai_auth(credentials_file: Path) -> tuple[Optional[str], dict[str, str], str]:
    """(kind, env for the AI container, reason if unavailable). Only an access credential is
    passed on: for a Claude Code login, the short-lived access token, never the refresh token."""
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if key:
        return "api_key", {"ANTHROPIC_API_KEY": key}, ""
    token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "").strip()
    if token:
        return "oauth_token", {"CLAUDE_CODE_OAUTH_TOKEN": token}, ""
    if credentials_file.is_file():
        try:
            oauth = json.loads(credentials_file.read_text(encoding="utf-8")).get("claudeAiOauth") or {}
        except (OSError, ValueError):
            return None, {}, "The Claude credentials file could not be read."
        access = str(oauth.get("accessToken") or "")
        expires_ms = oauth.get("expiresAt")
        if not access:
            return None, {}, "The Claude credentials file has no access token."
        if isinstance(expires_ms, (int, float)) and expires_ms / 1000 < time.time() + 120:
            return None, {}, "The Claude login token has expired. Run claude on the host to refresh it, or set CLAUDE_CODE_OAUTH_TOKEN / ANTHROPIC_API_KEY for sandboxd."
        return "oauth_token", {"CLAUDE_CODE_OAUTH_TOKEN": access}, ""
    return None, {}, "No Claude credential: set ANTHROPIC_API_KEY (or CLAUDE_CODE_OAUTH_TOKEN) for sandboxd."


class Sandboxd:
    def __init__(self, cfg: Config, docker: Optional[DockerAPI] = None):
        self.cfg = cfg
        self.docker = docker or DockerAPI(cfg.socket)
        self.slots = threading.BoundedSemaphore(cfg.max_concurrent)
        self.lock = threading.Lock()
        self.running: dict[int, set[str]] = {}
        self.cancelled: set[int] = set()
        self.token = ""

    # --- lifecycle --------------------------------------------------------
    def prepare(self) -> None:
        self.token = load_or_create_token(self.cfg.token_file)
        self.docker.version()
        for c in self.docker.list({spec.LABEL: "1"}):  # left over from a crash
            self.docker.remove(c["Id"])
        self.docker.ensure_network(self.cfg.network, {spec.LABEL: "1"})

    def status(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "image": self.cfg.image, "volume": self.cfg.volume, "network": self.cfg.network}
        try:
            out["docker"] = self.docker.version().get("Version")
            image_id = self.docker.image_id(self.cfg.image)
            out["image_present"] = bool(image_id)
            if image_id:
                out["profile"] = spec.profile(image_id, volume=self.cfg.volume, network=self.cfg.network,
                                              limits=self.cfg.limits)
            out["volume_present"] = self.docker.volume_exists(self.cfg.volume)
        except (OSError, DockerError) as exc:
            out.update(ok=False, docker=f"unavailable: {exc}")
        kind, _env, reason = ai_auth(self.cfg.credentials_file)
        out["ai"] = {"available": bool(kind), "auth": kind, "reason": reason}
        out["ok"] = bool(out["ok"] and out.get("image_present") and out.get("volume_present"))
        return out

    # --- steps ------------------------------------------------------------
    def run(self, req: spec.StepRequest) -> dict[str, Any]:
        auth_kind, ai_env, extra_secrets = "", None, []
        if req.step == "ai":
            auth_kind, ai_env, reason = ai_auth(self.cfg.credentials_file)
            if not auth_kind:
                return {"ok": False, "exit_code": None, "error": reason, "unavailable": True}
            extra_secrets = list(ai_env.values())
        body = spec.container_spec(req, image=self.cfg.image, volume=self.cfg.volume, network=self.cfg.network,
                                   limits=self.cfg.limits, ai_env=ai_env, auth_kind=auth_kind)
        name = f"savoir-sbx-p{req.project_id}-j{req.job_id}-{req.step}-{secrets.token_hex(3)}"
        with self.slots:
            if req.job_id in self.cancelled:
                return {"ok": False, "exit_code": None, "cancelled": True, "error": "Cancelled."}
            cid = self.docker.create(name, body)
            with self.lock:
                self.running.setdefault(req.job_id, set()).add(cid)
            timed_out, code = False, None
            started = time.monotonic()
            try:
                self.docker.start(cid)
                try:
                    code = self.docker.wait(cid, timeout=req.timeout_s)
                except TimeoutError:
                    timed_out = True
                    self.docker.kill(cid)
                stdout = self.docker.logs(cid, stderr=False)
                stderr = self.docker.logs(cid, stdout=False, limit=40_000)
            finally:
                self.docker.remove(cid)
                with self.lock:
                    self.running.get(req.job_id, set()).discard(cid)
        cancelled = req.job_id in self.cancelled
        return {
            "ok": code == 0 and not timed_out and not cancelled, "exit_code": code, "timed_out": timed_out,
            "cancelled": cancelled, "duration_s": round(time.monotonic() - started, 1),
            "stdout": redact(stdout, extra_secrets), "stderr": redact(stderr, extra_secrets),
        }

    def cancel(self, job_id: int) -> int:
        with self.lock:
            self.cancelled.add(job_id)
            cids = list(self.running.get(job_id, ()))
        for cid in cids:
            self.docker.kill(cid)
        return len(cids)

    def forget(self, job_id: int) -> None:
        with self.lock:
            self.cancelled.discard(job_id)


def load_or_create_token(path: Path) -> str:
    if path.is_file():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(48)
    tmp = path.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token)
    os.replace(tmp, path)
    return token


def make_handler(daemon: Sandboxd):
    class Handler(BaseHTTPRequestHandler):
        server_version = "sandboxd"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write("[sandboxd] " + (fmt % args) + "\n")

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization", "")
            ok = header.startswith("Bearer ") and constant_time_equals(header[7:].strip(), daemon.token)
            if not ok:
                self._reply(401, {"error": "unauthorized"})
            return ok

        def _body(self) -> Optional[dict[str, Any]]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                self._reply(413 if length > MAX_BODY else 400, {"error": "bad request body"})
                return None
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                self._reply(400, {"error": "invalid JSON"})
                return None
            if not isinstance(body, dict):
                self._reply(400, {"error": "expected an object"})
                return None
            return body

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._reply(200, {"ok": True})
            if not self._authorized():
                return
            if self.path == "/status":
                return self._reply(200, daemon.status())
            self._reply(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                return
            body = self._body()
            if body is None:
                return
            if self.path == "/run":
                try:
                    req = spec.parse_request(body)
                except spec.StepRejected as exc:
                    return self._reply(400, {"error": str(exc)})
                try:
                    return self._reply(200, daemon.run(req))
                except (DockerError, OSError) as exc:
                    return self._reply(502, {"error": f"sandbox failed: {exc}"[:500]})
            if self.path in ("/cancel", "/forget"):
                try:
                    job_id = int(body.get("job_id"))
                except (TypeError, ValueError):
                    return self._reply(400, {"error": "job_id must be an integer"})
                if self.path == "/cancel":
                    return self._reply(200, {"killed": daemon.cancel(job_id)})
                daemon.forget(job_id)
                return self._reply(200, {"ok": True})
            self._reply(404, {"error": "not found"})

    return Handler


def main() -> int:
    cfg = Config.from_env()
    daemon = Sandboxd(cfg)
    for attempt in range(30):
        try:
            daemon.prepare()
            break
        except (OSError, DockerError) as exc:
            print(f"[sandboxd] Docker not ready ({exc}); retrying", file=sys.stderr, flush=True)
            time.sleep(2)
    else:
        return 1
    server = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(daemon))
    server.daemon_threads = True
    print(f"[sandboxd] ready on {cfg.host}:{cfg.port}; image {cfg.image}; volume {cfg.volume}; "
          f"network {cfg.network}; ai {daemon.status()['ai']['auth'] or 'unavailable'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
