"""Worker-side client for sandboxd (see server.py)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..config import settings


class SandboxUnavailable(RuntimeError):
    pass


@dataclass
class StepResult:
    ok: bool
    exit_code: Optional[int] = None
    timed_out: bool = False
    cancelled: bool = False
    unavailable: bool = False
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    duration_s: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def log(self) -> str:
        return (self.stdout + ("\n" + self.stderr if self.stderr else "")).strip()


class SandboxClient:
    def __init__(self, url: str = "", token_file: str = ""):
        s = settings()
        self.url = (url or s.sandbox_url).rstrip("/")
        self.token_file = Path(token_file or s.sandbox_token_file)

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def _token(self) -> str:
        try:
            return self.token_file.read_text(encoding="utf-8").strip()
        except OSError:
            raise SandboxUnavailable(f"Sandbox token file {self.token_file} is not readable.") from None

    def _call(self, method: str, path: str, body: Optional[dict[str, Any]] = None, timeout: float = 30) -> dict[str, Any]:
        if not self.configured:
            raise SandboxUnavailable("No sandbox is configured (SAVOIR_SEO_SANDBOX_URL).")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token()}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed internal URL)
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read()).get("error", "")
            except ValueError:
                detail = ""
            if exc.code == 400:
                return {"ok": False, "rejected": True, "error": detail or "rejected"}
            raise SandboxUnavailable(f"Sandbox returned HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise SandboxUnavailable(f"Sandbox not reachable: {exc}") from None

    def status(self) -> dict[str, Any]:
        return self._call("GET", "/status", timeout=10)

    def cancel(self, job_id: int) -> None:
        try:
            self._call("POST", "/cancel", {"job_id": job_id}, timeout=10)
        except SandboxUnavailable:
            pass

    def forget(self, job_id: int) -> None:
        try:
            self._call("POST", "/forget", {"job_id": job_id}, timeout=10)
        except SandboxUnavailable:
            pass

    def run(self, project_id: int, job_id: int, step: str, *, timeout_s: int, preset: str = "", prompt: str = "",
            model: str = "", budget_usd: float = 5.0, cancelled: Callable[[], bool] = lambda: False) -> StepResult:
        body: dict[str, Any] = {"project_id": project_id, "job_id": job_id, "step": step,
                                "timeout_s": max(10, min(int(timeout_s), 3600))}
        if step == "ai":
            body.update(prompt=prompt, budget_usd=budget_usd)
            if model:
                body["model"] = model
        else:
            body["preset"] = preset
        box: dict[str, Any] = {}

        def call() -> None:
            try:
                box["out"] = self._call("POST", "/run", body, timeout=body["timeout_s"] + 120)
            except SandboxUnavailable as exc:
                box["err"] = exc

        t = threading.Thread(target=call, daemon=True)
        t.start()
        cancel_sent = False
        while t.is_alive():
            t.join(2)
            if not cancel_sent and t.is_alive() and cancelled():
                self.cancel(job_id)
                cancel_sent = True
        if "err" in box:
            raise box["err"]
        out = box.get("out") or {}
        return StepResult(ok=bool(out.get("ok")), exit_code=out.get("exit_code"), timed_out=bool(out.get("timed_out")),
                          cancelled=bool(out.get("cancelled")) or cancel_sent, unavailable=bool(out.get("unavailable")),
                          stdout=str(out.get("stdout") or ""), stderr=str(out.get("stderr") or ""),
                          error=str(out.get("error") or ""), duration_s=float(out.get("duration_s") or 0), raw=out)
