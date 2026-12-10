"""Minimal Docker Engine API client over the Unix socket (standard library only).

Only the sandbox launcher (``sandboxd``) uses it. The web app and the worker never
have Docker access.
"""

from __future__ import annotations

import http.client
import json
import socket
import struct
from typing import Any, Optional
from urllib.parse import quote, urlencode

API = "/v1.45"  # VolumeOptions.Subpath needs API 1.45 (Docker Engine 26+)


class DockerError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"Docker API {status}: {message}")
        self.status = status


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: Optional[float]):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class DockerAPI:
    def __init__(self, socket_path: str = "/var/run/docker.sock", timeout: float = 60):
        self.socket_path = socket_path
        self.timeout = timeout

    def _request(self, method: str, path: str, body: Any = None, *, timeout: Optional[float] = None,
                 ok: tuple[int, ...] = (200, 201, 204), raw_body: bytes | None = None,
                 content_type: str = "application/json") -> bytes:
        conn = _UnixConnection(self.socket_path, timeout if timeout is not None else self.timeout)
        try:
            headers = {}
            data = None
            if raw_body is not None:
                data, headers["Content-Type"] = raw_body, content_type
            elif body is not None:
                data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
            conn.request(method, API + path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read()
            if resp.status not in ok:
                try:
                    msg = json.loads(payload).get("message", "")
                except ValueError:
                    msg = payload[:300].decode("utf-8", "replace")
                raise DockerError(resp.status, msg)
            return payload
        finally:
            conn.close()

    def _json(self, method: str, path: str, body: Any = None, **kw: Any) -> Any:
        payload = self._request(method, path, body, **kw)
        return json.loads(payload) if payload else None

    # --- daemon -----------------------------------------------------------
    def version(self) -> dict[str, Any]:
        return self._json("GET", "/version")

    def image_exists(self, image: str) -> bool:
        return self.image_id(image) is not None

    def image_id(self, image: str) -> Optional[str]:
        """The image's content id (sha256:...), or None when the image is missing."""
        try:
            return str(self._json("GET", f"/images/{quote(image, safe='')}/json").get("Id") or "") or None
        except DockerError as exc:
            if exc.status == 404:
                return None
            raise

    def volume_exists(self, name: str) -> bool:
        try:
            self._json("GET", f"/volumes/{quote(name, safe='')}")
            return True
        except DockerError as exc:
            if exc.status == 404:
                return False
            raise

    def ensure_network(self, name: str, labels: dict[str, str]) -> None:
        """A bridge network where sandbox containers cannot reach each other (ICC off)."""
        try:
            self._json("GET", f"/networks/{quote(name, safe='')}")
            return
        except DockerError as exc:
            if exc.status != 404:
                raise
        self._json("POST", "/networks/create", {
            "Name": name, "Driver": "bridge", "Internal": False, "Attachable": False, "Labels": labels,
            "Options": {"com.docker.network.bridge.enable_icc": "false"},
        })

    # --- containers -------------------------------------------------------
    def create(self, name: str, spec: dict[str, Any]) -> str:
        out = self._json("POST", f"/containers/create?{urlencode({'name': name})}", spec)
        return out["Id"]

    def start(self, cid: str) -> None:
        self._request("POST", f"/containers/{cid}/start", ok=(204, 304))

    def wait(self, cid: str, timeout: float) -> int:
        """Block until the container exits. Raises TimeoutError (socket timeout) after ``timeout``."""
        try:
            out = self._json("POST", f"/containers/{cid}/wait", timeout=timeout)
        except (socket.timeout, TimeoutError):
            raise TimeoutError from None
        return int(out.get("StatusCode", -1))

    def kill(self, cid: str) -> None:
        try:
            self._request("POST", f"/containers/{cid}/kill", ok=(204, 304, 409))
        except DockerError as exc:
            if exc.status != 404:
                raise

    def remove(self, cid: str) -> None:
        try:
            self._request("DELETE", f"/containers/{cid}?force=1&v=1", ok=(204, 404))
        except DockerError as exc:
            if exc.status != 404:
                raise

    def list(self, labels: dict[str, str]) -> list[dict[str, Any]]:
        filters = json.dumps({"label": [f"{k}={v}" for k, v in labels.items()]})
        return self._json("GET", f"/containers/json?{urlencode({'all': '1', 'filters': filters})}")

    def logs(self, cid: str, *, stdout: bool = True, stderr: bool = True, limit: int = 2_000_000) -> str:
        """Container output (non-TTY multiplexed stream), at most ``limit`` bytes from the end."""
        q = urlencode({"stdout": int(stdout), "stderr": int(stderr), "follow": 0})
        raw = self._request("GET", f"/containers/{cid}/logs?{q}")
        return demux(raw)[-limit:]


def demux(raw: bytes) -> str:
    """Decode Docker's 8-byte-header log frames into text."""
    out, i = [], 0
    while i + 8 <= len(raw):
        _stream, size = raw[i], struct.unpack(">I", raw[i + 4:i + 8])[0]
        out.append(raw[i + 8:i + 8 + size])
        i += 8 + size
    if i < len(raw):  # not multiplexed (TTY) or truncated
        out.append(raw[i:])
    return b"".join(out).decode("utf-8", "replace")
