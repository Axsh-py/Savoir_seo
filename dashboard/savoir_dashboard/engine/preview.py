"""Loopback static server for build output (fix previews and local test sites).

Resolves /path to path, path/index.html or path.html inside the root, returns
a real 404 for anything else (no SPA fallback, so broken links stay visible),
never lists directories and never serves outside the root.

    python -m savoir_dashboard.engine.preview --dir build/client --port 4810
"""

from __future__ import annotations

import argparse
import mimetypes
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote, urlsplit

mimetypes.add_type("application/xml", ".xml")
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("image/webp", ".webp")


def resolve(root: Path, raw_path: str) -> Path | None:
    path = unquote(urlsplit(raw_path).path or "/")
    rel = path.lstrip("/")
    candidates = [rel, f"{rel.rstrip('/')}/index.html" if rel else "index.html", f"{rel.rstrip('/')}.html"]
    root = root.resolve()
    for cand in candidates:
        if not cand:
            continue
        target = (root / cand).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            return None
        if target.is_file() and not target.name.startswith("__spa-fallback"):
            return target
    return None


def make_handler(root: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SavoirSEOPreview/1.0"

        def log_message(self, *_args) -> None:  # quiet
            return

        def _send(self, head_only: bool) -> None:
            target = resolve(root, self.path)
            if target is None:
                custom = root / "404.html"
                body = custom.read_bytes() if custom.is_file() else b"<!doctype html><title>Not found</title><h1>404 Not Found</h1>"
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return
            body = target.read_bytes()
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in {"application/xml", "text/javascript"}:
                ctype += "; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            self._send(False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._send(True)

    return Handler


@contextmanager
def serve(root: Path, host: str = "127.0.0.1", port: int = 0) -> Iterator[str]:
    """Serve ``root`` on a loopback port in a background thread; yields the origin."""
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("preview servers bind to loopback only")
    server = ThreadingHTTPServer((host, port), make_handler(Path(root)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve static build output on loopback.")
    parser.add_argument("--dir", required=True)
    parser.add_argument("--port", type=int, default=4810)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(Path(args.dir)))
    print(f"Serving {args.dir} on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
