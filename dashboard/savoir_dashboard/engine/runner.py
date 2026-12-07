"""Subprocess entry point for audits and re-checks.

The worker runs every crawl in a child process so a hung network call or a
crashed parser cannot take the worker down, the time limit is enforced by
killing the process, and the url_safety local-target allowlist applies to
this one job only.

    python -m savoir_dashboard.engine.runner audit   --input job.json --output result.json
    python -m savoir_dashboard.engine.runner recheck --input job.json --output result.json

Progress is printed to stdout as JSON lines: {"progress": 0.4, "stage": "...", "message": "..."}.
A failure the user can act on exits 2 with {"error": "..."} as the last line.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from pathlib import Path


def _emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _progress(fraction: float, stage: str, message: str) -> None:
    _emit({"progress": round(max(0.0, min(1.0, fraction)), 3), "stage": stage, "message": message[:300]})


def _write(path: str, data: dict) -> None:
    Path(path).write_text(json.dumps(data, ensure_ascii=False, default=str), encoding="utf-8")


def cmd_audit(payload: dict, output: str) -> int:
    from .audit import AuditOptions, run_audit

    opts = AuditOptions(**payload["options"])
    result = run_audit(opts, progress=_progress)
    _write(output, result)
    _progress(1.0, "done", f"{len(result['findings'])} finding(s)")
    return 0


def cmd_recheck(payload: dict, output: str) -> int:
    """Serve a build directory on loopback and run the same audit against it."""
    from .audit import AuditOptions, MappedFetcher, run_audit
    from .preview import serve

    build_dir = Path(payload["build_dir"])
    if not build_dir.is_dir():
        _emit({"error": f"Build output directory not found: {build_dir.name}"})
        return 2
    opts = AuditOptions(**payload["options"])
    opts.render = False
    opts.transport = False
    opts.pagespeed_key = ""
    with serve(build_dir) as preview_origin:
        fetcher = MappedFetcher(opts.expected_origin, preview_origin, opts.timeout, time.monotonic() + opts.budget_s)
        result = run_audit(opts, fetcher=fetcher, progress=_progress)
    result["preview"] = {"build_dir": str(build_dir), "served_as": opts.expected_origin}
    _write(output, result)
    _progress(1.0, "done", f"{len(result['findings'])} finding(s) on the build output")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["audit", "recheck"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    from .audit import AuditError

    try:
        if args.command == "audit":
            return cmd_audit(payload, args.output)
        return cmd_recheck(payload, args.output)
    except AuditError as exc:
        _emit({"error": str(exc)})
        return 2
    except Exception as exc:  # unexpected: keep the type, never a secret-bearing repr
        _emit({"error": f"Internal error in the audit engine: {type(exc).__name__}: {str(exc)[:300]}",
               "trace": traceback.format_exc()[-2000:]})
        return 3


if __name__ == "__main__":
    sys.exit(main())
