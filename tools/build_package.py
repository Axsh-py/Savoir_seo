"""Build the installable Savoir SEO release package (savoir-seo-<version>.zip).

The package is the repository content that installers, the dashboard and the
Docker build need, under a top-level `savoir-seo-<version>/` folder, plus a
SHA-256 manifest. Excluded: VCS metadata, node_modules, build output, caches,
runtime data, local secrets (.env, keys, tokens) and archives.

    python tools/build_package.py [--out dist]

After building, the archive is scanned for secret-like files and stale branding;
the build fails if either is found.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import savoir_rebrand  # noqa: E402

EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", ".savoir-seo-data",
                ".react-router", "build", "dist", ".venv", "venv", ".mypy_cache"}
EXCLUDE_GLOBS = ["*.pyc", "*.zip", "*.tgz", "*.log", ".env", ".env.*", "*.pem", "*.key", "client_secret*.json",
                 "service_account*.json", "oauth-token.json", ".secret_key", "*.sqlite3", "*.sqlite3-*"]
KEEP = {".env.example"}
SECRET_SHAPES = re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{35}|"
                           r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


def files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                         check=True, capture_output=True).stdout.decode("utf-8")
    picked = []
    for rel in sorted(p for p in out.split("\0") if p):
        parts = Path(rel).parts
        name = parts[-1]
        if any(d in EXCLUDE_DIRS for d in parts[:-1]):
            continue
        if name not in KEEP and any(fnmatch.fnmatch(name, g) for g in EXCLUDE_GLOBS):
            continue
        if (ROOT / rel).is_file():
            picked.append(Path(rel))
    return picked


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "dist"))
    args = ap.parse_args()
    release = json.loads((ROOT / "release.json").read_text(encoding="utf-8"))
    version = release["version"]
    top = f"savoir-seo-{version}"
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{top}.zip"
    manifest: dict[str, str] = {}
    problems: list[str] = []
    stale: list[str] = []
    picked = files()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in picked:
            data = (ROOT / rel).read_bytes()
            posix = rel.as_posix()
            manifest[posix] = hashlib.sha256(data).hexdigest()
            info = zipfile.ZipInfo(f"{top}/{posix}", date_time=(2026, 12, 3, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            # Keep the executable bit for launchers and shell scripts.
            info.external_attr = (0o755 if posix.endswith((".sh",)) or posix == "scripts/savoir-seo" else 0o644) << 16
            zf.writestr(info, data)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if SECRET_SHAPES.search(text) and not posix.startswith(("tests/", "dashboard/tests/")):
                problems.append(f"secret-like value in {posix}")
            if savoir_rebrand.eligible(posix):
                for n, line in enumerate(text.splitlines(), 1):
                    if savoir_rebrand.STALE.search(line) and not savoir_rebrand.ATTRIBUTION.search(line):
                        stale.append(f"{posix}:{n}")
        zf.writestr(f"{top}/PACKAGE-MANIFEST.json", json.dumps(
            {"product": release["product"], "version": version, "files": manifest}, indent=1, sort_keys=True))
    report = {"package": str(target), "files": len(manifest), "bytes": target.stat().st_size,
              "sha256": hashlib.sha256(target.read_bytes()).hexdigest(), "secret_findings": problems,
              "stale_branding": stale[:50]}
    print(json.dumps(report, indent=2))
    if problems or stale:
        target.unlink()
        print("Package rejected.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
