"""Create a standalone git repository from a bundled test site.

The dashboard's Audit + Fix workflow clones a git repository, so the local fix
target must be one. This copies testsites/<name> (without node_modules or
build output) into DEST, commits it on `main`, and prints the repository path
to use as the project's git connection.

    python tools/make_testsite_repo.py DEST [--site savoir-demo-rr] [--force]
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {"node_modules", "build", ".react-router", ".git", ".cache", "dist"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dest")
    ap.add_argument("--site", default="savoir-demo-rr")
    ap.add_argument("--force", action="store_true", help="Replace DEST if it exists")
    args = ap.parse_args()
    src = ROOT / "testsites" / args.site
    if not (src / "package.json").is_file():
        print(f"Unknown test site: {src}", file=sys.stderr)
        return 2
    dest = Path(args.dest).resolve()
    if dest.exists():
        if not args.force:
            print(f"{dest} exists; pass --force to replace it.", file=sys.stderr)
            return 2
        shutil.rmtree(dest)
    shutil.copytree(src, dest, ignore=lambda d, names: [n for n in names if n in SKIP])

    def git(*a: str) -> None:
        subprocess.run(["git", *a], cwd=dest, check=True, stdout=subprocess.DEVNULL)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("-c", "user.name=Savoir SEO test", "-c", "user.email=test@savoir-seo.invalid", "commit", "-q", "-m",
        f"Test site {args.site} (seeded SEO defects)")
    print(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
