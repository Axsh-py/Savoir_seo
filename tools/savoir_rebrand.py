#!/usr/bin/env python3
"""Apply the Savoir SEO rename to an upstream claude-seo checkout.

Re-runnable and idempotent: run it after merging a new upstream release so the
project-owned names stay consistent. It rewrites only project-owned branding:

    Claude SEO        -> Savoir SEO          (user-visible product name)
    claude-seo        -> savoir-seo          (package, plugin, launcher, paths)
    CLAUDE_SEO_*      -> SAVOIR_SEO_*        (environment variables)
    claude_seo        -> savoir_seo
    ClaudeSEO         -> SavoirSEO           (crawler User-Agent token)

Never rewritten (legal notices, upstream history, third-party identifiers):

    LICENSE, every LICENSE.txt, NOTICE.md, CHANGELOG.md history,
    CONTRIBUTORS.md, docs/upstream/*, docs/COMMUNITY-INTEGRATIONS.md
    (third-party repos named claude-seo-*), tests/fixtures/* (captured data),
    and Claude Code's own identifiers (CLAUDE_PLUGIN_ROOT, .claude/, claude-code).

Usage:
    python tools/savoir_rebrand.py --check     # list remaining stale names, exit 1 if any
    python tools/savoir_rebrand.py --apply     # rewrite files in place
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

UPSTREAM_URL = "https://github.com/AgriciDaniel/claude-seo"

EXCLUDE_EXACT = {
    "LICENSE",
    "NOTICE.md",
    "CHANGELOG.md",
    "CONTRIBUTORS.md",
    "CITATION.cff",
    "docs/COMMUNITY-INTEGRATIONS.md",
    "tools/savoir_rebrand.py",
    "tests/test_savoir_branding.py",
    "release.json",  # records the upstream name, URL and commit on purpose
}
EXCLUDE_PREFIXES = (
    "docs/upstream/", "tests/fixtures/", "testsites/", "dashboard/",
    "skills/seo-flow/references/",  # hash-locked FLOW library (CC BY 4.0, third party)
)
EXCLUDE_SUFFIXES = (
    "LICENSE.txt",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2",
    ".ttf", ".zip", ".gz", ".mp4", ".lock",
)

# Ordered: specific before generic.
REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    # Third-party community repos keep their names.
    (re.compile(r"claude-seo-(cloro|goanyapi|proxlane)"), r"__KEEP_COMMUNITY_\1__"),
    (re.compile(r"https://github\.com/AgriciDaniel/claude-seo(?:\.git)?"), "__SAVOIR_RELEASE_REPO__"),
    (re.compile(r"https://claude-seo\.md[^\s)\"'<>]*"), "__SAVOIR_RELEASE_REPO__"),
    (re.compile(r"\bagricidaniel-claude-seo\b"), "savoir-seo"),
    (re.compile(r"Claude SEO"), "Savoir SEO"),
    (re.compile(r"Claude-SEO"), "Savoir-SEO"),
    (re.compile(r"CLAUDE-SEO"), "SAVOIR-SEO"),
    (re.compile(r"ClaudeSEO"), "SavoirSEO"),
    (re.compile(r"CLAUDE_SEO"), "SAVOIR_SEO"),
    (re.compile(r"claude_seo"), "savoir_seo"),
    (re.compile(r"claude-seo"), "savoir-seo"),
    (re.compile(r"\bclaude seo\b"), "savoir seo"),
    (re.compile(r"__KEEP_COMMUNITY_(\w+)__"), r"claude-seo-\1"),
]

STALE = re.compile(
    r"Claude SEO|claude-seo(?!-(?:cloro|goanyapi|proxlane))|CLAUDE_SEO|claude_seo|ClaudeSEO|"
    r"AgriciDaniel/claude-seo|claude-seo\.md|__SAVOIR_RELEASE_REPO__",
)


# Lines that credit the upstream project on purpose (fork notice, upstream remote,
# package metadata). They are neither rewritten nor reported as stale.
ATTRIBUTION = re.compile(
    r"fork of the MIT-licensed|Based on claude-seo|^\s*Upstream\s*=|`upstream`|upstream claude-seo|"
    r"claude-seo \d+\.\d+\.\d+ \(MIT\)",
)


def release_repo() -> str:
    """The configured Savoir release repository URL, or '' when not configured."""
    cfg = ROOT / "release.json"
    if cfg.is_file():
        return str(json.loads(cfg.read_text(encoding="utf-8")).get("repo_url") or "")
    return ""


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True, capture_output=True
    ).stdout.decode("utf-8")
    return [p for p in out.split("\0") if p]


def eligible(rel: str) -> bool:
    if rel in EXCLUDE_EXACT or rel.startswith(EXCLUDE_PREFIXES):
        return False
    return not rel.endswith(EXCLUDE_SUFFIXES)


def rewrite(text: str, repo: str) -> str:
    out = []
    for line in text.splitlines(keepends=True):
        if not ATTRIBUTION.search(line):
            for pattern, repl in REPLACEMENTS:
                line = pattern.sub(repl, line)
            if repo:
                line = line.replace("__SAVOIR_RELEASE_REPO__", repo.rstrip("/"))
        out.append(line)
    return "".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    repo = release_repo()
    changed: list[str] = []
    stale: list[str] = []
    for rel in tracked_files():
        path = ROOT / rel
        if not path.is_file() or not eligible(rel):
            continue
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if args.apply:
            new = rewrite(text, repo)
            if new != text:
                path.write_bytes(new.encode("utf-8"))
                changed.append(rel)
        else:
            for n, line in enumerate(text.splitlines(), 1):
                if STALE.search(line) and not ATTRIBUTION.search(line):
                    stale.append(f"{rel}:{n}: {line.strip()[:160]}")
    if args.apply:
        print(json.dumps({"changed_files": len(changed), "files": changed}, indent=2))
        return 0
    print("\n".join(stale) if stale else "No stale upstream branding found.")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
