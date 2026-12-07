"""Savoir SEO branding gate: no stale upstream product names outside legal notices and attribution."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_no_stale_upstream_branding() -> None:
    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "savoir_rebrand.py"), "--check"],
                          cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stdout[-4000:]


def test_rename_is_idempotent() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    import savoir_rebrand

    sample = "Claude SEO uses CLAUDE_SEO_LOCAL_TARGETS; run scripts/claude-seo; see claude-seo-cloro"
    once = savoir_rebrand.rewrite(sample, "")
    assert once == "Savoir SEO uses SAVOIR_SEO_LOCAL_TARGETS; run scripts/savoir-seo; see claude-seo-cloro"
    assert savoir_rebrand.rewrite(once, "") == once
    credit = "Savoir SEO is a fork of the MIT-licensed claude-seo project"
    assert savoir_rebrand.rewrite(credit, "") == credit


def test_manifests_and_legal_notices() -> None:
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin["name"] == "savoir-seo"
    release = json.loads((ROOT / "release.json").read_text(encoding="utf-8"))
    assert release["product"] == "Savoir SEO" and release["version"] == plugin["version"]
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text and "agricidaniel" in license_text.lower(), "upstream MIT notice must be preserved"
    notice = (ROOT / "NOTICE.md").read_text(encoding="utf-8")
    assert "claude-seo" in notice and release["upstream"]["commit"] in notice
    assert (ROOT / "scripts" / "savoir-seo").is_file() and not (ROOT / "scripts" / "claude-seo").exists()


def test_wordmark_palette() -> None:
    svg = (ROOT / "assets" / "savoir-seo-wordmark.svg").read_text(encoding="utf-8").lower()
    for colour in ("#0d0d0c", "#f4efe4", "#a8925f"):
        assert colour in svg
