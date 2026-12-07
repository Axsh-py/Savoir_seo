"""Report envelopes pass the upstream validation gate; HTML/XLSX export through google_report.py."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from savoir_dashboard.engine import audit, report

REPO = Path(__file__).resolve().parents[2]


def _result():
    findings = []
    fb = audit.FindingBuilder("https://www.example.com")
    fb.add("canonical-wrong-host", "https://www.example.com/", severity="High", message="Canonical points to staging.",
           source="raw", observed={"canonical": "https://staging.example.com/"})
    fb.add("missing-meta-description", "https://www.example.com/about", severity="Medium", message="No description.",
           source="raw", observed=None)
    findings = fb.result()
    return {"url": "https://www.example.com/", "expected_origin": "https://www.example.com", "mode": "site", "stack": "react-router",
            "stack_evidence": "data-discover", "checked_urls": [{"url": "https://www.example.com/", "status": 200}],
            "findings": findings, "scores": audit.score(findings), "metrics": {}, "data_sources": ["crawl_site"],
            "limits": {"pages_crawled": 2, "max_pages": 25, "truncated": False,
                       "unavailable": [{"metric": "PageSpeed Insights / Core Web Vitals", "reason": "No key"}]}}


def test_envelope_passes_validation_gate():
    sys.path.insert(0, str(REPO / "scripts"))
    from validate_audit_data import validate_audit_data

    env = report.build_envelope({"name": "Example", "base_url": "https://www.example.com/"}, {"date": "2026-12-03"}, _result(), [])
    outcome = validate_audit_data(env)
    errors = outcome.get("errors") if isinstance(outcome, dict) else outcome
    assert not errors, errors
    assert env["meta"]["prepared_by"] == "Savoir SEO"
    assert any("PageSpeed" in str(x) for x in env.get("limitations", []))


@pytest.mark.parametrize("fmt", ["html", "xlsx"])
def test_export(tmp_path, fmt):
    path = report.generate({"name": "Example", "base_url": "https://www.example.com/"}, {"date": "2026-12-03"}, _result(),
                           fmt, tmp_path, [])
    assert path.is_file() and path.stat().st_size > 2000
    if fmt == "html":
        text = path.read_text(encoding="utf-8")
        assert "Savoir SEO" in text and "Claude SEO" not in text
