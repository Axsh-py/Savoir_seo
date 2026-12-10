"""Regression tests for the upstream-parity fixes (audit problems found on savoirproperties.com).

Each test names the audit problem it guards against:
- empty/short-page claims contradicted by the rendered page,
- internal-link claims contradicted by the crawl link graph,
- JavaScript-dependency claims widened to pages that do not depend on JavaScript,
- the missed click-to-call number typo,
- a found quote presented as a verified conclusion,
- duplicate findings with inconsistent severity,
- token totals that did not add up (usage against a test endpoint in the same ledger).
"""
from __future__ import annotations

from bs4 import BeautifulSoup
from savoir_dashboard import config, db, worker
from savoir_dashboard.engine import agents, audit, evidence

U1, U2, U3 = "https://example.com/", "https://example.com/a", "https://example.com/b"


def _finding(title, message, urls, issue_type, severity="High", agent="seo-content", quote_status="verified"):
    return {"agent": agent, "title": title, "message": message, "urls": list(urls), "severity": severity,
            "evidence": {"issue_type": issue_type, "confidence": "high", "evidence_status": quote_status,
                         "items": [{"url": u, "quote": "x", "observed": "", "verified": "text"} for u in urls]}}


MEASURED = {
    U1: {"raw_words": 0, "rendered_words": 1200, "js_dependent": True, "inlinks_from_crawled_pages": 9,
         "rendered_outgoing": 40, "raw_outgoing": 0},
    U2: {"raw_words": 800, "rendered_words": 820, "js_dependent": False, "inlinks_from_crawled_pages": 5,
         "rendered_outgoing": 30, "raw_outgoing": 30},
    U3: {"raw_words": 20, "rendered_words": 60, "js_dependent": False, "inlinks_from_crawled_pages": 0,
         "rendered_outgoing": 2, "raw_outgoing": 2},
}


# --- empty / short pages ---------------------------------------------------------------------

def test_empty_claim_dropped_when_rendered_page_has_content():
    f = _finding("Page is empty", "The page has zero content and is thin.", [U1], "thin-content")
    assert agents.check_against_measurements(f, MEASURED) is None


def test_empty_claim_kept_only_for_really_thin_pages():
    f = _finding("Thin pages", "These pages have thin content.", [U1, U3], "thin-content")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["urls"] == [U3]
    mc = out["evidence"]["measured_check"]
    assert list(mc["contradicted"]) == [U1] and mc["supported"] == [U3]
    assert out["evidence"]["conclusion"] == "checked"


def test_empty_claim_about_raw_html_is_judged_as_javascript_dependency():
    f = _finding("Empty without JavaScript", "The raw HTML is empty; content is client-side only.", [U1, U2], "thin-content")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["urls"] == [U1] and out["evidence"]["measured_check"]["claim"] == "depends on JavaScript"


def test_unrendered_page_is_unmeasured_not_confirmed():
    f = _finding("Thin page", "This page has thin content.", ["https://example.com/x"], "thin-content")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["urls"] == ["https://example.com/x"]
    assert out["evidence"]["conclusion"] == "not_checked"
    assert out["evidence"]["measured_check"]["unmeasured"] == ["https://example.com/x"]


# --- internal links ---------------------------------------------------------------------------

def test_no_internal_links_claim_contradicted_by_link_graph():
    f = _finding("No internal links", "These pages have no internal links (internal_count 0).", [U1, U2], "internal-linking")
    assert agents.check_against_measurements(f, MEASURED) is None


def test_orphan_claim_supported_by_link_graph():
    f = _finding("Orphan page", "This page is an orphan with no internal links pointing to it.", [U2, U3], "internal-linking")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["urls"] == [U3] and out["evidence"]["conclusion"] == "checked"


def test_evidence_renames_outgoing_link_count():
    html = "<html><body><a href='/a'>a</a><a href='/b'>b</a><a href='https://other.org/'>x</a></body></html>"
    links = evidence.page_facts(html, U1, "https://example.com")["links"]
    assert links["outgoing_internal_links"] == 2 and "internal_count" not in links

# --- JavaScript dependency --------------------------------------------------------------------

def test_js_claim_narrowed_to_js_dependent_pages():
    f = _finding("Content needs JavaScript", "Main content renders client-side.", [U1, U2, U3], "javascript-rendering")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["urls"] == [U1]
    assert set(out["evidence"]["measured_check"]["contradicted"]) == {U2, U3}
    assert all(i["url"] == U1 for i in out["evidence"]["items"])


def test_normalize_records_contradicted_claims_as_notes():
    bundle = {"pages": [{"url": U2, "measured": MEASURED[U2], "text": "Example page text"}], "site": {}}
    content = {"findings": [{"title": "Site requires JavaScript", "message": "Content is rendered client-side.",
                             "severity": "High", "confidence": "high", "issue_type": "javascript-rendering",
                             "kind": "issue", "category": "Technical SEO", "recommendation": "SSR",
                             "urls": [U2], "evidence": [{"url": U2, "quote": "", "observation": "rendered words"}]}],
               "notes": []}
    found_notes = agents.normalize_findings("seo-technical", content, "https://example.com", bundle, "gpt-test")
    found, notes = found_notes[0], found_notes[2]
    assert found == []
    assert any(n.get("kind") == "contradicted" for n in notes)


# --- click-to-call number typo ----------------------------------------------------------------

def _tel(html):
    return audit.phone_link_checks(BeautifulSoup(html, "lxml"))


def test_tel_typo_flagged():
    out = _tel('<p>Call +971 50 507 4686</p><a href="tel:+71505074686">Call us</a>')
    assert out and out[0]["href"] == "tel:+71505074686"


def test_tel_matching_formats_not_flagged():
    assert _tel('<p>Call +971 50 507 4686</p><a href="tel:+971505074686">Call</a>') == []
    assert _tel('<p>Call 050 507 4686</p><a href="tel:+971505074686">Call</a>') == []
    assert _tel('<p>Call 00971 50 507 4686</p><a href="tel:+971505074686">Call</a>') == []
    assert _tel('<a href="tel:+971505074686">+971 50 507 4686</a>') == []
    assert _tel('<p>Fax +44 20 7946 0000</p><a href="tel:+971505074686">Call</a>') == []


def test_tel_mismatch_is_a_page_check():
    html = '<html><head><title>t</title></head><body><p>+971 50 507 4686</p><a href="tel:+71505074686">c</a></body></html>'
    ids = [c["id"] for c in audit.savoir_page_checks(html, U1, "https://example.com")]
    assert "tel-link-mismatch" in ids


# --- quote check versus conclusion ------------------------------------------------------------

def test_found_quote_is_not_a_checked_conclusion():
    f = _finding("Weak E-E-A-T", "Claims have no sources.", [U2], "eeat")
    out = agents.check_against_measurements(f, MEASURED)
    assert out["evidence"]["evidence_status"] == "verified"
    assert out["evidence"]["conclusion"] == "not_checked"


# --- duplicates and severity ------------------------------------------------------------------

def test_duplicates_merge_and_take_python_severity():
    it = next(k for k, v in agents.ISSUE_TYPES.items() if v)
    check = agents.ISSUE_TYPES[it][0]
    group = [_finding("A", "a", [U1], it, severity="Critical", agent="seo-technical"),
             _finding("B", "b", [U2], it, severity="Low", agent="seo-geo"),
             _finding("C", "c", [U1], it, severity="Low", agent="seo-content")]
    for f in group:
        f["evidence"]["conclusion"] = "not_checked"
    merged = agents.merge_findings(group, {check: "Medium"})
    assert len(merged) == 1
    m = merged[0]
    assert m["severity"] == "Medium"
    assert "Python check" in m["evidence"]["severity_source"]
    assert m["evidence"]["conclusion"] == "confirmed_by_python"
    assert set(m["evidence"]["agents"]) == {"seo-technical", "seo-geo", "seo-content"}


def test_duplicates_without_python_check_use_majority_severity():
    group = [_finding("A", "a", [U1], "eeat", severity="Critical", agent="x"),
             _finding("B", "b", [U1], "eeat", severity="Low", agent="y"),
             _finding("C", "c", [U1], "eeat", severity="Low", agent="z")]
    merged = agents.merge_findings(group, {})
    assert len(merged) == 1 and merged[0]["severity"] == "Low"
    assert merged[0]["evidence"]["severity_source"] == "majority of reporting agents"


# --- token accounting -------------------------------------------------------------------------

def test_usage_ledger_separates_api_hosts(env, monkeypatch):
    monkeypatch.setenv("SAVOIR_SEO_OPENAI_BASE_URL", "http://127.0.0.1:9/v1")
    config.reset_settings()
    worker._daily_add(100)
    monkeypatch.setenv("SAVOIR_SEO_OPENAI_BASE_URL", "https://api.openai.com/v1")
    config.reset_settings()
    worker._daily_add(250)
    conn = db.connect()
    try:
        rep = worker.usage_report(conn)
    finally:
        conn.close()
    (day,) = rep["days"].values()
    assert day["total"] == 350
    assert day["by_host"] == {"127.0.0.1": 100, "api.openai.com": 250}
    assert day["unattributed"] == 0


# --- upstream tools ---------------------------------------------------------------------------

def test_tool_failure_is_recorded_not_passed(monkeypatch):
    import sys
    import types

    broken = types.ModuleType("agentic_check")

    def boom(url):
        raise RuntimeError("network down")

    broken.audit = boom
    monkeypatch.setitem(sys.modules, "agentic_check", broken)
    html = "<html><head><title>T</title></head><body><p>" + "word " * 60 + "</p></body></html>"
    out = evidence.run_tools(U1, {U1: html}, {}, {})
    assert out["tools"]["agentic_check"].startswith("failed: RuntimeError")
    assert "agentic_check" not in {k for k in out if k != "tools"}
    assert out["tools"]["content_quality"] == "ok"


# --- Python confirmation needs the same pages (live run 8: a phone finding "confirmed" by URL checks) --

def test_python_confirmation_requires_shared_url():
    group = [_finding("Weak inlinking", "Country pages have weak internal inlinking.", [U3], "internal-linking", agent="seo-local")]
    group[0]["evidence"]["conclusion"] = "not_checked"
    merged = agents.merge_findings(group, {"generic-anchor-text": {"severity": "Low", "urls": [U1, U2]}})
    assert merged[0]["evidence"]["python_checks"] == []
    assert merged[0]["evidence"]["conclusion"] == "not_checked"
    assert merged[0]["severity"] == "High"


def test_site_level_python_check_confirms_without_shared_url():
    group = [_finding("No robots.txt", "robots.txt returns 404.", [U1], "robots-txt", severity="Medium", agent="seo-agentic")]
    merged = agents.merge_findings(group, {"robots-missing": {"severity": "Low", "urls": ["https://example.com/robots.txt"]}})
    assert merged[0]["evidence"]["python_checks"] == ["robots-missing"]
    assert merged[0]["severity"] == "Low" and merged[0]["evidence"]["conclusion"] == "confirmed_by_python"


def test_phone_findings_merge_and_link_to_tel_check():
    group = [_finding("tel mismatch", "Call link dials another number.", [U1, U2], "phone-link", agent="seo-technical"),
             _finding("Click-to-call differs", "tel: link differs.", [U2], "phone-link", severity="Medium", agent="seo-geo")]
    merged = agents.merge_findings(group, {"tel-link-mismatch": {"severity": "High", "urls": [U1, U2, U3]},
                                           "url-has-parameters": {"severity": "Medium", "urls": [U2]}})
    assert len(merged) == 1
    assert merged[0]["evidence"]["python_checks"] == ["tel-link-mismatch"]
    assert merged[0]["severity"] == "High"


# --- raw-only thin / no-H1 on JavaScript pages (live run 8: 10 thin URLs had content after rendering) --

def test_rendering_moves_raw_only_thin_pages_to_js_only_content(monkeypatch, tmp_path):
    """Run the audit with a fake renderer: /js is thin and has no H1 in the raw HTML but has both after
    JavaScript; /thin is thin either way. /js must leave thin-content and missing-h1."""
    import sys
    import types

    filler = " ".join(f"word{i}" for i in range(400))
    raw = {
        "https://example.com/": f"<html><head><title>Home page title here</title></head><body><h1>Home</h1><p>{filler}</p>"
                                "<a href='/js'>js</a> <a href='/thin'>thin</a></body></html>",
        "https://example.com/js": "<html><head><title>JS page title here</title></head><body><div id=app></div></body></html>",
        "https://example.com/thin": "<html><head><title>Thin page title here</title></head><body><h1>Thin</h1><p>short text</p></body></html>",
    }
    rendered = dict(raw)
    rendered["https://example.com/js"] = (f"<html><head><title>JS page title here</title></head><body><h1>Rendered</h1>"
                                          f"<p>{filler}</p></body></html>")

    def fake_render(url, mode="always", timeout_ms=0, extract_content=False):
        rw = len(BeautifulSoup(raw[url], "lxml").get_text(" ").split())
        nw = len(BeautifulSoup(rendered[url], "lxml").get_text(" ").split())
        sig = nw - rw >= 25 and (nw - rw) / max(nw, 1) >= 0.3
        return {"content": rendered[url], "headers": {}, "is_spa": sig,
                "js_gap": {"raw": {"words": rw, "links": 0}, "rendered": {"words": nw, "links": 0},
                           "significant": sig, "reasons": ["words"] if sig else []}}

    monkeypatch.setitem(sys.modules, "render_page", types.SimpleNamespace(render_page=fake_render))
    found = audit_findings_with_render(monkeypatch, raw)
    by = {f["check_id"]: f for f in found}
    assert "https://example.com/js" in by["js-only-content"]["urls"]
    assert "https://example.com/js" not in by.get("thin-content", {"urls": []})["urls"]
    assert "https://example.com/js" not in by.get("missing-h1", {"urls": []})["urls"]
    assert "https://example.com/thin" in by["thin-content"]["urls"]


def audit_findings_with_render(monkeypatch, raw):
    """Drive run_audit's crawl with a stub fetcher serving ``raw``."""
    class Stub(audit.RecordingFetcher):
        def __init__(self):
            self.responses = {}
            self.timeout = 5
            self.deadline = None

        def __call__(self, url, *a, **k):
            body = raw.get(url)
            res = {"url": url, "final_url": url, "status": 200 if body else 404,
                   "headers": {"content-type": "text/html"}, "body": (body or "").encode(), "error": None}
            self.responses[url] = res
            return res

    monkeypatch.setattr(audit.crawl_site, "_live_fetch", lambda url, *a, **k: Stub()(url))
    opts = audit.AuditOptions(url="https://example.com/", mode="site", max_pages=5, max_depth=2,
                              render=True, transport=False, render_pages=5)
    return audit.run_audit(opts)["findings"]


def test_measured_link_verdict_not_replaced_by_anchor_text_check():
    f = _finding("Near-orphan pages", "These pages have very few internal inlinks.", [U1, U3], "internal-linking")
    f = agents.check_against_measurements(f, MEASURED)
    merged = agents.merge_findings([f], {"generic-anchor-text": {"severity": "Low", "urls": [U3]}})
    assert merged[0]["urls"] == [U3]
    assert merged[0]["evidence"]["python_checks"] == []
    assert merged[0]["evidence"]["conclusion"] == "checked"
