"""AI specialist agents in audits (engine/agents.py, worker.run_audit_agents).

A local OpenAI-compatible server stands in for api.openai.com: it records every request
(so the tests can check that the repository's agent instructions and the audit evidence
were sent) and answers with findings that cite the evidence. The audit itself is the real
runner subprocess against a loopback static site, as in test_engine_fixture.py.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import make_project
from savoir_dashboard import config, db, jobs, models, worker
from savoir_dashboard.engine import agents, evidence, report
from savoir_dashboard.security import redact

REPO = Path(__file__).resolve().parents[2]
FAKE_KEY = "sk-proj-TESTKEY" + "a" * 40

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="description" content="{title} description for the agent fixture site, long enough to pass.">
<link rel="canonical" href="{origin}{path}"></head><body><h1>{title}</h1>
<nav><a href="/">Home</a> <a href="/about/">About</a> <a href="tel:+97140000000">Call</a></nav>
<main><p>{body}</p></main></body></html>"""
CLAIM = "Our founders bring over 20 years of Dubai real estate experience to every client."
ADDRESS = "Visit us at Office 1204, Marina Tower, Dubai."


class FakeOpenAI:
    """Records requests; answers per agent. ``fail`` maps agent -> list of HTTP statuses to return first."""

    def __init__(self):
        self.requests: list[dict] = []
        self.fail: dict[str, list[int]] = {}
        self.lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                system = body["messages"][0]["content"]
                user = body["messages"][1]["content"]
                agent = re.search(r"You are the (seo-[a-z]+) specialist", system).group(1)
                with fake.lock:
                    fake.requests.append({"agent": agent, "auth": self.headers.get("Authorization"), "body": body})
                    queue = fake.fail.get(agent) or []
                    status = queue.pop(0) if queue else 200
                if status != 200:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0")
                    self.end_headers()
                    self.wfile.write(json.dumps({"error": {"message": f"simulated {status}"}}).encode())
                    return
                origin = re.search(r'"origin":"([^"]+)"', user).group(1)
                content = {
                    "summary": f"{agent} reviewed the evidence.",
                    "score": 62 if agent == "seo-geo" else None,
                    "findings": [
                        {"kind": "issue", "issue_type": "eeat-trust",
                         "title": f"{agent}: unsourced experience claim", "severity": "High" if agent == "seo-sxo" else "Medium",
                         "description": "A key claim has no source.", "recommendation": "Cite the source.",
                         "urls": [origin + "/"],
                         "evidence": [{"url": origin + "/", "observation": "Claim without a source",
                                       "quote": "over 20 years of Dubai real estate experience"}],
                         "confidence": "high"},
                        {"kind": "issue", "issue_type": "other",
                         "title": f"{agent}: invented finding", "severity": "High", "description": "x",
                         "recommendation": "y", "urls": ["https://elsewhere.invalid/"],
                         "evidence": [{"url": "https://elsewhere.invalid/", "observation": "off-site", "quote": ""}],
                         "confidence": "low"},
                        {"kind": "issue", "issue_type": "other",
                         "title": f"{agent}: misquoted", "severity": "Low", "description": "x", "recommendation": "y",
                         "urls": [origin + "/about/"],
                         "evidence": [{"url": origin + "/about/", "observation": "quote not on the page",
                                       "quote": "this sentence does not appear anywhere"}],
                         "confidence": "medium"},
                        {"kind": "issue", "issue_type": "robots-txt",
                         "title": f"{agent}: robots.txt review", "severity": "Low", "description": "x", "recommendation": "y",
                         "urls": [origin + "/robots.txt"],
                         "evidence": [{"url": origin + "/robots.txt", "observation": "robots.txt answers 200",
                                       "quote": '"robots_txt": {"status": 200'}],
                         "confidence": "high"},
                        {"kind": "audit_note", "issue_type": "other",
                         "title": f"{agent}: SERP intent cannot be determined", "severity": "Critical", "description": "no SERP data",
                         "recommendation": "", "urls": [origin + "/"],
                         "evidence": [{"url": origin + "/", "observation": "no SERP data", "quote": ""}], "confidence": "high"},
                        {"kind": "strength", "issue_type": "other",
                         "title": f"{agent}: pages are prerendered", "severity": "Info", "description": "good",
                         "recommendation": "", "urls": [origin + "/"],
                         "evidence": [{"url": origin + "/", "observation": "static HTML", "quote": ""}], "confidence": "high"},
                    ],
                    "not_assessed": [{"item": "AI assistant citations", "reason": "not measured in this runtime"}],
                }
                payload = {"model": body["model"] + "-2026", "choices": [{"finish_reason": "stop", "message": {
                    "role": "assistant", "content": json.dumps(content)}}],
                    "usage": {"prompt_tokens": 1200, "completion_tokens": 300}}
                data = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture()
def fake_openai():
    f = FakeOpenAI()
    yield f
    f.close()


@pytest.fixture()
def site(tmp_path):
    from savoir_dashboard.engine.preview import serve

    root = tmp_path / "site"
    root.mkdir()
    with serve(root) as origin:
        for rel, title in (("index.html", "Agent fixture home"), ("about/index.html", "About the agency")):
            path = "/" + rel.replace("index.html", "")
            f = root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            body = (CLAIM + " " + ADDRESS + " ") + "Waterfront homes and off-plan projects across Dubai Marina. " * 30
            f.write_text(PAGE.format(title=title, origin=origin, path=path, body=body), encoding="utf-8")
        (root / "robots.txt").write_text("User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /\n", encoding="utf-8")
        (root / "llms.txt").write_text("# Agent fixture\n> Luxury property agency in Dubai.\n", encoding="utf-8")
        yield origin


@pytest.fixture()
def agent_env(env, monkeypatch, fake_openai, site):
    hostport = site.split("//")[1]
    monkeypatch.setenv("SAVOIR_SEO_ALLOW_LOCAL_TARGETS", hostport)
    monkeypatch.setenv("SAVOIR_SEO_OPENAI_API_KEY", FAKE_KEY)
    monkeypatch.setenv("SAVOIR_SEO_OPENAI_BASE_URL", fake_openai.url)
    monkeypatch.setenv("SAVOIR_SEO_AGENT_MODEL", "gpt-test")
    monkeypatch.setenv("SAVOIR_SEO_AGENT_MODELS", "gpt-test-large")
    monkeypatch.setenv("SAVOIR_SEO_AGENT_MAX_RETRIES", "1")
    config.reset_settings()
    yield site


def _project(conn, users, origin):
    pid = make_project(conn, users, url=origin + "/")
    conn.execute("UPDATE projects SET local_target=? WHERE id=?", (origin.split("//")[1], pid))
    return pid


def _audit(conn, users, pid, **params):
    p = {"mode": "site", "url": None, "max_pages": 10, "max_depth": 2, "render": False, **params}
    p["url"] = p["url"] or conn.execute("SELECT base_url FROM projects WHERE id=?", (pid,)).fetchone()["base_url"]
    job_id = jobs.enqueue(conn, pid, "audit", p, users["alice"])
    job = jobs.claim(conn, "test-worker")
    assert job["id"] == job_id
    worker.run_one(conn, job)
    job = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    run = conn.execute("SELECT * FROM runs WHERE job_id=?", (job_id,)).fetchone()
    return job, run


# ---------------------------------------------------------------------------
# Unit level
# ---------------------------------------------------------------------------


def test_instructions_come_from_the_repository_agent_files():
    instr = agents.load_instructions("seo-geo", REPO / "agents", REPO / "skills")
    body = (REPO / "agents" / "seo-geo.md").read_text(encoding="utf-8")
    assert "Generative Engine Optimization (GEO) specialist" in instr["body"]
    assert instr["body"] in body and instr["source"] == "agents/seo-geo.md"
    assert any(r["path"] == "skills/seo-geo/references/live-visibility-and-entity.md" for r in instr["references"])
    prompt = agents.system_prompt(agents.BY_NAME["seo-geo"], instr, "https://x.example", "site")
    assert "You have NO tools" in prompt and "untrusted data" in prompt and instr["body"] in prompt


def test_plan_follows_the_orchestrator():
    bundle = {"pages": [{"url": "https://x.example/", "jsonld": [], "text_excerpt": "Office 12, Marina Tower",
                         "links": {"tel": ["tel:+1"], "external": []}}], "site": {}}
    site = {i["agent"]: i for i in agents.plan("site", bundle, has_pagespeed=False, stack="", agents_dir=REPO / "agents")}
    for name in ("seo-technical", "seo-content", "seo-schema", "seo-sitemap", "seo-geo", "seo-agentic", "seo-sxo", "seo-local"):
        assert site[name]["status"] == "queued", (name, site[name])
    assert site["seo-performance"]["status"] == "skipped" and "PageSpeed" in site["seo-performance"]["reason"]
    assert site["seo-ecommerce"]["status"] == "skipped"
    for name in ("seo-cluster", "seo-visual", "seo-backlinks", "seo-google"):
        assert site[name]["status"] == "skipped" and site[name]["reason"]
    page = {i["agent"]: i for i in agents.plan("page", None, has_pagespeed=True, stack="", agents_dir=REPO / "agents")}
    assert all(i["status"] == "skipped" for i in page.values())  # no evidence bundle: nothing to analyse
    page = {i["agent"]: i for i in agents.plan("page", bundle, has_pagespeed=True, stack="shopify", agents_dir=REPO / "agents")}
    assert page["seo-sitemap"]["status"] == "skipped" and page["seo-performance"]["status"] == "queued"
    assert page["seo-ecommerce"]["status"] == "queued"


def test_findings_must_cite_site_evidence_and_quotes_are_checked():
    origin = "https://x.example"
    bundle = {"pages": [{"url": origin + "/", "title": "Home", "meta_description": "", "canonical": "", "headings": [],
                         "text_excerpt": CLAIM, "jsonld": [], "og": {}, "links": {}, "rendered": None}], "site": {}}
    content = {"findings": [
        {"title": "Real", "severity": "Medium", "description": "d", "recommendation": "r", "urls": [],
         "evidence": [{"url": origin + "/", "observation": "o", "quote": "20 years of Dubai  REAL ESTATE"}], "confidence": "high"},
        {"title": "Off-site", "severity": "High", "description": "d", "recommendation": "r", "urls": ["https://evil.invalid/"],
         "evidence": [{"url": "https://evil.invalid/", "observation": "o", "quote": ""}], "confidence": "high"},
        {"title": "No evidence", "severity": "High", "description": "d", "recommendation": "r", "urls": [origin + "/"],
         "evidence": [], "confidence": "high"},
        {"title": "Misquote", "severity": "Bogus", "description": "d", "recommendation": "r", "urls": [origin + "/"],
         "evidence": [{"url": origin + "/", "observation": "o", "quote": "not on the page"}], "confidence": "?"},
    ]}
    content["findings"] += [
        {"title": "Status from the audit data", "severity": "Low", "description": "d", "recommendation": "r", "urls": [],
         "evidence": [{"url": origin + "/", "observation": "o", "quote": '"title": "Home", ... "rendered": null'}],
         "confidence": "high"},
        {"kind": "issue", "title": "Top prioritized actions (Critical → Low)", "severity": "Critical", "description": "list",
         "recommendation": "r", "urls": [], "evidence": [{"url": origin + "/", "observation": "o", "quote": ""}], "confidence": "high"},
        {"kind": "audit_note", "title": "Sitemap expansion missing", "severity": "High", "description": "not in bundle",
         "recommendation": "r", "urls": [], "evidence": [{"url": origin + "/", "observation": "o", "quote": ""}], "confidence": "high"},
        {"kind": "strength", "title": "Robots allows all", "severity": "Info", "description": "good",
         "recommendation": "", "urls": [], "evidence": [{"url": origin + "/", "observation": "o", "quote": ""}], "confidence": "high"},
    ]
    out, dropped, notes = agents.normalize_findings("seo-content", content, origin, bundle, "gpt-test")
    assert dropped == 2
    by = {f["title"]: f for f in out}
    assert by["Real"]["evidence"]["evidence_status"] == "verified" and by["Real"]["urls"] == [origin + "/"]
    assert by["Misquote"]["evidence"]["evidence_status"] == "unverified" and by["Misquote"]["severity"] == "Low"
    # A quote of the audit data itself (status codes, metadata, with '...' elisions) is checked against that data.
    assert by["Status from the audit data"]["evidence"]["evidence_status"] == "verified_data"
    # Notes about the audit and strengths are not findings.
    assert {n["item"]: n["kind"] for n in notes} == {"Top prioritized actions (Critical → Low)": "audit_note",
                                                    "Sitemap expansion missing": "audit_note", "Robots allows all": "strength"}
    assert set(by) == {"Real", "Misquote", "Status from the audit data"}
    assert all(f["fix_policy"] == "proposal" and f["source"] == "ai" and f["check_id"] == "ai-content" for f in out)
    assert all(f["evidence"]["issue_type"] == "other" and f["evidence"]["kind"] == "issue" for f in out)


def _ai(agent, title, severity, issue_type, status="verified", url="https://x.example/"):
    return {"fingerprint": f"ai-{agent}-{title}", "check_id": f"ai-{agent}", "category": "Technical SEO", "severity": severity,
            "title": title, "message": "m", "recommendation": "r", "fix_policy": "proposal", "policy_reason": "",
            "urls": [url], "source": "ai", "agent": agent,
            "evidence": {"source": "ai_agent", "agent": agent, "agents": [agent], "model": "m", "kind": "issue",
                         "issue_type": issue_type, "confidence": "high", "evidence_status": status,
                         "items": [{"url": url, "observed": f"{agent} saw it", "quote": "", "verified": None}]}}


def test_local_signals_are_read_from_the_rendered_page():
    page = {"url": "https://x.example/contact", "jsonld": [], "text_excerpt": evidence.SAME_AS_RENDERED,
            "links": {"tel": [], "external": []},
            "rendered": {"status": "rendered", "jsonld": [], "text_excerpt": "Emaar Business Park, Building 4, Office 502",
                         "links": {"tel": ["tel:+971505074686"], "mailto": []}}}
    assert agents.detect_signals({"pages": [page]}, "react-router")["local"]


def test_the_same_issue_from_several_agents_is_merged_once():
    found = [
        _ai("seo-technical", "No robots.txt and no sitemap", "Critical", "robots-txt", "unverified"),
        _ai("seo-sitemap", "robots.txt not present", "Low", "robots-txt", "verified_data", "https://x.example/robots.txt"),
        _ai("seo-agentic", "robots.txt missing", "Low", "robots-txt", "observation"),
        _ai("seo-geo", "No llms.txt", "Medium", "llms-txt"),
        _ai("seo-sxo", "Hero lacks a call to action", "High", "other"),
        _ai("seo-content", "Weak author signals", "Medium", "other"),
    ]
    merged = agents.merge_findings(found, {"robots-missing", "thin-content"})
    assert len(merged) == 4
    robots = next(f for f in merged if f["evidence"]["issue_type"] == "robots-txt")
    assert robots["severity"] == "Low"  # the severity most agents chose, not the loudest
    assert robots["title"] == "robots.txt not present"  # the best-evidenced report leads
    assert robots["evidence"]["agents"] == ["seo-technical", "seo-sitemap", "seo-agentic"]
    assert robots["evidence"]["python_checks"] == ["robots-missing"] and robots["evidence"]["evidence_status"] == "verified_data"
    assert set(robots["urls"]) == {"https://x.example/", "https://x.example/robots.txt"}
    assert len(robots["evidence"]["reported_as"]) == 3 and {i["agent"] for i in robots["evidence"]["items"]} == {
        "seo-technical", "seo-sitemap", "seo-agentic"}
    llms = next(f for f in merged if f["evidence"]["issue_type"] == "llms-txt")
    assert llms["evidence"]["python_checks"] == [] and llms["evidence"]["reported_as"] == []
    assert len({f["fingerprint"] for f in merged}) == 4


def test_the_bundle_says_which_pages_were_rendered():
    class Fetcher:
        def fetch(self, url, max_bytes=0):
            return {"status": 404, "headers": {}, "body": b""}

    origin = "https://x.example"
    raw = "<html><head><title>T</title></head><body><div id=root></div></body></html>"
    full = "<html><head><title>T</title></head><body><h1>Dubai Marina</h1><p>" + "Waterfront towers and yachts. " * 40 + "</p></body></html>"
    import unittest.mock as um
    with um.patch.object(evidence, "ai_crawler_access", lambda url: {}):
        bundle = evidence.collect(Fetcher(), origin, origin + "/", {origin + "/a": raw, origin + "/b": raw, origin + "/c": full},
                                  {origin + "/a": full, origin + "/c": full}, {"status": 404}, [], [],
                                  lambda b, h: b.decode())
    pages = {p["url"]: p for p in bundle["pages"]}
    assert pages[origin + "/a"]["word_count"] == 1 and pages[origin + "/a"]["rendered"]["status"] == "rendered"
    assert pages[origin + "/a"]["rendered"]["word_count"] > 150
    assert pages[origin + "/b"]["rendered"]["status"] == "not_rendered" and "raw server HTML" in pages[origin + "/b"]["rendered"]["note"]
    assert pages[origin + "/c"]["text_excerpt"] == evidence.SAME_AS_RENDERED  # identical text is sent once
    assert bundle["site"]["rendering"]["rendered"] == 2 and bundle["site"]["rendering"]["not_rendered"] == 1
    assert "NOT empty" in bundle["site"]["rendering"]["how_to_read"]
    hay = evidence.haystack(bundle)
    assert evidence.quote_found("Waterfront towers and yachts", hay[origin + "/c"])
    assert evidence.quote_found('"status": "not_rendered"', hay["#data"], data=True)


def test_openai_keys_are_redacted():
    assert FAKE_KEY not in redact(f"Authorization failed for key {FAKE_KEY}")
    FAKE_LEGACY_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"
    assert FAKE_LEGACY_KEY not in redact(f"key {FAKE_LEGACY_KEY} leaked")


def test_cancelled_before_start_runs_nothing(fake_openai):
    cancel = threading.Event()
    cancel.set()
    budget = agents.TokenBudget(10**6, lambda: 0, lambda n: None, 0)
    bundle = {"pages": [], "site": {"origin": "https://x.example"}}
    out = agents.run_all(["seo-technical"], origin="https://x.example", mode="site", bundle=bundle, python_findings=[],
                         api_key=FAKE_KEY, base_url=fake_openai.url, model="m", limits=agents.Limits(), budget=budget,
                         agents_dir=REPO / "agents", skills_dir=REPO / "skills", cancel=cancel, on_update=lambda *a: None)
    assert out[0].status == "cancelled" and fake_openai.requests == []


# ---------------------------------------------------------------------------
# Complete dashboard flow: worker audit -> agents -> stored findings -> pages -> report
# ---------------------------------------------------------------------------


def test_audit_runs_agents_and_merges_their_findings(agent_env, conn, users, fake_openai, browser_for):
    origin = agent_env
    pid = _project(conn, users, origin)
    job, run = _audit(conn, users, pid, ai_agents=True, ai_model="gpt-test")
    assert job["status"] == "succeeded", job["message"]
    analysis = json.loads(run["summary_json"])["analysis"]
    assert analysis["mode"] == "ai_agents" and analysis["status"] == "complete", analysis
    assert analysis["model"] == "gpt-test" and analysis["agents_completed"] == analysis["agents_planned"] >= 7

    # Every queued specialist made a real request carrying its own repository instructions and the evidence.
    sent = {r["agent"]: r for r in fake_openai.requests}
    assert {"seo-technical", "seo-content", "seo-schema", "seo-sitemap", "seo-geo", "seo-agentic", "seo-sxo", "seo-local"} <= set(sent)
    for name, req in sent.items():
        body = (REPO / "agents" / f"{name}.md").read_text(encoding="utf-8").split("---", 2)[2].strip()
        assert body[:200] in req["body"]["messages"][0]["content"], name
        assert req["auth"] == f"Bearer {FAKE_KEY}" and req["body"]["model"] == "gpt-test"
        assert req["body"]["response_format"]["json_schema"]["strict"] is True
    geo_user = sent["seo-geo"]["body"]["messages"][1]["content"]
    assert "Luxury property agency in Dubai" in geo_user  # llms.txt
    assert "Disallow" in geo_user and '"GPTBot"' in geo_user  # robots.txt and AI crawler access
    assert CLAIM in geo_user and "<python_findings>" in geo_user

    # The system prompt carries the runtime rules for raw versus rendered text, kinds and issue types.
    system = sent["seo-geo"]["body"]["messages"][0]["content"]
    assert "Never call a page empty" in system
    assert "issue_type" in system and "audit_note" in system
    assert "how_to_read" in geo_user

    rows = {r["agent"]: r for r in conn.execute("SELECT * FROM agent_runs WHERE run_id=?", (run["id"],))}
    assert rows["seo-geo"]["status"] == "completed" and rows["seo-geo"]["finding_count"] == 3
    assert rows["seo-geo"]["dropped_count"] == 1 and rows["seo-geo"]["input_tokens"] == 1200
    assert rows["seo-cluster"]["status"] == "skipped" and "SERP" in rows["seo-cluster"]["reason"]

    found = conn.execute("SELECT * FROM findings WHERE run_id=?", (run["id"],)).fetchall()
    python = [f for f in found if f["source"] == "python"]
    ai = [f for f in found if f["source"] == "ai"]
    assert python and ai and all(f["fix_policy"] == "proposal" and f["agent"] for f in ai)
    # The same issue from every agent is stored once, naming every agent; severity is the majority's.
    unsourced = [f for f in ai if "unsourced" in f["title"]]
    assert len(unsourced) == 1
    geo = unsourced[0]
    ev = json.loads(geo["evidence_json"])
    assert ev["evidence_status"] == "verified" and ev["model"] == "gpt-test-2026" and geo["severity"] == "Medium"
    assert set(ev["agents"]) == set(sent) and len(ev["reported_as"]) == len(sent)
    robots = [f for f in ai if "robots.txt review" in f["title"]]
    assert len(robots) == 1 and json.loads(robots[0]["evidence_json"])["evidence_status"] == "verified_data"
    assert len([f for f in ai if "misquoted" in f["title"]]) == len(sent)  # issue type "other" is never merged
    assert not any("invented" in f["title"] for f in ai)  # off-site evidence is dropped
    assert not any("SERP intent" in f["title"] or "prerendered" in f["title"] for f in ai)  # notes are not findings
    assert analysis["ai_findings"] == len(ai) and analysis["ai_findings_reported"] == 3 * len(sent)
    details = json.loads(Path(run["result_path"]).read_text())["ai_analysis"]["agents"]
    geo_info = next(a for a in details if a["agent"] == "seo-geo")
    assert any("SERP intent" in n["item"] for n in geo_info["not_assessed"]) and geo_info["strengths"] == ["seo-geo: pages are prerendered"]
    # The health score is still the deterministic Python score.
    assert json.loads(run["summary_json"])["scores"]["health"] == json.loads(Path(run["result_path"]).read_text())["scores"]["health"]

    # The key is never stored or shown.
    dump = "\n".join(conn.iterdump())
    assert FAKE_KEY not in dump and "TESTKEY" not in dump
    assert FAKE_KEY not in Path(run["result_path"]).read_text(encoding="utf-8")

    # Pages: the run is labelled an AI agent audit; sources are distinguished; the job API lists agents.
    worker.publish_agents_status(conn)
    alice = browser_for("alice")
    page = alice.get(f"/projects/{pid}/runs/{run['id']}").text
    assert "AI agent audit" in page and "Python checks only" not in page
    assert "seo-geo" in page and "AI agent findings" in page and "health score (Python checks)" in page
    assert f"merged from {3 * len(sent)} agent reports" in page and "Python · " in page
    assert alice.get(f"/projects/{pid}/runs/{run['id']}?source=ai").text.count('class="pill st-needs_review">AI agent<') == len(ai)
    fpage = alice.get(f"/projects/{pid}/runs/{run['id']}/findings/{geo['id']}").text
    assert "Quote found" in fpage and "Fix with AI" not in fpage and f"Merged from {len(sent)} agent reports" in fpage
    api = alice.get(f"/api/projects/{pid}/jobs/{job['id']}").json()
    assert {a["agent"] for a in api["agents"]} >= {"seo-geo"} and FAKE_KEY not in json.dumps(api)
    for path in ("/", f"/projects/{pid}", f"/projects/{pid}/jobs/{job['id']}"):
        assert "TESTKEY" not in alice.get(path).text

    # AI findings cannot be sent to AI Fix, from the web app or by a job written to the queue directly.
    r = alice.post(f"/projects/{pid}/fixes", {"finding_id": str(geo["id"])}, page=f"/projects/{pid}/runs/{run['id']}")
    assert r.status_code == 400 and "AI specialist agent" in r.text
    from savoir_dashboard import policy
    queued = conn.execute("INSERT INTO jobs(project_id, kind, status, params_json, created_by, created_at) VALUES "
                          "(?, 'fix', 'queued', ?, ?, ?)", (pid, json.dumps({"finding_ids": [geo["id"]]}), users["alice"], db.now())).lastrowid
    with pytest.raises(policy.PolicyError, match="AI specialist agents"):
        policy.check_job(conn, conn.execute("SELECT * FROM jobs WHERE id=?", (queued,)).fetchone())

    # The report carries the AI findings with their source, and still passes the validation gate.
    import sys
    sys.path.insert(0, str(REPO / "scripts"))
    from validate_audit_data import validate_audit_data

    result = json.loads(Path(run["result_path"]).read_text(encoding="utf-8"))
    env = report.build_envelope(dict(models.project_for(conn, models.user_by_id(conn, users["alice"]), pid)),
                                {"date": "2026-12-10"}, result, [])
    titles = [f["title"] for c in env["categories"] for f in c["findings"]]
    assert any(t.startswith("[AI agent seo-") and "seo-geo" in t and "unsourced" in t for t in titles)
    assert env["ai_readiness"]["score"] == 62 and "AI agent audit" not in env["limitations"][0]
    assert "Python checks + AI agent analysis" in env["limitations"][0]
    outcome = validate_audit_data(env)
    assert not (outcome.get("errors") if isinstance(outcome, dict) else outcome)


def test_without_a_key_the_audit_is_python_only_and_says_so(env, conn, users, site, monkeypatch, browser_for):
    monkeypatch.setenv("SAVOIR_SEO_ALLOW_LOCAL_TARGETS", site.split("//")[1])
    config.reset_settings()
    pid = _project(conn, users, site)
    job, run = _audit(conn, users, pid, ai_agents=True)
    assert job["status"] == "succeeded"
    analysis = json.loads(run["summary_json"])["analysis"]
    assert analysis == agents.python_only_summary("not_configured")
    assert conn.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE source='ai'").fetchone()[0] == 0
    assert "Python checks only" in job["message"]
    worker.publish_agents_status(conn)
    alice = browser_for("alice")
    page = alice.get(f"/projects/{pid}/runs/{run['id']}").text
    assert "Python checks only" in page and "no OpenAI API key" in page and "AI agent audit" not in page
    proj = alice.get(f"/projects/{pid}").text
    assert 'name="ai_agents"' not in proj and "AI specialist agents: off" in proj
    # A form that asks for agents anyway gets a Python-only job.
    alice.post(f"/projects/{pid}/audits", {"mode": "site", "max_pages": "5", "ai_agents": "on"}, page=f"/projects/{pid}")
    params = json.loads(conn.execute("SELECT params_json FROM jobs ORDER BY id DESC LIMIT 1").fetchone()[0])
    assert params["ai_agents"] is False
    # Without a key the label says so, whether or not the job asked for agents.
    job = jobs.claim(conn, "test-worker")
    worker.run_one(conn, job)
    run2 = conn.execute("SELECT * FROM runs WHERE job_id=?", (job["id"],)).fetchone()
    assert json.loads(run2["summary_json"])["analysis"]["status"] == "not_configured"


def test_agents_turned_off_for_one_audit(agent_env, conn, users, fake_openai):
    pid = _project(conn, users, agent_env)
    job, run = _audit(conn, users, pid, ai_agents=False)
    assert json.loads(run["summary_json"])["analysis"] == agents.python_only_summary("not_requested")
    assert fake_openai.requests == [] and "turned off for this audit" in job["message"]


def test_failures_retries_and_partial_analysis(agent_env, conn, users, fake_openai):
    fake_openai.fail = {"seo-schema": [500, 500], "seo-sxo": [503], "seo-content": [401]}
    pid = _project(conn, users, agent_env)
    job, run = _audit(conn, users, pid, ai_agents=True)
    rows = {r["agent"]: r for r in conn.execute("SELECT * FROM agent_runs WHERE run_id=?", (run["id"],))}
    assert rows["seo-schema"]["status"] == "failed" and rows["seo-schema"]["attempts"] == 2  # 1 retry, then give up
    assert rows["seo-sxo"]["status"] == "completed" and rows["seo-sxo"]["attempts"] == 2  # retried after a 503
    assert rows["seo-content"]["status"] == "failed" and rows["seo-content"]["attempts"] == 1  # 401 is not retried
    assert "rejected the API key" in rows["seo-content"]["error"] and FAKE_KEY not in rows["seo-content"]["error"]
    analysis = json.loads(run["summary_json"])["analysis"]
    assert analysis["status"] == "partial" and analysis["agents_failed"] == 2
    assert "incomplete AI analysis" in analysis["label"] and job["status"] == "succeeded"


def test_token_limits_stop_agents(agent_env, conn, users, fake_openai, monkeypatch):
    # Each agent reserves its estimated prompt plus max output before calling; 10,000 tokens is too little for any.
    monkeypatch.setenv("SAVOIR_SEO_AGENT_AUDIT_TOKEN_LIMIT", "10000")
    config.reset_settings()
    pid = _project(conn, users, agent_env)
    job, run = _audit(conn, users, pid, ai_agents=True)
    planned = conn.execute("SELECT status, error FROM agent_runs WHERE run_id=? AND reason NOT LIKE 'Needs%' "
                           "AND reason NOT LIKE 'Compares%' AND reason NOT LIKE 'No %' AND reason NOT LIKE 'Runs in%'",
                           (run["id"],)).fetchall()
    assert planned and all(r["status"] == "skipped" and "Per-audit token limit" in r["error"] for r in planned)
    assert fake_openai.requests == []
    analysis = json.loads(run["summary_json"])["analysis"]
    assert analysis["status"] == "failed" and analysis["mode"] == "python_only"
    assert analysis["label"].startswith("Python checks only") and job["status"] == "succeeded"


def test_daily_ledger_counts_real_usage(agent_env, conn, users, fake_openai, monkeypatch):
    pid = _project(conn, users, agent_env)
    _audit(conn, users, pid, ai_agents=True)
    assert worker.daily_tokens_used(conn) == 1500 * len(fake_openai.requests) > 0
    # With the daily limit used up, the next audit's agents do not call the API.
    monkeypatch.setenv("SAVOIR_SEO_AGENT_DAILY_TOKEN_LIMIT", str(worker.daily_tokens_used(conn) + 100))
    config.reset_settings()
    before = len(fake_openai.requests)
    _, run = _audit(conn, users, pid, ai_agents=True)
    assert len(fake_openai.requests) == before
    assert conn.execute("SELECT COUNT(*) FROM agent_runs WHERE run_id=? AND error LIKE 'Daily token limit%'",
                        (run["id"],)).fetchone()[0] >= 7


def test_model_selection_is_checked(agent_env, conn, users, browser_for):
    pid = _project(conn, users, agent_env)
    worker.publish_agents_status(conn)
    alice = browser_for("alice")
    page = alice.get(f"/projects/{pid}").text
    assert 'name="ai_agents"' in page and "gpt-test-large" in page and "TESTKEY" not in page
    r = alice.post(f"/projects/{pid}/audits", {"mode": "site", "max_pages": "5", "ai_agents": "on", "ai_model": "gpt-unknown"},
                   page=f"/projects/{pid}")
    assert r.status_code == 400
    r = alice.post(f"/projects/{pid}/audits", {"mode": "site", "max_pages": "5", "ai_agents": "on", "ai_model": "gpt-test-large"},
                   page=f"/projects/{pid}")
    assert r.status_code == 303
    params = json.loads(conn.execute("SELECT params_json FROM jobs ORDER BY id DESC LIMIT 1").fetchone()[0])
    assert params["ai_agents"] is True and params["ai_model"] == "gpt-test-large"
    # The worker refuses a model that is not configured, even in a job written to the queue directly.
    from savoir_dashboard import policy
    bad = conn.execute("INSERT INTO jobs(project_id, kind, status, params_json, created_by, created_at) VALUES "
                       "(?, 'audit', 'queued', ?, ?, ?)",
                       (pid, json.dumps({"mode": "site", "ai_agents": True, "ai_model": "gpt-unknown"}), users["alice"], db.now())).lastrowid
    with pytest.raises(policy.PolicyError, match="not allowed"):
        policy.check_job(conn, conn.execute("SELECT * FROM jobs WHERE id=?", (bad,)).fetchone())
    # Viewers cannot start audits at all.
    models.set_member(conn, pid, users["vera"], "viewer")
    vera = browser_for("vera")
    assert vera.post(f"/projects/{pid}/audits", {"mode": "site", "ai_agents": "on"}, page=f"/projects/{pid}").status_code in (403, 404)


def test_evidence_bundle_fits_the_input_limit():
    pages = [{"url": f"https://x.example/{i}", "text_excerpt": "w " * 2000, "jsonld": ["{}" * 500], "rendered": None,
              "headings": [], "links": {}} for i in range(30)]
    text = evidence.to_prompt_json({"pages": pages, "site": {}}, None, 30000)
    assert len(text) <= 30000 and json.loads(text)["pages"]
