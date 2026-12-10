"""Branded report export through the canonical upstream generator.

Builds the documented full-audit envelope (meta / summary / categories /
limitations) from a stored run and calls scripts/google_report.py in a child
process, so the validation gate, charts and PDF review run unchanged.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..config import settings
from .catalog import AUTO, CATEGORY_WEIGHTS, SEVERITY_ORDER

FORMATS = {"pdf": ".pdf", "html": ".html", "xlsx": ".xlsx"}
# Weighted report category for AI-agent findings whose own category is not one of the scored ones.
AI_REPORT_CATEGORY = {"AI Search Readiness": "Content Quality", "Search Experience": "Content Quality",
                      "Local SEO": "Content Quality", "E-commerce": "Content Quality"}
STACK_LABELS = {"nextjs": "Next.js site", "react-router": "React Router / Remix site", "wordpress": "WordPress site",
                "shopify": "Shopify store", "unknown": "Website (stack not detected)"}


def build_envelope(project: dict[str, Any], run: dict[str, Any], result: dict[str, Any],
                   fix_items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    findings = result["findings"]
    scores = result["scores"]
    ai = result.get("ai_analysis") or {}
    ai_findings = ai.get("findings", []) if ai.get("mode") == "ai_agents" else []
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
    for f in ai_findings:
        by_cat.setdefault(AI_REPORT_CATEGORY.get(f["category"], f["category"]), []).append(f)
    categories = []
    for cat, weight in CATEGORY_WEIGHTS.items():
        items = by_cat.get(cat, [])
        categories.append({
            "name": cat,
            "score": scores["categories"][cat],
            "weight": f"{weight}%",
            "what_works": [] if items else ["No issues detected by the checks in this run"],
            "findings": [_envelope_finding(f) for f in sorted(items, key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))],
        })
    top = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), -len(f["urls"])))[:6]
    sev = scores.get("severity_counts", {})
    verdict = (
        f"Savoir SEO checked {len(result['checked_urls'])} URL(s) on {result['expected_origin']} "
        f"({'single page' if result['mode'] == 'page' else 'site crawl'}). It found {len(findings)} issue(s): "
        + ", ".join(f"{sev[k]} {k.lower()}" for k in ("Critical", "High", "Medium", "Low") if sev.get(k))
        + f". {scores.get('fixable', 0)} can be fixed and verified automatically through a connected repository."
    ) if findings else f"Savoir SEO checked {len(result['checked_urls'])} URL(s) and found no issues in this run."
    if ai_findings:
        verdict += f" AI specialist agents ({ai.get('model')}) added {len(ai_findings)} finding(s) that need a person to confirm them."
    verdict += " " + (ai.get("label") or "Python checks only.")
    limits = result["limits"]
    limitations = [f"{u['metric']}: {u['reason']}" for u in limits.get("unavailable", [])]
    analysis_label = ai.get("label") or "Python checks only: no AI specialist agents ran for this run."
    limitations.insert(0, f"Analysis: {analysis_label} The health score and category scores come from the deterministic "
                          "Python checks only; AI-agent findings (marked 'AI agent') are listed but not scored.")
    for a in ai.get("agents", []):
        if a.get("status") != "completed":
            limitations.append(f"AI agent {a['agent']}: {a['status']}" + (f" ({a['error'][:200]})" if a.get("error") else ""))
    limitations.append("AI assistant visibility (mentions or citations in ChatGPT, Perplexity, Gemini and similar): not measured.")
    if limits.get("truncated"):
        limitations.append(f"The crawl stopped at its limit ({limits.get('max_pages')} pages, depth {limits.get('max_depth')}); not every URL was checked.")
    if fix_items:
        verified = [i for i in fix_items if i["state"] == "verified"]
        if verified:
            categories[0]["what_works"].append(f"{len(verified)} issue(s) fixed and verified on branch {verified[0].get('branch')}")
    domain = urlsplit(result["expected_origin"]).netloc
    return {
        "meta": {
            "domain": domain,
            "url": result["url"],
            "audit_date": run["date"],
            "pages_crawled": limits.get("pages_crawled"),
            "html_pages": len(result.get("observations", {})),
            "sitemap_urls": limits.get("sitemap_urls_count"),
            "data_sources": result.get("data_sources", []) + ([f"OpenAI {ai.get('model')} (AI specialist agents)"] if ai_findings or ai.get("mode") == "ai_agents" else []),
            "unavailable": [u["metric"] for u in limits.get("unavailable", [])],
            "prepared_by": "Savoir SEO",
            "client_name": project["name"],
            "accent_color": "#141414",
        },
        "summary": {
            "health_score": scores["health"],
            "business_type": STACK_LABELS.get(result.get("stack", "unknown"), "Website"),
            "verdict": verdict,
            "top_findings": [{"title": f["title"], "severity": f["severity"]} for f in top],
            "quick_wins": [f["title"] for f in findings if f["fix_policy"] == AUTO][:6],
        },
        "categories": categories,
        "limitations": limitations,
        **_ai_readiness(ai, result),
    }


def _envelope_finding(f: dict[str, Any]) -> dict[str, Any]:
    if f.get("source") == "ai":
        ev = f.get("evidence", {})
        cites = "; ".join(f"{i['url']}: {i.get('observed', '')[:160]}" + (" [quote found]" if i.get("verified") else "")
                          for i in ev.get("items", [])[:3])
        conclusion = {"confirmed_by_python": "a Python check found the same issue",
                      "checked": "checked against measured data", "partly_checked": "partly checked against measured data",
                      }.get(ev.get("conclusion", ""), "agent judgment, not independently checked")
        return {
            "title": f"[AI agent {', '.join(f['evidence'].get('agents') or [f['agent']])}] {f['title']}"
                     + (f" (also Python check {', '.join(f['evidence']['python_checks'])})" if f["evidence"].get("python_checks") else ""),
            "severity": f["severity"],
            "description": f"{f['message']} Conclusion: {conclusion}. Evidence (confidence {ev.get('confidence')}): {cites}.",
            "recommendation": f.get("recommendation", ""),
            "effort": "Medium",
            "surface": "Codebase/CMS",
            "verify_check": "A person confirms the cited evidence on the live page, then re-runs the audit",
        }
    return {
        "title": f["title"],
        "severity": f["severity"],
        "description": f"{f['message']} Affected URLs: {len(f['urls'])}"
                       + (f" (e.g. {f['urls'][0]})" if f["urls"] else "") + f". Evidence: {f['evidence'].get('source')} (Python check).",
        "recommendation": f.get("recommendation") or f.get("policy_reason", ""),
        "effort": "Low" if f["fix_policy"] == AUTO else "Medium",
        "surface": "Hosting/DNS" if f["check_id"].startswith("transport-") else "Site source / CMS",
        "verify_check": f"Savoir SEO re-check '{f['check_id']}' passes on {len(f['urls'])} URL(s)",
    }


def _ai_readiness(ai: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """AI Search & Agentic Readiness block, only from completed GEO / agentic agents (never invented)."""
    agents = {a["agent"]: a for a in ai.get("agents", []) if a.get("status") == "completed"}
    geo, agentic = agents.get("seo-geo"), agents.get("seo-agentic")
    if not (geo or agentic):
        return {}
    site = ((result.get("agent_evidence") or {}).get("site") or {})
    llms = site.get("llms.txt") or {}
    block: dict[str, Any] = {"summary": " ".join(a["summary"] for a in (geo, agentic) if a and a.get("summary"))[:1500]}
    if geo and geo.get("score") is not None:
        block["score"] = geo["score"]
    if llms:
        block["llms_txt"] = f"HTTP {llms.get('status')}" if llms.get("status") != 200 else "present"
    checks = {c.get("id"): c for c in ((site.get("agentic_check") or {}).get("checks") or [])}
    if checks.get("llms-txt"):
        block["llms_txt"] = f"{checks['llms-txt'].get('status')} (agentic_check.py: {checks['llms-txt'].get('title')})"
    if checks:
        counts: dict[str, int] = {}
        for c in checks.values():
            counts[c.get("status", "?")] = counts.get(c.get("status", "?"), 0) + 1
        block["agentic_checks"] = ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) + " (agentic_check.py)"
    crawlers = site.get("ai_crawler_access") or {}
    if crawlers:
        block["crawlers"] = {k: (f"HTTP {v.get('status')}" if v.get("status") else (v.get("error") or "no response"))
                             for k, v in crawlers.items()}
    return {"ai_readiness": block}


def generate(project: dict[str, Any], run: dict[str, Any], result: dict[str, Any], fmt: str, out_dir: Path,
             fix_items: list[dict[str, Any]] | None = None) -> Path:
    if fmt not in FORMATS:
        raise ValueError("Unknown report format")
    out_dir.mkdir(parents=True, exist_ok=True)
    envelope = build_envelope(project, run, result, fix_items)
    data_path = out_dir / "audit-data.json"
    data_path.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")
    s = settings()
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [s.python_exe, str(s.scripts_dir / "google_report.py"), "--type", "full", "--data", str(data_path),
         "--domain", envelope["meta"]["domain"], "--output-dir", str(out_dir), "--format", fmt, "--json",
         "--prepared-by", "Savoir SEO", "--client-name", project["name"], "--accent-color", "#141414"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, env=env,
    )
    try:
        meta = json.loads(proc.stdout[proc.stdout.index("{"):])
    except ValueError:
        raise RuntimeError(f"Report generator failed: {(proc.stderr or proc.stdout)[-600:]}") from None
    if meta.get("error"):
        raise RuntimeError(str(meta["error"])[:800])
    for f in meta.get("files", []):
        p = Path(f if not isinstance(f, dict) else f.get("path", ""))
        if p.suffix.lower() == FORMATS[fmt] and p.is_file():
            return p
    candidates = sorted(out_dir.glob(f"*{FORMATS[fmt]}"), key=lambda p: p.stat().st_mtime, reverse=True)
    if candidates:
        return candidates[0]
    raise RuntimeError("The report generator did not produce a file.")
