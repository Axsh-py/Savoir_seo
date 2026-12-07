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
STACK_LABELS = {"nextjs": "Next.js site", "react-router": "React Router / Remix site", "wordpress": "WordPress site",
                "shopify": "Shopify store", "unknown": "Website (stack not detected)"}


def build_envelope(project: dict[str, Any], run: dict[str, Any], result: dict[str, Any],
                   fix_items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    findings = result["findings"]
    scores = result["scores"]
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
    categories = []
    for cat, weight in CATEGORY_WEIGHTS.items():
        items = by_cat.get(cat, [])
        categories.append({
            "name": cat,
            "score": scores["categories"][cat],
            "weight": f"{weight}%",
            "what_works": [] if items else ["No issues detected by the checks in this run"],
            "findings": [
                {
                    "title": f["title"],
                    "severity": f["severity"],
                    "description": f"{f['message']} Affected URLs: {len(f['urls'])}"
                                   + (f" (e.g. {f['urls'][0]})" if f["urls"] else "") + f". Evidence: {f['evidence'].get('source')}.",
                    "recommendation": f.get("recommendation") or f.get("policy_reason", ""),
                    "effort": "Low" if f["fix_policy"] == AUTO else "Medium",
                    "surface": "Hosting/DNS" if f["check_id"].startswith("transport-") else "Site source / CMS",
                    "verify_check": f"Savoir SEO re-check '{f['check_id']}' passes on {len(f['urls'])} URL(s)",
                }
                for f in sorted(items, key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))
            ],
        })
    top = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), -len(f["urls"])))[:6]
    sev = scores.get("severity_counts", {})
    verdict = (
        f"Savoir SEO checked {len(result['checked_urls'])} URL(s) on {result['expected_origin']} "
        f"({'single page' if result['mode'] == 'page' else 'site crawl'}). It found {len(findings)} issue(s): "
        + ", ".join(f"{sev[k]} {k.lower()}" for k in ("Critical", "High", "Medium", "Low") if sev.get(k))
        + f". {scores.get('fixable', 0)} can be fixed and verified automatically through a connected repository."
    ) if findings else f"Savoir SEO checked {len(result['checked_urls'])} URL(s) and found no issues in this run."
    limits = result["limits"]
    limitations = [f"{u['metric']}: {u['reason']}" for u in limits.get("unavailable", [])]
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
            "data_sources": result.get("data_sources", []),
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
    }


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
