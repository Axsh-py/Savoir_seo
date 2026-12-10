"""Evidence bundle for the AI specialist agents.

The agents run in the worker through the OpenAI API with no tools: they cannot fetch
pages, run scripts or search the web. Everything they may cite is collected here, in
the audit child process (so url_safety and the per-job local-target allowlist apply),
and stored in the run's result as ``agent_evidence``:

  pages     per crawled HTML page: status, head metadata, headings, JSON-LD, links,
            image alt coverage and a bounded text excerpt of the raw HTML; plus
            ``rendered``: the page after JavaScript (status "rendered"), or status
            "not_rendered" when Chromium did not render it (raw HTML only, never
            "the page is empty")
  site      robots.txt (full text, bounded), sitemap URLs, llms.txt / llms-full.txt,
            and the homepage fetched with AI crawler user agents (status and size)

Page text is untrusted data. It is passed to the model inside a delimited block and
the model is told to treat it as data, never as instructions.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from bs4 import BeautifulSoup

PAGE_TEXT_CHARS = 3500
RENDERED_TEXT_CHARS = 3500
JSONLD_CHARS = 2500
ROBOTS_CHARS = 6000
LLMS_CHARS = 3000
MAX_PAGES = 30
SAME_AS_RENDERED = "(same text as rendered.text_excerpt)"
NOT_RENDERED_NOTE = ("Chromium did not render this page in this audit (render limit or time budget). Only the raw "
                     "server HTML is known: say nothing about what visitors or Google see after JavaScript.")
RENDERING_GUIDE = (
    "pages[].word_count, text_excerpt, title, headings are the RAW server HTML: what crawlers that do not run "
    "JavaScript see. pages[].rendered (status 'rendered') is the same page after JavaScript ran in Chromium: what "
    "visitors and Google's renderer see. A page with little raw text but a full rendered text is NOT empty: it depends "
    "on JavaScript. When rendered.status is 'not_rendered', nothing is known about the page after JavaScript. "
    "Snapshots are taken at load without scrolling: a number that reads 0 (for example '+ 0 Offices') may be a "
    "broken counter or one that counts up later, so it needs a person to confirm it."
)
LINKS_GUIDE = (
    "pages[].measured.inlinks_from_crawled_pages counts crawled pages that link TO the page; measured.outlinks and "
    "links.outgoing_internal_links count links FROM it. Both come from the raw HTML of the crawled pages, so links "
    "that JavaScript adds are not in them: compare rendered.links. A page is an orphan only if it is listed in "
    "site.links.orphan_urls (reported only when the crawl completed: orphans_verified). measured.js_dependent is "
    "upstream render_page's js_gap verdict (30% of words with at least 25, or 30% of links with at least 3, exist "
    "only after JavaScript); null means the page was not rendered."
)

# User agents of AI crawlers whose access the GEO agent assesses (homepage only).
AI_CRAWLER_UAS: dict[str, str] = {
    "OAI-SearchBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
    "GPTBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
    "ChatGPT-User": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    "ClaudeBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ClaudeBot/1.0; +claudebot@anthropic.com",
    "Claude-SearchBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Claude-SearchBot/1.0; +https://www.anthropic.com",
    "PerplexityBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot",
    "Googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Bingbot": "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
}

_WS = re.compile(r"\s+")


def _text(soup: BeautifulSoup) -> str:
    for tag in soup(["script", "style", "noscript", "template", "svg"]):
        tag.decompose()
    return _WS.sub(" ", soup.get_text(" ")).strip()


def _meta(soup: BeautifulSoup, key: str) -> Optional[str]:
    tag = soup.find("meta", attrs={"property": key}) or soup.find("meta", attrs={"name": key})
    return str(tag.get("content")).strip() if tag and tag.get("content") is not None else None


def page_facts(html: str, url: str, origin: str) -> dict[str, Any]:
    """Bounded, structured facts about one HTML document."""
    soup = BeautifulSoup(html, "lxml")
    jsonld = []
    for s in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw = (s.string or s.get_text() or "").strip()
        if raw:
            jsonld.append(raw[:JSONLD_CHARS])
    canonical = None
    for link in soup.find_all("link"):
        if "canonical" in [r.lower() for r in (link.get("rel") or [])]:
            canonical = str(link.get("href") or "").strip()
            break
    headings = []
    for h in soup.find_all(["h1", "h2", "h3"]):
        t = _WS.sub(" ", h.get_text(" ")).strip()
        if t:
            headings.append(f"{h.name.upper()}: {t[:160]}")
        if len(headings) >= 40:
            break
    host = origin.split("//", 1)[-1]
    internal, external = set(), set()
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if href.startswith(("http://", "https://")):
            (internal if host in href.split("/")[2:3] else external).add(href[:200])
        elif href.startswith("/"):
            internal.add(href[:200])
    imgs = soup.find_all("img")
    html_tag = soup.find("html")
    facts = {
        "url": url,
        "title": soup.title.get_text(strip=True)[:200] if soup.title else None,
        "meta_description": _meta(soup, "description"),
        "canonical": canonical,
        "robots_meta": _meta(soup, "robots"),
        "lang": str(html_tag.get("lang")) if html_tag and html_tag.get("lang") else None,
        "og": {k: _meta(soup, k) for k in ("og:title", "og:description", "og:url", "og:image", "og:type") if _meta(soup, k)},
        "twitter": {k: _meta(soup, k) for k in ("twitter:card", "twitter:title", "twitter:image") if _meta(soup, k)},
        "headings": headings,
        "jsonld": jsonld[:4],
        "images": {"count": len(imgs), "missing_alt": sum(1 for i in imgs if not (i.get("alt") or "").strip())},
        "links": {"outgoing_internal_links": len(internal), "external": sorted(external)[:25],
                  "tel": sorted({str(a["href"]) for a in soup.find_all("a", href=True) if str(a["href"]).startswith("tel:")})[:5],
                  "mailto": sorted({str(a["href"]) for a in soup.find_all("a", href=True) if str(a["href"]).startswith("mailto:")})[:5]},
        "time_tags": [str(t.get("datetime") or t.get_text(strip=True))[:40] for t in soup.find_all("time")][:10],
    }
    text = _text(soup)
    facts["word_count"] = len(text.split())
    facts["text_excerpt"] = text[:PAGE_TEXT_CHARS]
    return facts


def _trim(value: Any, limit: int) -> Any:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return value if len(text) <= limit else text[:limit] + "…"


def run_tools(home_url: str, page_html: dict[str, str], rendered_html: dict[str, str],
              home_headers: dict[str, Any]) -> dict[str, Any]:
    """Upstream deterministic tools, as the specialists run them (scripts/*.py), bounded.

    agentic_check.audit   robots AI groups, llms.txt, Markdown, ai-catalog, well-known, server-rendered, WebMCP
    content_quality       filler / AI-pattern / density / repetition per page (advisory, not an AI detector)
    metadata_template     templated title+description pairs (raw HTML and rendered)
    agent_ux_check        agent-friendly markup score from HTML (no accessibility tree: partial)
    preload_check         speculation rules, preload and bfcache signals of the homepage
    Each tool's status is recorded; a failure is reported, never treated as a pass.
    """
    from . import ensure_scripts_on_path

    ensure_scripts_on_path()
    out: dict[str, Any] = {"tools": {}}

    def attempt(name: str, fn: Any) -> None:
        try:
            out[name] = fn()
            out["tools"][name] = "ok"
        except Exception as exc:  # recorded and shown; the agents are told it did not run
            out["tools"][name] = f"failed: {type(exc).__name__}: {str(exc)[:160]}"

    def agentic() -> dict[str, Any]:
        import agentic_check

        rep = agentic_check.audit(home_url)
        return {"summary": rep.get("summary"), "checked_at": rep.get("checked_at"),
                "checks": [{"id": c.get("id"), "priority": c.get("priority"), "status": c.get("status"),
                            "title": c.get("title"), "evidence": _trim(c.get("evidence"), 500)} for c in rep.get("checks", [])][:40]}

    def quality() -> dict[str, Any]:
        import content_quality

        res = {}
        for url, html in list(page_html.items())[:MAX_PAGES]:
            text = _text(BeautifulSoup(rendered_html.get(url) or html, "lxml"))
            if len(text.split()) < 30:
                res[url] = {"skipped": "fewer than 30 words of text"}
                continue
            r = content_quality.analyse(text[:60000])
            res[url] = {k: r.get(k) for k in ("overall_quality", "flags", "filler_score", "ai_pattern_score",
                                              "information_density", "repetition_score", "tokens")}
            res[url]["measured_on"] = "rendered" if url in rendered_html else "raw"
        return res

    def templated() -> dict[str, Any]:
        import metadata_template

        def pairs(src: dict[str, str]) -> list[dict[str, str]]:
            rows = []
            for url, html in list(src.items())[:MAX_PAGES]:
                soup = BeautifulSoup(html, "lxml")
                rows.append({"url": url, "title": soup.title.get_text(strip=True) if soup.title else "",
                             "description": _meta(soup, "description") or ""})
            return rows

        res = {}
        for label, src in (("raw", page_html), ("rendered", rendered_html)):
            if not src:
                continue
            r = metadata_template.analyse_pairs(pairs(src))
            res[label] = {"site_risk": r.get("site_risk"), "templated_count": r.get("templated_count"),
                          "templated_ratio": r.get("templated_ratio"), "site_flags": r.get("site_flags"),
                          "flagged": [p for p in r.get("pages", []) if p.get("templated") or p.get("flags")][:15]}
        return res

    def ux() -> dict[str, Any]:
        import agent_ux_check

        html = rendered_html.get(home_url) or page_html.get(home_url) or next(iter(page_html.values()), "")
        found = agent_ux_check.analyze_html(html)
        sc = agent_ux_check.score(found, agent_ux_check.analyze_accessibility_tree(None))
        return {"html_findings": found, "score": sc.get("score"), "issues": sc.get("issues"),
                "score_status": "partial: HTML only, no accessibility tree",
                "measured_on": "rendered" if home_url in rendered_html else "raw"}

    def preload() -> dict[str, Any]:
        import preload_check

        html = page_html.get(home_url) or next(iter(page_html.values()), "")
        return preload_check.analyse(html, {str(k).lower(): v for k, v in (home_headers or {}).items()})

    attempt("agentic_check", agentic)
    attempt("content_quality", quality)
    attempt("metadata_template", templated)
    attempt("agent_ux_check", ux)
    attempt("preload_check", preload)
    return out


def collect(fetcher: Any, origin: str, home_url: str, page_html: dict[str, str], rendered_html: dict[str, str],
            robots_res: dict[str, Any], sitemap_urls: list[str], checked_urls: list[dict[str, Any]],
            decode: Any, extras: Optional[dict[str, Any]] = None, tools: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Build the bundle. ``fetcher`` is the audit's live fetcher; extra fetches go through it.

    ``extras`` carries measured data from the audit: ``link_graph`` (crawl inlinks, outlinks and
    depth per URL, counted from raw HTML), ``crawl`` (completeness, verified orphans, least-linked
    pages) and ``rendering`` (render_page js_gap per rendered URL). ``tools`` is ``run_tools``.
    """
    extras = extras or {}
    graph = extras.get("link_graph") or {}
    gaps = extras.get("rendering") or {}
    quality = ((tools or {}).get("content_quality") or {})
    pages = []
    for url, html in list(page_html.items())[:MAX_PAGES]:
        facts = page_facts(html, url, origin)
        g, gap = graph.get(url) or {}, gaps.get(url)
        facts["measured"] = {
            "raw_words": gap["raw_words"] if gap else facts["word_count"],
            "rendered_words": gap["rendered_words"] if gap else None,
            "js_dependent": gap["js_dependent"] if gap else None,
            "js_gap_reasons": gap["reasons"] if gap else [],
            "inlinks_from_crawled_pages": g.get("inlinks"), "outlinks": g.get("outlinks"), "click_depth": g.get("depth"),
        }
        if url in quality:
            facts["content_quality"] = quality[url]
        if url in rendered_html:
            r = page_facts(rendered_html[url], url, origin)
            facts["rendered"] = {
                "status": "rendered",
                "title": r["title"], "meta_description": r["meta_description"], "canonical": r["canonical"],
                "headings": r["headings"], "word_count": r["word_count"], "text_excerpt": r["text_excerpt"][:RENDERED_TEXT_CHARS],
                "jsonld": r["jsonld"], "og": r["og"],
                "links": {"tel": r["links"]["tel"], "mailto": r["links"]["mailto"],
                          "outgoing_internal_links": r["links"]["outgoing_internal_links"]},
                "images": r["images"],
            }
            if facts["text_excerpt"] and facts["text_excerpt"][:400] == r["text_excerpt"][:400]:
                facts["text_excerpt"] = SAME_AS_RENDERED  # identical text: send it once
        else:
            facts["rendered"] = {"status": "not_rendered", "note": NOT_RENDERED_NOTE}
        pages.append(facts)
    robots_body = decode(robots_res.get("body") or b"", robots_res.get("headers") or {}) if robots_res else ""
    site: dict[str, Any] = {
        "origin": origin,
        "robots_txt": {"status": robots_res.get("status") if robots_res else None,
                       "text": robots_body[:ROBOTS_CHARS] if robots_res and robots_res.get("status") == 200 else ""},
        "sitemap_url_count": len(sitemap_urls),
        "sitemap_urls_sample": sitemap_urls[:40],
        "crawl": [{"url": c.get("url"), "status": c.get("status"), "error": c.get("error")} for c in checked_urls[:60]],
        "rendered_pages": sorted(rendered_html),
        "rendering": {"rendered": sum(1 for p in pages if p["rendered"]["status"] == "rendered"),
                      "not_rendered": sum(1 for p in pages if p["rendered"]["status"] != "rendered"),
                      "how_to_read": RENDERING_GUIDE},
        "links": {**(extras.get("crawl") or {}), "how_to_read": LINKS_GUIDE},
    }
    for key in ("agentic_check", "metadata_template", "agent_ux_check", "preload_check"):
        if key in (tools or {}):
            site[key] = tools[key]
    site["tools_run"] = (tools or {}).get("tools", {})
    for path in ("/llms.txt", "/llms-full.txt"):
        res = fetcher.fetch(origin + path, max_bytes=256 * 1024)
        body = decode(res.get("body") or b"", res.get("headers") or {}) if res.get("status") == 200 else ""
        ctype = next((v for k, v in (res.get("headers") or {}).items() if k.lower() == "content-type"), "")
        site[path.strip("/")] = {"status": res.get("status"), "content_type": ctype, "error": res.get("error"),
                                 "text": body[:LLMS_CHARS] if "html" not in ctype.lower() else "(HTML page, not a llms.txt file)"}
    site["ai_crawler_access"] = ai_crawler_access(home_url)
    return {"pages": pages, "site": site}


def ai_crawler_access(url: str) -> dict[str, Any]:
    """Fetch the homepage once per AI crawler user agent (url_safety, bounded, no redirects)."""
    from . import ensure_scripts_on_path

    ensure_scripts_on_path()
    import url_safety  # noqa: WPS433

    out: dict[str, Any] = {}
    for name, ua in AI_CRAWLER_UAS.items():
        try:
            resp = url_safety.safe_requests_get(url, timeout=15, allow_redirects=False, stream=True,
                                                headers={"User-Agent": ua})
            try:
                body = resp.raw.read(2 * 1024 * 1024, decode_content=True) or b""
                out[name] = {"status": resp.status_code, "bytes": len(body),
                             "location": resp.headers.get("Location")}
            finally:
                resp.close()
        except Exception as exc:  # blocked, timeout or reset: an observation, not a crash
            out[name] = {"status": None, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return out


def to_prompt_json(bundle: dict[str, Any], pages: list[str] | None, max_chars: int) -> str:
    """The bundle (optionally a subset of pages) as compact JSON, shrunk to fit ``max_chars``."""
    data = json.loads(json.dumps(bundle))
    if pages is not None:
        keep = set(pages)
        data["pages"] = [p for p in data["pages"] if p["url"] in keep]
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    limit = PAGE_TEXT_CHARS
    while len(text) > max_chars and limit > 300:
        limit = int(limit * 0.6)
        for p in data["pages"]:
            p["text_excerpt"] = p["text_excerpt"][:limit]
            if (p.get("rendered") or {}).get("text_excerpt"):
                p["rendered"]["text_excerpt"] = p["rendered"]["text_excerpt"][:limit]
            p["jsonld"] = [j[:limit] for j in p["jsonld"]]
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    while len(text) > max_chars and len(data["pages"]) > 1:
        data["pages"] = data["pages"][: max(1, len(data["pages"]) * 2 // 3)]
        data["site"]["note"] = "Some pages were left out of this bundle to fit the input limit."
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return text


def _data_norm(s: str) -> str:
    """Lower-case, single spaces, and no spaces around JSON punctuation."""
    return re.sub(r'\s*([:,{}\[\]])\s*', r"\1", _WS.sub(" ", s or "").strip().lower())


def haystack(bundle: dict[str, Any]) -> dict[str, str]:
    """Normalised searchable text for quote verification.

    One entry per page URL with the page's text (raw and rendered), '*' for the text of the
    site files (robots.txt, llms.txt), and '#data' for the whole bundle as compact JSON: an agent that quotes the audit
    data itself (for example ``"status":404``) is checked against that.
    """
    def norm(s: str) -> str:
        return _WS.sub(" ", s or "").strip().lower()

    out: dict[str, str] = {}
    for p in bundle.get("pages", []):
        parts = [p.get("title") or "", p.get("meta_description") or "", p.get("canonical") or "",
                 " ".join(p.get("headings", [])), p.get("text_excerpt") or "", " ".join(p.get("jsonld", [])),
                 json.dumps(p.get("og", {}), ensure_ascii=False), json.dumps(p.get("links", {}), ensure_ascii=False)]
        r = p.get("rendered") or {}
        parts += [r.get("title") or "", " ".join(r.get("headings", []) or []), r.get("text_excerpt") or "",
                  " ".join(r.get("jsonld", []) or []), json.dumps(r.get("og", {}), ensure_ascii=False),
                  json.dumps(r.get("links", {}), ensure_ascii=False)]
        out[p["url"]] = norm(" ".join(parts))
    site = bundle.get("site", {})
    files = [(site.get("robots_txt") or {}).get("text") or ""]
    files += [(site.get(k) or {}).get("text") or "" for k in ("llms.txt", "llms-full.txt")]
    out["*"] = norm(" ".join(files))  # text of the site files; everything else in the bundle is audit data
    out["#data"] = _data_norm(json.dumps(bundle, ensure_ascii=False, separators=(",", ":")))
    return out


def quote_found(quote: str, text: str, data: bool = False) -> bool:
    """True when every part of ``quote`` (split at '...' elisions) occurs in ``text``."""
    q = _data_norm(quote) if data else norm_text(quote)
    parts = [x.strip() for x in re.split(r"\.\.\.|\u2026", q) if len(x.strip()) >= 3]
    return bool(parts) and all(x in text for x in parts)


def norm_text(s: str) -> str:
    return _WS.sub(" ", s or "").strip().lower()
