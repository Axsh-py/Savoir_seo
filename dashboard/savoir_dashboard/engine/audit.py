"""Audit engine: one bounded crawl plus deterministic checks, as structured findings.

The engine reuses the upstream scripts (crawl_site, page_checks, transport_check,
render_page, url_safety). It adds Savoir checks for canonicals, social preview
URLs, broken internal links and sitemap routes, aggregates per-page results into
findings, and records what could not be measured.

Evidence sources stay distinct:
  raw_html      the server response, as a crawler without JavaScript sees it
  rendered_dom  the DOM after Chromium ran the page's JavaScript
  http / crawl / sitemap / robots / tls / provider   everything else

Fetching is pluggable so the same engine re-checks a fix preview:
  RecordingFetcher  live, through url_safety (SSRF and DNS-rebinding safe)
  MappedFetcher     serves the site's production origin from a local preview build
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

from . import ensure_scripts_on_path
from .catalog import AUTO, CATEGORY_WEIGHTS, SEVERITY_ORDER, SEVERITY_PENALTY, describe, guidance

ensure_scripts_on_path()

import crawl_site  # noqa: E402
import page_checks  # noqa: E402
import url_safety  # noqa: E402
from bs4 import BeautifulSoup  # noqa: E402

Progress = Callable[[float, str, str], None]

MAX_EVIDENCE_ITEMS = 40
MAX_STATUS_PROBES = 60
MAX_IMAGE_PROBES = 15
MAX_RENDER_PAGES = 3  # always rendered; more up to AuditOptions.render_pages while time allows
RENDERED_ADDS = {"tel-link-mismatch"}
# Raw-HTML checks that a JavaScript-dependent page fails only because its content is added by
# JavaScript: on those pages the issue is reported once, as js-only-content.
RESOLVED_BY_RENDERING = {"thin-content", "missing-h1"}
FETCH_CAP_BYTES = 10 * 1024 * 1024
EXCERPT_CHARS = 600


class AuditError(Exception):
    """A failure the user can act on (invalid URL, blocked target, timeout)."""


def _noop(_f: float, _s: str, _m: str) -> None:
    return None


# ---------------------------------------------------------------------------
# Fetchers
# ---------------------------------------------------------------------------


class RecordingFetcher:
    """Live fetcher for crawl_site that keeps each response for later checks."""

    def __init__(self, timeout: int, deadline: float):
        self.timeout = timeout
        self.deadline = deadline
        self.responses: dict[str, dict[str, Any]] = {}
        self.count = 0
        self.on_fetch: Optional[Callable[[str], None]] = None

    def fetch(self, url: str, max_bytes: int = FETCH_CAP_BYTES) -> dict[str, Any]:
        if time.monotonic() >= self.deadline:
            return {"status": None, "headers": {}, "body": b"", "url": url, "error": "audit time budget exceeded"}
        if not url_safety.validate_url(url):
            return {"status": None, "headers": {}, "body": b"", "url": url, "error": "url_safety: blocked or invalid URL"}
        try:
            res = crawl_site._live_fetch(url, self.timeout, max_bytes, self.deadline)
        except url_safety.URLSafetyError as exc:
            res = {"status": None, "headers": {}, "body": b"", "url": url, "error": f"url_safety: {exc}"}
        except Exception as exc:  # network errors become observations, not crashes
            res = {"status": None, "headers": {}, "body": b"", "url": url, "error": f"{type(exc).__name__}: {exc}"[:300]}
        self.count += 1
        self.responses[url] = res
        if self.on_fetch:
            self.on_fetch(url)
        return res

    def __call__(self, url: str) -> dict[str, Any]:
        return self.fetch(url)


class MappedFetcher(RecordingFetcher):
    """Serve ``expected_origin`` URLs from a local preview server.

    Used to re-run the audit checks against a fix branch's build output. Only
    URLs on the expected origin are fetched (rewritten to the preview origin);
    anything else is reported as not checked, never fetched.
    """

    def __init__(self, expected_origin: str, preview_origin: str, timeout: int, deadline: float):
        super().__init__(timeout, deadline)
        self.expected_origin = expected_origin.rstrip("/")
        self.preview_origin = preview_origin.rstrip("/")
        preview_host = urlsplit(self.preview_origin).hostname or ""
        if preview_host not in {"127.0.0.1", "localhost", "::1"}:
            raise AuditError("Preview origin must be a loopback address.")

    def fetch(self, url: str, max_bytes: int = FETCH_CAP_BYTES) -> dict[str, Any]:
        import requests

        if not (url == self.expected_origin or url.startswith(self.expected_origin + "/")):
            res = {"status": None, "headers": {}, "body": b"", "url": url,
                   "error": "outside the preview build: not checked"}
            self.responses[url] = res
            return res
        target = self.preview_origin + url[len(self.expected_origin):]
        try:
            resp = requests.get(target, allow_redirects=False, timeout=self.timeout, stream=True)
            body = resp.raw.read(max_bytes + 1, decode_content=True)[:max_bytes]
            headers = {k: v for k, v in resp.headers.items()}
            if "Location" in headers:
                headers["Location"] = headers["Location"].replace(self.preview_origin, self.expected_origin)
            res = {"status": resp.status_code, "headers": headers, "body": body, "url": url}
            resp.close()
        except Exception as exc:
            res = {"status": None, "headers": {}, "body": b"", "url": url, "error": f"{type(exc).__name__}: {exc}"[:300]}
        self.count += 1
        self.responses[url] = res
        if self.on_fetch:
            self.on_fetch(url)
        return res


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", "")).rstrip("/")


def path_of(url: str) -> str:
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _decode(body: bytes, headers: dict[str, Any]) -> str:
    ctype = ""
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            ctype = str(v)
    try:
        return url_safety.decode_body(body, ctype)
    except Exception:
        return body.decode("utf-8", errors="replace")


def _is_html(headers: dict[str, Any], body: bytes) -> bool:
    ctype = next((str(v) for k, v in (headers or {}).items() if k.lower() == "content-type"), "")
    return crawl_site._is_html_response(ctype, body)


def _fingerprint(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]


_TITLES = {
    "broken-internal-link": "Broken internal link",
    "sitemap-url-error": "Sitemap lists a URL that does not return 200",
    "sitemap-missing-route": "Indexable page missing from the sitemap",
    "sitemap-missing": "No XML sitemap found",
    "sitemap-wrong-host": "Sitemap lists URLs on another host",
    "robots-missing": "robots.txt is missing",
    "robots-missing-sitemap": "robots.txt does not declare the sitemap",
    "robots-blocks-all": "robots.txt blocks all crawlers",
    "robots-unreachable": "robots.txt could not be read",
    "canonical-wrong-host": "Canonical uses the wrong host",
    "canonical-not-absolute": "Canonical is not an absolute URL",
    "canonical-insecure": "Canonical uses http:// on an https:// site",
    "canonical-target-broken": "Canonical target does not return 200",
    "og-url-wrong-host": "og:url uses the wrong host",
    "og-url-relative": "og:url is not absolute",
    "og-image-relative": "og:image is not an absolute URL",
    "og-image-insecure": "og:image uses http://",
    "og-image-wrong-host": "og:image points at a development or staging host",
    "og-image-broken": "og:image does not load",
    "redirect-chain": "Redirect chain",
    "duplicate-title": "Duplicate title across pages",
    "duplicate-description": "Duplicate meta description across pages",
    "server-error": "Page returns a server error",
    "page-unreachable": "Page could not be fetched",
    "js-only-content": "Main content appears only after JavaScript runs",
    "tel-link-mismatch": "Click-to-call link dials a different number than the one shown",
}


def title_for(check_id: str) -> str:
    if check_id in _TITLES:
        return _TITLES[check_id]
    text = check_id.replace("-", " ").replace("og ", "og:").replace("jsonld", "JSON-LD")
    return text[:1].upper() + text[1:]


_DEV_HOST_RE = re.compile(r"(^|\.)(localhost|127\.0\.0\.1|0\.0\.0\.0|.*\.local|.*\.test|.*\.vercel\.app|.*\.netlify\.app)$|(^|[.-])(staging|stage|dev|preview)[.-]", re.I)


@dataclass
class FindingBuilder:
    """Aggregates per-URL observations into one finding per (check, key)."""

    origin: str
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)

    def add(self, check_id: str, url: str, *, severity: str, message: str, source: str,
            observed: Any = None, key: str = "", extra: Optional[dict] = None) -> None:
        fp = _fingerprint(check_id, key)
        category, policy, reason = describe(check_id)
        f = self.findings.get(fp)
        if f is None:
            f = {
                "fingerprint": fp,
                "check_id": check_id,
                "category": category,
                "severity": severity,
                "title": title_for(check_id),
                "message": message,
                "recommendation": guidance(check_id, self.origin, path_of(url) if url else "/"),
                "fix_policy": policy,
                "policy_reason": reason,
                "urls": [],
                "evidence": {"source": source, "items": [], "truncated": False},
            }
            self.findings[fp] = f
        if SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(f["severity"], 9):
            f["severity"] = severity
        if url and url not in f["urls"]:
            f["urls"].append(url)
        items = f["evidence"]["items"]
        if len(items) < MAX_EVIDENCE_ITEMS:
            item = {"url": url, "observed": observed}
            if extra:
                item.update(extra)
            items.append(item)
        else:
            f["evidence"]["truncated"] = True

    def drop(self, check_id: str, url: str) -> None:
        for f in self.findings.values():
            if f["check_id"] == check_id and url in f["urls"]:
                f["urls"].remove(url)
                f["evidence"]["items"] = [i for i in f["evidence"]["items"] if i.get("url") != url]
        for fp in [fp for fp, f in self.findings.items() if not f["urls"] and f["check_id"] == check_id]:
            del self.findings[fp]

    def result(self) -> list[dict[str, Any]]:
        out = list(self.findings.values())
        out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["category"], f["check_id"], f["fingerprint"]))
        return out


# ---------------------------------------------------------------------------
# Stack detection
# ---------------------------------------------------------------------------

_STACK_SIGNALS: list[tuple[str, str, re.Pattern[str]]] = [
    ("nextjs", "Next.js", re.compile(r"/_next/static/|__NEXT_DATA__|self\.__next_f", re.I)),
    ("react-router", "React Router / Remix", re.compile(r"__reactRouterContext|__remixContext|window\.__remixManifest|\bdata-discover=", re.I)),
    ("wordpress", "WordPress", re.compile(r"/wp-content/|/wp-includes/|api\.w\.org|<meta[^>]+generator[^>]+WordPress", re.I)),
    ("shopify", "Shopify", re.compile(r"cdn\.shopify\.com|Shopify\.theme|shopify-section", re.I)),
    ("nuxt", "Nuxt", re.compile(r"__NUXT__|/_nuxt/", re.I)),
    ("gatsby", "Gatsby", re.compile(r"___gatsby|/page-data/", re.I)),
    ("astro", "Astro", re.compile(r"<astro-island|astro-[a-z0-9]{6,}", re.I)),
    ("webflow", "Webflow", re.compile(r"webflow\.js|data-wf-page", re.I)),
    ("wix", "Wix", re.compile(r"static\.wixstatic\.com|wix-bolt", re.I)),
    ("squarespace", "Squarespace", re.compile(r"static1\.squarespace\.com", re.I)),
]


def detect_stack(headers: dict[str, Any], html: str) -> tuple[str, list[str]]:
    evidence: list[str] = []
    hdr = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if "x-shopify-stage" in hdr or "x-shopid" in hdr:
        return "shopify", ["response header x-shopify-*"]
    powered = hdr.get("x-powered-by", "")
    if "next.js" in powered.lower():
        return "nextjs", [f"x-powered-by: {powered}"]
    for key, label, pattern in _STACK_SIGNALS:
        m = pattern.search(html or "")
        if m:
            evidence.append(f"{label}: markup contains '{m.group(0)[:60]}'")
            return key, evidence
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html or "", re.I)
    if gen:
        return "other", [f"generator meta: {gen.group(1)[:80]}"]
    if hdr.get("server"):
        evidence.append(f"server: {hdr['server'][:60]}")
    return "unknown", evidence or ["no framework signature found; general checks apply"]


# ---------------------------------------------------------------------------
# Savoir page checks (canonical correctness, social preview URLs)
# ---------------------------------------------------------------------------


def _meta(soup: BeautifulSoup, prop: str) -> Optional[str]:
    tag = soup.find("meta", attrs={"property": prop}) or soup.find("meta", attrs={"name": prop})
    if tag is None:
        return None
    return str(tag.get("content") or "").strip()


_PHONE_TEXT = re.compile(r"(?<![\w+])((?:\+|00)?\(?\d[\d\s().-]{6,20}\d)")


def _phone(raw: str) -> tuple[str, bool]:
    """Digits of a phone number and whether it is written in international form (+ or 00)."""
    raw = raw.strip()
    digits = re.sub(r"\D", "", raw)
    intl = raw.startswith("+") or raw.startswith("00")
    if raw.startswith("00"):
        digits = digits[2:]
    return digits, intl


def same_phone(a: tuple[str, bool], b: tuple[str, bool]) -> bool:
    """Equal numbers; a national number (leading 0) matches the end of an international one."""
    (da, ia), (db, ib) = a, b
    if da == db:
        return True
    if ia and ib:
        return False  # two international numbers must match exactly (+7... is not +971...)
    nat, other = (da, db) if not ia else (db, da)
    nat = nat.lstrip("0")
    return len(nat) >= 7 and other.endswith(nat)


def phone_link_checks(soup: BeautifulSoup) -> list[dict[str, Any]]:
    """tel: links whose number differs from the number shown on the page.

    Upstream has no such check (page_checks.py and render_page.py skip tel: links). A tel: link
    is flagged when it matches no visible number but shares its last 7 digits with one: the
    same number with a typo (a dropped or wrong country-code digit) sends calls elsewhere.
    """
    tels: dict[str, str] = {}
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if href.lower().startswith("tel:"):
            tels.setdefault(href, a.get_text(" ", strip=True))
    if not tels:
        return []
    body = BeautifulSoup(str(soup), "lxml")
    for tag in body(["script", "style", "noscript", "template", "head"]):
        tag.decompose()
    shown = [m.strip() for m in _PHONE_TEXT.findall(body.get_text(" "))]
    shown = [x for x in dict.fromkeys(shown) if 8 <= len(re.sub(r"\D", "", x)) <= 15]
    out = []
    for href, label in tels.items():
        link = _phone(href[4:].split("?")[0].replace("%20", " "))
        candidates = shown + ([label] if 8 <= len(re.sub(r"\D", "", label)) <= 15 else [])
        if any(same_phone(link, _phone(c)) for c in candidates):
            continue
        near = [c for c in candidates if _phone(c)[0][-7:] == link[0][-7:]]
        if near:
            out.append({"href": href, "shown": near[0]})
    return out


def savoir_page_checks(html: str, page_url: str, expected_origin: str) -> list[dict[str, Any]]:
    """Canonical, social-preview and phone-link checks against the configured origin."""
    soup = BeautifulSoup(html, "lxml")
    out: list[dict[str, Any]] = []
    site_https = expected_origin.startswith("https://")
    exp_host = _host(expected_origin)

    def add(check_id: str, severity: str, message: str, observed: str) -> None:
        out.append({"id": check_id, "severity": severity, "message": message, "observed": observed})

    canon_tag = None
    for link in soup.find_all("link"):
        rels = [r.lower() for r in (link.get("rel") or [])]
        if "canonical" in rels:
            canon_tag = link
            break
    if canon_tag is not None:
        href = str(canon_tag.get("href") or "").strip()
        parts = urlsplit(href)
        if href and not parts.scheme:
            add("canonical-not-absolute", "Medium", "The canonical is a relative URL. Google accepts it, but an absolute URL on the production origin removes any ambiguity.", href)
        elif parts.scheme == "http" and site_https:
            add("canonical-insecure", "High", "The canonical uses http:// while the site is served over https://, so it names a URL that redirects.", href)
        if parts.hostname and parts.hostname.lower() != exp_host:
            add("canonical-wrong-host", "High", f"The canonical points at host '{parts.hostname}', not the site's origin '{exp_host}'. Search engines are asked to index the other host.", href)
    og_url = _meta(soup, "og:url")
    if og_url:
        parts = urlsplit(og_url)
        if not parts.scheme:
            add("og-url-relative", "Medium", "og:url is relative. Open Graph requires an absolute URL.", og_url)
        elif parts.hostname and parts.hostname.lower() != exp_host:
            add("og-url-wrong-host", "Medium", f"og:url points at host '{parts.hostname}', not '{exp_host}'. Shares are attributed to the other host.", og_url)
    for prop in ("og:image", "twitter:image"):
        img = _meta(soup, prop)
        if not img:
            continue
        parts = urlsplit(img)
        if not parts.scheme and not img.startswith("//"):
            add("og-image-relative", "Medium", f"{prop} is a relative URL. Social platforms need an absolute URL and show no image otherwise.", img)
        elif parts.scheme == "http" and site_https:
            add("og-image-insecure", "Medium", f"{prop} uses http:// on an https:// site; some platforms refuse insecure images.", img)
        host = (parts.hostname or "").lower()
        if host and host != exp_host and _DEV_HOST_RE.search(host):
            add("og-image-wrong-host", "Medium", f"{prop} points at '{host}', which looks like a development or staging host.", img)
    for m in phone_link_checks(soup):
        add("tel-link-mismatch", "High",
            f"The click-to-call link {m['href']} dials a different number from the one shown on the page "
            f"({m['shown']}): visitors who tap it reach another number.", f"{m['href']} vs shown {m['shown']}")
    return out


def social_image_urls(html: str, page_url: str) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    out = []
    for prop in ("og:image", "twitter:image"):
        val = _meta(soup, prop)
        if val:
            out.append(urljoin(page_url, val))
    return out


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


@dataclass
class AuditOptions:
    url: str
    mode: str = "site"  # "page" | "site"
    expected_origin: str = ""
    max_pages: int = 50
    max_depth: int = 3
    timeout: int = 15
    budget_s: int = 600
    render: bool = True
    transport: bool = True
    local_target: bool = False
    pagespeed_key: str = ""
    pagespeed_strategy: str = "mobile"
    render_pages: int = MAX_RENDER_PAGES  # pages rendered in Chromium (time budget permitting)
    agent_evidence: bool = False  # collect the evidence bundle for the AI specialist agents


def _status_probe(fetcher: RecordingFetcher, url: str) -> dict[str, Any]:
    res = fetcher.responses.get(url)
    if res is None:
        res = fetcher.fetch(url, max_bytes=64 * 1024)
    return {"status": res.get("status"), "error": res.get("error"),
            "location": next((v for k, v in (res.get("headers") or {}).items() if k.lower() == "location"), None),
            "content_type": next((v for k, v in (res.get("headers") or {}).items() if k.lower() == "content-type"), "")}


def _sitemap_documents(fetcher: RecordingFetcher) -> list[tuple[str, bytes]]:
    docs = []
    for url, res in fetcher.responses.items():
        body = res.get("body") or b""
        if res.get("status") == 200 and body and ("sitemap" in url.lower() or body.lstrip()[:200].lower().find(b"<urlset") >= 0):
            head = body.lstrip()[:400].lower()
            if b"<urlset" in head or b"<sitemapindex" in head or body.startswith(b"\x1f\x8b"):
                docs.append((url, body))
    return docs


def _robots_info(fetcher: RecordingFetcher, origin: str) -> dict[str, Any]:
    res = fetcher.responses.get(origin + "/robots.txt") or {}
    body = _decode(res.get("body") or b"", res.get("headers") or {}) if res else ""
    info = {"status": res.get("status"), "error": res.get("error"), "sitemaps": [], "blocks_all": False, "excerpt": body[:EXCERPT_CHARS]}
    agent_star = False
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = (s.strip() for s in line.split(":", 1))
        key = key.lower()
        if key == "sitemap":
            info["sitemaps"].append(val)
        elif key == "user-agent":
            agent_star = val == "*"
        elif key == "disallow" and agent_star and val == "/":
            info["blocks_all"] = True
        elif key == "allow" and agent_star and val == "/":
            info["blocks_all"] = False
    return info


def observe(html: str) -> dict[str, Any]:
    """The SEO-relevant values of one document, for before/after evidence."""
    soup = BeautifulSoup(html, "lxml")
    canon = None
    for link in soup.find_all("link"):
        if "canonical" in [r.lower() for r in (link.get("rel") or [])]:
            canon = str(link.get("href") or "").strip()
            break
    desc = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    robots = soup.find("meta", attrs={"name": re.compile("^robots$", re.I)})
    title = soup.title.get_text(strip=True) if soup.title else None
    hrefs = sorted({str(a.get("href")) for a in soup.find_all("a") if a.get("href")})[:80]
    return {
        "title": title,
        "meta_description": str(desc.get("content")) if desc else None,
        "canonical": canon,
        "og:url": _meta(soup, "og:url"),
        "og:image": _meta(soup, "og:image"),
        "robots": str(robots.get("content")) if robots else None,
        "links": hrefs,
    }


def _page_meta_signals(html: str) -> dict[str, Any]:
    soup = BeautifulSoup(html, "lxml")
    robots = " ".join(str(m.get("content") or "") for m in soup.find_all("meta", attrs={"name": re.compile("^(robots|googlebot)$", re.I)})).lower()
    canon = None
    for link in soup.find_all("link"):
        if "canonical" in [r.lower() for r in (link.get("rel") or [])]:
            canon = str(link.get("href") or "").strip()
            break
    return {"noindex": "noindex" in robots, "canonical": canon}


def run_audit(opts: AuditOptions, *, fetcher: Optional[RecordingFetcher] = None,
              progress: Progress = _noop) -> dict[str, Any]:
    started = time.time()
    raw_url = (opts.url or "").strip()
    if not re.match(r"^https?://", raw_url, re.I):
        raise AuditError(f"Invalid URL {opts.url!r}: use an absolute http:// or https:// URL.")
    try:
        url_safety.validate_url_strict(raw_url)
    except Exception as exc:
        raise AuditError(f"URL refused by the safety checks: {exc}") from None

    expected_origin = (opts.expected_origin or origin_of(raw_url)).rstrip("/")
    max_pages = 1 if opts.mode == "page" else max(1, min(opts.max_pages, crawl_site.MAX_PAGES_CEILING))
    deadline = time.monotonic() + max(30, opts.budget_s)
    if fetcher is None:
        fetcher = RecordingFetcher(opts.timeout, deadline)
    else:
        fetcher.deadline = deadline
    fb = FindingBuilder(expected_origin)
    unavailable: list[dict[str, str]] = []
    data_sources = ["crawl_site", "page_checks", "savoir_checks"]

    def on_fetch(url: str) -> None:
        progress(min(0.55, 0.05 + 0.5 * fetcher.count / max(1, max_pages + 4)), "crawl", f"Fetched {fetcher.count} URL(s): {url[:120]}")

    fetcher.on_fetch = on_fetch
    progress(0.02, "crawl", f"Crawling {raw_url} ({opts.mode}, up to {max_pages} page(s))")
    try:
        crawl = crawl_site.crawl_site(
            raw_url,
            max_pages=max_pages,
            max_depth=0 if opts.mode == "page" else opts.max_depth,
            timeout=opts.timeout,
            include_sitemap=True,
            fetcher=fetcher,
        )
    except url_safety.URLSafetyError as exc:
        raise AuditError(f"URL refused by the safety checks: {exc}") from None
    fetcher.on_fetch = None
    meta = crawl["meta"]
    summary = crawl["summary"]
    pages = crawl["pages"]
    if not any(p.get("status") for p in pages):
        # Nothing answered: a score would be meaningless, so the run fails with the reason.
        reason = meta.get("crawl_blocked_reason") or next((p.get("error") for p in pages if p.get("error")), "") or "no response"
        raise AuditError(f"No page of {expected_origin} could be fetched, so nothing was audited "
                         f"(robots.txt: {meta.get('robots_status')}; {str(reason)[:240]}). "
                         "Check that the site is up and reachable from this server, then run the audit again.")

    if meta.get("crawl_blocked_reason"):
        fb.add("robots-unreachable", expected_origin + "/robots.txt", severity="Critical",
               message=meta["crawl_blocked_reason"], source="robots",
               observed={"robots_status": meta.get("robots_status"), "http_status": meta.get("robots_http_status")})

    # Home page: stack detection and evidence
    home_html = ""
    home_headers: dict[str, Any] = {}
    for p in pages:
        res = fetcher.responses.get(p["url"]) or fetcher.responses.get(p.get("final_url") or "")
        if res and res.get("status") == 200 and _is_html(res.get("headers") or {}, res.get("body") or b""):
            home_html = _decode(res["body"], res.get("headers") or {})
            home_headers = res.get("headers") or {}
            break
    stack, stack_evidence = detect_stack(home_headers, home_html)

    # Per-page checks on raw HTML
    progress(0.58, "checks", f"Running page checks on {len(pages)} page(s)")
    checked_urls: list[dict[str, Any]] = []
    page_html: dict[str, str] = {}
    page_signals: dict[str, dict[str, Any]] = {}
    observations: dict[str, dict[str, Any]] = {}
    for p in pages:
        url = p["url"]
        res = fetcher.responses.get(url) or {}
        status = p.get("status")
        entry = {"url": url, "status": status, "final_url": p.get("final_url"), "depth": p.get("depth"),
                 "title": p.get("title"), "canonical": p.get("canonical"), "word_count": p.get("word_count")}
        if p.get("error"):
            entry["error"] = p["error"]
        checked_urls.append(entry)
        observations[url] = {"status": status, "final_url": p.get("final_url")}
        if status is None:
            fb.add("page-unreachable", url, severity="High", message="The page could not be fetched.",
                   source="http", observed=p.get("error") or "no response", key=url)
            continue
        if status >= 500:
            fb.add("server-error", url, severity="High", message=f"The page returned HTTP {status}.",
                   source="http", observed=status, key=url)
            continue
        body = res.get("body") or b""
        if not (200 <= status < 300) or not _is_html(res.get("headers") or {}, body):
            continue
        html = _decode(body, res.get("headers") or {})
        page_html[url] = html
        page_signals[url] = _page_meta_signals(html)
        observations[url].update(observe(html))
        result = page_checks.run_checks(html, url, res.get("headers") or {}, html_bytes=len(body))
        own = savoir_page_checks(html, url, expected_origin)
        own_ids = {o["id"] for o in own}
        for item in result.get("findings", []):
            cid = item["id"]
            if cid == "canonical-points-elsewhere" and own_ids & {"canonical-wrong-host", "canonical-insecure"}:
                continue  # reported precisely by the Savoir check
            fb.add(cid, url, severity=item.get("severity", "Medium"), message=item.get("message", ""),
                   source="raw_html", observed=item.get("evidence") or item.get("detail"))
        for item in own:
            fb.add(item["id"], url, severity=item["severity"], message=item["message"],
                   source="raw_html", observed=item["observed"])

    # Site-level: links, redirects, duplicates
    progress(0.66, "site", "Checking links, redirects and duplicates")
    status_by_url = {p["url"]: p.get("status") for p in pages}
    for link in summary.get("broken_internal_links", []):
        fb.add("broken-internal-link", link["target_url"], severity="High",
               message=f"Internal links point at {link['target_url']}, which returns HTTP {link['status']}.",
               source="crawl", observed={"linked_from": link["source_url"], "status": link["status"]},
               key=link["target_url"], extra={"source_url": link["source_url"]})
    for chain in summary.get("redirect_chains", []):
        hops = chain.get("hops", 0)
        if hops and hops > 1:
            fb.add("redirect-chain", chain["url"], severity="Medium",
                   message=f"{chain['url']} reaches {chain['final_url']} after {hops} redirects.",
                   source="http", observed=chain, key=chain["url"])
    for dup in summary.get("duplicate_titles", []):
        for u in dup["urls"]:
            fb.add("duplicate-title", u, severity="Medium", message="Several pages share the same title.",
                   source="raw_html", observed=dup["title"], key=dup["title"])
    for dup in summary.get("duplicate_descriptions", []):
        for u in dup["urls"]:
            fb.add("duplicate-description", u, severity="Low", message="Several pages share the same meta description.",
                   source="raw_html", observed=dup["meta_description"], key=dup["meta_description"])

    # Canonical targets
    for url, sig in page_signals.items():
        canon = sig.get("canonical")
        if not canon:
            continue
        absolute = urljoin(url, canon)
        if absolute.rstrip("/") == url.rstrip("/") or origin_of(absolute) != expected_origin:
            continue
        probe = _status_probe(fetcher, absolute) if len(fetcher.responses) < max_pages + MAX_STATUS_PROBES else None
        if probe and probe["status"] is not None and probe["status"] != 200:
            fb.add("canonical-target-broken", url, severity="High",
                   message=f"The canonical target {absolute} returns HTTP {probe['status']}.",
                   source="http", observed={"canonical": absolute, **probe})

    # Robots and sitemaps
    progress(0.72, "sitemaps", "Checking robots.txt and sitemaps")
    robots = _robots_info(fetcher, expected_origin)
    robots_url = expected_origin + "/robots.txt"
    if robots["status"] == 404:
        fb.add("robots-missing", robots_url, severity="Low", message="/robots.txt returns 404.",
               source="robots", observed={"status": 404})
    elif robots["status"] == 200:
        if robots["blocks_all"]:
            fb.add("robots-blocks-all", robots_url, severity="Critical",
                   message="robots.txt disallows '/' for every crawler.", source="robots", observed=robots["excerpt"])
        if not robots["sitemaps"]:
            fb.add("robots-missing-sitemap", robots_url, severity="Low",
                   message="robots.txt has no Sitemap: line.", source="robots", observed=robots["excerpt"])
    sitemap_docs = _sitemap_documents(fetcher)
    sitemap_urls: list[str] = []
    for sm_url, body in sitemap_docs:
        try:
            locs, _children = crawl_site._parse_sitemap_xml(body, sm_url)
        except Exception:
            locs = []
        for loc in locs:
            if loc not in sitemap_urls:
                sitemap_urls.append(loc)
    if not sitemap_docs:
        fb.add("sitemap-missing", expected_origin + "/sitemap.xml", severity="Medium",
               message="No XML sitemap was found at /sitemap.xml or in robots.txt.", source="sitemap",
               observed={"robots_sitemaps": robots["sitemaps"], "sitemap_xml_status": (fetcher.responses.get(expected_origin + "/sitemap.xml") or {}).get("status")})
    else:
        probes = 0
        for loc in sitemap_urls:
            if origin_of(loc) != expected_origin:
                fb.add("sitemap-wrong-host", loc, severity="High", message=f"The sitemap lists {loc}, which is not on {expected_origin}.",
                       source="sitemap", observed=loc)
                continue
            status = status_by_url.get(loc)
            if status is None and probes < MAX_STATUS_PROBES and time.monotonic() < deadline:
                probes += 1
                status = _status_probe(fetcher, loc)["status"]
            if status is not None and status != 200:
                fb.add("sitemap-url-error", loc, severity="Medium",
                       message=f"The sitemap lists {loc}, which returns HTTP {status}.", source="sitemap",
                       observed={"status": status}, key=loc)
        if opts.mode == "site":
            listed = {u.rstrip("/") for u in sitemap_urls}
            for url, sig in page_signals.items():
                if url.rstrip("/") in listed or sig.get("noindex"):
                    continue
                canon = sig.get("canonical")
                if canon and urljoin(url, canon).rstrip("/") != url.rstrip("/"):
                    continue
                fb.add("sitemap-missing-route", url, severity="Low",
                       message="This indexable page returns 200 but is not listed in the sitemap.",
                       source="sitemap", observed={"sitemaps": [d[0] for d in sitemap_docs]}, key=url)
    if not sitemap_docs:
        data_sources.append("robots")
    else:
        data_sources.append("sitemap")

    # Social preview images
    progress(0.78, "social", "Checking social preview images")
    images: dict[str, str] = {}
    for url, html in page_html.items():
        for img in social_image_urls(html, url):
            images.setdefault(img, url)
    for img, page in list(images.items())[:MAX_IMAGE_PROBES]:
        if time.monotonic() >= deadline:
            break
        if isinstance(fetcher, MappedFetcher) and origin_of(img) != expected_origin:
            continue
        if not url_safety.validate_url(img):
            continue
        probe = _status_probe(fetcher, img)
        ok = probe["status"] == 200 and str(probe["content_type"]).lower().startswith("image/")
        if probe["status"] is not None and not ok:
            fb.add("og-image-broken", page, severity="Medium",
                   message=f"The social preview image {img} returns HTTP {probe['status']} ({probe['content_type'] or 'no content type'}).",
                   source="http", observed={"image": img, **probe})

    # Rendered evidence (browser). Every crawled HTML page up to opts.render_pages is rendered once
    # in Chromium (upstream render_page.py --mode always). Its js_gap (raw versus rendered words,
    # links, title, canonical) decides JavaScript dependency with the upstream heuristics, and each
    # raw-HTML finding is marked per URL as still present, or not, after rendering.
    rendering: dict[str, Any] = {"enabled": bool(opts.render), "pages": [], "error": None, "limit": opts.render_pages}
    rendered_html_by_url: dict[str, str] = {}
    if opts.render and page_html and not isinstance(fetcher, MappedFetcher):
        targets = list(page_html)[: max(1, opts.render_pages)]
        progress(0.82, "render", f"Rendering {len(targets)} page(s) in Chromium")
        try:
            import render_page  # noqa: WPS433

            for i, url in enumerate(targets):
                if i >= MAX_RENDER_PAGES and time.monotonic() >= deadline - 60:
                    rendering["note"] = (f"Stopped after {i} of {len(targets)} pages to stay inside the time budget; "
                                         "the other pages have raw-HTML evidence only.")
                    break
                r = render_page.render_page(url, mode="always", timeout_ms=20000, extract_content=False)
                if r.get("error") or not r.get("content"):
                    err = str(r.get("error") or "no rendered content")
                    if "Executable doesn't exist" in err or "playwright" in err.lower():
                        err = "Chromium is not installed for the audit runtime (run: python -m playwright install chromium)."
                        rendering["error"] = err
                        break
                    rendering.setdefault("page_errors", []).append({"url": url, "error": err.splitlines()[0][:200]})
                    continue
                if r.get("sandbox") is False:
                    rendering["sandbox"] = False
                rendered_html = r["content"]
                rendered_html_by_url[url] = rendered_html
                gap = r.get("js_gap") or {}
                raw_words = (gap.get("raw") or {}).get("words")
                ren_words = (gap.get("rendered") or {}).get("words")
                if raw_words is None:
                    raw_words = len(re.findall(r"\w+", BeautifulSoup(page_html[url], "lxml").get_text(" ")))
                    ren_words = len(re.findall(r"\w+", BeautifulSoup(rendered_html, "lxml").get_text(" ")))
                entry = {"url": url, "raw_words": raw_words, "rendered_words": ren_words,
                         "raw_links": (gap.get("raw") or {}).get("links"), "rendered_links": (gap.get("rendered") or {}).get("links"),
                         "js_dependent": bool(gap.get("significant")), "reasons": [str(x)[:200] for x in (gap.get("reasons") or [])][:6],
                         "is_spa": r.get("is_spa")}
                rendering["pages"].append(entry)
                if entry["js_dependent"]:
                    fb.add("js-only-content", url, severity="High",
                           message=(f"The server HTML has {raw_words} words; after JavaScript the page has {ren_words}. "
                                    "Crawlers that do not run JavaScript (most AI crawlers, social previews) miss what only "
                                    "JavaScript adds: " + "; ".join(entry["reasons"][:2])).strip(),
                           source="rendered_dom", observed={k: entry[k] for k in ("raw_words", "rendered_words", "raw_links", "rendered_links", "reasons")})
                rendered_ids = {i["id"] for i in page_checks.run_checks(rendered_html, url, r.get("headers") or {}).get("findings", [])}
                own_rendered = savoir_page_checks(rendered_html, url, expected_origin)
                rendered_ids |= {o["id"] for o in own_rendered}
                for f in fb.findings.values():
                    if url in f["urls"] and f["evidence"]["source"] == "raw_html":
                        f["evidence"].setdefault("rendered", {})[url] = (
                            "also present after rendering" if f["check_id"] in rendered_ids else "not present after rendering (JavaScript changes it)"
                        )
                # Checks whose evidence may exist only in the rendered page (a footer built by JavaScript).
                for o in own_rendered:
                    if o["id"] in RENDERED_ADDS and not any(url in f["urls"] for f in fb.findings.values() if f["check_id"] == o["id"]):
                        fb.add(o["id"], url, severity=o["severity"], message=o["message"], source="rendered_dom", observed=o["observed"])
            # A raw-HTML "thin" or "no H1" on a page whose rendered version has the content is the
            # JavaScript-dependency issue, already reported as js-only-content for that page: the
            # URL moves there instead of being reported as thin (what visitors see is not thin).
            js_pages = {p["url"] for p in rendering["pages"] if p["js_dependent"]}
            moved: dict[str, list[str]] = {}
            for f in list(fb.findings.values()):
                if f["check_id"] not in RESOLVED_BY_RENDERING:
                    continue
                for url in [u for u in f["urls"] if u in js_pages
                            and str((f["evidence"].get("rendered") or {}).get(u, "")).startswith("not present")]:
                    fb.drop(f["check_id"], url)
                    moved.setdefault(f["check_id"], []).append(url)
            if moved:
                rendering["moved_to_js_only_content"] = moved
            rendering["rendered"] = len(rendered_html_by_url)
            if rendering["pages"]:
                data_sources.append("render_page")
        except Exception as exc:
            rendering["error"] = f"{type(exc).__name__}: {exc}"[:300]
    elif opts.render and isinstance(fetcher, MappedFetcher):
        rendering["error"] = "Re-checks use the built HTML output; browser rendering is not part of the re-check."
    if rendering["error"]:
        unavailable.append({"metric": "Browser-rendered evidence", "reason": rendering["error"]})

    # Transport / TLS (upstream transport_check)
    transport: dict[str, Any] = {"ran": False}
    if opts.transport and not opts.local_target and not isinstance(fetcher, MappedFetcher):
        progress(0.9, "transport", "Checking TLS, HTTPS redirect and headers")
        try:
            import transport_check

            t = transport_check.run(raw_url, timeout=min(15, opts.timeout))
            transport = {"ran": True, "summary": t.get("summary")}
            for item in t.get("findings", []):
                sev = str(item.get("severity", "Low")).capitalize()
                sev = sev if sev in SEVERITY_ORDER else "Low"
                fb.add(f"transport-{item.get('id')}", raw_url, severity=sev, message=item.get("message", ""),
                       source="tls", observed=item.get("evidence"), key=str(item.get("id")))
            data_sources.append("transport_check")
        except Exception as exc:
            unavailable.append({"metric": "TLS / security headers", "reason": f"{type(exc).__name__}: {exc}"[:200]})
    elif opts.local_target:
        unavailable.append({"metric": "TLS / security headers", "reason": "Not applicable to a local test target."})

    # PageSpeed (provider data, only when configured)
    metrics: dict[str, Any] = {}
    if opts.pagespeed_key and not isinstance(fetcher, MappedFetcher):
        progress(0.94, "pagespeed", "Querying PageSpeed Insights")
        metrics, psi_error = _pagespeed(raw_url, opts.pagespeed_key, opts.pagespeed_strategy, fb)
        if psi_error:
            unavailable.append({"metric": "PageSpeed Insights / Core Web Vitals", "reason": psi_error})
        else:
            data_sources.append("pagespeed")
    elif not isinstance(fetcher, MappedFetcher):
        unavailable.append({"metric": "PageSpeed Insights / Core Web Vitals", "reason": "No PageSpeed API key configured for this project."})
    if not isinstance(fetcher, MappedFetcher):
        for name in ("Google Search Console", "Google Analytics 4", "Backlinks"):
            unavailable.append({"metric": name, "reason": "Integration not configured for this project, or not queried in this run."})

    agent_evidence: Optional[dict[str, Any]] = None
    if opts.agent_evidence and not isinstance(fetcher, MappedFetcher):
        progress(0.96, "evidence", "Collecting evidence for the AI specialist agents (llms.txt, AI crawler access)")
        try:
            from . import evidence

            home_url = raw_url if opts.mode == "page" else expected_origin + "/"
            crawl_info = {"crawl_complete": meta.get("crawl_complete"), "truncated": meta.get("truncated"),
                          "pages_crawled": meta.get("pages_crawled"), "orphans_verified": summary.get("orphans_verified"),
                          "orphan_urls": (summary.get("orphan_urls") or [])[:30] if summary.get("orphans_verified") else None,
                          "least_linked_pages": (summary.get("least_linked_pages") or [])[:10]}
            extras = {"link_graph": {p["url"]: {"inlinks": p.get("inlinks"), "outlinks": p.get("outlinks"), "depth": p.get("depth")}
                                     for p in pages},
                      "crawl": crawl_info, "rendering": {e["url"]: e for e in rendering["pages"]}}
            progress(0.97, "evidence", "Running the upstream deterministic checks for the agents (agentic_check, content_quality, ...)")
            tools = evidence.run_tools(home_url, page_html, rendered_html_by_url, home_headers)
            for name, status in tools["tools"].items():
                if status != "ok":
                    unavailable.append({"metric": f"Upstream tool {name}", "reason": status})
            agent_evidence = evidence.collect(
                fetcher, expected_origin, home_url, page_html,
                rendered_html_by_url, fetcher.responses.get(expected_origin + "/robots.txt") or {}, sitemap_urls,
                checked_urls, _decode, extras=extras, tools=tools)
        except Exception as exc:
            unavailable.append({"metric": "AI agent evidence bundle", "reason": f"{type(exc).__name__}: {exc}"[:200]})

    findings = fb.result()
    blocked = [c for c in checked_urls if c.get("error") and "robots" in str(c.get("error")).lower()]
    limits = {
        "mode": opts.mode,
        "max_pages": max_pages,
        "max_depth": 0 if opts.mode == "page" else opts.max_depth,
        "time_budget_s": opts.budget_s,
        "stopped_by_time_budget": time.monotonic() >= deadline,
        "pages_crawled": meta.get("pages_crawled"),
        "requests_made": fetcher.count,
        "truncated": meta.get("truncated"),
        "crawl_complete": meta.get("crawl_complete"),
        "depth_limited": meta.get("depth_limited"),
        "rate_limited": meta.get("rate_limited"),
        "robots_status": meta.get("robots_status"),
        "robots_skipped": meta.get("robots_skipped"),
        "errors_count": meta.get("errors_count"),
        "sitemap_urls_count": len(sitemap_urls),
        "uncrawled_sitemap_urls": summary.get("uncrawled_sitemap_urls", [])[:50],
        "blocked_pages": blocked,
        "unavailable": unavailable,
        "rendering": rendering,
        "transport": transport,
    }
    return {
        "url": raw_url,
        "expected_origin": expected_origin,
        "mode": opts.mode,
        "started_at": started,
        "finished_at": time.time(),
        "stack": stack,
        "stack_evidence": stack_evidence,
        "checked_urls": checked_urls,
        "findings": findings,
        "scores": score(findings),
        "limits": limits,
        "metrics": metrics,
        "data_sources": data_sources,
        "robots": {k: robots[k] for k in ("status", "sitemaps", "blocks_all", "excerpt")},
        "sitemaps": [d[0] for d in sitemap_docs],
        "sitemap_urls": sitemap_urls[:500],
        "observations": observations,
        "page_excerpts": {u: h[:EXCERPT_CHARS] for u, h in list(page_html.items())[:20]},
        "agent_evidence": agent_evidence,
    }


def score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_cat: dict[str, int] = {}
    for f in findings:
        pen = SEVERITY_PENALTY.get(f["severity"], 0)
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + pen
    cats = {}
    for cat in CATEGORY_WEIGHTS:
        cats[cat] = max(0, 100 - by_cat.get(cat, 0))
    total_w = sum(CATEGORY_WEIGHTS.values())
    health = round(sum(cats[c] * w for c, w in CATEGORY_WEIGHTS.items()) / total_w)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"health": health, "categories": cats, "severity_counts": counts,
            "fixable": sum(1 for f in findings if f["fix_policy"] == AUTO)}


def _pagespeed(url: str, key: str, strategy: str, fb: FindingBuilder) -> tuple[dict[str, Any], str]:
    try:
        import pagespeed_check
    except Exception as exc:
        return {}, f"pagespeed_check unavailable: {exc}"
    try:
        fn = getattr(pagespeed_check, "run_pagespeed", None) or getattr(pagespeed_check, "fetch_pagespeed", None)
        if fn is None:
            return {}, "pagespeed_check has no callable entry point"
        data = fn(url, strategy=strategy, api_key=key)
    except Exception as exc:
        return {}, f"PageSpeed request failed: {type(exc).__name__}"
    if not isinstance(data, dict) or data.get("error"):
        return {}, f"PageSpeed returned an error: {str((data or {}).get('error'))[:200]}"
    metrics = {"source": "PageSpeed Insights API", "strategy": strategy, "data": data}
    return metrics, ""
