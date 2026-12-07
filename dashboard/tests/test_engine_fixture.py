"""Fixture tests for the audit engine against a local static site with seeded defects.

Runs the real runner subprocess (as the worker does) against a loopback
preview server: no internet access is needed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

DASHBOARD = Path(__file__).resolve().parents[1]

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
{head}</head><body><h1>{title}</h1><nav>{nav}</nav><main>{body}</main></body></html>"""
NAV = '<a href="/">Home</a> <a href="/about/">About</a> <a href="/listings/">Listings</a> <a href="/contact-us/">Contact</a>'
WORDS = " ".join(["Luxury waterfront residences with private beach access and panoramic views."] * 40)


def _site(root: Path, origin: str, fixed: bool = False) -> None:
    canonical_host = origin if fixed else "https://staging.fixture.invalid"
    pages = {
        "index.html": ("Fixture Home", WORDS),
        "about/index.html": ("About the fixture", WORDS),
        "listings/index.html": ("Listings", WORDS),
    }
    for rel, (title, body) in pages.items():
        path = "/" + rel.replace("index.html", "")
        head = (f'<meta name="description" content="{title} description for testing purposes only, long enough.">'
                f'<link rel="canonical" href="{canonical_host}{path}"><meta property="og:image" content="/og.jpg">')
        nav = NAV.replace("/contact-us/", "/about/") if fixed else NAV
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(PAGE.format(title=title, head=head, nav=nav, body=f"<p>{body}</p>"), encoding="utf-8")
    (root / "og.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 2000)
    (root / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {origin}/sitemap.xml\n", encoding="utf-8")
    urls = ["/", "/about/", "/listings/"] + ([] if fixed else ["/old-listings/"])
    (root / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(f"<url><loc>{origin}{u}</loc></url>" for u in urls) + "</urlset>", encoding="utf-8")


def _run(command: str, payload: dict, tmp: Path, local_targets: str) -> dict:
    inp, out = tmp / f"{command}.in.json", tmp / f"{command}.out.json"
    inp.write_text(json.dumps(payload), encoding="utf-8")
    env = dict(os.environ, SAVOIR_SEO_LOCAL_TARGETS=local_targets, PYTHONIOENCODING="utf-8",
               PYTHONPATH=str(DASHBOARD) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    proc = subprocess.run([sys.executable, "-m", "savoir_dashboard.engine.runner", command, "--input", str(inp), "--output", str(out)],
                          cwd=DASHBOARD, env=env, capture_output=True, text=True, encoding="utf-8", timeout=240)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    return json.loads(out.read_text(encoding="utf-8"))


@pytest.fixture()
def served_site(tmp_path):
    from savoir_dashboard.engine.preview import serve

    root = tmp_path / "site"
    root.mkdir()
    with serve(root) as origin:
        _site(root, origin)
        yield root, origin


def test_audit_finds_seeded_defects(served_site, tmp_path):
    _, origin = served_site
    hostport = origin.split("//")[1]
    res = _run("audit", {"options": {"url": origin + "/", "mode": "site", "max_pages": 20, "budget_s": 120,
                                     "render": False, "transport": False, "local_target": True}}, tmp_path, hostport)
    ids = {f["check_id"] for f in res["findings"]}
    assert {"canonical-wrong-host", "broken-internal-link", "sitemap-url-error", "og-image-relative"} <= ids, ids
    assert res["limits"]["pages_crawled"] >= 3
    assert any(u["metric"].startswith("PageSpeed") for u in res["limits"]["unavailable"])
    assert 0 <= res["scores"]["health"] <= 100
    # Raw evidence is labelled with its source.
    canon = next(f for f in res["findings"] if f["check_id"] == "canonical-wrong-host")
    assert canon["evidence"]["source"] == "raw_html" and canon["fix_policy"] == "auto"


def test_audit_refuses_private_target_without_allowlist(served_site, tmp_path):
    _, origin = served_site
    inp, out = tmp_path / "x.json", tmp_path / "x.out.json"
    inp.write_text(json.dumps({"options": {"url": origin + "/", "mode": "page", "render": False, "transport": False}}), encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(DASHBOARD), PYTHONIOENCODING="utf-8")
    env.pop("SAVOIR_SEO_LOCAL_TARGETS", None)
    proc = subprocess.run([sys.executable, "-m", "savoir_dashboard.engine.runner", "audit", "--input", str(inp), "--output", str(out)],
                          cwd=DASHBOARD, env=env, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 2
    assert "refused" in proc.stdout.lower()


def test_recheck_maps_build_output_to_production_origin(tmp_path):
    """A build directory is re-checked as if it were served at the production origin."""
    build = tmp_path / "build"
    build.mkdir()
    prod = "http://127.0.0.1:4999"  # stands in for the production origin; never contacted
    _site(build, prod, fixed=True)
    res = _run("recheck", {"build_dir": str(build), "options": {"url": prod + "/", "mode": "site", "expected_origin": prod,
               "max_pages": 20, "budget_s": 120, "render": False, "transport": False, "local_target": True}},
               tmp_path, "127.0.0.1:4999")
    ids = {f["check_id"] for f in res["findings"]}
    assert not ({"canonical-wrong-host", "broken-internal-link", "sitemap-url-error"} & ids), ids
    assert all(u["url"].startswith(prod) for u in res["checked_urls"])
    assert res["preview"]["served_as"] == prod
