"""Check catalogue: category, fix policy and fix guidance for every check id.

Fix policies
------------
auto       The AI may change source on a fix branch. The result is "verified"
           only when the build passes and the same check passes on the built
           output.
review     The AI may draft a change on a fix branch, but the result always
           ends in "needs_review": copy, metadata wording and preferred-URL
           choices need a person.
proposal   No automated change. The finding carries a precise fix proposal.
           Used for indexing decisions, redirects with unclear destinations,
           listing prices, marketing claims, hosting and server settings.
"""

from __future__ import annotations

AUTO, REVIEW, PROPOSAL = "auto", "review", "proposal"

# check_id -> (category, policy, policy reason)
CATALOG: dict[str, tuple[str, str, str]] = {
    # On-page metadata (upstream page_checks)
    "missing-title": ("On-Page SEO", REVIEW, "Title wording needs a person to confirm it uses verified facts."),
    "title-too-long": ("On-Page SEO", REVIEW, "Title wording needs review."),
    "title-too-short": ("On-Page SEO", REVIEW, "Title wording needs review."),
    "missing-meta-description": ("On-Page SEO", REVIEW, "Description copy must use verified facts and needs review."),
    "meta-description-too-long": ("On-Page SEO", REVIEW, "Description copy needs review."),
    "duplicate-meta-tags": ("On-Page SEO", AUTO, "Removing a duplicated tag is mechanical."),
    "missing-h1": ("On-Page SEO", REVIEW, "Heading copy needs review."),
    "multiple-h1": ("On-Page SEO", REVIEW, "Heading structure change needs review."),
    "heading-level-skip": ("On-Page SEO", REVIEW, "Heading structure change needs review."),
    "title-not-reflected-in-content": ("Content Quality", PROPOSAL, "Content strategy decision."),
    "description-not-reflected-in-content": ("Content Quality", PROPOSAL, "Content strategy decision."),
    "duplicate-title": ("On-Page SEO", REVIEW, "Distinct titles need copy review."),
    "duplicate-description": ("On-Page SEO", REVIEW, "Distinct descriptions need copy review."),
    # Canonicals and indexing
    "missing-canonical": ("Technical SEO", AUTO, "A self-referencing canonical on the site's own origin is mechanical."),
    "canonical-points-elsewhere": ("Technical SEO", REVIEW, "Choosing the preferred URL can be a business decision."),
    "canonical-wrong-host": ("Technical SEO", AUTO, "The canonical uses a host other than the site's configured origin."),
    "canonical-not-absolute": ("Technical SEO", AUTO, "Making the canonical absolute is mechanical."),
    "canonical-insecure": ("Technical SEO", AUTO, "The canonical uses http:// on an https:// site."),
    "canonical-target-broken": ("Technical SEO", AUTO, "The canonical target does not return 200."),
    "noindex": ("Technical SEO", PROPOSAL, "Indexing decisions require business judgment."),
    "noindex-header": ("Technical SEO", PROPOSAL, "Indexing decisions require business judgment."),
    "nofollow": ("Technical SEO", PROPOSAL, "Indexing decisions require business judgment."),
    "meta-refresh-redirect": ("Technical SEO", PROPOSAL, "Redirect destination needs confirmation."),
    "redirect-chain": ("Technical SEO", PROPOSAL, "Redirect rules live in hosting configuration."),
    "hreflang-missing-self": ("International SEO", REVIEW, "Locale mapping needs review."),
    "missing-doctype": ("Technical SEO", AUTO, "Mechanical document fix."),
    "missing-charset": ("Technical SEO", AUTO, "Mechanical document fix."),
    "charset-mismatch": ("Technical SEO", PROPOSAL, "Server header configuration."),
    "missing-lang": ("Technical SEO", AUTO, "Mechanical document fix when the content language is known."),
    "missing-viewport": ("Technical SEO", AUTO, "Mechanical document fix."),
    "uses-frames": ("Technical SEO", PROPOSAL, "Layout rewrite."),
    "deprecated-html-tags": ("Technical SEO", PROPOSAL, "Markup rewrite."),
    "url-too-long": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "url-has-parameters": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "url-uppercase": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "url-underscores": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "url-non-ascii": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "url-double-slash": ("Technical SEO", PROPOSAL, "URL changes need redirects and review."),
    "html-over-2mb": ("Performance", PROPOSAL, "Page weight work."),
    "deep-dom": ("Performance", PROPOSAL, "Template refactor."),
    "wide-dom-node": ("Performance", PROPOSAL, "Template refactor."),
    "server-error": ("Technical SEO", PROPOSAL, "Server or deployment issue."),
    "page-unreachable": ("Technical SEO", PROPOSAL, "Network, DNS or hosting issue."),
    # Content
    "placeholder-text": ("Content Quality", PROPOSAL, "Replacement copy must come from the business."),
    "thin-content": ("Content Quality", PROPOSAL, "Content must come from the business."),
    "ai-directive-text": ("Content Quality", PROPOSAL, "Hidden instruction text must be reviewed by a person."),
    # Images and links
    "images-missing-alt": ("Images", REVIEW, "Alt text describes the image and needs review."),
    "images-missing-dimensions": ("Images", PROPOSAL, "Needs the real image dimensions."),
    "first-image-lazy-loaded": ("Performance", AUTO, "Removing lazy loading from the first image is mechanical."),
    "links-without-text": ("Links", REVIEW, "Accessible link text needs review."),
    "generic-anchor-text": ("Links", REVIEW, "Anchor wording needs review."),
    "links-to-http": ("Links", AUTO, "Upgrading internal or known-https links is mechanical."),
    "mixed-content": ("Security & Transport", AUTO, "Upgrading resource URLs to https is mechanical."),
    "broken-internal-link": ("Links", AUTO, "Point the link at the existing page, or flag it when the destination is unclear."),
    # Social previews
    "missing-open-graph": ("Social Previews", REVIEW, "Preview copy needs review."),
    "missing-og-image": ("Social Previews", REVIEW, "Choosing a preview image needs review."),
    "og-url-differs-from-canonical": ("Social Previews", AUTO, "og:url should match the canonical."),
    "og-url-wrong-host": ("Social Previews", AUTO, "og:url uses a host other than the site's origin."),
    "og-url-relative": ("Social Previews", AUTO, "og:url must be absolute."),
    "og-image-relative": ("Social Previews", AUTO, "og:image must be an absolute URL."),
    "og-image-insecure": ("Social Previews", AUTO, "og:image uses http:// on an https:// site."),
    "og-image-wrong-host": ("Social Previews", AUTO, "og:image points at a development or staging host."),
    "og-image-broken": ("Social Previews", AUTO, "og:image does not return an image."),
    # Structured data
    "invalid-jsonld": ("Schema / Structured Data", AUTO, "Fixing JSON syntax is mechanical."),
    "schema-missing-organization": ("Schema / Structured Data", REVIEW, "Organization facts must be verified."),
    # Sitemaps and robots
    "sitemap-missing": ("Sitemaps & Robots", AUTO, "Generate the sitemap from the site's own routes."),
    "sitemap-url-error": ("Sitemaps & Robots", AUTO, "The sitemap lists a URL that does not return 200."),
    "sitemap-missing-route": ("Sitemaps & Robots", AUTO, "An indexable page is missing from the sitemap."),
    "sitemap-wrong-host": ("Sitemaps & Robots", AUTO, "The sitemap lists URLs on another host."),
    "robots-missing": ("Sitemaps & Robots", AUTO, "Add a robots.txt that allows crawling and names the sitemap."),
    "robots-missing-sitemap": ("Sitemaps & Robots", AUTO, "Declare the sitemap in robots.txt."),
    "robots-blocks-all": ("Sitemaps & Robots", PROPOSAL, "Indexing decisions require business judgment."),
    "robots-unreachable": ("Sitemaps & Robots", PROPOSAL, "Server or deployment issue."),
    # Transport (upstream transport_check)
    "transport": ("Security & Transport", PROPOSAL, "Hosting, TLS and header settings live outside the site source."),
    # Rendering
    "js-only-content": ("Rendering", PROPOSAL, "Server rendering change."),
    # Contact details (Savoir check; upstream has no tel: check)
    "tel-link-mismatch": ("Content Quality", REVIEW, "Which number is correct is a business fact a person must confirm."),
    # Performance (PageSpeed)
    "psi-poor-lcp": ("Performance", PROPOSAL, "Performance work needs profiling."),
    "psi-poor-cls": ("Performance", PROPOSAL, "Performance work needs profiling."),
    "psi-poor-inp": ("Performance", PROPOSAL, "Performance work needs profiling."),
    "psi-low-score": ("Performance", PROPOSAL, "Performance work needs profiling."),
}

CATEGORY_WEIGHTS = {
    "Technical SEO": 22,
    "On-Page SEO": 18,
    "Content Quality": 12,
    "Links": 10,
    "Sitemaps & Robots": 10,
    "Social Previews": 6,
    "Schema / Structured Data": 6,
    "Images": 5,
    "Performance": 5,
    "Security & Transport": 4,
    "International SEO": 1,
    "Rendering": 1,
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_PENALTY = {"Critical": 25, "High": 12, "Medium": 6, "Low": 2, "Info": 0}


def describe(check_id: str) -> tuple[str, str, str]:
    if check_id in CATALOG:
        return CATALOG[check_id]
    if check_id.startswith("transport-"):
        return CATALOG["transport"]
    return ("Technical SEO", PROPOSAL, "No automated fix is defined for this check.")


# Precise fix proposals: shown for every finding, and the only output when the
# policy is "proposal" or no edit connector is available.
FIX_GUIDANCE: dict[str, str] = {
    "missing-canonical": "Add <link rel=\"canonical\" href=\"{origin}{path}\"> in the page <head>, generated from the route so every page references itself on the production origin.",
    "canonical-wrong-host": "Build the canonical from the site's configured production origin ({origin}) instead of the host currently used. Usually one SITE_URL/base URL setting feeds every canonical.",
    "canonical-not-absolute": "Emit an absolute canonical: {origin}{path}.",
    "canonical-insecure": "Use https:// in the canonical (and the site URL setting that generates it).",
    "canonical-target-broken": "Point the canonical at the live URL of this page; the current target does not return 200.",
    "broken-internal-link": "Change the link to the page that exists (for example the matching route in the router or menu config). If no page matches, remove the link or choose a destination with the content owner.",
    "sitemap-missing": "Generate /sitemap.xml from the site's route list (indexable 200 pages only, absolute {origin} URLs) and declare it in robots.txt.",
    "sitemap-url-error": "Remove or update the sitemap entry. Sitemaps should list only canonical URLs that return 200.",
    "sitemap-missing-route": "Add the page to the sitemap source (route list, CMS sitemap settings or generator config).",
    "sitemap-wrong-host": "Generate sitemap URLs from the production origin ({origin}).",
    "robots-missing": "Add /robots.txt with 'User-agent: *', 'Allow: /' and 'Sitemap: {origin}/sitemap.xml'.",
    "robots-missing-sitemap": "Add 'Sitemap: {origin}/sitemap.xml' to robots.txt.",
    "og-url-differs-from-canonical": "Set og:url to the same absolute URL as the canonical.",
    "og-url-wrong-host": "Generate og:url from the production origin ({origin}).",
    "og-url-relative": "Use an absolute og:url ({origin}{path}).",
    "og-image-relative": "Use an absolute og:image URL ({origin}/path/to/image).",
    "og-image-insecure": "Serve og:image over https:// and reference it with https://.",
    "tel-link-mismatch": "Make the tel: link use exactly the number shown on the page, in international format (for example tel:+971XXXXXXXXX). It is usually one footer or contact component.",
    "og-image-wrong-host": "Reference the production image URL, not a development or staging host.",
    "og-image-broken": "Point og:image at an image that returns 200 with an image content type (1200x630 recommended).",
    "noindex": "Confirm whether this page should be indexed. If yes, remove the noindex directive in the page template or CMS SEO settings. Requires explicit approval.",
    "robots-blocks-all": "Confirm whether the site should be crawlable. If yes, replace 'Disallow: /' for User-agent: * with 'Allow: /'. Requires explicit approval.",
    "redirect-chain": "Collapse the chain into one 301 from the first URL to the final URL in the hosting or framework redirect config.",
    "transport": "Change the hosting/CDN configuration (TLS, HTTPS redirect, security headers). These settings are outside the site source; apply them in the server, CDN or platform settings.",
}


def guidance(check_id: str, origin: str, path: str = "/") -> str:
    key = check_id if check_id in FIX_GUIDANCE else ("transport" if check_id.startswith("transport-") else "")
    text = FIX_GUIDANCE.get(key, "")
    return text.format(origin=origin.rstrip("/"), path=path or "/") if text else ""
