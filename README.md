<p align="center"><img src="assets/savoir-seo-wordmark.svg" width="520" alt="Savoir SEO" /></p>

<h1 align="center">Savoir SEO</h1>

<p align="center"><b>SEO audits and verified fixes for Savoir Privé Properties.</b><br />
A Claude Code plugin, a command line and a multi-website dashboard.</p>

Savoir SEO audits a website, explains each issue with evidence, and (for sites
connected through a git repository) fixes issues on a dedicated branch, rebuilds the
site and re-runs the same checks before anything reaches a person for review. It
is a fork of the MIT-licensed [claude-seo](https://github.com/AgriciDaniel/claude-seo)
project (upstream v2.7.1); see [NOTICE.md](NOTICE.md).

It is built from 29 sub-skills and 20 specialist agents (the Claude Code plugin),
plus the Savoir dashboard in [`dashboard/`](dashboard/). It runs on Python 3.11 to 3.14.

## What is in this repository

| Part | What it does | Where |
|---|---|---|
| Claude Code plugin | The `/seo` commands: audits, technical SEO, content, schema, AI search, local, e-commerce | `skills/`, `agents/`, `scripts/` |
| Command line | `scripts/savoir-seo setup | doctor | run` and `savoir-seo-dashboard audit <url>` | `scripts/`, `dashboard/` |
| Dashboard | Signed-in web app: websites (projects), Single Page and Site audits, job progress, findings, run comparison, PDF/HTML/Excel reports, AI Audit + Fix | `dashboard/` |
| Operations | Docker image, Caddy HTTPS, backups, updates, rollback | [docs/OPERATIONS.md](docs/OPERATIONS.md) |

## Install the plugin

You need Claude Code 1.0.33 or newer and Python 3.11 to 3.14.

**Windows (PowerShell)**, from an unpacked `savoir-seo-1.0.0.zip` release package:

```powershell
powershell -ExecutionPolicy Bypass -File savoir-seo-1.0.0\install.ps1
```

**macOS and Linux:**

```bash
bash savoir-seo-1.0.0/install.sh
```

The installers install from the package they are in. To install from somewhere else, set
`SAVOIR_SEO_SOURCE` to a package directory or `.zip`, or set `SAVOIR_SEO_REPO` (or
`repo_url` in `release.json`) to the Savoir release repository and `SAVOIR_SEO_TAG` to a tag.
Then, inside Claude Code:

```bash
/seo setup     # isolated Python runtime and Chromium
/seo doctor    # readiness check
/seo audit https://www.savoirproperties.com/
```

Uninstall with `uninstall.ps1` or `uninstall.sh` from the same package. Full details:
[docs/INSTALLATION.md](docs/INSTALLATION.md).

## The dashboard

```bash
cd dashboard
cp .env.example .env              # SAVOIR_SEO_SECRET_KEY, SAVOIR_SEO_DOMAIN, SAVOIR_SEO_DOCKER_GID
cp .env.ai.example .env.ai        # ANTHROPIC_API_KEY (read only by the sandbox launcher)
docker compose --profile build build && docker compose up -d   # web, worker, sandboxd, Caddy (HTTPS)
INITIAL_PASSWORD='...' docker compose run --rm -e INITIAL_PASSWORD web \
    create-user you@example.com --admin --password-env INITIAL_PASSWORD
docker compose exec worker python -m savoir_dashboard sandbox-check --with-ai
```

- **Websites are projects.** Each has its own members (viewer, editor, owner), audits,
  reports, connection and credentials. Users only see projects they belong to.
- **Audits** run in a background worker with persisted progress, time and page limits,
  and recovery after a worker restart. Raw HTML evidence is kept separate from
  browser-rendered evidence, and every report lists what was not measured and why.
- **Integrations** (PageSpeed Insights, Search Console, GA4, paid backlink APIs) are set
  per project. Paid APIs need an explicit opt-in.
- **Audit + Fix** (git connection): each selected issue is confirmed in a build of the
  base branch, changed by the AI agent on `savoir-seo/fix-<job>`, built and re-tested.
  Results are **verified**, **needs review**, **blocked** or **failed**, with the diff
  and before/after evidence. Prices, claims, redirects and indexing decisions always stay
  in review. Savoir SEO never merges, deploys, publishes CMS changes or submits URLs for
  indexing; pushing the fix branch needs an owner to type the branch name.
- **Isolation**: dependency installs, site builds and the AI agent run in throwaway
  containers that see only that job's checkout, with fixed build presets instead of
  commands. AI Fix stays off for team users until the isolation check passes.
- **Operations**: user disable and password reset, archiving, persistent sign-in limits,
  versioned migrations, verified backups and restores. See
  [docs/OPERATIONS.md](docs/OPERATIONS.md).

Local development without Docker:

```bash
pip install -r dashboard/requirements.lock
cd dashboard
python -m savoir_dashboard init-db
python -m savoir_dashboard create-user you@example.com --admin --password-env INITIAL_PASSWORD
python -m savoir_dashboard serve      # http://127.0.0.1:8080
python -m savoir_dashboard worker     # in a second terminal
```

PDF reports need WeasyPrint's system libraries (included in the Docker image). On Windows,
use Docker for PDF; HTML and Excel reports work everywhere.

## Commands


30 core and extension commands in six groups. Open one to see what is inside; a few more extension commands are in the [full command reference](docs/COMMANDS.md).

<details>
<summary><b>Audits and Planning</b> (5 commands)</summary>
<ul><li><code>/seo setup</code>: Create or refresh the isolated Python runtime and Chromium</li><li><code>/seo doctor</code>: Check runtime readiness without changing the system</li><li><code>/seo audit &lt;url&gt;</code>: Full website audit with parallel agents</li><li><code>/seo page &lt;url&gt;</code>: Deep single-page analysis</li><li><code>/seo plan &lt;type&gt;</code>: Strategic SEO planning (saas, local, ecommerce, publisher, agency)</li></ul>
</details>
<details>
<summary><b>Technical SEO</b> (7 commands)</summary>
<ul><li><code>/seo technical &lt;url&gt;</code>: Technical SEO audit across 9 categories</li><li><code>/seo sitemap &lt;url | generate&gt;</code>: Analyze or generate XML sitemaps</li><li><code>/seo images &lt;url&gt;</code>: Image optimization analysis</li><li><code>/seo hreflang &lt;url&gt;</code>: Hreflang and i18n SEO audit and generation</li><li><code>/seo programmatic &lt;url&gt;</code>: Programmatic SEO analysis and planning</li><li><code>/seo google [command]</code>: Google SEO APIs: GSC, PageSpeed, CrUX, Indexing, GA4, PDF reports</li><li><code>/seo drift baseline | compare | history &lt;url&gt;</code>: SEO drift monitoring with SQLite snapshots</li></ul>
</details>
<details>
<summary><b>Content and E-E-A-T</b> (6 commands)</summary>
<ul><li><code>/seo content &lt;url&gt;</code>: E-E-A-T and content quality analysis</li><li><code>/seo content-brief &lt;topic&gt;</code>: Content brief: target keywords, outline, internal links</li><li><code>/seo cluster &lt;keyword&gt;</code>: SERP-based semantic clustering</li><li><code>/seo sxo &lt;url&gt;</code>: Search Experience Optimization: page type, user stories, personas</li><li><code>/seo flow [stage]</code>: FLOW framework prompts (CC BY 4.0, evidence-led)</li><li><code>/seo competitor-pages &lt;url&gt;</code>: Competitor comparison page generation</li></ul>
</details>
<details>
<summary><b>Schema and AI Search</b> (3 commands)</summary>
<ul><li><code>/seo schema &lt;url&gt;</code>: Detect, validate and generate Schema.org markup</li><li><code>/seo geo &lt;url&gt;</code>: AI Overviews and Generative Engine Optimization</li><li><code>/seo agentic &lt;url&gt;</code>: Agent readiness: Lighthouse Agentic Browsing X/N, AI agent access, llms.txt, Markdown, WebMCP</li></ul>
</details>
<details>
<summary><b>Local, Links, Commerce</b> (4 commands)</summary>
<ul><li><code>/seo local &lt;url&gt;</code>: Local SEO: GBP, citations, reviews, map pack</li><li><code>/seo maps [command]</code>: Maps intelligence: geo-grid, GBP audit, reviews, competitors</li><li><code>/seo backlinks &lt;url&gt;</code>: Backlink profile analysis (Moz, Bing, Common Crawl)</li><li><code>/seo ecommerce &lt;url&gt;</code>: E-commerce SEO and marketplace intelligence</li></ul>
</details>
<details>
<summary><b>Extensions</b> (5 commands)</summary>
<ul><li><code>/seo image-gen [use-case]</code>: AI image generation for SEO assets</li><li><code>/seo seranking [command]</code>: AI Share-of-Voice across ChatGPT, Gemini, Perplexity, AI Overviews, AI Mode</li><li><code>/seo profound [command]</code>: LLM citation tracking with time-series data</li><li><code>/seo bing [command] &lt;url&gt;</code>: Bing Webmaster Tools + IndexNow URL submission</li><li><code>/seo unlighthouse &lt;url&gt;</code>: Multi-page Lighthouse runner, runs locally</li></ul>
</details>


## Methodology and architecture

Read the [methodology](skills/seo/references/thinking-framework.md), the
[architecture](docs/ARCHITECTURE.md), the [command reference](docs/COMMANDS.md) and
[troubleshooting](docs/TROUBLESHOOTING.md). Integrations maintained by other people are
listed in [docs/COMMUNITY-INTEGRATIONS.md](docs/COMMUNITY-INTEGRATIONS.md).

## Testing

```bash
python -m pytest tests/                                   # engine and plugin (fixture tests)
python -m pytest dashboard/tests tests/test_savoir_branding.py
```

Fixture tests use bundled pages and local test sites (`testsites/`). Live checks against
a real website are run by hand and are always read-only.

## Security

Secrets are encrypted at rest, never shown after saving, and redacted from logs, job
output and reports. Crawled content is treated as untrusted, including in AI prompts. See
[SECURITY.md](SECURITY.md) and [PRIVACY.md](PRIVACY.md).

## License

MIT. Savoir SEO keeps the upstream copyright notice in [LICENSE](LICENSE); fork details
are in [NOTICE.md](NOTICE.md).
