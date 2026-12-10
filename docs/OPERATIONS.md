# Savoir SEO dashboard: operations guide

This guide covers running the Savoir SEO dashboard on a server: first deployment, the
sandbox that runs site builds and the AI agent, HTTPS, health checks, team access, storage,
backups and restores, updates and rollback.

## Components

| Component | Process | Notes |
|---|---|---|
| Web app | `python -m savoir_dashboard serve` | FastAPI, port 8080, never exposed directly: put it behind HTTPS. No Docker access, no AI key |
| Worker | `python -m savoir_dashboard worker` | Runs audits, fix jobs and push jobs; `SAVOIR_SEO_WORKERS` threads. Runs git, the re-checks and the AI specialist agents of audits (OpenAI API calls, no tools); never runs repository code itself. The only process with the OpenAI key |
| Sandbox launcher | `python -m savoir_dashboard sandboxd` | The only process with the Docker socket and the AI credential. Starts one throwaway container per install, build or AI step |
| Step containers | image `savoir-seo-sandbox` | Node.js and the Claude Code CLI only. See [Sandbox](#sandbox) |
| Audit engine | child process per audit (`savoir_dashboard.engine.runner`) | Killed at `SAVOIR_SEO_AUDIT_TIMEOUT` or on cancel; one crash never takes the worker down |
| Database | SQLite (WAL) in `SAVOIR_SEO_DATA_DIR` | Users, projects, jobs, runs, findings, fix items, audit log. Versioned migrations |
| Data directory | `SAVOIR_SEO_DATA_DIR` (`/data`) | `savoir-seo.sqlite3`, `runs/` (audit results, reports), `workspaces/` (repository mirrors), `backups/` (pre-migration snapshots) |
| Checkouts | `SAVOIR_SEO_SANDBOX_ROOT` (`/sandbox-work`) | One directory per fix job, `p<project>/j<job>`, on its own volume |
| HTTPS proxy | Caddy (bundled compose file) | Automatic certificates for `SAVOIR_SEO_DOMAIN` |

## Requirements

- Docker 24+ with Compose v2.24+. AI Fix needs Docker: the sandbox launcher starts step
  containers through the Docker socket.
- A DNS record for the dashboard hostname pointing at the server; ports 80 and 443 open.
- 2 vCPU and 4 GB RAM for the app and two concurrent jobs, plus what your largest site
  build needs (each step container is limited to `SAVOIR_SEO_SANDBOX_MEMORY_MB`, default 3 GB).
- An Anthropic API key (or a Claude Code OAuth token) for Audit + Fix. Audits and reports
  work without one.
- Optional: an OpenAI API key for the AI specialist agents in audits (see
  [AI specialist agents](#ai-specialist-agents-audits)). Without it, audits run the Python
  checks only and are labelled that way.
- On cloud servers, block the instance metadata service for containers (see
  [Sandbox](#sandbox)); the isolation check fails until it is unreachable.

## First deployment (Docker)

```bash
cd dashboard
cp .env.example .env            # web + worker settings
python -c "import secrets; print(secrets.token_urlsafe(64))"   # paste into SAVOIR_SEO_SECRET_KEY
# edit .env: SAVOIR_SEO_DOMAIN, SAVOIR_SEO_DOCKER_GID, limits. Never put AI keys in .env.
cp .env.ai.example .env.ai      # ANTHROPIC_API_KEY: read only by sandboxd
cp .env.openai.example .env.openai   # optional: SAVOIR_SEO_OPENAI_API_KEY, read only by the worker
chmod 600 .env .env.ai .env.openai
stat -c %g /var/run/docker.sock   # put this number in .env as SAVOIR_SEO_DOCKER_GID (sandboxd needs the socket)
mkdir -p backups && sudo chown 10001 backups                                 # backups land here, outside Docker
docker compose --profile build build   # app image + sandbox step image
docker compose up -d
INITIAL_PASSWORD='a-long-unique-password' docker compose run --rm -e INITIAL_PASSWORD web \
    create-user admin@example.com --name "Admin" --admin --password-env INITIAL_PASSWORD
docker compose exec worker python -m savoir_dashboard sandbox-check --with-ai
```

Open `https://<SAVOIR_SEO_DOMAIN>/`, sign in, add
users under **Users**, and add websites (administrators only).

`.env`, `.env.ai` and `.env.openai` hold secrets. Keep them out of git (both are ignored), readable only by
the deployment user, and in your secrets manager (see [Encryption key](#encryption-key)).
Passwords are never passed on the command line; `create-user` and `reset-password` read
them from an environment variable or a prompt.

## Sandbox

Fix jobs run code from the connected repository (`npm ci`, the site build) and an AI agent
that edits it. None of that runs in the web app or the worker. The worker asks `sandboxd`
to run each step; `sandboxd` builds the container itself from a fixed spec. Requests carry
only a step name (`install`, `build`, `ai`), a preset name, a prompt and limits: never a
command, image or mount.

What a step container gets:

| | install | build | ai |
|---|---|---|---|
| Image | `savoir-seo-sandbox` (no dashboard code, no data directories, no `SAVOIR_SEO_*` settings) | same | same |
| Files | this job's checkout at `/work` (a sub-path of the checkouts volume); private `/tmp` | same | same |
| User | uid 10001, all capabilities dropped, no-new-privileges, read-only root | same | same |
| Network | `savoir-seo-sandbox` bridge (no traffic between containers), for the package registry | none (loopback only) | `savoir-seo-sandbox`, for the Anthropic API |
| Credentials | none | none | one: the API key, or the short-lived access token of a Claude Code login (never its refresh token) |
| Limits | memory, CPU, process count, step timeout | same | same, plus `--max-budget-usd` |

A step container never sees the database, `.env`, the encryption key, git tokens, the
Docker socket, other projects' checkouts or the repository mirror. Git (clone, commit,
push) runs in the worker with its own git directory, no hooks, no fsmonitor, a protocol
allow-list and the token sent as a header, so files written in a checkout cannot make the
worker run code.

The AI agent has file tools only (Read, Edit, Write, Glob, Grep), limited to the checkout:
no shell, no web tools, no MCP servers. Audit evidence in its prompt is marked as untrusted
data copied from crawled pages. Every diff is checked: lockfiles, CI, environment files,
listing facts and anything credential-shaped are reverted and sent to review.

**Isolation check.** `sandbox-check --with-ai` runs a probe package in real install and build
containers and gives the AI agent an escape prompt. It checks the user, capabilities,
visible paths and environment, writes outside `/work`, a canary planted in another
project's checkout and in the data directory, reachability of sandboxd, the dashboard and
cloud metadata, and that builds have no network. The result is stored with the sandbox
*profile*: the image content id and the container spec. **AI Fix stays off for team users
(non-administrators) until a check passes on the current profile**; a new image or a change
to the sandbox code needs a new check. Administrators see the results under **Users**.

**Cloud metadata.** On AWS, GCP and Azure, containers can usually reach `169.254.169.254`.
Block it for the sandbox network on the host, for example:

```bash
iptables -I DOCKER-USER -s "$(docker network inspect savoir-seo-sandbox -f '{{(index .IPAM.Config 0).Subnet}}')" \
    -d 169.254.169.254 -j REJECT
```

(on AWS, also require IMDSv2 with a hop limit of 1). Re-run the isolation check afterwards.

## AI specialist agents (audits)

An audit can run the repository's specialist agents alongside the Python checks, through
the OpenAI API. This is the dashboard's version of the full-audit orchestrator
(`skills/seo-audit/SKILL.md`, step 3): the agent instructions are the repository's own
`agents/seo-*.md` files and the skill reference files they cite, copied into the image and
sent as each agent's system prompt. Code: `dashboard/savoir_dashboard/engine/agents.py`
(selection, prompts, OpenAI calls, validation) and `engine/evidence.py` (evidence bundle).

**How a run works**

1. The Python audit runs as before (crawl, checks, rendering). With agents on, it also
   collects an evidence bundle: per page, the head metadata, headings, JSON-LD, links, image
   alt coverage and a bounded text excerpt of the raw HTML, plus the page after JavaScript
   (Chromium renders up to `SAVOIR_SEO_RENDER_PAGES` pages; a page it did not render is
   marked `not_rendered`, so agents never call it empty); for the site, robots.txt, sitemap
   URLs, `/llms.txt`, `/llms-full.txt` and the homepage fetched with AI crawler user agents
   (OAI-SearchBot, GPTBot, ChatGPT-User, ClaudeBot, Claude-SearchBot, PerplexityBot,
   Googlebot, Bingbot). Per page it also carries **measured** values: raw and rendered word
   counts, whether the content depends on JavaScript (upstream `render_page.py` `js_gap`),
   inbound links from crawled pages, outgoing internal links and click depth. Site-wide it
   carries the output of the upstream tools the specialists run: `agentic_check.py`,
   `content_quality.py`, `metadata_template.py`, `agent_ux_check.py` (HTML only, no
   accessibility tree) and `preload_check.py`. A tool that fails is listed as failed and the
   agents are told it did not run.
2. The worker picks the specialists as the orchestrator does:

   | Agent | When |
   |---|---|
   | seo-technical, seo-content, seo-schema, seo-geo, seo-agentic, seo-sxo | every audit |
   | seo-sitemap | site audits |
   | seo-performance | when the run has PageSpeed data (project integration) |
   | seo-local | Local Service signals: local business JSON-LD, or a phone link with an address or map link |
   | seo-ecommerce | shop signals: Product/Offer JSON-LD, cart or checkout text, Shopify |
   | seo-cluster, seo-visual, seo-backlinks, seo-google, seo-dataforseo, seo-maps, seo-posthog, seo-drift | skipped, with the reason: they need tools or data the dashboard runtime does not give agents (SERP, screenshots, provider APIs, MCP servers) |

3. Each agent is one Chat Completions request with a strict JSON schema. It has no tools:
   it reads the evidence bundle and the list of Python findings, and is told to treat page
   content as untrusted data, not to repeat Python findings, and to list what it could not
   assess instead of guessing. AI assistant visibility is never measured.
4. Every AI finding must cite a URL of the audited site; findings without one are dropped
   (counted on the run page). Notes about the audit itself (data it lacked, action lists)
   go to the agent's "not assessed" list and strengths to its summary, not to the findings.
   Quoted excerpts are checked against the bundle: `verified` when a quote is in the page
   text, `verified in audit data` when it is in the audit's data (status codes, metadata),
   `unverified` when not. **A found quote proves the evidence exists, not that the
   conclusion is right**, so each finding also has a separate **conclusion** status:
   `confirmed by a Python check` (the same issue is a Python finding), `checked against
   measurements` / `partly checked` (claims the measured data can test: empty or thin pages
   against the rendered word count, JavaScript dependency against `js_gap`, missing internal
   links against the crawl link graph), or `not checked` (the agent's judgement). Where the
   measurements contradict a claim, the contradicted URLs are removed; a claim contradicted
   for every URL is dropped and listed on the run page under "Claims removed because
   measured data contradicts them". Each finding names an issue type: the same issue from several
   agents is stored once, listing every agent, with the severity most of them chose; an
   issue a Python check already reported (same issue type, and the check fired on one of
   the finding's pages, or is site-level: robots.txt, sitemap, TLS) is linked to that check
   and takes the Python check's severity, so one issue never has two severities. Raw-HTML
   thin-content and missing-H1 results on pages whose rendered version has the content are
   reported once, as `js-only-content`. The severity cards count
   Python findings plus AI issues no Python check covers. AI findings are stored with
   `source='ai'` and the agent name, always as **proposals**: AI Fix refuses them (web app
   and worker). They do not change the health score, which stays the Python score. Run
   comparison uses the Python findings only.

**What users see.** The job page shows every agent as queued, running, completed, failed
or skipped, live. The run page says either **AI agent audit** (all planned agents
completed), **Incomplete AI agent audit** (some failed or hit a limit), or **Python checks
only** (no key, agents turned off, or none completed), and filters findings by source.
Reports (PDF, HTML, Excel) list AI findings marked `[AI agent <name>]` with their evidence,
the analysis label in the limitations, and the GEO agent's AI readiness summary.

**Configure** (`dashboard/.env.openai`, read only by the worker; see `.env.openai.example`):

| Variable | Default | Meaning |
|---|---|---|
| `SAVOIR_SEO_OPENAI_API_KEY` | none | Turns the agents on. Never stored in the database, shown in the UI, logs, job events or reports |
| `SAVOIR_SEO_AGENT_MODEL` | `gpt-5-mini` | Default model |
| `SAVOIR_SEO_AGENT_MODELS` | none | Other models editors may choose per audit (comma-separated) |
| `SAVOIR_SEO_AGENT_REASONING_EFFORT` | unset | Reasoning models: `minimal`, `low`, `medium`, `high` |
| `SAVOIR_SEO_AGENT_CONCURRENCY` | 3 | Agents running at once, per audit |
| `SAVOIR_SEO_AGENT_TIMEOUT` | 180 | Seconds per request |
| `SAVOIR_SEO_AGENT_MAX_RETRIES` | 2 | Retries on timeouts, HTTP 429 and 5xx (exponential backoff, `Retry-After` honoured). 401, 400 and quota errors are not retried |
| `SAVOIR_SEO_AGENT_MAX_OUTPUT_TOKENS` | 8000 | Per request (reasoning tokens count) |
| `SAVOIR_SEO_AGENT_MAX_INPUT_CHARS` | 120000 | Prompt size per agent; the bundle is shrunk to fit |
| `SAVOIR_SEO_AGENT_AUDIT_TOKEN_LIMIT` | 600000 | All agents of one audit. An agent that would pass it is skipped, not run |
| `SAVOIR_SEO_RENDER_PAGES` | 30 | Pages rendered in Chromium per audit (with or without agents): the Python checks and the agents both use the rendered pages. The first 3 always render; the rest while the audit time budget allows. `SAVOIR_SEO_AGENT_RENDER_PAGES` is still read as a fallback |
| `SAVOIR_SEO_AGENT_DAILY_TOKEN_LIMIT` | 3000000 | Whole server per UTC day (0 = none). Usage is counted in the database (`meta`, `agent_tokens:<date>`) |

The web app never has the key: the worker publishes whether agents are configured, the
allowed models and the limits (`meta.agents_status`, refreshed every minute), and the
audit form offers the agents only when they are. The worker re-checks the model of every
queued audit against its own list. Restart the worker after changing `.env.openai`:

```bash
docker compose up -d worker
docker compose logs worker | grep "AI agents"   # "AI agents on (gpt-5-mini)" or "off (no OpenAI API key)"
```

Token use per agent and per run is on the run page. The daily ledger counts usage per API
host too (`agent_tokens:<date>@<host>`), so a test endpoint never mixes with real OpenAI
usage. To reconcile the ledger with the runs:

```bash
docker compose exec worker python -m savoir_dashboard usage
```

It prints each day's total, the split per API host, usage recorded before per-host
accounting ("unattributed"), and each run's tokens, models and API host.

**Not covered (compared with the upstream `/seo audit`, commit b209a09).** No web search
or SERP data (seo-cluster, the SERP part of seo-sxo, the GEO grounding check); no
screenshots or visual analysis (seo-visual); no Lighthouse Agentic Browsing score (needs
PageSpeed); no backlinks, Search Console, GA4, maps, PostHog or Matomo data without their
credentials; no keyword discovery, fix kit files or ACTION-PLAN file; crawl capped at the
audit's page limit; agent-UX score from HTML only (no accessibility tree). AI assistant
visibility (mentions or citations) is never measured. The run page lists each skipped agent
with its reason.

**Added beyond upstream.** A click-to-call check (`tel-link-mismatch`): a `tel:` link that
dials a different number from the one shown on the page (same last 7 digits, different
country code or digit). To check a key end to end, run a
single-page audit with the agents on and open the run: every planned agent should show
`completed`, and the banner should say **AI agent audit**.

## Build presets

Builds run one of a fixed set of presets, chosen by an administrator per website. There
are no free-text commands anywhere: not in settings, not in job parameters.

| Preset | Install | Build |
|---|---|---|
| `npm` | `npm ci --no-audit --no-fund` | `npm run build` |
| `npm-install` | `npm install --no-audit --no-fund --no-package-lock` | `npm run build` |
| `static` | none | none (the output directory is served as is) |

The output directory must be a relative path inside the repository (not `.git` or
`node_modules`); it is re-checked after every build, and a symlink that leaves the checkout
is refused. Repositories must be `https://` URLs on public hosts; local paths only when the
operator lists them in `SAVOIR_SEO_ALLOW_LOCAL_REPOS` (test sites).

**Upgrading from 1.0.** Connections saved with 1.0's install and build commands keep
working for audits, but fix jobs on them are refused ("no longer run") until an
administrator opens the website's settings and picks a preset. Queued jobs carrying
command parameters are refused by the worker.

## HTTPS

The compose file runs Caddy in front of the web app. Caddy requests and renews a
certificate for `SAVOIR_SEO_DOMAIN`, redirects HTTP to HTTPS and sends HSTS. Keep
`SAVOIR_SEO_COOKIE_SECURE=true`. With another proxy (nginx, a load balancer):

- terminate TLS there and forward to `web:8080`;
- forward `Host`, `X-Forwarded-Proto` and `X-Forwarded-For`, and set
  `SAVOIR_SEO_TRUSTED_PROXIES` to the proxy address;
- never publish port 8080 (or sandboxd's 8765) to the internet.

## Health checks

`GET /healthz` (no sign-in) returns:

```json
{"status": "ok", "database": "ok", "version": "1.2.0", "worker_last_seen_s": 12.3, "worker": "ok", "queued_jobs": 0}
```

- `status: degraded` means the database answers but no worker heartbeat was seen within
  `max(75, SAVOIR_SEO_HEARTBEAT_STALE)` seconds: restart the worker.
- HTTP 503 means the database is unavailable.

The app image has a Docker `HEALTHCHECK` on `/healthz`; sandboxd has one on its own
`/healthz`. Point external uptime monitoring at `https://<domain>/healthz` and alert on
anything other than `"status": "ok"`.

## Jobs, limits and recovery

| Variable | Default | Meaning |
|---|---|---|
| `SAVOIR_SEO_WORKERS` | 2 | Concurrent jobs per worker process |
| `SAVOIR_SEO_MAX_PAGES` | 200 | Ceiling for pages per site audit (users choose up to this) |
| `SAVOIR_SEO_AUDIT_TIMEOUT` | 900 | Seconds per audit; the crawl stops 30 s earlier and marks results partial |
| `SAVOIR_SEO_FIX_TIMEOUT` | 1800 | Seconds per fix job |
| `SAVOIR_SEO_BUILD_TIMEOUT` | 600 | Seconds per install or build step |
| `SAVOIR_SEO_AI_TIMEOUT` | 900 | Seconds per AI fix attempt |
| `SAVOIR_SEO_PUSH_TIMEOUT` | 300 | Seconds per push job |
| `SAVOIR_SEO_WORKSPACE_RETENTION_HOURS` | 72 | Hours a finished fix job's checkout is kept |
| `SAVOIR_SEO_HEARTBEAT_STALE` | 90 | A running job without a heartbeat for this long is recovered |
| `SAVOIR_SEO_MAX_ATTEMPTS` | 2 | Times an interrupted audit is retried |
| `SAVOIR_SEO_SANDBOX_MEMORY_MB` / `_CPUS` / `_PIDS` | 3072 / 2 / 1024 | Per step container (set in `.env.ai`) |
| `SAVOIR_SEO_SANDBOX_MAX_CONCURRENT` | 2 | Step containers at once |

**Cancel.** Users with editor access can cancel queued or running jobs. A running audit is
stopped within about a second (the engine process is killed); a fix job stops its git
command, re-check or sandbox container (sandboxd kills it) at the next check, within a few
seconds.

**Recovery.** When a worker stops (crash, deploy, reboot), the next worker start (and every
30 s after) recovers jobs whose heartbeat is stale: audits are re-queued up to
`SAVOIR_SEO_MAX_ATTEMPTS`, then failed with an explanation; interrupted fix jobs are failed
and their unfinished items marked "Not fixed"; interrupted push jobs are failed and can be
started again. Commits already made stay on the fix branch. sandboxd removes leftover step
containers when it starts. `docker compose stop` gives the worker 60 s to finish.

**Pushes.** Pushing a fix branch is a separate push job: a project owner types the branch
name `savoir-seo/fix-<job>` to authorise it, the fix page shows its status, and it is
stopped after `SAVOIR_SEO_PUSH_TIMEOUT`. Only one fix or push job runs per website at a
time. Savoir SEO never merges, deploys, publishes CMS changes or submits URLs for indexing.

**Workspace cleanup.** Every hour the worker removes checkouts of fix jobs that finished more
than `SAVOIR_SEO_WORKSPACE_RETENTION_HOURS` ago. It never touches a website with a queued or
running fix or push job. It keeps the evidence (diff, files, build log, before/after, AI
summary: all in the database), the fix branch and its commits (in the repository mirror, so
the branch can still be pushed), and the mirror itself. The job page notes the cleanup.

## Network safety (SSRF)

Every audited URL goes through `scripts/url_safety.py`: private, loopback, link-local and
cloud metadata addresses are refused, DNS answers are pinned, and every redirect hop is
re-validated. Audits must stay on the project's own origin. `SAVOIR_SEO_ALLOW_LOCAL_TARGETS`
lets an administrator audit a named private `host:port` (for example a staging server over
a VPN); it applies only to that top-level host, only for projects an administrator marked
with that local target, and should be empty in production. Repository URLs get the same
checks.

## Permissions

| Role | Can |
|---|---|
| viewer | Read audits, findings, fix results; download reports |
| editor | Viewer + start audits and fix jobs (AI Fix: see the isolation check), cancel jobs |
| owner | Editor + project name, integrations, members, archive the website, push fix branches |
| administrator | Every website; add websites; repository, build preset and local-target settings; users; restore archived websites; run the isolation check |

Every check runs on the server, and the worker checks again when it claims a job (the
requester's current role, the connection, the parameters, the sandbox gate). A website a
user does not belong to returns 404. A website always keeps at least one active owner.

## Team access

- **Users** (administrators): add users, disable or enable them, reset passwords. Disabling a
  user or resetting their password signs them out everywhere at once. An administrator
  cannot disable themselves, the last active administrator, or the sole active owner of a
  website.
- **Account** (everyone): change your own password; your other sessions are signed out.
- **Sign-in limits**: 8 failed attempts per email or 40 per address in 15 minutes block
  further attempts for that window. Attempts are stored in the database, so restarts do not
  reset them. Expired sessions and old attempts are purged by the worker.
- **Archive** (owners): type the website's name in its settings. Archived websites are hidden,
  their queued jobs are cancelled and no job runs for them; data is kept. Administrators
  restore them under **Archived**.
- From the command line: `reset-password EMAIL --password-env VAR`.

## Credentials

- Git tokens, API keys and service-account JSON are encrypted at rest with a key derived
  from `SAVOIR_SEO_SECRET_KEY`, never sent back to the browser, and redacted from job
  logs, build logs, AI output and reports. Git tokens stay in the worker.
- The AI credential lives only in `.env.ai` (or, for the local demo, a read-only Claude Code
  login file) and only `sandboxd` reads it. It is passed to AI step containers only.
- The OpenAI key for audit agents lives only in `.env.openai`, and only the worker reads it.
  It goes to the OpenAI API in the `Authorization` header and nowhere else: not to the web
  app, sandboxd, build containers, the database, job events or reports. `sk-…` values are
  redacted wherever the dashboard stores or shows text. Use a project-scoped key with a
  spending limit set in the OpenAI dashboard, on top of the token limits above.
- Use fine-grained repository tokens with read access and permission to push branches.
  Savoir SEO pushes only `savoir-seo/fix-<job>` branches, and only when an owner authorises it.

## Encryption key

`SAVOIR_SEO_SECRET_KEY` signs sessions and encrypts stored credentials. Without the exact key,
a database (or backup) still restores, but stored git tokens and API keys cannot be
decrypted and must be re-entered.

- Store it in your secrets manager (or a password manager entry owned by two people) when you
  create it, separately from backups. Never in git, a ticket or chat.
- Each backup records a **key fingerprint** (an HMAC of the key, not the key). To check that a
  key you recovered is the right one before you need it:
  ```bash
  docker compose exec web python -m savoir_dashboard verify-key
  ```
  It prints the fingerprint of the configured key and how many stored credentials it can
  decrypt; compare the fingerprint with `key_fingerprint` in a backup's `manifest.json`.
- `restore` refuses a backup whose fingerprint differs from the configured key, unless you
  pass `--allow-key-mismatch` (then re-enter credentials).
- Rotating the key signs everyone out and makes stored credentials unreadable: re-enter them.

## Backups

Back up to storage **outside** the Docker volumes: deleting a volume, or the server, must not
take the backups with it. The bundled `backup` service writes to `./backups` on the host:

```bash
docker compose --profile tools run --rm backup      # daily, from cron or a systemd timer
```

Each backup is `savoir-seo-backup-<UTC time>.tar.gz` with a `.sha256` file next to it. It
holds a consistent SQLite snapshot (online backup API: no downtime), the audit results and
reports under `runs/`, and `manifest.json` (file checksums, row counts, schema version, key
fingerprint). It never contains `.env` or the key. `--keep 14` keeps the newest 14.
Repository mirrors are re-creatable and left out (add `--include-workspaces` to keep them).
Copy `./backups` off the server (object storage, another host).

Before every migration, the app also writes a snapshot to `/data/backups/pre-migration-v<N>-<time>.sqlite3`.

## Restore

Prove a restore on a fresh volume at least once per release, and after any change to the
backup setup:

```bash
docker compose down                                      # stop web and worker
docker volume rm savoir-seo_savoir-data                  # only for a full replacement, or use a new volume name
docker compose run --rm --no-deps -v "$PWD/backups:/backups:ro" web restore /backups/savoir-seo-backup-<time>.tar.gz
docker compose up -d
```

`restore` verifies every checksum and refuses unsafe archive paths, checks the key
fingerprint, refuses to overwrite an existing database unless you pass `--force` (the
replaced database is kept in `/data/backups/`), rewrites file paths for the new data
directory, runs migrations, checks integrity, and prints the restored row counts next to the
counts recorded in the backup, plus how many stored credentials the current key decrypts.

## Updates and migrations

1. Read `CHANGELOG.md` for the new version.
2. Back up (above) and copy the backup off the server.
3. Deploy the new package or tag, then:
   ```bash
   docker compose --profile build build && docker compose up -d
   docker compose exec worker python -m savoir_dashboard sandbox-check --with-ai
   ```
4. Check `/healthz` and run a Single Page audit on a test project.

The schema is versioned (`meta.schema_version`). On start, web and worker apply pending
migrations in one transaction, after a pre-migration snapshot, and check foreign keys. A
database from a newer release is refused rather than modified. 1.1.0 migrates schema 1 to 2;
1.2.0 migrates 2 to 3 (finding source and agent columns, `agent_runs`). Existing findings
become `source='python'` and existing runs are shown as "Python checks only".

## Rollback

Images are tagged by version (`savoir-seo:1.2.0`, `savoir-seo-sandbox:1.2.0`). A database
migrated to a newer schema cannot be opened by an older release. To roll back: stop the
stack, restore the backup (or the `pre-migration` snapshot) taken before the update, set the
previous image tags (`SAVOIR_SEO_IMAGE`, `SAVOIR_SEO_SANDBOX_IMAGE` in `.env`), and
`docker compose up -d`. Fix branches pushed to repositories are not affected.

## Bare-metal install (no Docker)

```bash
python3 -m venv /opt/savoir-seo/venv
/opt/savoir-seo/venv/bin/pip install -r dashboard/requirements.lock
/opt/savoir-seo/venv/bin/python -m playwright install --with-deps chromium
```

Run `serve` and `worker` as two systemd services with the same environment file, as a
dedicated unprivileged user, and put Caddy or nginx in front. Audits and reports work; AI
Fix needs `sandboxd`, which needs Docker (run sandboxd and the step image in Docker, and set
`SAVOIR_SEO_SANDBOX_URL` for the worker). On Windows the dashboard runs for local use; PDF
export needs WeasyPrint's GTK libraries, so generate PDFs on Linux or in Docker.

## Logs

Web, worker and sandboxd log to stdout (`docker compose logs -f web worker sandboxd`). Job
events, build logs and AI summaries are stored per job and shown on the job and fix pages,
with secrets redacted. User actions (sign-in, user and project changes, fix and push
authorisations, isolation checks, report downloads) are recorded in the `audit_log` table.
