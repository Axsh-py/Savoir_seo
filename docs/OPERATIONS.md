# Savoir SEO dashboard: operations guide

This guide covers running the Savoir SEO dashboard (web app and background worker) on a
server: first deployment, HTTPS, health checks, storage, backups, updates and rollback.

## Components

| Component | Process | Notes |
|---|---|---|
| Web app | `python -m savoir_dashboard serve` | FastAPI, port 8080, never exposed directly: put it behind HTTPS |
| Worker | `python -m savoir_dashboard worker` | Runs audits and fix jobs; `SAVOIR_SEO_WORKERS` threads |
| Audit engine | child process per audit (`savoir_dashboard.engine.runner`) | Killed at `SAVOIR_SEO_AUDIT_TIMEOUT`; one crash never takes the worker down |
| Database | SQLite (WAL) in `SAVOIR_SEO_DATA_DIR` | Users, projects, jobs, runs, findings, fix items, audit log |
| Data directory | `SAVOIR_SEO_DATA_DIR` | `savoir-seo.sqlite3`, `runs/` (audit results, reports), `workspaces/` (fix clones) |
| AI runtime | Claude Code CLI (`claude`), headless | Used only by fix jobs. Tools limited to Read/Edit/Write/Glob/Grep: no shell, no network tools |
| HTTPS proxy | Caddy (bundled compose file) | Automatic certificates for `SAVOIR_SEO_DOMAIN` |

## Requirements

- Docker 24+ with Compose v2 (recommended), or Python 3.11 to 3.14, Node.js 20+, git and
  the WeasyPrint system libraries for a bare-metal install.
- A DNS record for the dashboard hostname pointing at the server; ports 80 and 443 open.
- 2 vCPU and 4 GB RAM is enough for two concurrent jobs. Fix jobs run `npm ci` and the
  site build, so size the server for the largest site build you connect.
- An Anthropic API key (or a Claude Code OAuth token) for Audit + Fix.

## First deployment (Docker)

```bash
cd dashboard
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(64))"   # paste into SAVOIR_SEO_SECRET_KEY
# edit .env: SAVOIR_SEO_DOMAIN, ANTHROPIC_API_KEY, limits
chmod 600 .env
docker compose up -d --build
INITIAL_PASSWORD='a-long-unique-password' docker compose run --rm -e INITIAL_PASSWORD web \
    create-user admin@example.com --name "Admin" --admin --password-env INITIAL_PASSWORD
```

Open `https://<SAVOIR_SEO_DOMAIN>/`, sign in, and add users under **Users**. Administrators
see every website; other users see only the websites they are members of.

`.env` holds secrets. Keep it out of git (it is ignored) and readable only by the
deployment user. Passwords are never passed on the command line; `create-user` reads
them from an environment variable or a prompt.

## HTTPS

The compose file runs Caddy in front of the web app. Caddy requests and renews a
certificate for `SAVOIR_SEO_DOMAIN`, redirects HTTP to HTTPS and sends HSTS. Keep
`SAVOIR_SEO_COOKIE_SECURE=true`. With another proxy (nginx, a load balancer):

- terminate TLS there and forward to `web:8080`;
- forward `Host`, `X-Forwarded-Proto` and `X-Forwarded-For`, and set
  `SAVOIR_SEO_TRUSTED_PROXIES` to the proxy address;
- never publish port 8080 to the internet.

## Health checks

`GET /healthz` (no sign-in) returns:

```json
{"status": "ok", "database": "ok", "version": "1.0.0", "worker_last_seen_s": 12.3, "worker": "ok", "queued_jobs": 0}
```

- `status: degraded` means the database answers but no worker heartbeat was seen within
  `max(75, SAVOIR_SEO_HEARTBEAT_STALE)` seconds: restart the worker.
- HTTP 503 means the database is unavailable.

The image has a Docker `HEALTHCHECK` on `/healthz`. Point external uptime monitoring at
`https://<domain>/healthz` and alert on anything other than `"status": "ok"`.

## Jobs, limits and recovery

| Variable | Default | Meaning |
|---|---|---|
| `SAVOIR_SEO_WORKERS` | 2 | Concurrent jobs per worker process |
| `SAVOIR_SEO_MAX_PAGES` | 200 | Ceiling for pages per site audit (users choose up to this) |
| `SAVOIR_SEO_AUDIT_TIMEOUT` | 900 | Seconds per audit; the crawl stops 30 s earlier and marks results partial |
| `SAVOIR_SEO_FIX_TIMEOUT` | 1800 | Seconds per fix job |
| `SAVOIR_SEO_BUILD_TIMEOUT` | 600 | Seconds per install or build command |
| `SAVOIR_SEO_AI_TIMEOUT` | 900 | Seconds per AI fix attempt |
| `SAVOIR_SEO_HEARTBEAT_STALE` | 90 | A running job without a heartbeat for this long is recovered |
| `SAVOIR_SEO_MAX_ATTEMPTS` | 2 | Times an interrupted audit is retried |

When a worker stops (crash, deploy, reboot), the next worker start (and every 30 s
after) recovers stale jobs: audits are re-queued up to `SAVOIR_SEO_MAX_ATTEMPTS`, then
failed with an explanation; interrupted fix jobs are failed and their unfinished items
are marked "Not fixed". Commits already made stay on the fix branch for review. Users
can cancel queued or running jobs from the job page.

`docker compose stop` gives the worker 60 s to finish; jobs that do not finish in time
are recovered as above.

## Network safety (SSRF)

Every audited URL goes through `scripts/url_safety.py`: private, loopback, link-local and
cloud metadata addresses are refused, DNS answers are pinned, and every redirect hop is
re-validated. Audits must stay on the project's own origin. `SAVOIR_SEO_ALLOW_LOCAL_TARGETS`
lets an administrator audit a named private `host:port` (for example a staging server over
a VPN); it applies only to that top-level host, only for projects an administrator marked
with that local target, and should be empty in production.

## Permissions

| Role | Can |
|---|---|
| viewer | Read audits, findings, fix results; download reports |
| editor | Viewer + start audits and fix jobs, cancel jobs |
| owner | Editor + project settings, connection, integrations, members, push fix branches |
| administrator | Every project; users; local test targets |

Every check runs on the server. A project a user does not belong to returns 404.

## Credentials

- Git tokens, API keys and service-account JSON are encrypted at rest with a key derived
  from `SAVOIR_SEO_SECRET_KEY`, never sent back to the browser, and redacted from job
  logs, build logs, AI output and reports.
- Use fine-grained repository tokens with read access and permission to push branches.
  Savoir SEO pushes only `savoir-seo/fix-<job>` branches, and only when an owner types
  the branch name. It never merges, deploys, publishes CMS changes or submits URLs for
  indexing.
- Rotating `SAVOIR_SEO_SECRET_KEY` signs everyone out and makes stored credentials
  unreadable: re-enter them in each project's settings afterwards.

## Backups

Everything stateful is in the `savoir-data` volume (`/data`). Back it up daily:

```bash
# consistent SQLite snapshot plus run artifacts (no downtime needed)
docker compose exec web python -c "import sqlite3; s=sqlite3.connect('/data/savoir-seo.sqlite3'); d=sqlite3.connect('/data/backup.sqlite3'); s.backup(d); d.close()"
docker run --rm -v savoir-seo_savoir-data:/data -v "$PWD/backups:/backup" alpine \
    tar czf /backup/savoir-seo-$(date +%F).tgz -C /data backup.sqlite3 runs
```

`workspaces/` holds re-creatable git clones and can be excluded. Keep `.env` (it holds
`SAVOIR_SEO_SECRET_KEY`) in your secrets manager: without it, encrypted credentials in a
backup cannot be read. Test a restore at least once:

```bash
docker compose down
docker run --rm -v savoir-seo_savoir-data:/data -v "$PWD/backups:/backup" alpine sh -c \
    "cd /data && tar xzf /backup/savoir-seo-YYYY-MM-DD.tgz && mv backup.sqlite3 savoir-seo.sqlite3"
docker compose up -d
```

## Updates

1. Read `CHANGELOG.md` for the new version.
2. Back up (above).
3. Deploy the new package or tag, then rebuild:
   ```bash
   docker compose build && docker compose up -d
   ```
4. Check `/healthz` and run a Single Page audit on a test project.

The database schema is created and migrated on start (`init-db` is idempotent).

## Rollback

Images are tagged by version (`savoir-seo:1.0.0`). To roll back, set the previous tag in
`docker-compose.yml` (`image:`), restore the backup taken before the update if the schema
changed, and run `docker compose up -d`. Fix branches pushed to repositories are not
affected by a rollback.

## Bare-metal install (no Docker)

```bash
python3 -m venv /opt/savoir-seo/venv
/opt/savoir-seo/venv/bin/pip install -r dashboard/requirements.lock
/opt/savoir-seo/venv/bin/python -m playwright install --with-deps chromium
npm install -g @anthropic-ai/claude-code@2.1.334
```

Run `serve` and `worker` as two systemd services with the same environment file, as a
dedicated unprivileged user, and put Caddy or nginx in front. On Windows the dashboard runs
for local use; PDF export needs WeasyPrint's GTK libraries, so generate PDFs on Linux or in
Docker.

## Logs

Web and worker log to stdout (`docker compose logs -f web worker`). Job events,
build logs and AI summaries are stored per job and shown on the job and fix pages,
with secrets redacted. User actions (sign-in, project changes, fix pushes, report
downloads) are recorded in the `audit_log` table.
