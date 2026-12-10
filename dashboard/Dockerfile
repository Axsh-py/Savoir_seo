# Savoir SEO images, built from the repository root:
#
#   docker build -f dashboard/Dockerfile --target app     -t savoir-seo:1.2.0 .
#   docker build -f dashboard/Dockerfile --target sandbox -t savoir-seo-sandbox:1.2.0 .
#
# app      web app, worker and sandbox launcher (sandboxd): same image, different command.
# sandbox  what sandboxd starts for each install, build and AI step: Node.js, git-free npm
#          builds and the Claude Code CLI only. No dashboard code, no data directories, no
#          SAVOIR_SEO_* settings and no declared volumes, so a step container holds nothing
#          but the one checkout mounted at /work.
# Neither image holds secrets: keys arrive at runtime through env files and mounted credentials.

# --- base: system packages, Node.js, Claude Code CLI, unprivileged user ----------------------
FROM python:3.14-slim-bookworm AS base

ARG NODE_MAJOR=22
ARG CLAUDE_CODE_VERSION=2.1.334

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DISABLE_AUTOUPDATER=1

# git (worker: fix branches), Node.js (site builds + Claude Code CLI), WeasyPrint system libraries (PDF reports)
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg git tini libatomic1 \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 libfontconfig1 \
        fonts-dejavu-core fonts-liberation fonts-crosextra-carlito \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /usr/share/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 savoir

# --- sandbox: step containers (install, build, AI agent) -----------------------------------
FROM base AS sandbox
USER savoir
WORKDIR /work
# sandboxd sets the entrypoint, command, user, mounts and limits of every step container.
CMD ["/bin/false"]

# --- app: web, worker, sandboxd ---------------------------------------------------------------
FROM base AS app

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    SAVOIR_SEO_DATA_DIR=/data SAVOIR_SEO_HOST=0.0.0.0 SAVOIR_SEO_PORT=8080

WORKDIR /app
COPY dashboard/requirements.lock /app/dashboard/requirements.lock
RUN grep -v -E '^colorama==' /app/dashboard/requirements.lock > /tmp/req.txt \
    && pip install -r /tmp/req.txt \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* /tmp/req.txt

# Application: engine scripts + dashboard (no tests, test sites or VCS metadata; see .dockerignore)
COPY scripts /app/scripts
# Specialist agent instructions and the skill reference files they cite: the worker sends them to the
# OpenAI API as the system prompt of each AI specialist agent (engine/agents.py). Text only.
COPY agents /app/agents
COPY skills /app/skills
COPY dashboard/savoir_dashboard /app/dashboard/savoir_dashboard
COPY release.json LICENSE NOTICE.md /app/

# Mount points owned by the app user, so new named volumes start writable for it.
# No VOLUME instruction: compose mounts named volumes, and an image-declared volume would
# give every container from this image an anonymous volume.
# No system-wide git safe.directory: the worker passes its own git settings to every git call.
RUN mkdir -p /data /sandbox-work /control && chown savoir:savoir /data /sandbox-work /control
USER savoir
WORKDIR /app/dashboard
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz > /dev/null || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "python", "-m", "savoir_dashboard"]
CMD ["serve"]
