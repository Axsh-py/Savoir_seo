# Savoir SEO dashboard image: web app + worker (same image, different command).
# Build from the repository root:  docker build -f dashboard/Dockerfile -t savoir-seo:1.0.0 .
FROM python:3.14-slim-bookworm

ARG NODE_MAJOR=22
ARG CLAUDE_CODE_VERSION=2.1.334

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    SAVOIR_SEO_DATA_DIR=/data SAVOIR_SEO_HOST=0.0.0.0 SAVOIR_SEO_PORT=8080 \
    DISABLE_AUTOUPDATER=1

# git (fix branches), Node.js (site builds + Claude Code CLI), WeasyPrint system libraries (PDF reports)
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

WORKDIR /app
COPY dashboard/requirements.lock /app/dashboard/requirements.lock
RUN grep -v -E '^colorama==' /app/dashboard/requirements.lock > /tmp/req.txt \
    && pip install -r /tmp/req.txt \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* /tmp/req.txt

# Application: engine scripts + dashboard (no tests, test sites or VCS metadata; see .dockerignore)
COPY scripts /app/scripts
COPY dashboard/savoir_dashboard /app/dashboard/savoir_dashboard
COPY release.json LICENSE NOTICE.md /app/

RUN useradd --create-home --uid 10001 savoir \
    && mkdir -p /data && chown savoir:savoir /data \
    && git config --system --add safe.directory '*'
USER savoir
WORKDIR /app/dashboard
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz > /dev/null || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "python", "-m", "savoir_dashboard"]
CMD ["serve"]
