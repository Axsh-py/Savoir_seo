# Installation Guide

## Prerequisites

- **Python 3.11 to 3.14** with pip. Python 3.10 reached end of life in October 2026, and 3.15 waits on the Google Ads client library
- **Git** for cloning the repository
- **Claude Code CLI** installed and configured
- **Node.js** on your `PATH`. Every plugin hook in `hooks/hooks.json`, including the PreToolUse security and DataForSEO budget guard, is started through `node`; without it the hooks do not run and tool calls go through unguarded. Any current Node.js release runs the hooks; extensions that install an MCP server or Unlighthouse require Node.js 22 or newer

Optional:
- **Playwright Chromium** - install.sh attempts this automatically; failure is non-fatal; needed only for SPA rendering and screenshots

## Quick Install

### Plugin Install (Claude Code 1.0.33+)

The recommended path. Inside Claude Code:

```
/plugin marketplace add /path/to/savoir-seo-1.0.0
/plugin install savoir-seo@savoir-seo
/seo setup
```

Unpack `savoir-seo-1.0.0.zip` first and use the unpacked folder as a local marketplace
(or the Savoir release repository, once `repo_url` is set in `release.json`).

Plugin installation does not run package managers. `/seo setup` is an explicit,
one-time provisioning step that writes the virtual environment and browser only
to Claude's persistent plugin data. Use `/seo doctor` for a read-only check.

### Manual Install (Unix, macOS, Linux)

```bash
unzip savoir-seo-1.0.0.zip
less savoir-seo-1.0.0/install.sh      # review before running
bash savoir-seo-1.0.0/install.sh
```

The installer installs the package it is in. Other sources, in order of precedence:
`SAVOIR_SEO_SOURCE` (a package directory or `.zip`), then the package around the script,
then `SAVOIR_SEO_REPO` or `repo_url` in `release.json` (a git clone of `SAVOIR_SEO_TAG`,
default `v1.0.0`).

### Manual Install (Windows, PowerShell)

```powershell
Expand-Archive savoir-seo-1.0.0.zip -DestinationPath .
notepad savoir-seo-1.0.0\install.ps1     # review before running
powershell -ExecutionPolicy Bypass -File savoir-seo-1.0.0\install.ps1
```

`install.ps1` follows the same source order as `install.sh` (`SAVOIR_SEO_SOURCE`, the
surrounding package, then `SAVOIR_SEO_REPO` / `release.json`). It never pipes a remote
script into PowerShell. On Windows with Smart App Control, lxml 6.2.1 is excluded by
`requirements.txt` because its wheel is blocked; another 6.x release is installed instead.

## Manual Installation

1. **Clone the repository**

```bash
git clone "$SAVOIR_SEO_REPO" savoir-seo
cd savoir-seo
```

2. **Run the installer**

```bash
./install.sh
```

3. **Verify the managed runtime**

The installer delegates dependency and Chromium provisioning to the same runtime
used by every skill. It creates `~/.claude/skills/seo/.venv/` and never falls
back to global or user package installation.

```bash
~/.claude/skills/seo/scripts/savoir-seo doctor
```

If core setup failed, rerun the inspected installer. If only Chromium failed,
the installer reports a degraded result and raw-fetch analysis remains available.

Chromium runs with its sandbox wherever the system can start it. On Ubuntu
23.10 and later, in most containers and as root it cannot, so pages are
rendered without the sandbox and a warning says so (`"sandbox": false` in JSON
results). Set `SAVOIR_SEO_CHROMIUM_REQUIRE_SANDBOX=1` to fail instead. See
[Troubleshooting](TROUBLESHOOTING.md) for how to enable the sandbox.

## Installation Paths

The installer copies files to:

| Component | Path |
|-----------|------|
| Main skill | `~/.claude/skills/seo/` |
| Sub-skills | `~/.claude/skills/seo-*/` |
| Subagents | `~/.claude/agents/seo-*.md` |
| Runtime launcher | `~/.claude/skills/seo/scripts/savoir-seo` |
| Isolated Python | `~/.claude/skills/seo/.venv/` |

## Verify Installation

1. Start Claude Code:

```bash
claude
```

2. Check that the skill is loaded:

```
/seo
```

You should see a help message or prompt for a URL.

## Uninstallation

If installed as a plugin:

```
/plugin uninstall savoir-seo@savoir-seo
/plugin marketplace remove savoir-seo
```

If installed manually, run the uninstaller from a fresh clone:

```bash
git clone --depth 1 "$SAVOIR_SEO_REPO" savoir-seo
bash savoir-seo/uninstall.sh
```

`uninstall.sh` (and `uninstall.ps1` on Windows) removes `~/.claude/skills/seo/`, every `~/.claude/skills/seo-*/` directory and every `~/.claude/agents/seo-*.md` file, and nothing else. Do not maintain a hand-coded `rm` list. The shipped uninstaller is the canonical source.

Credentials and DataForSEO spend records in `~/.config/savoir-seo/` (or your `SAVOIR_SEO_PROFILE_DIR` directory) and extension MCP server entries in `~/.claude.json` are left in place. Delete that directory yourself, and remove each MCP entry with that extension's own `uninstall.sh` (for example `bash savoir-seo/extensions/dataforseo/uninstall.sh`) or with `claude mcp remove <name>`.

## Upgrading

To upgrade to the latest released version, clone the release tag, inspect the scripts, then run the uninstaller and installer locally:

```bash
git clone --depth 1 --branch v1.0.0 "$SAVOIR_SEO_REPO" savoir-seo
# Inspect savoir-seo/uninstall.sh and savoir-seo/install.sh before running
bash savoir-seo/uninstall.sh
bash savoir-seo/install.sh
```

## Troubleshooting

### "Skill not found" error

Ensure the skill is installed in the correct location:

```bash
ls ~/.claude/skills/seo/SKILL.md
```

If the file doesn't exist, re-run the installer.

### Python dependency errors

Run the managed setup again:

```bash
~/.claude/skills/seo/scripts/savoir-seo setup
```

### Playwright screenshot errors

Run the managed setup again and inspect the result:

```bash
~/.claude/skills/seo/scripts/savoir-seo setup
~/.claude/skills/seo/scripts/savoir-seo doctor
```

### Permission errors on Unix

Make sure scripts are executable:

```bash
chmod +x ~/.claude/skills/seo/scripts/*.py
```
