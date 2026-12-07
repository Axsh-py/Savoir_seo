#!/usr/bin/env bash
set -euo pipefail

# Savoir SEO Installer
# Wraps everything in main() to prevent partial execution on network failure

main() {
    SKILL_DIR="${HOME}/.claude/skills/seo"
    AGENT_DIR="${HOME}/.claude/agents"
    # Release source, in order: SAVOIR_SEO_SOURCE (unpacked package directory or
    # savoir-seo-<version>.zip), the package this script ships in, then
    # SAVOIR_SEO_REPO or repo_url in release.json (the Savoir release repository).
    SCRIPT_ROOT="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd -P || pwd -P)"
    REPO_URL="${SAVOIR_SEO_REPO:-}"
    if [ -z "${REPO_URL}" ] && [ -f "${SCRIPT_ROOT}/release.json" ]; then
        REPO_URL="$(sed -n 's/^[[:space:]]*"repo_url":[[:space:]]*"\([^"]*\)".*/\1/p' "${SCRIPT_ROOT}/release.json" | head -n 1)"
    fi
    # Pin to a specific release tag to prevent silent updates from main.
    # This default MUST be bumped on every release. CI guard
    # (tests/test_manifest_consistency.py) enforces this matches plugin.json.
    # Override: SAVOIR_SEO_TAG=main bash install.sh
    REPO_TAG="${SAVOIR_SEO_TAG:-v1.0.0}"

    echo "════════════════════════════════════════"
    echo "║   Savoir SEO - Installer             ║"
    echo "║   SEO audit and fix for Claude Code  ║"
    echo "════════════════════════════════════════"
    echo ""

    # Check prerequisites. The runtime launcher performs cross-platform Python
    # resolution and validates the minimum supported version.
    # Create directories
    mkdir -p "${SKILL_DIR}"
    mkdir -p "${AGENT_DIR}"

    # Clone or update
    TEMP_DIR=$(mktemp -d)
    cleanup() { rm -rf -- "${TEMP_DIR}"; }
    trap cleanup EXIT

    is_package() { [ -f "$1/.claude-plugin/plugin.json" ] && [ -f "$1/skills/seo/SKILL.md" ]; }
    if [ -n "${SAVOIR_SEO_SOURCE:-}" ]; then
        src="${SAVOIR_SEO_SOURCE}"
        if [ -f "${src}" ] && [ "${src##*.}" = "zip" ]; then
            command -v unzip >/dev/null 2>&1 || { echo "✗ unzip is required to install from ${src}."; exit 1; }
            echo "↓ Unpacking Savoir SEO package ${src}..."
            unzip -q "${src}" -d "${TEMP_DIR}/unpack"
            if is_package "${TEMP_DIR}/unpack"; then
                src="${TEMP_DIR}/unpack"
            else
                src="$(find "${TEMP_DIR}/unpack" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
            fi
        fi
        is_package "${src}" || { echo "✗ SAVOIR_SEO_SOURCE does not point at a Savoir SEO package: ${SAVOIR_SEO_SOURCE}"; exit 1; }
        echo "→ Installing Savoir SEO from local package ${src}"
        cp -R "${src}" "${TEMP_DIR}/savoir-seo"
    elif is_package "${SCRIPT_ROOT}"; then
        echo "→ Installing Savoir SEO from this package (${SCRIPT_ROOT})"
        cp -R "${SCRIPT_ROOT}" "${TEMP_DIR}/savoir-seo"
    elif [ -n "${REPO_URL}" ]; then
        command -v git >/dev/null 2>&1 || { echo "✗ Git is required to install from ${REPO_URL}."; exit 1; }
        echo "↓ Downloading Savoir SEO (${REPO_TAG}) from ${REPO_URL}..."
        git clone --depth 1 --branch "${REPO_TAG}" "${REPO_URL}" "${TEMP_DIR}/savoir-seo" 2>/dev/null
    else
        echo "✗ No Savoir SEO source. Run install.sh from an unpacked savoir-seo package, set"
        echo "  SAVOIR_SEO_SOURCE to a package .zip or directory, or set SAVOIR_SEO_REPO to the"
        echo "  Savoir release repository."
        exit 1
    fi

    # Copy skill files
    echo "→ Installing skill files..."
    cp -r "${TEMP_DIR}/savoir-seo/skills/seo/"* "${SKILL_DIR}/"

    # Copy sub-skills
    if [ -d "${TEMP_DIR}/savoir-seo/skills" ]; then
        for skill_dir in "${TEMP_DIR}/savoir-seo/skills"/*/; do
            skill_name=$(basename "${skill_dir}")
            target="${HOME}/.claude/skills/${skill_name}"
            mkdir -p "${target}"
            cp -r "${skill_dir}"* "${target}/"
        done
    fi

    # Copy schema templates
    if [ -d "${TEMP_DIR}/savoir-seo/schema" ]; then
        mkdir -p "${SKILL_DIR}/schema"
        cp -r "${TEMP_DIR}/savoir-seo/schema/"* "${SKILL_DIR}/schema/"
    fi

    # Copy deterministic data files consumed by bundled scripts such as
    # seo_updates.py. Keep the repository-relative data/ layout intact.
    if [ -d "${TEMP_DIR}/savoir-seo/data" ]; then
        mkdir -p "${SKILL_DIR}/data"
        cp -r "${TEMP_DIR}/savoir-seo/data/"* "${SKILL_DIR}/data/"
    fi

    # Copy reference docs
    if [ -d "${TEMP_DIR}/savoir-seo/pdf" ]; then
        mkdir -p "${SKILL_DIR}/pdf"
        cp -r "${TEMP_DIR}/savoir-seo/pdf/"* "${SKILL_DIR}/pdf/"
    fi

    # Copy agents
    echo "→ Installing subagents..."
    cp -r "${TEMP_DIR}/savoir-seo/agents/"*.md "${AGENT_DIR}/" 2>/dev/null || true

    # Copy shared scripts
    if [ -d "${TEMP_DIR}/savoir-seo/scripts" ]; then
        mkdir -p "${SKILL_DIR}/scripts"
        cp -r "${TEMP_DIR}/savoir-seo/scripts/"* "${SKILL_DIR}/scripts/"
    fi

    # Copy the stable runtime launcher. It ships in scripts/ (never a top-level
    # bin/, which hosted marketplaces reject) and resolves runtime.py as a
    # sibling, so the manual layout below already matches the repository layout.
    if [ -f "${TEMP_DIR}/savoir-seo/scripts/savoir-seo" ]; then
        mkdir -p "${SKILL_DIR}/scripts"
        cp "${TEMP_DIR}/savoir-seo/scripts/savoir-seo" "${SKILL_DIR}/scripts/savoir-seo"
        chmod +x "${SKILL_DIR}/scripts/savoir-seo"
    fi

    # Copy hooks
    if [ -d "${TEMP_DIR}/savoir-seo/hooks" ]; then
        mkdir -p "${SKILL_DIR}/hooks"
        cp -r "${TEMP_DIR}/savoir-seo/hooks/"* "${SKILL_DIR}/hooks/"
        chmod +x "${SKILL_DIR}/hooks/"*.sh 2>/dev/null || true
        chmod +x "${SKILL_DIR}/hooks/"*.py 2>/dev/null || true
        # Manual installs copy hook files only; enforcement loads through the plugin manifest.
        echo "  Note: hook enforcement requires a plugin install (/plugin marketplace add <unpacked savoir-seo package>, then /plugin install savoir-seo@savoir-seo); manual hook copy is best-effort."
    fi

    # Copy extensions (optional add-ons: dataforseo, banana)
    if [ -d "${TEMP_DIR}/savoir-seo/extensions" ]; then
        echo "=> Installing extensions..."
        for ext_dir in "${TEMP_DIR}/savoir-seo/extensions"/*/; do
            [ -d "${ext_dir}" ] || continue
            ext_name=$(basename "${ext_dir}")
            # Extension skills
            if [ -d "${ext_dir}skills" ]; then
                for ext_skill in "${ext_dir}skills"/*/; do
                    [ -d "${ext_skill}" ] || continue
                    ext_skill_name=$(basename "${ext_skill}")
                    target="${HOME}/.claude/skills/${ext_skill_name}"
                    mkdir -p "${target}"
                    cp -r "${ext_skill}"* "${target}/"
                done
            fi
            # Extension agents
            if [ -d "${ext_dir}agents" ]; then
                cp -r "${ext_dir}agents/"*.md "${AGENT_DIR}/" 2>/dev/null || true
            fi
            # Extension references
            if [ -d "${ext_dir}references" ]; then
                mkdir -p "${SKILL_DIR}/extensions/${ext_name}/references"
                cp -r "${ext_dir}references/"* "${SKILL_DIR}/extensions/${ext_name}/references/"
            fi
            # Extension scripts
            if [ -d "${ext_dir}scripts" ]; then
                mkdir -p "${SKILL_DIR}/extensions/${ext_name}/scripts"
                cp -r "${ext_dir}scripts/"* "${SKILL_DIR}/extensions/${ext_name}/scripts/"
            fi
        done
    fi

    # Copy requirements.txt to skill dir so users can retry later
    cp "${TEMP_DIR}/savoir-seo/requirements.txt" "${SKILL_DIR}/requirements.txt" 2>/dev/null || true
    cp "${TEMP_DIR}/savoir-seo/.claude-plugin/plugin.json" "${SKILL_DIR}/runtime-plugin.json" 2>/dev/null || true

    # Manual installs have no ${CLAUDE_PLUGIN_ROOT}, so rewrite the canonical
    # launcher token to the absolute installed path. Rewrite only exact files
    # copied from this checkout during this install. The substitution is
    # idempotent: it consumes the plugin-root token, so a second pass matches
    # nothing. In a POSIX basic regular expression "$" is literal unless it ends
    # the expression, so ${CLAUDE_PLUGIN_ROOT} needs no escaping here.
    # Reference paths are opened with the Read tool, which does not expand
    # variables, so ${CLAUDE_PLUGIN_ROOT}/skills/ becomes the absolute path.
    skills_root_esc=$(printf '%s' "${HOME}/.claude/skills/" | sed 's/[#&\\]/\\&/g')
    rewrite_doc() {
        local doc="$1" temp_doc
        temp_doc="${doc}.savoir-seo-tmp"
        sed -e "s#\${CLAUDE_PLUGIN_ROOT}/skills/#${skills_root_esc}#g" \
            -e 's#"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" run#"$HOME/.claude/skills/seo/scripts/savoir-seo" run#g' \
            -e 's#"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" setup#"$HOME/.claude/skills/seo/scripts/savoir-seo" setup#g' \
            -e 's#"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" doctor#"$HOME/.claude/skills/seo/scripts/savoir-seo" doctor#g' \
            "${doc}" > "${temp_doc}"
        mv "${temp_doc}" "${doc}"
    }
    for source_root in "${TEMP_DIR}/savoir-seo/skills"/*; do
        [ -d "${source_root}" ] || continue
        skill_name=$(basename "${source_root}")
        while IFS= read -r -d '' source_doc; do
            relative_doc=${source_doc#"${source_root}/"}
            doc="${HOME}/.claude/skills/${skill_name}/${relative_doc}"
            [ -f "${doc}" ] && rewrite_doc "${doc}"
        done < <(find "${source_root}" -type f -name '*.md' -print0)
    done
    for source_root in "${TEMP_DIR}/savoir-seo/extensions"/*/skills/*; do
        [ -d "${source_root}" ] || continue
        skill_name=$(basename "${source_root}")
        while IFS= read -r -d '' source_doc; do
            relative_doc=${source_doc#"${source_root}/"}
            doc="${HOME}/.claude/skills/${skill_name}/${relative_doc}"
            [ -f "${doc}" ] && rewrite_doc "${doc}"
        done < <(find "${source_root}" -type f -name '*.md' -print0)
    done
    for source_root in "${TEMP_DIR}/savoir-seo/extensions"/*/references; do
        [ -d "${source_root}" ] || continue
        ext_name=$(basename "$(dirname "${source_root}")")
        while IFS= read -r -d '' source_doc; do
            relative_doc=${source_doc#"${source_root}/"}
            doc="${SKILL_DIR}/extensions/${ext_name}/references/${relative_doc}"
            [ -f "${doc}" ] && rewrite_doc "${doc}"
        done < <(find "${source_root}" -type f -name '*.md' -print0)
    done
    for source_doc in "${TEMP_DIR}/savoir-seo/agents"/*.md "${TEMP_DIR}/savoir-seo/extensions"/*/agents/*.md; do
        [ -f "${source_doc}" ] || continue
        doc="${AGENT_DIR}/$(basename "${source_doc}")"
        [ -f "${doc}" ] && rewrite_doc "${doc}"
    done

    echo "→ Creating isolated Python runtime..."
    set +e
    "${SKILL_DIR}/scripts/savoir-seo" setup
    runtime_status=$?
    set -e
    if [ "${runtime_status}" -ne 0 ] && [ "${runtime_status}" -ne 10 ]; then
        echo "✗ Core Python runtime setup failed. Installation is incomplete." >&2
        exit 1
    elif [ "${runtime_status}" -eq 10 ]; then
        echo "⚠ Core runtime installed, but Chromium setup is incomplete." >&2
    fi

    echo ""
    echo "✓ Savoir SEO installed successfully!"
    echo ""
    echo "Usage:"
    echo "  1. Start Claude Code:  claude"
    echo "  2. Run commands:       /seo audit https://example.com"
    echo ""
    echo "Python deps location: ${SKILL_DIR}/requirements.txt"
    echo "To uninstall: run uninstall.sh from the Savoir SEO package (savoir-seo-<version>/uninstall.sh)"
}

main "$@"
