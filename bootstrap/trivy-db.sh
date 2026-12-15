#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/trivy-db.sh — download Trivy's vulnerability DB once, for the
# accounts that scan: deploy (the deploy guard) and root (the CVE timers and
# the plugin runner, whose unit points TRIVY_CACHE_DIR at root's default
# cache). Run by install.sh on every install and upgrade, after the deploy
# user exists. A box that has never downloaded the DB would otherwise make its
# first deploy wait for it. Best-effort: a failure says so and exits 0, because
# the first scan downloads the DB itself.
set -uo pipefail

DB_SECONDS=600

fetch_for() {
    local user="$1" home out
    home="$(getent passwd "${user}" | cut -d: -f6)"
    if [[ -z "${home}" || ! -d "${home}" ]]; then
        echo "  Trivy DB: not fetched for ${user} (no home directory); its first scan downloads it"
        return 0
    fi
    [[ -f "${home}/.cache/trivy/db/trivy.db" ]] && return 0
    echo "  Fetching Trivy's vulnerability DB for ${user} (best-effort, up to ${DB_SECONDS}s)"
    if out="$(cd / && runuser -u "${user}" -- env HOME="${home}" \
            timeout "${DB_SECONDS}" trivy image --download-db-only 2>&1)"; then
        echo "  Trivy DB fetched for ${user}"
    else
        echo "  Trivy DB: fetch for ${user} failed; its first scan downloads it (${out##*$'\n'})"
    fi
}

fetch_for deploy
fetch_for root
exit 0
