#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-trim.sh — drop CrowdSec's apache2 and nginx rules when the box has neither.
# Run by install.sh on every install and upgrade; idempotent.
#
# Debian's crowdsec package enables crowdsecurity/apache2 and crowdsecurity/nginx
# whether or not those servers exist; Caddy is the only web server here. Each
# collection is removed only when ALL hold: its package is not installed, no
# acquisition file points at log files of that server that exist (stock
# acquis.yaml NAMES /var/log/nginx and /var/log/apache2 on every box, so a mere
# mention proves nothing; a path pattern that matches no file is not in use,
# while a mention with no path in it, e.g. a container name, counts as in use),
# and it is enabled. An operator who set up either server keeps it.
#
# Removal needs `cscli collections remove --force`, because boxmunge's own
# replacement of http-generic-bf (crowdsec_policy.py) makes the hub mark
# base-http-scenarios, caddy, apache2 and nginx "tainted". From CrowdSec's
# source (pkg/hubops/disable.go, Item.SafeToRemoveDeps): --force only lifts the
# tainted refusal; sub-items that also belong to an installed collection outside
# the removal (base-http-scenarios, http-cve, which Caddy's collection needs)
# are not removed, and nothing is purged. That holds from v1.6.5; v1.6.4 and
# earlier removed such shared sub-items under --force. So --force is used only
# when `cscli version` reports 1.6.5 or newer, and the shared set is checked
# afterwards. Anything else is skipped with a line saying why.
# CrowdSec is reloaded only if something was removed.
# Follow-up, not done: the GeoLite2 City database (62 MB mapped) could go if
# country-level enrichment is enough.
set -euo pipefail

CSCLI="${BOXMUNGE_CSCLI:-cscli}"
SYSTEMCTL="${BOXMUNGE_SYSTEMCTL:-systemctl}"
DPKG_QUERY="${BOXMUNGE_DPKG_QUERY:-dpkg-query}"
ACQUIS_FILE="${BOXMUNGE_ACQUIS_FILE:-/etc/crowdsec/acquis.yaml}"
ACQUIS_DIR="${BOXMUNGE_ACQUIS_DIR:-/etc/crowdsec/acquis.d}"

package_installed() {
    [[ "$("${DPKG_QUERY}" -W -f='${Status}' "$1" 2>/dev/null || true)" == "install ok installed" ]]
}

# In use: some acquisition file names a log path of "$1" that exists, or
# mentions "$1" with no path on the line (cannot be judged, so kept).
acquis_in_use() {
    local files=() line path found
    [[ -f "${ACQUIS_FILE}" ]] && files+=("${ACQUIS_FILE}")
    if [[ -d "${ACQUIS_DIR}" ]]; then
        while IFS= read -r f; do files+=("$f"); done < <(find "${ACQUIS_DIR}" -type f)
    fi
    (( ${#files[@]} )) || return 1
    while IFS= read -r line; do
        found=0
        for path in $(grep -oE '/[^ "'"'"',]+' <<<"${line}" || true); do
            found=1
            compgen -G "${path}" >/dev/null && return 0
        done
        (( found )) || return 0
    done < <(grep -hiE "$1" "${files[@]}" | grep -vE '^[[:space:]]*#' || true)
    return 1
}

cscli_version_ok() {
    local v
    v="$("${CSCLI}" version 2>&1 | sed -n 's/^.*[Vv]ersion: *v\{0,1\}\([0-9]\{1,\}\.[0-9]\{1,\}\.[0-9]\{1,\}\).*$/\1/p' | head -1)"
    [[ -n "${v}" ]] && [[ "$(printf '1.6.5\n%s\n' "${v}" | sort -V | head -1)" == "1.6.5" ]]
}

listing="$("${CSCLI}" collections list -o json 2>&1)" || {
    echo "  CrowdSec: unused apache2 and nginx rules not removed: cscli could not list its collections" \
         "(the CrowdSec hub may be unreachable); will retry next upgrade" >&2
    exit 1
}
enabled_collections="$(python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
for c in data.get("collections") or []:
    if c.get("status", "").startswith("enabled"):
        print(c["name"])
' <<<"${listing}")" || {
    echo "  CrowdSec: unused apache2 and nginx rules not removed: cscli did not return a collection" \
         "list (the CrowdSec hub may be unreachable); will retry next upgrade" >&2
    exit 1
}

# Caddy's collection owns the shared HTTP rules (base-http-scenarios, the
# enricher): until the hub step has installed it, the apache2 and nginx
# collections may be their only owner, so nothing is removed yet.
if ! grep -qxF "crowdsecurity/caddy" <<<"${enabled_collections}"; then
    echo "  CrowdSec: kept: Caddy's CrowdSec rules are not installed yet; will retry next upgrade"
    exit 0
fi

removed=0
for name in apache2 nginx; do
    collection="crowdsecurity/${name}"
    grep -qxF "${collection}" <<<"${enabled_collections}" || continue
    if package_installed "${name}"; then
        echo "  CrowdSec: kept ${name} rules: ${name} is installed"
    elif acquis_in_use "${name}"; then
        echo "  CrowdSec: kept ${name} rules: an acquisition file reads ${name} logs that exist"
    elif ! cscli_version_ok; then
        echo "  CrowdSec: skipped removing ${name} rules: this cscli is older than 1.6.5 or its version is unreadable," \
             "and its --force can also remove rules Caddy needs; the rules stay enabled and are harmless"
    elif "${CSCLI}" collections remove --force "${collection}"; then
        echo "  CrowdSec: removed CrowdSec's ${name} rules: ${name} is not installed"
        removed=1
    else
        echo "  CrowdSec: kept ${name} rules: cscli would not remove ${collection} (see above)"
    fi
done

if (( removed )); then
    after="$("${CSCLI}" collections list -o json)"
    for shared in crowdsecurity/caddy crowdsecurity/base-http-scenarios crowdsecurity/http-cve; do
        grep -qxF "${shared}" <<<"${enabled_collections}" || continue
        if ! grep -qF "\"${shared}\"" <<<"${after}"; then
            echo "  CrowdSec: ERROR: removing the unused rules also removed ${shared}; run" \
                 "cscli collections install ${shared}" >&2
            exit 1
        fi
    done
    "${SYSTEMCTL}" reload crowdsec
fi
