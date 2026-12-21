#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-trim.sh — drop CrowdSec's apache2 and nginx rules when the box has neither.
# Run by install.sh on every install and upgrade; idempotent.
#
# Debian's crowdsec package enables crowdsecurity/apache2 and crowdsecurity/nginx
# whether or not those servers exist; Caddy is the only web server here. Each
# collection is removed only when ALL hold: its package is not installed, no
# acquisition file (acquis.yaml, acquis.d/) mentions apache or nginx, and it is
# enabled (so an operator who set up either server, or enabled one by choice
# alongside such a log, keeps it). `cscli collections remove` runs without
# --force: a collection something else depends on is refused and left, with a
# line saying so. Caddy's own rules (base-http-scenarios, http-cve, ...) are
# never named here. CrowdSec is reloaded only if something was removed.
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

acquis_mentions() {
    local files=()
    [[ -f "${ACQUIS_FILE}" ]] && files+=("${ACQUIS_FILE}")
    if [[ -d "${ACQUIS_DIR}" ]]; then
        while IFS= read -r f; do files+=("$f"); done < <(find "${ACQUIS_DIR}" -type f)
    fi
    (( ${#files[@]} )) && grep -qiE "$1" "${files[@]}"
}

enabled_collections="$("${CSCLI}" collections list -o json | python3 -c '
import json, sys
for c in json.load(sys.stdin).get("collections") or []:
    if c.get("status", "").startswith("enabled"):
        print(c["name"])
')"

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
    elif acquis_mentions "${name}"; then
        echo "  CrowdSec: kept ${name} rules: an acquisition file mentions ${name}"
    elif "${CSCLI}" collections remove "${collection}"; then
        echo "  CrowdSec: removed CrowdSec's ${name} rules: ${name} is not installed"
        removed=1
    else
        echo "  CrowdSec: kept ${name} rules: cscli would not remove ${collection} (see above, likely a dependency)"
    fi
done

if (( removed )); then
    "${SYSTEMCTL}" reload crowdsec
fi
