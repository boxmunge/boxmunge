#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-bouncer.sh — CrowdSec's decisions reach the firewall.
# Run by install.sh on every install and upgrade, after crowdsec-acquis.sh has
# restarted CrowdSec; idempotent.
#
# CrowdSec only decides; crowdsec-firewall-bouncer puts its bans into the
# firewall, and only with an API key CrowdSec has registered. The package
# registers one when it is configured after CrowdSec, and otherwise leaves the
# key pending and its unit unable to start. So: the key the bouncer reads must
# be registered (if not, one is registered and written, root-only), the bouncer
# is bounded and restarted, and it must pull decisions from CrowdSec after
# that restart. Anything short of that exits non-zero.
set -euo pipefail

UNIT=crowdsec-firewall-bouncer
CONFIG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
# Debian's package keeps its key here, read over CONFIG; CrowdSec's own
# packages write it into CONFIG.
LOCAL="${CONFIG}.local"
PENDING=/var/lib/crowdsec/pending-registration
NAME=boxmunge-firewall-bouncer
DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-limits.conf
VERIFY_SECONDS=60

fail() { echo "ERROR: $*" >&2; exit 1; }

bouncers() { cscli bouncers list -o json; }

# The api_key the bouncer reads: LOCAL's if it sets one, else CONFIG's.
configured_key() {
    local file key
    for file in "${LOCAL}" "${CONFIG}"; do
        [[ -f "${file}" ]] || continue
        key="$(sed -n 's/^api_key:[[:space:]]*//p' "${file}" | tail -n 1)"
        if [[ -n "${key}" ]]; then
            printf '%s' "${key}"
            return 0
        fi
    done
}

# Whether CrowdSec holds key $1, unrevoked. It stores a key's SHA-512.
key_registered() {
    [[ -n "$1" ]] || return 1
    local hash
    hash="$(printf '%s' "$1" | sha512sum | cut -d ' ' -f 1)"
    bouncers | jq -e --arg h "${hash}" \
        '[.[]? | select(.api_key == $h and (.revoked | not))] | length > 0' >/dev/null
}

# Writes key $1 into the file the bouncer reads it from, root-only.
write_key() {
    local file="${CONFIG}"
    [[ -f "${LOCAL}" ]] && file="${LOCAL}"
    install -m 600 -o root -g root /dev/null "${file}.tmp"
    { grep -v '^api_key:' "${file}" || true; printf 'api_key: %s\n' "$1"; } > "${file}.tmp"
    mv -f "${file}.tmp" "${file}"
}

register() {
    echo "  Registering ${UNIT} with CrowdSec (its API key is not registered)"
    if bouncers | jq -e --arg n "${NAME}" '[.[]? | select(.name == $n)] | length > 0' >/dev/null; then
        cscli bouncers delete "${NAME}" >/dev/null
    fi
    local key
    key="$(cscli bouncers add "${NAME}" -o raw)"
    [[ "${key}" =~ ^[[:alnum:]]+$ ]] || fail "cscli bouncers add ${NAME} returned no API key"
    write_key "${key}"
    # The package's registration, left for a CrowdSec configured later: this
    # key replaces it, and while it is listed the unit will not start.
    if [[ -f "${PENDING}" ]]; then
        sed -i "/^${UNIT} /d" "${PENDING}"
        [[ -s "${PENDING}" ]] || rm -f "${PENDING}"
    fi
}

# The bouncer holds every decision in memory; Restart brings it back if the
# bound kills it.
write_limits() {
    install -d -m 755 "$(dirname "${DROPIN}")"
    cat > "${DROPIN}.tmp" <<'UNIT'
# Managed by boxmunge (bootstrap/crowdsec-bouncer.sh); rewritten on upgrade.
[Service]
MemoryMax=128M
Environment=GOMEMLIMIT=100MiB
Restart=on-failure
RestartSec=5s
UNIT
    chmod 644 "${DROPIN}.tmp"
    mv -f "${DROPIN}.tmp" "${DROPIN}"
    systemctl daemon-reload
}

# Whether a firewall bouncer pulled decisions after epoch second $1. A pull
# sets the bouncer's type (from its User-Agent) and last_pull.
pulled_since() {
    bouncers | jq -e --argjson t "$1" '[.[]? | select((.revoked | not)
        and ((.type // "") | startswith("crowdsec-firewall-bouncer"))
        and ((try (.last_pull | sub("\\.[0-9]+"; "") | fromdateiso8601) catch 0) > $t))]
        | length > 0' >/dev/null
}

[[ -f "${CONFIG}" ]] || fail "${CONFIG} is missing: run 'sudo apt-get install --reinstall ${UNIT}', then the installer again"

if key_registered "$(configured_key)"; then
    echo "  ${UNIT}'s API key is registered with CrowdSec"
else
    register
fi
write_limits

started="$(date +%s)"
systemctl enable --quiet "${UNIT}"
systemctl restart "${UNIT}"
deadline=$((SECONDS + VERIFY_SECONDS))
until systemctl is-active --quiet "${UNIT}" && pulled_since "${started}"; do
    if (( SECONDS >= deadline )); then
        fail "${UNIT} has not pulled CrowdSec's decisions within ${VERIFY_SECONDS}s of a
       restart, so CrowdSec's bans do not reach the firewall.
       'sudo systemctl status ${UNIT}', /var/log/crowdsec-firewall-bouncer.log and
       'sudo cscli bouncers list' show why; fix it and run the installer again."
    fi
    sleep 2
done
echo "  ${UNIT} is active and pulls CrowdSec's decisions"
