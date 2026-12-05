#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-bouncer.sh — CrowdSec's decisions reach the firewall.
# Run by install.sh on every install and upgrade, after crowdsec-acquis.sh has
# restarted CrowdSec; idempotent.
#
# CrowdSec only decides; crowdsec-firewall-bouncer puts its bans into the
# firewall, and only with an API key CrowdSec accepts. The package registers
# one when it is configured after CrowdSec, and otherwise leaves the key
# pending and its unit unable to start. So: CrowdSec's local API is asked
# whether the key the bouncer reads is valid. If it is not, a new bouncer is
# registered and its key written, root-only; the old registration is removed
# only once the bouncer pulls with the new one. The bouncer is bounded,
# restarted when anything changed, and must have pulled decisions recently.
# Anything short of that exits non-zero.
set -euo pipefail

UNIT=crowdsec-firewall-bouncer
CONFIG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
# Debian's package keeps its settings here, read over CONFIG; CrowdSec's own
# packages write them into CONFIG.
LOCAL="${CONFIG}.local"
PENDING=/var/lib/crowdsec/pending-registration
PREFIX=boxmunge-firewall-bouncer
DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-limits.conf
VERIFY_SECONDS=60
# Without a restart, a pull this recent shows the bouncer pulling (it pulls
# every 10 seconds by default).
RECENT_SECONDS=30
# The name of the registration boxmunge last wrote a key for. While its key is
# configured, the check waits for that registration to pull, and then the
# older ones go, even when the run that registered it failed its check.
NAME_FILE="${CONFIG}.boxmunge-name"
REGISTERED=""

fail() { echo "ERROR: $*" >&2; exit 1; }

bouncers() { cscli bouncers list -o json; }

# setting <name>: the bouncer's value for it, LOCAL's if it sets one.
setting() {
    local file value
    for file in "${LOCAL}" "${CONFIG}"; do
        [[ -f "${file}" ]] || continue
        value="$(sed -n "s/^$1:[[:space:]]*//p" "${file}" | tail -n 1)"
        if [[ -n "${value}" ]]; then
            printf '%s' "${value}"
            return 0
        fi
    done
}

# Whether CrowdSec's local API (at the bouncer's api_url) accepts key $1.
# Fails when it cannot tell: an unreachable API is no reason to re-register.
# The key goes to curl on stdin, never in its arguments.
key_valid() {
    local url code
    url="$(setting api_url)"
    [[ -n "${url}" ]] || fail "${CONFIG} sets no api_url"
    code="$(printf 'header = "X-Api-Key: %s"\nuser-agent = "boxmunge-install"\n' "$1" \
        | curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --max-redirs 0 --noproxy '*' -K - \
            "${url%/}/v1/decisions?ip=192.0.2.1")" \
        || fail "cannot reach CrowdSec's local API at ${url} to check ${UNIT}'s key
       (is crowdsec running? 'sudo systemctl status crowdsec')"
    case "${code}" in
        200) return 0 ;;
        403) return 1 ;;
        *) fail "CrowdSec's local API at ${url} answered HTTP ${code} when asked about
       ${UNIT}'s key; 'sudo journalctl -u crowdsec' says why" ;;
    esac
}

# Writes key $1 into the file the bouncer reads it from, root-only.
write_key() {
    local file="${CONFIG}"
    [[ -f "${LOCAL}" ]] && file="${LOCAL}"
    install -m 600 -o root -g root /dev/null "${file}.tmp"
    { grep -v '^api_key:' "${file}" || true; printf 'api_key: %s\n' "$1"; } > "${file}.tmp"
    mv -f "${file}.tmp" "${file}"
}

# Registers a bouncer under a new name and writes its key; the old
# registration stays until the bouncer pulls with the new key.
register() {
    local name key
    name="${PREFIX}-$(date +%Y%m%d%H%M%S)"
    echo "  Registering ${UNIT} with CrowdSec as ${name} (its API key is not accepted)"
    key="$(cscli bouncers add "${name}" -o raw)" || fail "cscli bouncers add ${name} failed"
    if [[ ! "${key}" =~ ^[A-Za-z0-9+/=_-]+$ ]]; then
        cscli bouncers delete "${name}" >/dev/null
        fail "cscli bouncers add ${name} returned no usable API key"
    fi
    write_key "${key}"
    install -m 644 -o root -g root /dev/null "${NAME_FILE}"
    printf '%s\n' "${name}" > "${NAME_FILE}"
    # The package's registration, left for a CrowdSec configured later: this
    # key replaces it, and while it is listed the unit will not start.
    if [[ -f "${PENDING}" ]]; then
        sed -i "/^${UNIT} /d" "${PENDING}"
        [[ -s "${PENDING}" ]] || rm -f "${PENDING}"
    fi
    REGISTERED="${name}"
}

# Once the bouncer pulls with the new key: the registrations it replaces.
# Ours by prefix, and the package's (named in CONFIG.id, which purging the
# package reads to unregister it).
retire_old() {
    local old
    if [[ -f "${CONFIG}.id" ]]; then
        old="$(cat "${CONFIG}.id")"
        printf '%s\n' "$1" > "${CONFIG}.id"
        if [[ -n "${old}" && "${old}" != "$1" ]] \
                && bouncers | jq -e --arg n "${old}" '[.[]? | select(.name == $n)] | length > 0' >/dev/null; then
            cscli bouncers delete "${old}" >/dev/null
        fi
    fi
    bouncers | jq -r --arg keep "$1" --arg p "${PREFIX}" \
        '.[]? | select(.name != $keep and (.name | startswith($p))) | .name' \
        | while read -r old; do cscli bouncers delete "${old}" >/dev/null; done
}

# The bouncer holds every decision in memory; Restart brings it back if the
# bound kills it, and with no swap allowance the bound is what it uses.
# Echoes "changed" when the drop-in was rewritten.
write_limits() {
    install -d -m 755 "$(dirname "${DROPIN}")"
    cat > "${DROPIN}.tmp" <<'UNIT'
# Managed by boxmunge (bootstrap/crowdsec-bouncer.sh); rewritten on upgrade.
[Service]
MemoryMax=128M
MemorySwapMax=0
Environment=GOMEMLIMIT=100MiB
Restart=on-failure
RestartSec=5s
UNIT
    chmod 644 "${DROPIN}.tmp"
    if cmp -s "${DROPIN}.tmp" "${DROPIN}"; then
        rm -f "${DROPIN}.tmp"
        return 0
    fi
    mv -f "${DROPIN}.tmp" "${DROPIN}"
    systemctl daemon-reload
    echo changed
}

# Whether a firewall bouncer pulled decisions after epoch second $1: the
# registration named $2, or any when boxmunge has not registered one (the
# package's). A pull sets the bouncer's type (from its User-Agent) and last_pull.
pulled_since() {
    bouncers | jq -e --argjson t "$1" --arg n "$2" '[.[]? | select((.revoked | not)
        and ($n == "" or .name == $n)
        and ((.type // "") | startswith("crowdsec-firewall-bouncer"))
        and ((try (.last_pull | sub("\\.[0-9]+"; "") | fromdateiso8601) catch 0) > $t))]
        | length > 0' >/dev/null
}

[[ -f "${CONFIG}" ]] || fail "${CONFIG} is missing: run 'sudo apt-get install --reinstall ${UNIT}', then the installer again"

current=""
if key_valid "$(setting api_key)"; then
    echo "  CrowdSec accepts ${UNIT}'s API key"
    if [[ -f "${NAME_FILE}" ]]; then
        current="$(cat "${NAME_FILE}")"
    fi
else
    register
    current="${REGISTERED}"
fi
limits="$(write_limits)"

systemctl enable --quiet "${UNIT}"
if [[ -n "${REGISTERED}" || -n "${limits}" ]] || ! systemctl is-active --quiet "${UNIT}"; then
    started="$(date +%s)"
    systemctl restart "${UNIT}"
else
    started=$(($(date +%s) - RECENT_SECONDS))
fi
deadline=$((SECONDS + VERIFY_SECONDS))
until systemctl is-active --quiet "${UNIT}" && pulled_since "${started}" "${current}"; do
    if (( SECONDS >= deadline )); then
        fail "${UNIT} has not pulled CrowdSec's decisions${current:+ as ${current}} within ${VERIFY_SECONDS}s,
       so CrowdSec's bans do not reach the firewall.
       'sudo systemctl status ${UNIT}', /var/log/crowdsec-firewall-bouncer.log and
       'sudo cscli bouncers list' show why; fix it and run the installer again."
    fi
    sleep 2
done
# The registration that pulled holds the configured key; the older ones go.
if [[ -n "${current}" ]]; then
    retire_old "${current}"
fi
echo "  ${UNIT} is active and pulls CrowdSec's decisions"
