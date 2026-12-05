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
#
# Where the bans apply: Debian 13's bouncer (0.0.25) hooks its own nftables
# chain on input only. Docker forwards the ports it publishes (Caddy's 80 and
# 443) to containers after DNAT, so that traffic takes the forward hook and a
# banned address still reached every site. So the bouncer only fills its sets
# (set-only), and boxmunge's tables (RULES), loaded before each start, drop
# what is in them on both hooks; a ban on a TEST-NET address must then reach
# the set those rules match. An nftables drop is final whatever Docker's and
# UFW's own chains accept, and their rule reloads leave these tables alone.
set -euo pipefail

UNIT=crowdsec-firewall-bouncer
CONFIG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
# Debian's package keeps its key here, read over CONFIG; CrowdSec's own
# packages write it into CONFIG.
LOCAL="${CONFIG}.local"
PENDING=/var/lib/crowdsec/pending-registration
NAME=boxmunge-firewall-bouncer
DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-limits.conf
NFT_DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-nftables.conf
RULES=/etc/crowdsec/bouncers/boxmunge-nftables.nft
# boxmunge's keys in LOCAL sit between these lines.
BLOCK_BEGIN="# BEGIN boxmunge nftables hooks"
BLOCK_END="# END boxmunge nftables hooks"
PROBE_IP=192.0.2.1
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

# The tables the bouncer fills. Replaced whole, in one transaction (`table`
# first so the delete never fails), at every start: the bouncer pulls every
# active decision when it starts.
write_rules() {
    local family table set addr
    {
        echo "# Managed by boxmunge (bootstrap/crowdsec-bouncer.sh); rewritten on upgrade."
        for family in ip ip6; do
            table=crowdsec set=crowdsec-blacklists addr=ipv4_addr
            if [[ "${family}" == ip6 ]]; then
                table=crowdsec6 set=crowdsec6-blacklists addr=ipv6_addr
            fi
            cat <<NFT
table ${family} ${table}
delete table ${family} ${table}
table ${family} ${table} {
    set ${set} {
        type ${addr}
        flags timeout
    }
    chain ${table}-input {
        type filter hook input priority filter; policy accept;
        ${family} saddr @${set} counter drop
    }
    chain ${table}-forward {
        type filter hook forward priority filter; policy accept;
        ${family} saddr @${set} counter drop
    }
}
NFT
        done
    } > "${RULES}.tmp"
    chmod 644 "${RULES}.tmp"
    mv -f "${RULES}.tmp" "${RULES}"
}

# The bouncer fills those tables' sets and makes no chain of its own. The block
# is boxmunge's; the package's `mode` line goes (the block sets it) and the rest
# of LOCAL (the key, an operator's api_url) stays.
write_bouncer_config() {
    local rest
    [[ -f "${LOCAL}" ]] || install -m 600 -o root -g root /dev/null "${LOCAL}"
    rest="$(sed "/^${BLOCK_BEGIN}\$/,/^${BLOCK_END}\$/d; /^mode:/d" "${LOCAL}")"
    if grep -qE '^(nftables|blacklists_ipv4|blacklists_ipv6):' <<<"${rest}"; then
        fail "${LOCAL} sets nftables or blacklists_ipv4/6 itself, which boxmunge
       manages there (between '${BLOCK_BEGIN}' and '${BLOCK_END}').
       Remove those keys and run the installer again."
    fi
    install -m 600 -o root -g root /dev/null "${LOCAL}.tmp"
    {
        if [[ -n "${rest}" ]]; then printf '%s\n' "${rest}"; fi
        cat <<YAML
${BLOCK_BEGIN}
# Managed by boxmunge (bootstrap/crowdsec-bouncer.sh); rewritten on upgrade.
# The tables and their chains are ${RULES}'s.
mode: nftables
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4:
    enabled: true
    set-only: true
    table: crowdsec
  ipv6:
    enabled: true
    set-only: true
    table: crowdsec6
${BLOCK_END}
YAML
    } > "${LOCAL}.tmp"
    mv -f "${LOCAL}.tmp" "${LOCAL}"
}

write_nft_dropin() {
    install -d -m 755 "$(dirname "${NFT_DROPIN}")"
    cat > "${NFT_DROPIN}.tmp" <<UNIT
# Managed by boxmunge (bootstrap/crowdsec-bouncer.sh); rewritten on upgrade.
# The tables the bouncer fills, hooked on input and forward.
[Service]
ExecStartPre=/usr/sbin/nft -f ${RULES}
UNIT
    chmod 644 "${NFT_DROPIN}.tmp"
    mv -f "${NFT_DROPIN}.tmp" "${NFT_DROPIN}"
}

# Whether nftables table $2 (family $1) drops the sources in set $3 on both
# the input hook and the forward hook (-t: without the set's elements).
hooks_drop() {
    nft -j -t list table "$1" "$2" 2>/dev/null | jq -e --arg set "@$3" '
        [.nftables[] | .chain? // empty] as $chains
        | [.nftables[] | .rule? // empty
           | select(any(.expr[]; .match?.right == $set) and any(.expr[]; has("drop")))
           | .chain] as $dropping
        | all("input", "forward"; . as $hook
            | any($chains[]; .hook == $hook and (.name as $n | any($dropping[]; . == $n))))' \
        >/dev/null
}

# Whether a ban CrowdSec decides reaches the set those chains match: one on a
# TEST-NET address, deleted again.
ban_reaches_set() {
    cscli --error decisions add --ip "${PROBE_IP}" --duration 2m \
        --reason "boxmunge install check" >/dev/null \
        || fail "cscli decisions add failed: CrowdSec's API did not take a ban"
    local deadline=$((SECONDS + VERIFY_SECONDS)) found=0
    while (( SECONDS < deadline )); do
        if nft get element ip crowdsec crowdsec-blacklists "{ ${PROBE_IP} }" >/dev/null 2>&1; then
            found=1
            break
        fi
        sleep 2
    done
    cscli --error decisions delete --ip "${PROBE_IP}" >/dev/null \
        || fail "cscli decisions delete --ip ${PROBE_IP} failed: delete that check's ban by hand"
    [[ "${found}" == 1 ]]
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

# The package depends on nftables or iptables; boxmunge's tables need nft.
if [[ ! -x /usr/sbin/nft ]]; then
    echo "  Installing nftables (boxmunge's tables for CrowdSec's bans are loaded with nft)"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nftables
fi

write_bouncer_config
if key_registered "$(configured_key)"; then
    echo "  ${UNIT}'s API key is registered with CrowdSec"
else
    register
fi
write_rules
write_nft_dropin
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

if ! hooks_drop ip crowdsec crowdsec-blacklists || ! hooks_drop ip6 crowdsec6 crowdsec6-blacklists; then
    fail "nftables tables crowdsec and crowdsec6 do not drop CrowdSec's bans on both the
       input and the forward hook, so a banned address still reaches the host or the
       ports Docker publishes. ${NFT_DROPIN} loads ${RULES} before ${UNIT}
       starts; 'sudo nft list table ip crowdsec' shows what is loaded. Fix it and run
       the installer again."
fi
ban_reaches_set || fail "a ban on ${PROBE_IP} did not reach nftables set ip crowdsec
       crowdsec-blacklists within ${VERIFY_SECONDS}s, so ${UNIT} fills some other set.
       ${LOCAL} (between '${BLOCK_BEGIN}' and '${BLOCK_END}') and
       /var/log/crowdsec-firewall-bouncer.log show why; fix it and run the installer again."
echo "  CrowdSec's bans are dropped on the input and forward hooks (the host's own ports and those Docker publishes)"
