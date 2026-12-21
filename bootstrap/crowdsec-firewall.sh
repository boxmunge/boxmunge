#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-firewall.sh — CrowdSec's bans drop traffic to the host and
# to the ports Docker publishes.
# Run by install.sh on every install and upgrade, after crowdsec-bouncer.sh has
# checked the bouncer pulls CrowdSec's decisions; idempotent.
#
# Debian 13's crowdsec-firewall-bouncer (0.0.25) hooks its own nftables chain
# on input only. Docker forwards the ports it publishes (Caddy's 80 and 443) to
# containers after DNAT, so that traffic takes the forward hook and a banned
# address still reached every site. So the bouncer only fills its sets
# (set-only, in a block boxmunge keeps in its .local file), and boxmunge's
# tables (RULES), loaded by a drop-in before each start of the bouncer, drop
# what is in them on both hooks. An nftables drop is final whatever Docker's
# and UFW's own chains accept, and their rule reloads leave these tables alone.
# The bouncer is restarted when any of that changed or the tables are not in
# place; then both hooks must drop the sets and a ban on a TEST-NET address must
# reach the set. Anything short of that exits non-zero.
#
# A kernel that refuses ip6 tables fails the whole load, so the bouncer does
# not start and this exits non-zero: its set-only IPv6 side needs the crowdsec6
# set to exist, so the IPv4 bans could not be kept apart from it.
set -euo pipefail
# The writers run in $(...): a failed write must stop the run there, before
# install_if_changed moves a partial file into place.
shopt -s inherit_errexit

UNIT=crowdsec-firewall-bouncer
CONFIG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
# Debian's package keeps its settings here, read over CONFIG.
LOCAL="${CONFIG}.local"
NFT_DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-nftables.conf
RULES=/etc/crowdsec/bouncers/boxmunge-nftables.nft
# boxmunge's keys in LOCAL sit between these lines.
BLOCK_BEGIN="# BEGIN boxmunge nftables hooks"
BLOCK_END="# END boxmunge nftables hooks"
PROBE_IP=192.0.2.1
VERIFY_SECONDS=60
# CrowdSec's API can refuse its own machine login for a few seconds after the
# policy step reloads CrowdSec (the bouncer's key is accepted before that).
MACHINE_AUTH_SECONDS=30

fail() { echo "ERROR: $*" >&2; exit 1; }

# install_if_changed <file>: moves <file>.tmp over <file> and echoes
# "changed", or drops it when <file> already holds the same.
install_if_changed() {
    if cmp -s "$1.tmp" "$1"; then
        rm -f "$1.tmp"
        return 0
    fi
    mv -f "$1.tmp" "$1"
    echo changed
}

# The tables the bouncer fills. Replaced whole, in one transaction (`table`
# first so the delete never fails), at every start: the bouncer pulls every
# active decision when it starts.
write_rules() {
    local family table set addr
    {
        echo "# Managed by boxmunge (bootstrap/crowdsec-firewall.sh); rewritten on upgrade."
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
    install_if_changed "${RULES}"
}

# The bouncer fills those tables' sets and makes no chain of its own. The block
# is boxmunge's; the package's `mode` line goes (the block sets it) and the rest
# of LOCAL (the key, an operator's api_url) stays.
write_bouncer_config() {
    local rest
    [[ -f "${LOCAL}" ]] || install -m 600 -o root -g root /dev/null "${LOCAL}"
    # A BEGIN without its END after it would have sed delete to the end of LOCAL.
    awk -v b="${BLOCK_BEGIN}" -v e="${BLOCK_END}" '
        $0 == b { if (seen) bad = 1; open = 1; seen = 1 }
        $0 == e { if (!open) bad = 1; open = 0 }
        END { exit (bad || open) }' "${LOCAL}" \
        || fail "${LOCAL} does not hold exactly one '${BLOCK_BEGIN}' line followed by
       one '${BLOCK_END}' line. Restore that pair (or remove both lines and what
       is between them) and run the installer again."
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
# Managed by boxmunge (bootstrap/crowdsec-firewall.sh); rewritten on upgrade.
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
    install_if_changed "${LOCAL}"
}

# Loads RULES before each start of the bouncer.
write_nft_dropin() {
    install -d -m 755 "$(dirname "${NFT_DROPIN}")"
    cat > "${NFT_DROPIN}.tmp" <<UNIT
# Managed by boxmunge (bootstrap/crowdsec-firewall.sh); rewritten on upgrade.
# The tables the bouncer fills, hooked on input and forward.
[Service]
ExecStartPre=/usr/sbin/nft -f ${RULES}
UNIT
    chmod 644 "${NFT_DROPIN}.tmp"
    local changed
    changed="$(install_if_changed "${NFT_DROPIN}")"
    if [[ -n "${changed}" ]]; then
        systemctl daemon-reload
        echo changed
    fi
}

# Whether nftables table $2 (family $1) drops the sources in set $3 on both
# the input hook and the forward hook (-t: without the set's elements): a rule
# `<family> saddr @<set> [counter] drop`, nothing else.
hooks_drop() {
    nft -j -t list table "$1" "$2" 2>/dev/null | jq -e --arg family "$1" --arg set "@$3" '
        [.nftables[] | .chain? // empty] as $chains
        | [.nftables[] | .rule? // empty
           | select((.expr | map(keys[0])) as $kinds
               | ($kinds == ["match", "drop"] or $kinds == ["match", "counter", "drop"])
               and .expr[0].match == {op: "==", right: $set,
                                      left: {payload: {protocol: $family, field: "saddr"}}})
           | .chain] as $dropping
        | all("input", "forward"; . as $hook
            | any($chains[]; .hook == $hook and (.name as $n | any($dropping[]; . == $n))))' \
        >/dev/null
}

both_hooks_drop() {
    hooks_drop ip crowdsec crowdsec-blacklists && hooks_drop ip6 crowdsec6 crowdsec6-blacklists
}

# Adds the probe ban. Only a machine-login refusal ("incorrect Username or
# Password") is retried, for MACHINE_AUTH_SECONDS; any other error, or the same
# refusal after that, is reported as it came.
add_probe_ban() {
    local deadline=$((SECONDS + MACHINE_AUTH_SECONDS)) err waited=0
    while :; do
        if err="$(cscli --error decisions add --ip "${PROBE_IP}" --duration 2m \
                --reason "boxmunge install check" 2>&1 >/dev/null)"; then
            return 0
        fi
        if [[ "${err}" != *"incorrect Username or Password"* ]]; then
            echo "${err}" >&2
            return 1
        fi
        if (( SECONDS >= deadline )); then
            echo "${err}" >&2
            echo "CrowdSec's API still refused its machine login after ${MACHINE_AUTH_SECONDS}s;" \
                "see 'sudo journalctl -u crowdsec' and 'sudo cscli machines list'" >&2
            return 1
        fi
        if (( ! waited )); then
            echo "  CrowdSec's API is not accepting its machine login yet (it was just reloaded); waiting up to ${MACHINE_AUTH_SECONDS}s"
            waited=1
        fi
        sleep 2
    done
}

# Whether a ban CrowdSec decides reaches the set those chains match: one on a
# TEST-NET address, deleted again.
ban_reaches_set() {
    add_probe_ban || fail "cscli decisions add failed: CrowdSec's API did not take a ban"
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

[[ -f "${CONFIG}" ]] || fail "${CONFIG} is missing: run 'sudo apt-get install --reinstall ${UNIT}', then the installer again"

# The package depends on nftables or iptables; boxmunge's tables need nft.
if [[ ! -x /usr/sbin/nft ]]; then
    echo "  Installing nftables (boxmunge's tables for CrowdSec's bans are loaded with nft)"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nftables
fi

config="$(write_bouncer_config)"
rules="$(write_rules)"
nft_dropin="$(write_nft_dropin)"
# A restart also reloads the tables when something (an `nft flush ruleset`)
# removed them.
if [[ -n "${config}${rules}${nft_dropin}" ]] || ! both_hooks_drop; then
    systemctl restart "${UNIT}" \
        || fail "${UNIT} did not start; 'sudo systemctl status ${UNIT}' says why"
fi

both_hooks_drop || fail "nftables tables crowdsec and crowdsec6 do not drop CrowdSec's bans on
       both the input and the forward hook, so a banned address still reaches the host or
       the ports Docker publishes. ${NFT_DROPIN} loads ${RULES} before ${UNIT}
       starts; 'sudo nft list chains' shows what is loaded. Fix it and run the installer again."
ban_reaches_set || fail "a ban on ${PROBE_IP} did not reach nftables set ip crowdsec
       crowdsec-blacklists within ${VERIFY_SECONDS}s, so ${UNIT} fills some other set
       or does not run. ${LOCAL} (between '${BLOCK_BEGIN}' and '${BLOCK_END}'),
       'sudo systemctl status ${UNIT}' and /var/log/crowdsec-firewall-bouncer.log show
       why; fix it and run the installer again."
echo "  CrowdSec's bans are dropped on the input and forward hooks (the host's own ports and those Docker publishes)"
