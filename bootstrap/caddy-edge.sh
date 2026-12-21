#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/caddy-edge.sh — the network Caddy's published ports land on, and
# HTTP/3's UDP port. Run by init-host.sh before Caddy's first start and by
# install.sh before every Caddy recreate; idempotent.
#
# Docker programs a container's published ports on its highest-gw_priority
# network. Caddy's is boxmunge-edge (caddy/compose.yml), which only Caddy
# joins. When it has IPv6, Docker DNATs IPv6 visitors to Caddy with their own
# address, as it does IPv4 ones; without it docker-proxy relays them from the
# bridge gateway, so every IPv6 visitor would look like one internal address
# to CrowdSec, the gate's sign-in limit and the apps.
#
# IPv6 is given only when the kernel has it on and Docker's ip6tables is not
# turned off in daemon.json: without ip6tables docker-proxy would relay IPv6
# into the network from its ULA gateway, making that address the shared one.
# Neither is changed here (no dockerd restart). Keep the rule in step with
# boxmunge.userns.daemon_config.ipv6_nat_blocker and the names with
# boxmunge.edge_network.
#
# An existing boxmunge-edge is never recreated (Caddy would have to stop);
# one that is IPv4 only on a box that could have IPv6 gets a WARNING with the
# commands. One with another IPv6 subnet was not made by boxmunge: exit 1.
#
# UFW: `443/udp` is allowed. Docker's DNAT bypasses UFW, so on the DNAT paths
# (IPv4 always, IPv6 on a dual-stack edge) the rule documents what is served;
# it is what admits IPv6 QUIC where docker-proxy relays it (an IPv4-only edge).
set -euo pipefail

EDGE_NETWORK="boxmunge-edge"
EDGE_SUBNET6="fd62:6d65:6467::/64"
EDGE_LABEL="com.boxmunge.network=edge"
DAEMON_JSON="${DAEMON_JSON:-/etc/docker/daemon.json}"
IPV6_SYSCTL="${IPV6_SYSCTL:-/proc/sys/net/ipv6/conf/all/disable_ipv6}"
CADDY_DIR="${BOXMUNGE_ROOT:-/opt/boxmunge}/caddy"

fail() { echo "ERROR: $*" >&2; exit 1; }

# ipv6_blocker: why boxmunge-edge stays IPv4 only, or nothing.
ipv6_blocker() {
    local value off
    if [[ ! -e "${IPV6_SYSCTL}" ]]; then
        echo "this kernel has no IPv6 (${IPV6_SYSCTL} is missing)"
        return 0
    fi
    value="$(cat "${IPV6_SYSCTL}")"
    if [[ "${value}" != 0 ]]; then
        echo "IPv6 is turned off in the kernel (net.ipv6.conf.all.disable_ipv6 = ${value})"
        return 0
    fi
    [[ -e "${DAEMON_JSON}" ]] || return 0
    [[ -s "${DAEMON_JSON}" ]] || return 0
    off="$(jq -r 'if type != "object" then error("not a JSON object")
                  elif .iptables == false then "iptables"
                  elif .ip6tables == false then "ip6tables"
                  else "" end' "${DAEMON_JSON}")" \
        || fail "${DAEMON_JSON} cannot be read as a JSON object (see above)"
    if [[ -n "${off}" ]]; then
        echo "\"${off}\": false in ${DAEMON_JSON} stops Docker forwarding IPv6 with the visitor's address"
    fi
}

# edge_state: "missing", or "<EnableIPv6>|<subnets, space-separated>".
edge_state() {
    local found
    found="$(docker network ls --filter "name=^${EDGE_NETWORK}\$" --format '{{.Name}}')"
    if [[ -z "${found}" ]]; then
        echo missing
        return 0
    fi
    docker network inspect --format '{{.EnableIPv6}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}' \
        "${EDGE_NETWORK}"
}

recreate_hint() {
    local compose="docker compose -f ${CADDY_DIR}/compose.yml -f ${CADDY_DIR}/compose.override.yml"
    echo "sudo ${compose} down && sudo docker network rm ${EDGE_NETWORK} && sudo docker network create --ipv6 --subnet ${EDGE_SUBNET6} --label ${EDGE_LABEL} ${EDGE_NETWORK} && sudo ${compose} up -d"
}

blocker="$(ipv6_blocker)"
state="$(edge_state)"
if [[ "${state}" == missing ]]; then
    if [[ -z "${blocker}" ]]; then
        docker network create --ipv6 --subnet "${EDGE_SUBNET6}" --label "${EDGE_LABEL}" \
            "${EDGE_NETWORK}" >/dev/null
        echo "Docker network '${EDGE_NETWORK}' created (IPv4 and IPv6 ${EDGE_SUBNET6})."
    else
        docker network create --label "${EDGE_LABEL}" "${EDGE_NETWORK}" >/dev/null
        echo "Docker network '${EDGE_NETWORK}' created, IPv4 only: ${blocker}."
    fi
else
    ipv6="${state%%|*}"
    subnets="${state#*|}"
    six=""
    for subnet in ${subnets}; do
        [[ "${subnet}" == *:* ]] && six="${six} ${subnet}"
    done
    six="${six# }"
    if [[ "${ipv6}" == true && "${six}" != "${EDGE_SUBNET6}" ]]; then
        fail "Docker network '${EDGE_NETWORK}' has the IPv6 subnet '${six}', not ${EDGE_SUBNET6}: boxmunge did not make it. Remove it (sudo docker network rm ${EDGE_NETWORK}, with Caddy stopped) and run install.sh again"
    elif [[ "${ipv6}" == true && -n "${blocker}" ]]; then
        echo "WARNING: Docker network '${EDGE_NETWORK}' has IPv6, but ${blocker}: IPv6 visitors reach Caddy from the network's gateway, all as one address. Undo that setting, or recreate the network IPv4 only (health: ipv6-edge)." >&2
    elif [[ "${ipv6}" != true && -z "${blocker}" ]]; then
        echo "WARNING: Docker network '${EDGE_NETWORK}' is IPv4 only, though this box can give it IPv6: IPv6 visitors reach Caddy all as one internal address. To give it IPv6 (Caddy restarts once): $(recreate_hint)" >&2
    else
        echo "Docker network '${EDGE_NETWORK}' already exists — skipping."
    fi
fi

if command -v ufw >/dev/null; then
    ufw allow 443/udp comment "HTTP/3" >/dev/null
fi
