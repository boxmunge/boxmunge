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
# Router advertisements: a Docker IPv6 network turns on
# net.ipv6.conf.all.forwarding, and a forwarding host ignores RAs on an
# interface whose accept_ra is 1. A box whose IPv6 default route was learned
# from RAs (SLAAC VPSes) would lose it when its lifetime runs out. So before
# the edge gets IPv6, that interface gets accept_ra 2 (accept RAs while
# forwarding), now and in a sysctl.d file boxmunge owns. A static route, or
# accept_ra 0 or 2, is left as it is.
#
# UDP 443: a host process holding it (WireGuard, another QUIC server) makes
# Caddy's recreate fail. Then this exits 3 with the fix, `http3: {enabled:
# false}` in boxmunge.yml (Caddy's override then leaves 443/udp out), and
# install.sh leaves Caddy running as it is.
#
# UFW: `443/udp` is allowed, only while Caddy gets UDP 443 (HTTP/3 on). Docker's DNAT bypasses UFW, so on the DNAT paths
# (IPv4 always, IPv6 on a dual-stack edge) the rule documents what is served;
# it is what admits IPv6 QUIC where docker-proxy relays it (an IPv4-only edge).
set -euo pipefail

EDGE_NETWORK="boxmunge-edge"
EDGE_SUBNET6="fd62:6d65:6467::/64"
EDGE_LABEL="com.boxmunge.network=edge"
DAEMON_JSON="${DAEMON_JSON:-/etc/docker/daemon.json}"
IPV6_SYSCTL="${IPV6_SYSCTL:-/proc/sys/net/ipv6/conf/all/disable_ipv6}"
CADDY_DIR="${BOXMUNGE_ROOT:-/opt/boxmunge}/caddy"
CONFIG="${BOXMUNGE_ROOT:-/opt/boxmunge}/config/boxmunge.yml"
IPV6_CONF="${IPV6_CONF:-/proc/sys/net/ipv6/conf}"
RA_DROPIN="${RA_DROPIN:-/etc/sysctl.d/90-boxmunge-ipv6-ra.conf}"
EXIT_UDP_BUSY=3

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
    echo "${compose} down && docker network rm ${EDGE_NETWORK} && docker network create --ipv6 --subnet ${EDGE_SUBNET6} --label ${EDGE_LABEL} ${EDGE_NETWORK} && ${compose} up -d"
}

# keep_ra_route: the RA-learned IPv6 default route survives forwarding.
keep_ra_route() {
    local route dev proto key value nothing="nothing was changed; fix it and run install.sh again"
    if ! route="$(ip -6 -j route show default | jq -r '.[0] // empty | "\(.dev) \(.protocol // "")"')"; then
        fail "IPv6: reading the default route (ip -6 -j route show default, read with jq) failed (see above); ${nothing}"
    fi
    [[ -n "${route}" ]] || return 0
    dev="${route%% *}"
    proto="${route#* }"
    [[ "${proto}" == ra ]] || return 0
    [[ -r "${IPV6_CONF}/${dev}/accept_ra" ]] || return 0
    value="$(cat "${IPV6_CONF}/${dev}/accept_ra")" \
        || fail "IPv6: reading ${IPV6_CONF}/${dev}/accept_ra failed (see above); ${nothing}"
    [[ "${value}" == 1 ]] || return 0
    local slash=/   # sysctl writes a dot in a name as /
    key="net.ipv6.conf.${dev//./${slash}}.accept_ra"
    if ! sysctl -q -w "${key}=2"; then
        fail "IPv6: setting ${key} = 2 (sysctl) failed (see above); ${nothing}"
    fi
    if ! printf '# boxmunge (bootstrap/caddy-edge.sh): keep the IPv6 default route that\n# router advertisements give %s once Docker turns on IPv6 forwarding.\n%s = 2\n' \
        "${dev}" "${key}" > "${RA_DROPIN}"; then
        sysctl -q -w "${key}=1" || true
        fail "IPv6: writing ${RA_DROPIN} failed (see above), so ${key} was put back to 1; ${nothing}"
    fi
    echo "IPv6: ${dev} gets its default route from router advertisements, which Linux ignores once Docker forwards IPv6; set ${key} = 2 (in ${RA_DROPIN}) so the route is kept."
}

# create [--ipv6 --subnet ...]: make the network, naming the fix when
# Docker has no IPv4 subnet left to give it.
create() {
    local err
    if ! err="$(docker network create "$@" --label "${EDGE_LABEL}" "${EDGE_NETWORK}" 2>&1 >/dev/null)"; then
        if [[ "${err}" == *"address pool"* || "${err}" == *"non-overlapping"* ]]; then
            fail "Docker has no free IPv4 subnet left for the '${EDGE_NETWORK}' network: every range in its default address pools is in use (${err}). This needs root (the supervisor's shell, no other way): remove networks you know are unused (list them with docker network ls, remove each with docker network rm <name>; not docker network prune, which also removes paused or stopped projects' networks), or add a range to \"default-address-pools\" in ${DAEMON_JSON} (restarting Docker restarts every container), then run install.sh again"
        fi
        fail "Docker could not create the '${EDGE_NETWORK}' network: ${err}"
    fi
}

# udp_443_holders: what on the host, other than Docker, listens on UDP 443.
udp_443_holders() {
    ss -Hlunp 'sport = :443' | grep -v '"docker-proxy"' || true
}

http3_enabled() {
    [[ -e "${CONFIG}" ]] || { echo true; return 0; }
    python3 -I -c 'import sys, yaml
c = yaml.safe_load(open(sys.argv[1])) or {}
h = c.get("http3") if isinstance(c, dict) else None
print("false" if isinstance(h, dict) and h.get("enabled") is False else "true")' "${CONFIG}"
}

blocker="$(ipv6_blocker)"
if [[ -z "${blocker}" ]]; then
    keep_ra_route
fi
state="$(edge_state)"
if [[ "${state}" == missing ]]; then
    if [[ -z "${blocker}" ]]; then
        create --ipv6 --subnet "${EDGE_SUBNET6}"
        echo "Docker network '${EDGE_NETWORK}' created (IPv4 and IPv6 ${EDGE_SUBNET6})."
    else
        create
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
        fail "Docker network '${EDGE_NETWORK}' has the IPv6 subnet '${six}', not ${EDGE_SUBNET6}: boxmunge did not make it. Removing it needs root, with Caddy stopped (docker network rm ${EDGE_NETWORK}); then run install.sh again"
    elif [[ "${ipv6}" == true && -n "${blocker}" ]]; then
        echo "WARNING: Docker network '${EDGE_NETWORK}' has IPv6, but ${blocker}: IPv6 visitors reach Caddy from the network's gateway, all as one address. Undo that setting, or recreate the network IPv4 only (health: ipv6-edge)." >&2
    elif [[ "${ipv6}" != true && -z "${blocker}" ]]; then
        echo "WARNING: Docker network '${EDGE_NETWORK}' is IPv4 only, though this box can give it IPv6: IPv6 visitors reach Caddy all as one internal address. To give it IPv6, recreate the network at a quiet time; it stops Caddy for a few seconds and needs root (the supervisor's shell, no other way): $(recreate_hint)" >&2
    else
        echo "Docker network '${EDGE_NETWORK}' already exists — skipping."
    fi
fi

holders="$(udp_443_holders)"
http3="$(http3_enabled)"
if [[ -n "${holders}" && "${http3}" == true ]]; then
    echo "ERROR: something on this box other than Docker already listens on UDP port 443 (a WireGuard tunnel or another QUIC server, say), so Caddy cannot take it for HTTP/3 and would not start on its new definition. Caddy keeps running as it is. Either move that service to another port, or turn HTTP/3 off: add 'http3: {enabled: false}' to ${CONFIG} and run install.sh again (Caddy then publishes 80 and 443/tcp only; browsers that try HTTP/3 fall back to HTTP/2 by themselves). What listens: ${holders}" >&2
    exit "${EXIT_UDP_BUSY}"
fi

# UFW follows what Caddy is given: the rule opens UDP 443 to the world, so it
# is added only when Caddy gets the port (reaching here with HTTP/3 on means
# nothing else holds it), and the one boxmunge added is removed once HTTP/3 is
# off, so it does not open another service's UDP 443.
if command -v ufw >/dev/null; then
    if [[ "${http3}" == true ]]; then
        ufw allow 443/udp comment "HTTP/3" >/dev/null
    else
        # Captured first: grep -q exits early and could SIGPIPE ufw under pipefail.
        added="$(ufw show added)"
        if grep -qF "allow 443/udp comment 'HTTP/3'" <<<"${added}"; then
            ufw delete allow 443/udp >/dev/null
        fi
    fi
fi
