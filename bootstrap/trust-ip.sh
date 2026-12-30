# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/trust-ip.sh: init-host.sh's --trust-ip, one address the new box never
# bans by itself. Sourced by init-host.sh. It is recorded in boxmunge.yml as
# crowdsec.allowlist; install.sh then runs `boxmunge-server trust-ip apply`.

# trust_ip_valid <address>: a single usable IPv4 or IPv6 address, never a range.
trust_ip_valid() {
    [[ "$1" =~ ^[0-9A-Fa-f.:]+$ ]] || return 1
    # A minimal image has python3 only after step 1; trust_ip_record checks again.
    command -v python3 >/dev/null || return 0
    python3 -I -c 'import ipaddress, sys
try:
    a = ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.exit(bool(a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local
              or (a.version == 6 and a.ipv4_mapped)))' "$1"
}

# trust_ip_record <address or ""> <boxmunge.yml>
trust_ip_record() {
    if [[ -z "$1" ]]; then
        echo "  Trusted addresses: none (sudo boxmunge-server trust-ip add <ip> exempts yours from bans)"
    elif trust_ip_valid "$1"; then
        printf '\n# Addresses this box never bans by itself (boxmunge-server trust-ip).\ncrowdsec:\n  allowlist:\n    - "%s"\n' "$1" >> "$2"
        echo "  Trusted addresses: $1 (recorded in boxmunge.yml as crowdsec.allowlist)"
    else
        echo "WARNING: --trust-ip $1 is not a single usable IP address, so it was NOT trusted." \
             "After the install: sudo boxmunge-server trust-ip add <ip>" >&2
    fi
}
