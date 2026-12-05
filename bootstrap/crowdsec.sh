#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec.sh — CrowdSec installation and configuration.
# Called by init-host.sh. Not intended to be run standalone.
set -euo pipefail

SSH_PORT="${SSH_PORT:-922}"

banner() {
    echo ""
    echo "========================================================"
    echo "  $*"
    echo "========================================================"
}

banner "Hardening: CrowdSec (community threat intelligence)"

if command -v cscli &>/dev/null; then
    echo "CrowdSec already installed — skipping."
else
    # Both packages come from the distribution's own archive. Do not add
    # CrowdSec's packagecloud repository: it publishes no trixie release, so
    # its apt source breaks every later `apt-get update` on Debian 13.
    # Debian 13 (trixie) ships the unified bouncer as `crowdsec-firewall-bouncer`
    # (it autodetects iptables/nftables). The old `-iptables` package name does
    # NOT exist on trixie — installing it aborts the whole apt transaction, so
    # neither crowdsec nor the bouncer get installed.
    apt-get install -y -qq crowdsec crowdsec-firewall-bouncer
fi

# Refresh the hub index before installing collections. On Debian 13 the crowdsec
# package ships an offline hub and pre-enables some collections; without an
# update, `cscli collections install` fails with "Downloaded version doesn't
# match index". --force re-enables collections the package already symlinked
# (otherwise install aborts on "tainted, won't enable unless --force").
cscli hub update
cscli collections install crowdsecurity/linux --force
cscli collections install crowdsecurity/sshd --force
# Parses boxmunge-caddy's JSON access log, which CrowdSec reads from the
# container's stdout through Docker. install.sh writes that acquisition once
# Caddy runs (bootstrap/crowdsec-acquis.sh).
cscli collections install crowdsecurity/caddy --force

if [[ -f /etc/crowdsec/acquis.yaml ]]; then
    if ! grep -qF "_SYSTEMD_UNIT=ssh.service" /etc/crowdsec/acquis.yaml; then
        cat >> /etc/crowdsec/acquis.yaml <<EOF

---
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
EOF
    fi
fi

systemctl enable crowdsec
systemctl restart crowdsec
# The firewall bouncer's registration, start and first pull are checked by
# install.sh (bootstrap/crowdsec-bouncer.sh) on every install and upgrade.

echo "CrowdSec installed and configured."
