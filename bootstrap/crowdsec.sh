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

CAPI=/etc/crowdsec/online_api_credentials.yaml
# boxmunge.crowdsec_online_run.CAPI_DEFERRED, byte for byte.
CAPI_DEFERRED="# boxmunge: CrowdSec's central API registration is deferred to install.sh's hub step (crowdsec_online_run)"

# Debian's postinst registers with CrowdSec's central API (`cscli capi
# register`) unless the credentials file already holds something, and a
# refusal there (CrowdSec rate-limits with HTTP 403) fails the package's
# configuration and so the whole install. A file holding only a comment skips
# it (README.Debian); CrowdSec then runs with its central API off ("can't load
# CAPI credentials ... (missing field)", "push and pull to Central API
# disabled"): it makes no call there, so nothing retries with bad
# credentials. install.sh's hub step (crowdsec-acquis.sh) registers later,
# with its backoff. Only an empty or missing file is replaced: an earlier
# registration, or an operator's own comment, stays.
defer_capi_registration() {
    [[ ! -s "${CAPI}" ]] || return 0
    install -d -m 755 "$(dirname "${CAPI}")"
    printf '%s\n' "${CAPI_DEFERRED}" > "${CAPI}.tmp"
    chmod 600 "${CAPI}.tmp"
    mv -f "${CAPI}.tmp" "${CAPI}"
}

crowdsec_status="$(dpkg-query -W -f='${Status}' crowdsec 2>/dev/null || true)"
if [[ "${crowdsec_status}" == "install ok installed" ]] && command -v cscli &>/dev/null; then
    echo "CrowdSec already installed — skipping."
elif [[ "${crowdsec_status}" == "install ok half-configured" ]]; then
    # An earlier postinst stopped at the registration: finish it without one.
    defer_capi_registration
    dpkg --configure crowdsec
    apt-get install -y -qq crowdsec-firewall-bouncer
else
    defer_capi_registration
    # Both packages come from the distribution's own archive. Do not add
    # CrowdSec's packagecloud repository: it publishes no trixie release, so
    # its apt source breaks every later `apt-get update` on Debian 13.
    # Debian 13 (trixie) ships the unified bouncer as `crowdsec-firewall-bouncer`
    # (it autodetects iptables/nftables). The old `-iptables` package name does
    # NOT exist on trixie — installing it aborts the whole apt transaction, so
    # neither crowdsec nor the bouncer get installed.
    apt-get install -y -qq crowdsec crowdsec-firewall-bouncer
fi

# Nothing here calls CrowdSec's servers: the hub index and the collections
# boxmunge relies on (crowdsecurity/linux, sshd and caddy) come from
# install.sh's hub step, which runs once Caddy is up and backs off when
# CrowdSec's servers refuse. Until then CrowdSec runs on the items Debian's
# package enables from its offline hub (linux and sshd among them).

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
