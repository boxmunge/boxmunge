#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/aide.sh — AIDE file integrity monitoring for the control plane.
# Called by init-host.sh. Not intended to be run standalone.
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"

banner() {
    echo ""
    echo "========================================================"
    echo "  $*"
    echo "========================================================"
}

banner "Hardening: AIDE (file integrity monitoring)"

# On Debian 13 the `aide` package ships only the binary. /etc/aide/, the
# aide.conf.d/ drop-in directory and aideinit come from `aide-common`, which
# aide merely Recommends, so a host that skips Recommends would lack them.
apt-get install -y -qq aide aide-common

cat > /etc/aide/aide.conf.d/90_boxmunge.conf <<EOF
# boxmunge control plane
${BOXMUNGE_ROOT}/bin Full
${BOXMUNGE_ROOT}/config Full

# Critical system files
/etc/ssh Full
/etc/sudoers Full
/etc/sudoers.d Full
/etc/sysctl.d Full
/etc/passwd Full
/etc/shadow Full
/etc/group Full

# Docker's user-namespace remap (bootstrap/userns.sh)
/etc/docker/daemon.json Full
/etc/subuid Full
/etc/subgid Full

# systemd units
/etc/systemd/system Full

# Docker's and containerd's data (image layers, volumes): large, constantly
# changing and not the control plane. A box that already has its database
# keeps the rules it was built with; this is for databases made from here on.
!/var/lib/docker
!/var/lib/containerd
EOF

echo "Initialising AIDE database (this may take a minute)..."
if ! aideinit 2>&1 && ! aide --init 2>&1; then
    echo "WARNING: AIDE database initialisation failed. Run 'aideinit' manually." >&2
fi

cat > /etc/cron.daily/boxmunge-aide-check <<'CRONEOF'
#!/bin/sh
RESULT=$(/usr/bin/aide --check 2>&1 || true)
if echo "$RESULT" | grep -q "changed entries"; then
    echo "$RESULT" | logger -t boxmunge-aide -p auth.warning
fi
CRONEOF
chmod +x /etc/cron.daily/boxmunge-aide-check

echo "AIDE installed and initialised."
