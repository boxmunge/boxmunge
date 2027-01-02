#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/aide.sh — AIDE file integrity monitoring for the control plane.
# Called by init-host.sh. Not intended to be run standalone.
# Installs AIDE and boxmunge's rules only. The first database is built after the
# installer's last step (aide-dropin.sh, run by install.sh): one built here would
# list the rest of the install as added every day.
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"

banner() {
    echo ""
    echo "========================================================"
    echo "  $*"
    echo "========================================================"
}

banner "Hardening: AIDE (file integrity monitoring)"

# This box's first database is still to be built: recorded here, at the first-time
# bootstrap (the only caller), when AIDE has no database (its package may be there, in
# the host's image) and no rebaseline ever reached a verdict here. aide_rebaseline builds
# one only with this record, and removes it once the database is in place. A record
# already here (an install that was cut off) stays.
HOST_ROOT="${BOXMUNGE_HOST_ROOT:-}"   # a test's stand-in for /
if [[ ! -e "${HOST_ROOT}/var/lib/aide/aide.db" \
      && ! -e "${BOXMUNGE_ROOT}/upgrade-root/aide-rules-written" ]]; then
    install -d -m 700 "${BOXMUNGE_ROOT}/upgrade-root"
    (umask 077; : > "${BOXMUNGE_ROOT}/upgrade-root/aide-first-build")
fi

# On Debian 13 the `aide` package ships only the binary. /etc/aide/, the
# aide.conf.d/ drop-in directory and aideinit come from `aide-common`, which
# aide merely Recommends, so a host that skips Recommends would lack them.
apt-get install -y -qq aide aide-common

BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" BOXMUNGE_AIDE_RULES_ONLY=1 BOXMUNGE_SERVER="${BOXMUNGE_ROOT}/bin/boxmunge-server" bash "$(dirname "${BASH_SOURCE[0]}")/aide-dropin.sh"

cat > "${HOST_ROOT}/etc/cron.daily/boxmunge-aide-check" <<'CRONEOF'
#!/bin/sh
RESULT=$(/usr/bin/aide --check 2>&1 || true)
if echo "$RESULT" | grep -q "changed entries"; then
    echo "$RESULT" | logger -t boxmunge-aide -p auth.warning
fi
CRONEOF
chmod +x "${HOST_ROOT}/etc/cron.daily/boxmunge-aide-check"

echo "AIDE installed; its database is built in the background at the end of the install."
