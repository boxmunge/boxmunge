#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/aide-priority.sh — the AIDE daily check runs at the lowest priority.
# Run by install.sh on every install and upgrade; idempotent.
#
# Debian's dailyaidecheck.service (aide-common) runs at normal CPU and IO
# priority and can use a core and 260 MB for ten minutes or more: on a 1-2 GB
# box that competes with the sites. The drop-in makes it yield, and
# MemoryHigh makes the kernel reclaim from it before it crowds the box. Only
# where the unit exists (AIDE is optional: init-host --no-aide).
set -euo pipefail

UNIT=dailyaidecheck.service
SYSTEMCTL="${BOXMUNGE_SYSTEMCTL:-systemctl}"
DROPIN_DIR="${BOXMUNGE_AIDE_DROPIN_DIR:-/etc/systemd/system/${UNIT}.d}"
DROPIN="${DROPIN_DIR}/boxmunge-priority.conf"

wanted() {
    printf '# Managed by boxmunge (bootstrap/aide-priority.sh); rewritten on upgrade.\n'
    printf '[Service]\nNice=19\nIOSchedulingClass=idle\nCPUWeight=20\nMemoryHigh=300M\n'
}

if ! "${SYSTEMCTL}" cat "${UNIT}" >/dev/null 2>&1; then
    echo "  AIDE: no ${UNIT} on this host; priority drop-in not needed"
    exit 0
fi
if [[ -f "${DROPIN}" && ! -L "${DROPIN}" ]] && [[ "$(cat "${DROPIN}")" == "$(wanted)" ]]; then
    echo "  AIDE: daily check priority already set"
    exit 0
fi
install -d -m 755 "${DROPIN_DIR}"
wanted > "${DROPIN}.new"
chmod 644 "${DROPIN}.new"
mv -f "${DROPIN}.new" "${DROPIN}"
"${SYSTEMCTL}" daemon-reload
echo "  AIDE: daily check runs at idle priority (Nice=19, CPUWeight=20, MemoryHigh=300M)"
