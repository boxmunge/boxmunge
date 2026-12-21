#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/aide-dropin.sh — boxmunge's AIDE rules. Run by aide.sh at bootstrap
# and by install.sh on every install and upgrade; idempotent.
#
# The file name has no dot on purpose: Debian's aide.conf reads the drop-in
# directory with `@@x_include /etc/aide/aide.conf.d ^[a-zA-Z0-9_-]+$`, which
# skips any name containing a dot. The earlier release wrote `90_boxmunge.conf`,
# so its rules were never read; that file is removed here.
# Only where AIDE's drop-in directory exists (AIDE is optional: init-host --no-aide).
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
DIR="${BOXMUNGE_AIDE_CONF_DIR:-/etc/aide/aide.conf.d}"

if [[ ! -d "${DIR}" ]]; then
    echo "  AIDE: no ${DIR} on this host; boxmunge rules not needed"
    exit 0
fi
rm -f "${DIR}/90_boxmunge.conf"
cat > "${DIR}/90_boxmunge.new" <<EOF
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
mv -f "${DIR}/90_boxmunge.new" "${DIR}/90_boxmunge"
echo "  AIDE: boxmunge rules in ${DIR}/90_boxmunge"
