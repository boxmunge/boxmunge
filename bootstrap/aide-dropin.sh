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
MARKER="${BOXMUNGE_AIDE_MARKER:-${BOXMUNGE_ROOT}/upgrade-root/aide-rules-written}"
SYSTEMD_RUN="${BOXMUNGE_SYSTEMD_RUN:-systemd-run}"
# install.sh passes the NEW release's own binary: during an upgrade env-active
# (what bin/boxmunge-server execs) is still the previous release, which has no
# _aide-rebaseline, and may flip while the job runs.
SERVER="${BOXMUNGE_SERVER:?set to the new release binary}"
SYSTEMCTL="${BOXMUNGE_SYSTEMCTL:-systemctl}"

if [[ ! -d "${DIR}" ]]; then
    echo "  AIDE: no ${DIR} on this host; boxmunge rules not needed"
    exit 0
fi
# First time the rules take effect on this box: the old (never read) file was
# there, or this script has not run here before. A fresh bootstrap says so with
# BOXMUNGE_AIDE_FRESH=1: its database is about to be built under the rules.
first=0
if [[ -e "${DIR}/90_boxmunge.conf" || ( ! -e "${MARKER}" && "${BOXMUNGE_AIDE_FRESH:-0}" != 1 ) ]]; then
    first=1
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

# The database already on the box was built without these rules (Docker's data
# is in it), so the daily report is noisy until it is rebuilt. A one-off
# background job (boxmunge-server _aide-rebaseline) rebuilds it when nothing
# but Docker data and boxmunge's own files differ, and otherwise leaves it and
# records why for health. Idle priority: the check walks the whole disk.
# After=dailyaidecheck.service: when Debian's daily check is running, the job
# waits for it instead of a second full-disk walk (and AIDE's memory) at once.
# Not Conflicts=: that would let a daily check firing mid-rebuild kill the
# rebuild. The two never share a file (the rebuild writes its own database).
# A job waiting on that is loaded but not active, so loaded is what counts as
# running (--collect unloads it once it ends, however it ends).
if (( first )); then
    if [[ "${BOXMUNGE_AIDE_FRESH:-0}" == 1 ]]; then
        : # a fresh bootstrap's database is built under the rules; nothing to rebuild
    elif [[ "$("${SYSTEMCTL}" show --property=LoadState --value boxmunge-aide-rebaseline.service)" == loaded ]]; then
        echo "  AIDE: the database rebuild is already running or waiting to start"
    elif "${SYSTEMD_RUN}" --unit=boxmunge-aide-rebaseline --collect --property=Nice=19 \
            --property=IOSchedulingClass=idle --property=After=dailyaidecheck.service \
            --no-block "${SERVER}" _aide-rebaseline; then
        echo "  AIDE: rebuilding its database under boxmunge's rules in the background"
    else
        echo "  AIDE: could not start the database rebuild (will try again next upgrade)" >&2
        exit 1
    fi
fi
# Written here only when there is nothing to rebuild; otherwise the rebuild itself
# writes it once it has reached a verdict, so a failed or missing job runs again
# on the next upgrade.
if [[ "${first}" == 0 || "${BOXMUNGE_AIDE_FRESH:-0}" == 1 ]]; then
    install -d -m 700 "$(dirname "${MARKER}")"
    touch "${MARKER}"
fi
