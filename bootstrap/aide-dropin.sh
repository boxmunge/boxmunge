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
RECORD="${BOXMUNGE_AIDE_RECORD:-${BOXMUNGE_ROOT}/upgrade-root/aide-rebaseline.json}"
# The rebaseline generation (aide_rebaseline.GENERATION; a test keeps the two equal).
# The marker holds the generation whose rebaseline reached a verdict (empty: 1, the
# release that wrote it empty). A release that widens what the rebaseline may bless
# bumps this, and a box whose last verdict was refused or failed runs it once more.
GENERATION=2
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
# The generation the marker records (only read when it exists).
marker_generation() {
    local g
    g="$(<"${MARKER}")"
    g="${g//[[:space:]]/}"
    if [[ -z "${g}" ]]; then
        echo 1
    elif [[ "${g}" =~ ^[0-9]+$ ]]; then
        echo "${g}"
    else
        echo "  AIDE: ${MARKER} holds '${g}', not a rebaseline generation; remove it to rebuild once" >&2
        return 1
    fi
}
# Re-arm once: the marker is from an earlier generation and that rebaseline did not
# rebuild (refused or failed), so the wider list of this one may let it through.
# Otherwise the earlier verdict stands and the marker is brought up to date below.
# A marker that is not a generation is reported, the rules are still written, and
# the script then exits 1 (install marked incomplete).
stale=0
bad_marker=0
if (( ! first )) && [[ -e "${MARKER}" && "${BOXMUNGE_AIDE_FRESH:-0}" != 1 ]]; then
    if ! have="$(marker_generation)"; then
        bad_marker=1
    elif (( 10#${have} < GENERATION )); then
        stale=1
        if grep -Eqs '"status": "(refused|failed)"' "${RECORD}"; then
            first=1
            echo "  AIDE: its last database rebuild did not go through, and this release covers more of boxmunge's own files; trying it once more"
        fi
    fi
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
# Caches boxmunge's own builds and scans rewrite all the time (aide_paths.CACHES
# names the same paths; a test keeps the two equal). Exact directories and files,
# never a home as a whole: root's docker config.json, for one, stays watched.
# Quoted heredoc: these are AIDE regexes, written as is.
cat >> "${DIR}/90_boxmunge.new" <<'EOF'

# boxmunge's build export staging and Trivy's vulnerability DB, per account
!/home/deploy/\.cache/boxmunge-build(/|$)
!/home/deploy/\.cache/trivy(/|$)
!/root/\.cache/boxmunge-build(/|$)
!/root/\.cache/trivy(/|$)
# buildx state and Docker's token seed (builds, the plugin runner)
!/home/deploy/\.docker/buildx(/|$)
!/home/deploy/\.docker/\.token_seed(\.lock)?$
!/root/\.docker/buildx(/|$)
!/root/\.docker/\.token_seed(\.lock)?$
# per-boot disk sequence links (udev)
!/dev/disk/by-diskseq(/|$)
EOF
mv -f "${DIR}/90_boxmunge.new" "${DIR}/90_boxmunge"
echo "  AIDE: boxmunge rules in ${DIR}/90_boxmunge"
if (( bad_marker )); then
    exit 1
fi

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
# Written here only when there is nothing to rebuild (a fresh database, or an
# earlier generation's rebuild that stands); otherwise the rebuild itself writes it
# once it has reached a verdict, so a failed or missing job runs again on the next
# upgrade.
if [[ "${BOXMUNGE_AIDE_FRESH:-0}" == 1 || ( "${first}" == 0 && "${stale}" == 1 ) ]]; then
    install -d -m 700 "$(dirname "${MARKER}")"
    printf '%s\n' "${GENERATION}" > "${MARKER}.new"
    chmod 600 "${MARKER}.new"
    mv -f "${MARKER}.new" "${MARKER}"
fi
