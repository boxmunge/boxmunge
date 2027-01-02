#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/systemd-units.sh — install boxmunge's systemd units and start its
# timers and the job runner's path unit. Run by install.sh as root.
#
#   systemd-units.sh <bundle_dir>
#
# BOXMUNGE_SLOT_UNITS names the live venv slot's record of its release's
# units (env-<slot>/boxmunge-systemd), which a platform rollback to that slot
# installs again (scripts/boxmunge-upgrade.d/units.sh). Run by the upgrade
# shim before its swap (FROM_UPGRADE_SHIM=1), the live slot still holds the
# previous release: the units it ran are recorded before they are replaced,
# unless it has its record already. This release is then in the standby
# slot, the one BOXMUNGE_ROOT/env-active does not name (as
# bootstrap/audit-seal.sh picks it), and this bundle's units are written as
# that slot's record. The shim wrote one already, but 0.11.11's shim copies
# only .service and .timer units: without boxmunge-jobs.path in the record,
# the 0.12 shim's heal would remove the job runner's trigger from the box it
# just upgraded. Run by hand, this bundle is installed into the live slot, so
# its units are the slot's record.
#
# Run by hand, `systemctl enable --now` starts a timer that is not running, but leaves a
# running one on the schedule it loaded: a release that changes a timer's
# OnCalendar would take effect only at the next reboot. So each timer whose
# unit file this run changes is restarted once the units are reloaded, and so
# is a changed path unit, which keeps the watch it loaded the same way.
#
# Run by the upgrade shim, re-arm timers already active immediately after
# reload, before the swap can become visible. Inactive timers and the path
# unit are only enabled: a new Persistent= timer could otherwise fire at
# once on the previous release's code. Apply starts those on the new code.
set -euo pipefail

SRC="${1:?Usage: systemd-units.sh <bundle_dir>}/systemd"
DEST="${BOXMUNGE_SYSTEMD_DIR:-/etc/systemd/system}"
ROOT_HOME="${BOXMUNGE_ROOT_HOME:-/root}"
SLOT_UNITS="${BOXMUNGE_SLOT_UNITS:-}"

# Kept identical to scripts/boxmunge-upgrade.d/units.sh, which is inlined in
# the shim. Do not depend on that shim being new: 0.12.8 runs this installer.
rearm_active_timers() {
    local unit timers=()
    for unit in "$1"/boxmunge-*.timer; do
        [[ -f "$unit" ]] || continue
        if systemctl is-active --quiet "${unit##*/}"; then timers+=("${unit##*/}"); fi
    done
    if [[ "${#timers[@]}" -gt 0 ]]; then systemctl restart "${timers[@]}"; fi
}

# record_units <dir> <record>: <dir>'s boxmunge units, as a slot's record.
# The record is a link to a versioned directory beside it, written in full
# first and swapped in by rename, so a copy cut short leaves the previous
# record whole (as the shim's copy_units does).
record_units() {
    local unit stage previous record="$2"
    mkdir -p "$(dirname "${record}")"
    stage="$(mktemp -d "$(dirname "${record}")/.boxmunge-systemd.XXXXXX")"
    for unit in "$1"/boxmunge-*.service "$1"/boxmunge-*.timer "$1"/boxmunge-*.path "$1"/boxmunge-*.socket; do
        if [[ -f "${unit}" ]] && ! cp "${unit}" "${stage}/"; then
            rm -rf "${stage}"
            echo "ERROR: could not copy ${unit} into ${record}; the record is left as it was" >&2
            exit 1
        fi
    done
    previous="$(readlink "${record}" 2>/dev/null || true)"
    ln -s "$(basename "${stage}")" "${stage}.link"
    python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "${stage}.link" "${record}"
    if [[ "${previous}" =~ ^\.boxmunge-systemd\.[A-Za-z0-9]+$ ]]; then
        rm -rf "$(dirname "${record}")/${previous}"
    fi
}

# A released shim may already have seeded a service/timer-only record.
# Complete it BEFORE replacing live units, including existing paths/sockets.
# After a partial install the live services/timers differ from that record:
# never snapshot those newer units as the rollback target on a retry.
complete_legacy_record() {
    local unit name kind recorded live missing=0
    [[ -d "${SLOT_UNITS}" ]] || return 0
    for kind in path socket; do
        recorded=0 live=0
        for unit in "${SLOT_UNITS}"/boxmunge-*."${kind}"; do
            [[ ! -e "${unit}" ]] || recorded=1
        done
        for unit in "${DEST}"/boxmunge-*."${kind}"; do
            [[ ! -e "${unit}" ]] || live=1
        done
        if [[ "${recorded}" == 0 && "${live}" == 1 ]]; then missing=1; fi
    done
    [[ "${missing}" == 1 ]] || return 0
    for unit in "${DEST}"/boxmunge-*.service "${DEST}"/boxmunge-*.timer; do
        [[ -e "${unit}" ]] || continue
        name="${unit##*/}"
        cmp -s "${unit}" "${SLOT_UNITS}/${name}" || return 0
    done
    for unit in "${SLOT_UNITS}"/boxmunge-*.service "${SLOT_UNITS}"/boxmunge-*.timer; do
        [[ -e "${unit}" ]] || continue
        cmp -s "${unit}" "${DEST}/${unit##*/}" || return 0
    done
    record_units "${DEST}" "${SLOT_UNITS}"
}

# standby_slot_dir: the slot env-active does not name, which holds this
# release while the shim installs it.
standby_slot_dir() {
    local root="${BOXMUNGE_ROOT:?BOXMUNGE_ROOT must be set when run by the upgrade shim}" live
    live="$(readlink "${root}/env-active")" || live=""
    case "${live##*/}" in
        env-a) echo "${root}/env-b" ;;
        env-b) echo "${root}/env-a" ;;
        *) echo "ERROR: ${root}/env-active points at '${live}', not env-a or env-b, so the slot" \
                "holding this release is unknown and its systemd units were not recorded." \
                "Point it back at the live slot, then run the upgrade again." >&2
           exit 1 ;;
    esac
}

if [[ -n "${SLOT_UNITS}" ]]; then
    if [[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]]; then
        if [[ ! -d "${SLOT_UNITS}" ]] && compgen -G "${DEST}/boxmunge-*.timer" >/dev/null; then
            record_units "${DEST}" "${SLOT_UNITS}"
        fi
        complete_legacy_record
        standby="$(standby_slot_dir)"
        if [[ ! -d "${standby}" ]]; then
            echo "ERROR: ${standby}, the slot this release is installed into, is missing," \
                 "so its systemd units were not recorded" >&2
            exit 1
        fi
        record_units "${SRC}" "${standby}/boxmunge-systemd"
    else
        record_units "${SRC}" "${SLOT_UNITS}"
    fi
fi

# The scan and container-update timers were replaced by boxmunge-maintenance
# (scan, then update, in one unit). Retire them; a no-op once they are gone.
for old in boxmunge-cve-scan.timer boxmunge-container-update.timer; do
    if [[ -e "${DEST}/${old}" ]]; then
        systemctl disable --now "${old}"
        rm -f "${DEST}/${old}"
    fi
done

# Every service is copied, and none is enabled itself: the timers start most;
# the scans start boxmunge-autofix.service when they queue a patch; the gate
# starts boxmunge-access-render.service after an approval; and
# boxmunge-jobs.path starts boxmunge-jobs.service, at boot and whenever a job
# is queued. boxmunge-idp.service (the identity service) is copied only: the
# first identity deploy enables it, and with it the identity timers (see
# IDENTITY_TIMERS below). A box without identity has them disabled.
STARTED_UNITS=(
    boxmunge-audit-rotate.timer
    boxmunge-auto-update.timer
    boxmunge-backup-sync.timer
    boxmunge-backup.timer
    boxmunge-docker-patch.timer
    boxmunge-health.timer
    boxmunge-jobs.path
    boxmunge-kev-watch.timer
    boxmunge-log-retention.timer
    boxmunge-maintenance.timer
    boxmunge-plugin-runner.path
    boxmunge-rehearsal.timer
    boxmunge-self-test.timer
    boxmunge-userns-commit.timer
)
# Enabled only while the identity service is (the same test install.sh's
# identity_install uses); the service's start and last retire do the same.
IDENTITY_TIMERS=(boxmunge-identity-journal.timer boxmunge-identity-probe.timer)
# shellcheck source=bootstrap/identity-in-use.sh
source "$(dirname "${BASH_SOURCE[0]}")/identity-in-use.sh"
identity_in_use=0
if identity_service_in_use; then identity_in_use=1; fi
changed=()
for watcher in "${SRC}/"*.timer "${SRC}/"*.path; do
    if [[ "${identity_in_use}" == 0 && " ${IDENTITY_TIMERS[*]} " == *" ${watcher##*/} "* ]]; then continue; fi
    cmp -s "${watcher}" "${DEST}/${watcher##*/}" || changed+=("${watcher##*/}")
done
# The plugin runner's sandbox (ProtectHome=read-only) can write only these two
# root directories: buildx state with root's docker config, and Trivy's DB.
for dir in "${ROOT_HOME}/.docker" "${ROOT_HOME}/.cache" "${ROOT_HOME}/.cache/trivy"; do
    [[ -d "${dir}" ]] || install -d -m 0700 "${dir}"
done
cp "${SRC}/"*.service "${SRC}/"*.timer "${SRC}/"*.path "${SRC}/"*.socket "${DEST}/"
systemctl daemon-reload
if [[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]]; then
    rearm_active_timers "${DEST}"
    systemctl enable "${STARTED_UNITS[@]}"   # upgrade --apply restarts them
else
    systemctl enable --now "${STARTED_UNITS[@]}"
    if [[ "${#changed[@]}" -gt 0 ]]; then
        systemctl restart "${changed[@]}"
    fi
    # A previously stopped timer may be enabled after its boot deadline.
    # Health is safe to repeat; other timer jobs are left to their schedules.
    systemctl start --no-block boxmunge-health.service
fi
# The setup helper's socket listens on every box, UI or not: only the apid
# worker can use it. Started at once even under the shim, unlike a timer: a
# socket runs nothing until asked. Before the swap, env-active is still the
# previous release. One that predates the helper has no worker that connects
# and no boxmunge-setupd in its venv (a connection would only fail the
# service, writing nothing); one that has it serves its own worker with its
# own helper, as before. After the swap the next connection starts the
# service on the new release; a helper still running exits within ten idle
# seconds.
systemctl enable --now boxmunge-setupd.socket
# A box with identity keeps its identity timers (enabled only, under the shim,
# like the rest; a changed one restarted above with the others); one without
# has them disabled and stopped, so they never wake only to skip.
if [[ "${identity_in_use}" == 1 ]]; then
    if [[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]]; then
        systemctl enable "${IDENTITY_TIMERS[@]}"
    else
        systemctl enable --now "${IDENTITY_TIMERS[@]}"
    fi
else
    systemctl disable --now "${IDENTITY_TIMERS[@]}"
fi
