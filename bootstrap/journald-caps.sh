#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/journald-caps.sh — journald's size caps: 64M on disk, 32M in /run.
# Run by install.sh on every install and upgrade; idempotent.
#
# journald's default is 10% of the filesystem (at most 4 GiB), mapped into
# memory as it is read: hundreds of MiB of journal on a small box. The caps
# are size only. The age bound (MaxRetentionSec, MaxFileSec=1day) belongs to
# the log-retention drop-in (src/boxmunge/log_bounds/journald.py), which
# exists only once `logging.max_age` is set and relies on daily files; this
# file sets neither. An operator who already sets SystemMaxUse or
# RuntimeMaxUse elsewhere keeps their value: nothing is written. journald
# restarts only when the file changes. Nothing is written while
# `logging.max_age` is set or a preservation hold is open (the cap would cut
# the history they keep); the line says which. The first cap applied makes
# journald delete archived journal above 64M, once.
set -euo pipefail

CONF_DIR="${BOXMUNGE_JOURNALD_CONF_DIR:-/etc/systemd/journald.conf.d}"
MAIN_CONF="${BOXMUNGE_JOURNALD_CONF:-/etc/systemd/journald.conf}"
DROPIN="${CONF_DIR}/50-boxmunge-size.conf"

# The reason the cap must not apply (empty if it may): this release's own
# code, which reads boxmunge.yml and the holds record as root.
cap_blocked() {
    if [[ -n "${BOXMUNGE_JOURNAL_CAP_GATE:-}" ]]; then
        "${BOXMUNGE_JOURNAL_CAP_GATE}"
        return
    fi
    local root="${BOXMUNGE_ROOT:-/opt/boxmunge}" bundle venv
    bundle="$(cd "$(dirname "$0")/.." && pwd)"
    # shellcheck source=bootstrap/release-venv.sh
    source "${bundle}/bootstrap/release-venv.sh"
    venv="$(release_venv "${root}" "${FROM_UPGRADE_SHIM:-0}")" || return 1
    "${venv}/bin/python" -I -m boxmunge.journal_cap_gate "${root}"
}

wanted() {
    printf '# Managed by boxmunge (bootstrap/journald-caps.sh); rewritten on upgrade.\n'
    printf '# Size caps only; the age bound is the log-retention drop-in'"'"'s.\n'
    printf '[Journal]\nSystemMaxUse=64M\nRuntimeMaxUse=32M\n'
}

restart_journald() {
    if [[ -d "${BOXMUNGE_SYSTEMD_RUN:-/run/systemd/system}" ]]; then
        ${BOXMUNGE_SYSTEMCTL:-systemctl} restart systemd-journald
    else
        echo "  journald: systemd is not running here; the change applies when journald next starts"
    fi
}

blocked="$(cap_blocked)" || { echo "ERROR: could not tell whether journald may be capped (see above)" >&2; exit 1; }
if [[ -n "${blocked}" ]]; then
    # A cap an earlier run made goes again: max_age or a hold now keeps history.
    # Only our own file, known by its header; anyone else's is never touched.
    if [[ -f "${DROPIN}" && ! -L "${DROPIN}" ]] && head -n 1 "${DROPIN}" | grep -q '^# Managed by boxmunge'; then
        rm -f "${DROPIN}"
        echo "  journald: removed the journal size cap: ${blocked}"
        restart_journald
    else
        echo "  journald: size caps not applied: ${blocked}"
    fi
    exit 0
fi
if grep -qsE '^[[:space:]]*(System|Runtime)MaxUse=' "${MAIN_CONF}" \
    || { compgen -G "${CONF_DIR}/*.conf" >/dev/null \
         && grep -lsE '^[[:space:]]*(System|Runtime)MaxUse=' "${CONF_DIR}"/*.conf \
            | grep -vqxF "${DROPIN}"; }; then
    echo "  journald: size caps are set by the operator; left as they are"
    exit 0
fi
if [[ -e "${DROPIN}" ]] && [[ ! -L "${DROPIN}" ]] && [[ "$(cat "${DROPIN}")" == "$(wanted)" ]]; then
    echo "  journald: size caps already in place"
    exit 0
fi
install -d -m 755 "${CONF_DIR}"
wanted > "${DROPIN}.new"
chmod 644 "${DROPIN}.new"
mv -f "${DROPIN}.new" "${DROPIN}"
echo "  journald: size caps SystemMaxUse=64M RuntimeMaxUse=32M"
restart_journald
