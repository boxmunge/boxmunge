#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/backup-signer.sh — the backup signer's root wrapper and the box's
# signing key. Run by install.sh, as root, on every install and upgrade, with
# BOXMUNGE_ROOT and FROM_UPGRADE_SHIM set, before the units start.
#
# bin/boxmunge-backup-sign is deploy's sudo entry to the signer (the shim's
# sudoers_rule) and root callers' (signer_client). Like bin/boxmunge-shell it
# runs root's env-active link in root's bin/ directly, never the
# deploy-writable upgrade-state/active-slot; passes nothing of its caller's
# environment but SUDO_UID (who asked: sudo sets it, and root callers drop
# it); and runs Python isolated (-I: no PYTHON* variable, no script or
# working directory on the import path) from /, with stdin closed. Written to
# a temporary file and renamed into place.
#
# The key is made on a box that has none (_backup-key-ensure), by this
# release's code (release_venv: under the upgrade shim, its standby slot).
# Any failure exits non-zero, and install.sh notes the step incomplete: a
# hand-run install then fails, naming it; an upgrade goes on (a signing
# problem never fails one), and backups fail loudly until it is fixed.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}" "${FROM_UPGRADE_SHIM:?}"
BUNDLE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=bootstrap/release-venv.sh
source "${BUNDLE}/bootstrap/release-venv.sh"

rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-backup-sign."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-backup-sign.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
# boxmunge's backup signer (boxmunge.backup_sign_entry), written by install.sh.
cd / || exit 70
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge.backup_sign_entry "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-backup-sign"

venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")"
"${venv}/bin/boxmunge-server" _backup-key-ensure
