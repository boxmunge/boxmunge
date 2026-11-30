#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/audit-seal.sh: seal the action audit log, logs/audit.jsonl, as
# root: deploy's, 0640, append-only (`boxmunge-server _audit-seal`). Run by
# install.sh once this release's venv is installed, before the units (the
# monthly rotation timer and the API's writers expect a sealed log).
#
# This release's code seals it: env-active run by hand, the shim's standby
# slot under the upgrade shim (bootstrap/release-venv.sh).
#
# A host that cannot set the attribute (a filesystem without it, a container
# without CAP_LINUX_IMMUTABLE) installs anyway: _audit-seal records why in
# root-only upgrade-root/audit-append-unsupported and prints a WARNING that deploy can rewrite
# the audit log on this host; `health` warns. Any other failure fails install.
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
# shellcheck source=bootstrap/release-venv.sh
source "$(dirname "$0")/release-venv.sh"
if ! venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM:-0}")"; then
    echo "ERROR: the audit log was not sealed. Point ${BOXMUNGE_ROOT}/env-active back at" \
         "the live slot, then run the upgrade again." >&2
    exit 1
fi

echo ""
echo "========================================================"
echo "  Sealing the audit log (append-only)"
echo "========================================================"
"${venv}/bin/boxmunge-server" _audit-seal
