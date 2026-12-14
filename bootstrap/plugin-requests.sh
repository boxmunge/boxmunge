#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Create /opt/boxmunge/spool/ as root:root 0755 before enabling the trigger.
# Initialization moves unexpected entries aside without following them.
set -euo pipefail
BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
source "$(dirname "$0")/release-venv.sh"
venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM:-0}")"
"${venv}/bin/boxmunge-server" _plugin-runner --initialize
