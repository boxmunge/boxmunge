#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Publish consent with the incoming release before its units can serve access.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
# shellcheck source=bootstrap/release-venv.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-venv.sh"
venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM:-0}")"
"${venv}/bin/python" -I -m boxmunge.plugin_grant_migration "${BOXMUNGE_ROOT}"
