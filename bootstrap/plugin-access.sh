#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Make a fresh install's access file before its units can serve access. An upgrade
# leaves it to `upgrade --apply`, which runs in the new slot and can refuse.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
[[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]] && exit 0
# shellcheck source=bootstrap/release-venv.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-venv.sh"
venv="$(release_venv "${BOXMUNGE_ROOT}" 0)"
"${venv}/bin/python" -I -m boxmunge.access.migration "${BOXMUNGE_ROOT}"
