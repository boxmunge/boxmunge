#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# caddy/idp/: the identity service's proxy token, which Caddy and the
# service's front mount read-only (caddy/compose.yml: ./idp:/etc/caddy/idp:ro).
# Every box has the directory, empty until the first identity deploy mints the
# token, so Caddy's mount always resolves (dockerd would make a missing source
# owned by the remapped root). Made root:root 0750 only where it is missing:
# the first identity start gives it its group and mode and mints the token
# (boxmunge.identity.host_setup). Beside caddy/sites, never in it: sites/ is
# deploy-writable. Run by install.sh, and by the upgrade when install.sh is
# skipped. Idempotent.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
dir="${BOXMUNGE_ROOT}/caddy/idp"
if [[ -L "${dir}" || ( -e "${dir}" && ! -d "${dir}" ) ]]; then
    echo "ERROR: ${dir} is not a directory; remove it as root, then run install.sh again" >&2
    exit 1
fi
[[ -d "${dir}" ]] || install -d -m 0750 -o root -g root "${dir}"
