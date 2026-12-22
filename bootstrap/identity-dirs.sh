#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The identity service's fixed places, on every box, identity or not:
#
# - caddy/idp/: its proxy token, which Caddy and the service's front mount
#   read-only (caddy/compose.yml: ./idp:/etc/caddy/idp:ro). Empty until the
#   first identity deploy mints the token, so Caddy's mount always resolves
#   (dockerd would make a missing source owned by the remapped root). Made
#   root:root 0750 only where missing: the first identity start gives it its
#   group and mode (boxmunge.identity.host_setup). Beside caddy/sites, never in
#   it: sites/ is deploy-writable.
# - identity/ (root 0711) and /run/boxmunge-idp/admin: the plugin API units
#   mask both (InaccessiblePaths, no "-"), so both must exist before they
#   start. /run is a tmpfs: a tmpfiles.d entry makes the socket directory at
#   every boot, root's 0700 until the identity service's start gives it to the
#   mapped admin uid (its owner is never adjusted by tmpfiles: "-").
#
# Run by install.sh, and by the upgrade when install.sh is skipped. Idempotent.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
RUN="${BOXMUNGE_IDP_RUN:-/run/boxmunge-idp}"
TMPFILES="${BOXMUNGE_IDP_TMPFILES:-/etc/tmpfiles.d/boxmunge-idp.conf}"

dir="${BOXMUNGE_ROOT}/caddy/idp"
if [[ -L "${dir}" || ( -e "${dir}" && ! -d "${dir}" ) ]]; then
    echo "ERROR: ${dir} is not a directory; remove it as root, then run install.sh again" >&2
    exit 1
fi
[[ -d "${dir}" ]] || install -d -m 0750 -o root -g root "${dir}"

for place in "${BOXMUNGE_ROOT}/identity" "${RUN}" "${RUN}/admin"; do
    if [[ -L "${place}" || ( -e "${place}" && ! -d "${place}" ) ]]; then
        echo "ERROR: ${place} is not a directory; remove it as root, then run install.sh again" >&2
        exit 1
    fi
done
install -d -m 0711 -o root -g root "${BOXMUNGE_ROOT}/identity" "${RUN}"
[[ -d "${RUN}/admin" ]] || install -d -m 0700 -o root -g root "${RUN}/admin"

install -d -m 0755 "$(dirname "${TMPFILES}")"
printf '%s\n' "# Managed by boxmunge (bootstrap/identity-dirs.sh); rewritten on upgrade." \
    "d ${RUN} 0711 root root -" \
    "d ${RUN}/admin 0700 - - -" > "${TMPFILES}.tmp"
chmod 0644 "${TMPFILES}.tmp"
mv -f "${TMPFILES}.tmp" "${TMPFILES}"
