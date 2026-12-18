#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's ui enable entry for deploy, refreshed with the app-key helper on
# install and upgrade. deploy's sudo rule names `boxmunge-ui enable *`; this
# wrapper accepts exactly `enable HOST` and nothing else.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-ui."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-ui.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
if [ "$#" -ne 2 ] || [ "$1" != enable ]; then
    echo 'boxmunge-ui: use exactly: enable <auth-host>' >&2
    exit 64
fi
case "$2" in ''|-*|.*|*[!a-z0-9.-]*)
    echo 'boxmunge-ui: the auth host must be a lowercase hostname (letters, digits, dots, hyphens)' >&2
    exit 64 ;;
esac
if [ "${#2}" -gt 253 ]; then
    echo 'boxmunge-ui: the auth host is longer than 253 characters' >&2
    exit 64
fi
cd / || exit 70
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge ui enable "$2" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-ui"
