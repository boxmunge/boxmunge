#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's app-key entry, refreshed with the consent helper on install and upgrade.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-app-keys."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-app-keys.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
if [ "$#" -ne 2 ]; then
    echo 'boxmunge-app-keys: use exactly: ensure <project>' >&2
    exit 64
fi
case "$1" in ensure) ;; *) echo 'boxmunge-app-keys: use exactly: ensure <project>' >&2; exit 64 ;; esac
case "$2" in ''|-*|*[!a-z0-9-]*)
    echo 'boxmunge-app-keys: project name must be lowercase letters, digits and hyphens' >&2
    exit 64 ;;
esac
cd / || exit 70
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge app-keys "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-app-keys"
