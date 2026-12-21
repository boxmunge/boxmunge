#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's consent entry, written on each install and upgrade before units start.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-consent-snapshot."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-consent-snapshot.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
# Run root's active code from root's bin, with only sudo's caller identity.
if [ "$#" -ne 2 ]; then
    echo 'Use exactly publish|remove <project>.' >&2
    exit 64
fi
case "$1" in publish|remove) ;; *) exit 64 ;; esac
case "$2" in -*) exit 64 ;; esac
cd / || exit 70
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge plugin-consent "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-consent-snapshot"
