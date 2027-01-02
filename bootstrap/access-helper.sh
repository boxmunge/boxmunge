#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's entry for deploy's access commands: ask for access, add a key, revoke one.
# There is no way to approve a request here. The second word is always the id of
# the credential that is calling. What the caller asks for is one JSON object,
# so nothing a person typed is ever a word of its own.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-access."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-access.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
LC_ALL=C; export LC_ALL
refuse() {
    echo 'boxmunge-access: use exactly: request|issue|revoke <credential id> <JSON object>' >&2
    exit 64
}
[ "$#" -eq 3 ] || refuse
case "$1" in request|issue|revoke) ;; *) refuse ;; esac
case "$2" in cr_*[!0-9a-z]*) refuse ;; cr_??????????????????????????) ;; *) refuse ;; esac
case "$3" in '{'*'}') ;; *) refuse ;; esac
[ "${#3}" -le 4096 ] || refuse
cd / || exit 70
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge access-helper "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-access"
