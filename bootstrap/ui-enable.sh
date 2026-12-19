#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's ui enable entry for deploy, refreshed with the app-key helper on
# install and upgrade. deploy's sudo rule names `boxmunge-ui enable *`; this
# wrapper accepts exactly `enable HOST` or `enable HOST --all-projects`.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-ui."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-ui.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
usage() {
    echo 'boxmunge-ui: use exactly: enable <auth-host> [--all-projects]' >&2
    exit 64
}
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || [ "$1" != enable ]; then
    usage
fi
if [ "$#" -eq 3 ] && [ "$3" != --all-projects ]; then
    usage
fi
case "$2" in ''|-*|.*|*.|*..*|*-.*|*.-*|*-|*[!a-z0-9.-]*)
    echo 'boxmunge-ui: the auth host must be a lowercase hostname (letters, digits, dots, hyphens; no label starts or ends with a hyphen)' >&2
    exit 64 ;;
esac
if [ "${#2}" -gt 253 ]; then
    echo 'boxmunge-ui: the auth host is longer than 253 characters' >&2
    exit 64
fi
# A failed or rolled-back upgrade can leave this wrapper (and its sudo rule)
# in front of an older release, one without ui enable from the deploy shell.
# Refuse unless the running release has it: a file test, no code run as root.
claim=
for f in /opt/boxmunge/env-active/lib/python3*/site-packages/boxmunge/ui_claim.py; do
    if [ -f "$f" ]; then claim=1; fi
done
if [ -z "$claim" ]; then
    echo 'boxmunge-ui: the running release (/opt/boxmunge/env-active) predates ui enable from the deploy shell; finish the upgrade to a release that has it, then try again' >&2
    exit 64
fi
cd / || exit 70
if [ "$#" -eq 3 ]; then
    set -- "$2" --all-projects
else
    set -- "$2"
fi
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge ui enable "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-ui"
