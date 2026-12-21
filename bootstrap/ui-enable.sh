#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's ui entry for deploy, refreshed with the app-key helper on install and
# upgrade. deploy's sudo rules name `boxmunge-ui enable *`, `boxmunge-ui theme
# install *` and `boxmunge-ui theme remove *`; this wrapper accepts exactly
# `enable HOST`, `enable HOST --all-projects`, `theme install ABS_PATH` and
# `theme remove ID`. Root's theme install reads only files the caller owns.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-ui."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-ui.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
LC_ALL=C
export LC_ALL
usage() {
    echo 'boxmunge-ui: use exactly: enable <auth-host> [--all-projects], theme install <absolute-path> or theme remove <id>' >&2
    exit 64
}
refuse() {
    echo "boxmunge-ui: $1" >&2
    exit 64
}
[ "$#" -ge 2 ] || usage
case "$1" in
enable)
    if [ "$#" -gt 3 ]; then
        usage
    fi
    if [ "$#" -eq 3 ] && [ "$3" != --all-projects ]; then
        usage
    fi
    case "$2" in ''|-*|.*|*.|*..*|*-.*|*.-*|*-|*[!a-z0-9.-]*)
        refuse 'the auth host must be a lowercase hostname (letters, digits, dots, hyphens; no label starts or ends with a hyphen)' ;;
    esac
    if [ "${#2}" -gt 253 ]; then
        refuse 'the auth host is longer than 253 characters'
    fi
    if [ "$#" -eq 3 ]; then
        set -- ui enable "$2" --all-projects
    else
        set -- ui enable "$2"
    fi ;;
theme)
    [ "$#" -eq 3 ] || usage
    case "$2" in
    install)
        # Root reads the package only as files SUDO_UID owns: without a
        # non-zero numeric SUDO_UID that check could not run, so refuse.
        case "${SUDO_UID:-}" in ''|*[!0-9]*)
            refuse 'theme install needs sudo'"'"'s caller (SUDO_UID, a non-zero number); nothing was changed' ;;
        esac
        if [ "${#SUDO_UID}" -gt 10 ] || [ "$SUDO_UID" -eq 0 ]; then
            refuse 'theme install needs sudo'"'"'s caller (SUDO_UID, a non-zero number); nothing was changed'
        fi
        case "$3" in /*) ;; *) refuse 'the theme package path must be absolute' ;; esac
        case "$3" in *[!A-Za-z0-9._/-]*)
            refuse 'the theme package path may contain only letters, digits, dots, underscores, hyphens and slashes' ;;
        esac
        case "$3" in */../*|*/..|*/-*)
            refuse 'the theme package path may not contain a .. component or a component starting with a hyphen' ;;
        esac
        if [ "${#3}" -gt 1024 ]; then
            refuse 'the theme package path is longer than 1024 characters'
        fi
        set -- ui theme install "$3" --yes ;;
    remove)
        case "$3" in [a-z]*) ;; *) refuse 'the theme id must match [a-z][a-z0-9-]{1,31}' ;; esac
        case "$3" in *[!a-z0-9-]*) refuse 'the theme id must match [a-z][a-z0-9-]{1,31}' ;; esac
        if [ "${#3}" -lt 2 ] || [ "${#3}" -gt 32 ]; then
            refuse 'the theme id must match [a-z][a-z0-9-]{1,31}'
        fi
        set -- ui theme remove "$3" ;;
    *)
        usage ;;
    esac ;;
*)
    usage ;;
esac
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
exec /usr/bin/env -i LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-ui"
