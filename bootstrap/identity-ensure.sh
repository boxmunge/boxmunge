#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's identity entry, refreshed with the other helpers on install and upgrade.
# The wrapper checks the verb and the shape of its first argument; the Python
# helper validates every argument again. Root-only verbs (and the gate probe)
# are refused for the deploy user; restore, brand-clear, keys-rotate,
# journal-quota and retry-start-up are the owner's too (the helper itself checks
# their arguments). Only retire and offbox-adopt (the typed realm name) and invite (an optional name hint, kept off argv) keep stdin; every
# other verb runs with stdin closed.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-identity."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-identity.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
die() { echo "boxmunge-identity: $1" >&2; exit 64; }
[ "$#" -ge 1 ] || die 'use: boxmunge-identity <verb> ...'
case "$1" in
    realms) [ "$#" -eq 1 ] || die 'realms takes no arguments' ;;
    probe)
        [ "$#" -eq 1 ] || die 'probe takes no arguments'
        [ "${SUDO_USER:-}" != deploy ] \
            || die "probe is the owner's step; as the supervisor run: sudo $0 probe" ;;
    retry-start-up)
        [ "$#" -eq 1 ] || die 'retry-start-up takes no arguments'
        [ "${SUDO_USER:-}" != deploy ] \
            || die "retry-start-up is the owner's step; as the supervisor run: sudo boxmunge-server identity retry-start-up" ;;
    ensure|commit|revert|leave|membership|status|rotate|invite|members|disable|enable|reinvite) ;;
    reconcile|retire|prune|offbox-adopt|restore|brand-clear)
        SHOWN=$1; [ "$1" != brand-clear ] || SHOWN='brand clear'
        [ "${SUDO_USER:-}" != deploy ] \
            || die "$1 is the owner's step; as the supervisor run: sudo boxmunge-server identity $SHOWN <realm>" ;;
    keys-rotate)
        [ "${SUDO_USER:-}" != deploy ] \
            || die "keys-rotate is the owner's step; as the supervisor run: sudo boxmunge-server identity keys-rotate <realm> [--retire-previous-now]"
        [ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ "$3" = --retire-previous-now ]; } \
            || die 'usage: keys-rotate <realm> [--retire-previous-now]' ;;
    journal-quota)
        [ "${SUDO_USER:-}" != deploy ] \
            || die "journal-quota is the owner's step; as the supervisor run: sudo boxmunge-server identity journal-quota <realm> <MiB>"
        [ "$#" -eq 3 ] || die 'usage: journal-quota <realm> <MiB>'
        case "$3" in ''|*[!0-9]*) die 'usage: journal-quota <realm> <MiB>' ;; esac ;;
    *) die "unknown verb: use one of realms probe ensure commit revert leave membership status rotate invite members disable enable reinvite reconcile retire prune offbox-adopt restore brand-clear keys-rotate journal-quota retry-start-up" ;;
esac
if [ "$1" != realms ] && [ "$1" != probe ] && [ "$1" != retry-start-up ]; then
    [ "$#" -ge 2 ] || die "$1 needs a project or realm name"
    case "$2" in ''|-*|*[!a-z0-9-]*)
        die 'project and realm names must be lowercase letters, digits and hyphens' ;;
    esac
fi
cd / || exit 70
if [ "$1" = retire ] || [ "$1" = offbox-adopt ] || [ "$1" = invite ]; then
    exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
        /opt/boxmunge/env-active/bin/python -I -m boxmunge.commands.identity_ensure "$@"
fi
exec /usr/bin/env -i LC_ALL=C PYTHONSAFEPATH=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    ${SUDO_UID:+"SUDO_UID=$SUDO_UID"} ${SUDO_USER:+"SUDO_USER=$SUDO_USER"} \
    /opt/boxmunge/env-active/bin/python -I -m boxmunge.commands.identity_ensure "$@" </dev/null
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-identity"
