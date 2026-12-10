#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/build-worker-user.sh — the boxmunge-build system account and group
# that every project's build worker runs as (src/boxmunge/build_account.py).
# Run by install.sh as root on every install and upgrade; idempotent.
#
# A system account: no home, no login shell, no subordinate ids, no processes
# but the build workers. Its passwd entry reserves the uid, so no other account
# is given it. An existing account of that name is never changed: one that
# cannot be used (no group of its own as its primary group, or a uid or gid
# outside 1-65534, the ids a remapped container has) fails the step, naming
# the fix; install.sh then notes the step incomplete, and builds fail naming
# the same until it is fixed.
set -euo pipefail

NAME="boxmunge-build"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

if ! getent passwd "${NAME}" >/dev/null; then
    if getent group "${NAME}" >/dev/null; then
        useradd --system --gid "${NAME}" --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin "${NAME}"
    else
        useradd --system --user-group --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin "${NAME}"
    fi
    echo "Made the system account ${NAME}, which project builds run as."
fi

uid="$(id -u "${NAME}")"
gid="$(id -g "${NAME}")"
group_gid="$(getent group "${NAME}" | cut -d: -f3)" \
    || fail "user ${NAME} exists without a group of that name; make one: groupadd --system ${NAME}," \
            "then usermod -g ${NAME} ${NAME}"
[[ "${gid}" == "${group_gid}" ]] \
    || fail "user ${NAME}'s primary group is ${gid}, not its own group ${NAME} (${group_gid});" \
            "fix it with usermod -g ${NAME} ${NAME}"
(( uid > 0 && uid <= 65534 && gid > 0 && gid <= 65534 )) \
    || fail "user ${NAME} has uid ${uid} and gid ${gid}; a build worker needs both from 1 to 65534." \
            "Remove the account and its group (userdel ${NAME}; groupdel ${NAME}) and run the install again"
