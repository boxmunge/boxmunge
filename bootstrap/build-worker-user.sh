#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/build-worker-user.sh — the boxmunge-build system account and group
# that every project's build worker runs as (src/boxmunge/build_account.py).
# Run by install.sh as root on every install and upgrade, with BOXMUNGE_ROOT
# and FROM_UPGRADE_SHIM set; idempotent.
#
# A system account: no home, no login shell, no subordinate ids, in no other
# group, no processes but the build workers. Its passwd entry reserves the
# uid, so no other account is given it. An existing account of that name is
# never changed: this release's own check (python -m boxmunge.build_account,
# the rule builds use) must find it usable, or the step fails naming the fix;
# install.sh then notes it incomplete, and builds fail naming the same.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}" "${FROM_UPGRADE_SHIM:?}"
BUNDLE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=bootstrap/release-venv.sh
source "${BUNDLE}/bootstrap/release-venv.sh"

NAME="boxmunge-build"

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

venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")"
"${venv}/bin/python" -I -m boxmunge.build_account
