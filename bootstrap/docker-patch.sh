#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root's Docker patch entry for deploy, refreshed with the other deploy helpers
# on install and upgrade. deploy's sudo rule names `boxmunge-docker-patch now`
# (no other word); this wrapper accepts exactly `now`. It starts root's
# `docker-patch --now` as a transient system unit, so a dropped SSH session
# never stops a patch part-way, waits for it, then prints root's
# `docker-patch --status`. It exits with the patch run's status.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
rm -f "${BOXMUNGE_ROOT}/bin/.boxmunge-docker-patch."*
tmp="$(mktemp "${BOXMUNGE_ROOT}/bin/.boxmunge-docker-patch.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
cat > "${tmp}" <<'WRAPPER'
#!/bin/sh
if [ "$#" -ne 1 ] || [ "$1" != now ]; then
    echo 'boxmunge-docker-patch: use exactly: now' >&2
    exit 64
fi
cd / || exit 70
PY=/opt/boxmunge/env-active/bin/python
running() {
    /usr/bin/systemctl is-active --quiet boxmunge-docker-patch-now.service \
        || /usr/bin/systemctl is-active --quiet boxmunge-docker-patch.service
}
if running; then
    echo 'boxmunge-docker-patch: a patch is already running; see docker-patch --status. Nothing was started.' >&2
    exit 75
fi
# The unit has no SUDO_USER: log who asked, and send the notice, here first.
if ! /usr/bin/env -i LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin "$PY" -I -c \
        'import sys; from boxmunge.docker_patch_notice import announce; announce(sys.argv[1])' \
        "${SUDO_USER:-root}" </dev/null; then
    echo 'boxmunge-docker-patch: could not record who started the patch (above); nothing was started.' >&2
    exit 1
fi
echo 'boxmunge-docker-patch: patching Docker now (unit boxmunge-docker-patch-now); every container restarts. Closing this session does not stop it.' >&2
rc=0
/usr/bin/systemd-run --quiet --wait --collect --unit=boxmunge-docker-patch-now \
    --property=Type=oneshot --property=TimeoutStartSec=2h \
    /opt/boxmunge/bin/boxmunge docker-patch --now </dev/null || rc=$?
if [ "$rc" -ne 0 ] && running; then
    echo 'boxmunge-docker-patch: a patch is already running; see docker-patch --status.' >&2
    exit 75
fi
/usr/bin/env -i LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    "$PY" -I -m boxmunge docker-patch --status </dev/null
status=$?
if [ "$rc" -eq 0 ]; then
    rc=$status
fi
exit "$rc"
WRAPPER
chmod 755 "${tmp}"
mv -f "${tmp}" "${BOXMUNGE_ROOT}/bin/boxmunge-docker-patch"
