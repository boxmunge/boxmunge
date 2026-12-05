#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/upgrade-state-perms.sh — give each upgrade-state file the deploy
# user reads mode 0660, if it has group deploy. Run by install.sh as root on
# every install and upgrade; idempotent.
#
# deploy reads active-slot and blocklist.json, and reads probation.json to end
# a probation early. Re-owning the whole directory instead (chown -R) left
# probation.json root:deploy 0600, so every deploy, rollback, restore and
# backup during probation crashed on it (#107). Owners and groups are left as
# they are: a file of another group is not opened up to deploy (it may be one
# root wrote elsewhere, renamed in by deploy, which may rename within its own
# directories), and is left with a note.
#
# upgrade-state/ is deploy-writable, so deploy may have put a link, a FIFO or
# a socket at any of these names: each file is opened without following a
# link or blocking, and only a plain regular file is changed, through its
# descriptor. Anything else is left as is with a note, never a failure: a
# failed install.sh blocklists the release. The same checks as
# boxmunge.fs_nofollow.open_regular_nofollow (installed code may not exist
# yet when this runs); keep the two in step.
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
DEPLOY_GROUP="${DEPLOY_GROUP:-deploy}"

python3 -I - "${BOXMUNGE_ROOT}/upgrade-state" "${DEPLOY_GROUP}" <<'PY'
import errno, grp, os, stat, sys

state, group = sys.argv[1:]
gid = grp.getgrnam(group).gr_gid
dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
for name in ("active-slot", "blocklist.json", "probation.json"):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        continue
    except OSError as e:
        # ELOOP: a link. ENXIO (Linux) or EOPNOTSUPP (BSD): a socket.
        if e.errno not in (errno.ELOOP, errno.ENXIO, errno.EOPNOTSUPP):
            raise
        print(f"  {state}/{name} is not a plain regular file; left as is", file=sys.stderr)
        continue
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            print(f"  {state}/{name} is not a plain regular file; left as is", file=sys.stderr)
            continue
        if st.st_gid != gid:
            # install.sh, write_probation and a deploy-owned write give these
            # files group deploy; the shim's own active-slot is 0644, read as
            # it is. Anything else was renamed in from elsewhere.
            print(f"  {state}/{name} is not of group {group}; left as is", file=sys.stderr)
            continue
        os.fchmod(fd, 0o660)
    finally:
        os.close(fd)
PY
