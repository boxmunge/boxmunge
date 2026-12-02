#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/upgrade-state-init.sh — the first slot's upgrade state, for an
# install that finds no env-active: upgrade-state/active-slot "a" and an empty
# blocklist.json, each of group deploy and mode 0660. Run by install.sh as
# root; install.sh then gives the directory back to deploy (root:deploy 0770).
#
# upgrade-state/ may already be there (an interrupted first install, or the
# reinstall the shim asks for when it finds no active slot), and deploy may
# write it, so a link, a FIFO or anything else may sit at either name. So the
# directory is made root's alone (0700) first, through its descriptor, and
# each file is written to a new temp beneath that descriptor (O_CREAT, O_EXCL,
# O_NOFOLLOW), given its group and mode through its own descriptor, and
# renamed over the name: rename(2) replaces what is there, never follows it.
set -euo pipefail

BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
DEPLOY_GROUP="${DEPLOY_GROUP:-deploy}"

[[ -d "${BOXMUNGE_ROOT}/upgrade-state" ]] || mkdir -m 0700 "${BOXMUNGE_ROOT}/upgrade-state"
python3 -I - "${BOXMUNGE_ROOT}/upgrade-state" "${DEPLOY_GROUP}" <<'PY'
import grp, os, stat, sys

state, group = sys.argv[1:]
gid = grp.getgrnam(group).gr_gid
dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
os.fchmod(dir_fd, 0o700)
for name, content in (("active-slot", b"a\n"), ("blocklist.json", b"{}\n")):
    try:
        if stat.S_ISDIR(os.lstat(name, dir_fd=dir_fd).st_mode):
            sys.exit(f"{state}/{name} is a directory, not a file; remove it as root "
                     f"(sudo rm -r {state}/{name}) and run the installer again")
    except FileNotFoundError:
        pass
    tmp = f".{name}.{os.urandom(6).hex()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(content)
        os.fchown(fd, -1, gid)
        os.fchmod(fd, 0o660)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
os.fsync(dir_fd)
os.close(dir_fd)
PY
