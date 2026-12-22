# SPDX-License-Identifier: Apache-2.0
"""The auditd paths the AIDE rebaseline blesses only after looking at them.

bootstrap/auditd.sh installs auditd and runs `augenrules --load`, which rewrites
/etc/audit/audit.rules; auditd's postinst (update-rc.d) makes the SysV links. dpkg
vouches for neither, and a hand edit of audit.rules (the file the kernel's rules are
loaded from) must not be blessed as the installer's work. So:
  - /etc/audit/audit.rules is blessed only when `augenrules --check` says it is up to
    date with rules.d (any error, timeout or other answer: not blessed);
  - /etc/rcN.d/{K,S}01auditd is blessed only when it is the link update-rc.d makes,
    `../init.d/auditd`; a directory rcN.d is blessed when such a link in it is.
(audit.rules.prev, the copy augenrules keeps, is in aide_paths.INSTALLER_WRITES.)
"""
from __future__ import annotations

import os
import re
import subprocess

AUGENRULES = os.environ.get("BOXMUNGE_AUGENRULES", "augenrules")
AUDIT_RULES = "/etc/audit/audit.rules"
LINK_TARGET = "../init.d/auditd"
TIMEOUT = 60
_LINK = re.compile(r"/etc/rc[0-6]\.d/[KS]01auditd\Z")
_RC_DIR = re.compile(r"/etc/rc[0-6]\.d\Z")


def _rules_up_to_date() -> bool:
    try:
        done = subprocess.run([AUGENRULES, "--check"], capture_output=True, text=True, timeout=TIMEOUT,
                              check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and "No change" in done.stdout


def _is_auditd_link(path: str) -> bool:
    try:
        return bool(_LINK.match(path)) and os.readlink(path) == LINK_TARGET
    except OSError:
        return False


def blessed(paths: list[str]) -> set[str]:
    """The paths among `paths` that are the installer's auditd work, verified now."""
    found = set(paths)
    links = {p for p in found if _is_auditd_link(p)}
    out = links | {p for p in found if _RC_DIR.match(p) and any(os.path.dirname(link) == p for link in links)}
    if AUDIT_RULES in found and _rules_up_to_date():
        out.add(AUDIT_RULES)
    return out
