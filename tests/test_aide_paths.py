# SPDX-License-Identifier: Apache-2.0
"""The rebaseline's list of installer-written paths cannot drift from the scripts."""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from boxmunge.aide_paths import INSTALLER_WRITES, NOT_REWRITTEN, installer_writes

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = [REPO / "install.sh", *sorted((REPO / "bootstrap").glob("*.sh"))]
PATH_RE = re.compile(r"(?<![\w./-])(/etc|/usr/local/bin)/[A-Za-z0-9_./*{}$-]*")


def _named_paths() -> dict[str, str]:
    """Every /etc and /usr/local/bin path a script names (comments skipped), with
    ${VAR} as `*`, a trailing `/` or `}` or `.` dropped; mapped to the first script naming it."""
    found: dict[str, str] = {}
    for script in SCRIPTS:
        for line in script.read_text().splitlines():
            if line.lstrip().startswith("#"):
                continue
            for match in PATH_RE.finditer(line):
                path = re.sub(r"\$\{[^}]*\}", "*", match.group(0)).rstrip("}/.")
                if path and path not in ("/etc", "/usr/local/bin"):
                    found.setdefault(path, script.name)
    return found


def _covered(path: str) -> bool:
    return installer_writes(path) or any(fnmatch.fnmatchcase(path, known) for known in NOT_REWRITTEN)


def test_every_path_the_scripts_name_is_allowed_or_deliberately_not() -> None:
    uncovered = {p: s for p, s in _named_paths().items() if not _covered(p)}
    assert not uncovered, (
        "install.sh/bootstrap name paths that src/boxmunge/aide_paths.py neither allows "
        f"(INSTALLER_WRITES) nor excludes with a reason (NOT_REWRITTEN): {uncovered}")


def test_nothing_excluded_is_also_allowed() -> None:
    for path in NOT_REWRITTEN:
        assert not installer_writes(path.replace("*", "x")), f"{path} is both excluded and allowed"


def test_the_list_has_no_broad_prefixes() -> None:
    for pattern in INSTALLER_WRITES:
        assert not pattern.endswith(("/*", "/")) or pattern.count("/") > 3, pattern
        assert pattern not in ("/etc/*", "/etc/systemd/*", "/usr/local/bin/*"), pattern


def test_known_cases() -> None:
    for path in ("/etc/systemd/system/boxmunge-apid.service", "/etc/systemd/system/timers.target.wants/boxmunge-x.timer",
                 "/etc/systemd/system/crowdsec.service.d/boxmunge-limits.conf", "/etc/sudoers.d/boxmunge-deploy",
                 "/etc/sysctl.d/90-boxmunge.conf", "/etc/systemd/system", "/etc/sudoers.d", "/usr/local/bin/boxmunge-server",
                 "/etc/aide/aide.conf.d/90_boxmunge", "/etc/crowdsec/parsers/s02-enrich/boxmunge-operator-allowlist.yaml",
                 "/etc/audit/audit.rules.prev"):
        assert installer_writes(path), path
    for path in ("/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/ssh",
                 "/etc/systemd/system/sshd.service", "/etc/sudoers.d/other", "/etc/audit/audit.rules", "/etc/rc2.d/S01auditd", "/usr/local/bin/evil", "/etc/crontab"):
        assert not installer_writes(path), path


def test_systemctl_enable_and_mask_links_boxmunge_makes_are_forgiven_exactly() -> None:
    """auditd.sh's `systemctl enable auditd` and harden.sh's `systemctl mask ctrl-alt-del.target`."""
    for path in ("/etc/systemd/system/multi-user.target.wants/auditd.service",
                 "/etc/systemd/system/multi-user.target.wants/audit-rules.service",
                 "/etc/systemd/system/ctrl-alt-del.target",
                 "/etc/systemd/system/multi-user.target.wants"):
        assert installer_writes(path), path
    for path in ("/etc/systemd/system/multi-user.target.wants/ssh.service",
                 "/etc/systemd/system/multi-user.target.wants/auditd.service.bak",
                 "/etc/systemd/system/getty.target.wants/auditd.service",
                 "/etc/systemd/system/reboot.target", "/etc/systemd/system/ctrl-alt-del.target.d/x.conf"):
        assert not installer_writes(path), path
