# SPDX-License-Identifier: Apache-2.0
"""Health checks: the kernel lets each project's rootless build worker make
the user namespaces its build steps run in (project_builder), and the
boxmunge-build account the workers run as is usable (build_account).

Debian 13 allows unprivileged user namespaces by default. Ubuntu 23.10 and
later refuse them to unconfined processes through AppArmor, and some hardened
kernels turn them off; on such a host every build fails. This says so before
the first build does. It warns, never errors: the fix is the operator's, and
`health` exiting 2 during an upgrade's probation would roll the platform back.
"""
from __future__ import annotations

from pathlib import Path

from boxmunge.build_account import account_problem, step_ids_problem, worker_ids
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.paths import BoxPaths
from boxmunge.userns.offset import boxmunge_claims_remap

PROC_SYS = Path("/proc/sys")
# (setting, the value that refuses the worker's user namespaces)
_REFUSING = (("kernel/apparmor_restrict_unprivileged_userns", "1"),
             ("kernel/unprivileged_userns_clone", "0"),
             ("user/max_user_namespaces", "0"))


def check_build_userns(proc_sys: Path = PROC_SYS) -> HealthCheck:
    refusing = []
    for setting, bad in _REFUSING:
        try:
            value = (proc_sys / setting).read_text().strip()
        except FileNotFoundError:
            continue  # this kernel has no such setting, so it restricts nothing
        if value == bad:
            refusing.append(f"{setting.replace('/', '.')} = {value}")
    if refusing:
        return HealthCheck(
            "build-userns", "warn",
            f"the kernel refuses unprivileged user namespaces ({'; '.join(refusing)}), so "
            f"every project build will fail: its rootless BuildKit worker needs them. boxmunge "
            f"supports Debian 13, which allows them by default; on this host, set the value(s) "
            f"back in /etc/sysctl.d/ (for example kernel.apparmor_restrict_unprivileged_userns = 0) "
            f"and run `sudo sysctl --system`.")
    return HealthCheck("build-userns", "ok", "unprivileged user namespaces are allowed for build workers")


def check_build_account(paths: BoxPaths) -> HealthCheck:
    """Warn, before a build fails on it, when the build workers' account is
    missing or unusable, or, on a box that does not remap, when another account
    or id overlaps the build steps' block. A warning: install.sh noted the step
    incomplete, and an upgrade's probation must not roll back over it."""
    problem = account_problem()
    if problem:
        return HealthCheck("build-account", "warn", f"every project build will fail: {problem}")
    if not boxmunge_claims_remap(paths):
        problem = step_ids_problem(worker_ids().steps)
        if problem:
            return HealthCheck("build-account", "warn",
                               f"every project build will fail until this is fixed: {problem}")
    return HealthCheck("build-account", "ok", "build workers run as the boxmunge-build account")
