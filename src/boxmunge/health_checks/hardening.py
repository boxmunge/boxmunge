"""Health checks for host hardening components."""

import os
import subprocess

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_walk import running_as_root
from boxmunge.paths import BoxPaths

# System hardening tools (ufw, sysctl) live in sbin, which is absent from
# some callers' PATH — notably the deploy restricted shell, whose PATH is
# /usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games:/opt/boxmunge/bin.
# Without sbin, subprocess raises FileNotFoundError and the check falsely
# reports the tool "not installed" — which, for ufw, escalates health to
# exit 2 (CRITICAL) and made it look like the firewall was missing when it
# was installed and active all along. Augment PATH with the standard sbin
# dirs so binary resolution is independent of the caller's environment.
_SBIN_DIRS = ["/usr/local/sbin", "/usr/sbin", "/sbin"]

# Every timer install.sh enables (systemd/*.timer). `doctor` and the
# `timers` health check both verify them.
BOXMUNGE_TIMERS = (
    "boxmunge-health.timer", "boxmunge-backup.timer",
    "boxmunge-backup-sync.timer", "boxmunge-auto-update.timer",
    "boxmunge-maintenance.timer", "boxmunge-kev-watch.timer",
    "boxmunge-audit-rotate.timer", "boxmunge-docker-patch.timer",
    "boxmunge-log-retention.timer", "boxmunge-self-test.timer",
    "boxmunge-userns-commit.timer", "boxmunge-rehearsal.timer",
)
# Enabled only while the identity service is (it enables them on its first
# start and disables them with its last retire; install.sh keeps them so).
IDENTITY_TIMERS = ("boxmunge-identity-journal.timer", "boxmunge-identity-probe.timer")
# The path unit that starts the job runner, enabled with the timers.
JOBS_PATH_UNIT = "boxmunge-jobs.path"


def _hardening_env() -> dict[str, str]:
    """A copy of the environment with the standard sbin dirs on PATH."""
    env = dict(os.environ)
    parts = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
    for d in _SBIN_DIRS:
        if d not in parts:
            parts.append(d)
    env["PATH"] = os.pathsep.join(parts)
    return env


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    """Run a hardening-probe command with sbin on PATH.

    Centralises the PATH augmentation so every check resolves sbin tools
    the same way regardless of which user/shell invoked health.
    """
    return subprocess.run(
        args, capture_output=True, text=True, check=False,
        timeout=timeout, env=_hardening_env(),
    )


def check_ufw(ssh_port: int = 922, http3: bool = True) -> HealthCheck:
    """Check if UFW firewall is active with expected rules.

    ``ufw status`` requires root. When health runs as a non-root user — e.g.
    the deploy restricted shell, whose PATH also lacks sbin — we cannot
    inspect UFW. Report an indeterminate WARN rather than a misleading
    "error" that escalates the whole health run to CRITICAL (exit 2) and
    reads as a firewall outage. The authoritative UFW verdict comes from the
    root-context health timer / upgrade shim, which run as root.
    """
    if os.geteuid() != 0:
        # Not a problem with the system — we simply lack the privilege to
        # inspect UFW. Report a neutral SKIP (exit-code-neutral) rather than
        # a WARN, so running 'health' from the non-root deploy shell doesn't
        # land in WARNINGS for a non-issue. The root health timer/upgrade
        # shim run as root and give the authoritative UFW verdict.
        return HealthCheck(
            "ufw", "skip",
            "requires root; verified by the scheduled health timer",
        )
    try:
        result = _run(["ufw", "status"], timeout=10)
        if result.returncode != 0:
            # The probe failed (often a held xtables lock while Docker starts a
            # container); it says nothing about the firewall, so it warns.
            why = (result.stderr or result.stdout).strip() or f"exit {result.returncode}"
            return HealthCheck("ufw", "warn", f"`ufw status` failed ({why}), so the firewall "
                               f"could not be checked; run `sudo ufw status`")
        if "Status: inactive" in result.stdout:
            return HealthCheck("ufw", "error", "UFW is inactive")
        if "Status: active" in result.stdout:
            missing = []
            if f"{ssh_port}/tcp" not in result.stdout:
                missing.append(f"SSH ({ssh_port}/tcp)")
            if "80/tcp" not in result.stdout:
                missing.append("HTTP (80/tcp)")
            if "443/tcp" not in result.stdout:
                missing.append("HTTPS (443/tcp)")
            if http3 and "443/udp" not in result.stdout:
                missing.append("HTTP/3 (443/udp)")
            if missing:
                return HealthCheck(
                    "ufw", "warn", f"Missing rules: {', '.join(missing)}",
                )
            return HealthCheck("ufw", "ok", "UFW active with expected rules")
        return HealthCheck("ufw", "warn", "UFW status unclear")
    except FileNotFoundError:
        return HealthCheck("ufw", "error", "UFW not installed")
    # A timeout says the host is busy, not that the firewall is off:
    # health's run_guarded reports it as a warning naming the command.


def check_crowdsec() -> HealthCheck:
    """Check CrowdSec is running and systemd has not had to restart it.

    Its unit restarts it when it fails, its memory bound
    (crowdsec.service.d/boxmunge-limits.conf) killing it included, so an
    active CrowdSec with restarts behind it is a warning.
    """
    try:
        result = _run(["systemctl", "is-active", "crowdsec"], timeout=10)
        shown = _run(["systemctl", "show", "-p", "NRestarts", "-p", "Result", "crowdsec"],
                     timeout=10)
    except FileNotFoundError:
        return HealthCheck("crowdsec", "warn", "systemctl not available")
    except subprocess.TimeoutExpired:
        return HealthCheck("crowdsec", "warn", "CrowdSec status timed out")
    props = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
    restarts, outcome = props.get("NRestarts", ""), props.get("Result", "")
    if shown.returncode != 0 or not restarts.isdigit():
        return HealthCheck("crowdsec", "warn", f"`systemctl show crowdsec` did not give its "
                                               f"restart count ({shown.stdout.strip()!r})")
    if result.returncode != 0:
        return HealthCheck("crowdsec", "warn",
                           f"CrowdSec not active (last result: {outcome or 'unknown'}), so "
                           f"nothing detects attacks; `sudo journalctl -u crowdsec` says why")
    if int(restarts):
        return HealthCheck("crowdsec", "warn",
                           f"CrowdSec active, but systemd restarted it {restarts} time(s) after "
                           f"it failed (an out-of-memory kill at its MemoryMax among the "
                           f"possible causes); `sudo journalctl -u crowdsec` says why. The count "
                           f"clears when CrowdSec is restarted by hand")
    return HealthCheck("crowdsec", "ok", "CrowdSec active")


def _aide_with_database(paths: BoxPaths | None) -> HealthCheck:
    """The database is there; root's rebaseline record says if the one-off
    rebuild under boxmunge's rules did not happen."""
    if paths is not None:
        from boxmunge import aide_rebaseline, root_record
        try:
            row = aide_rebaseline.health_row(paths)
        except (root_record.RecordError, PermissionError) as e:
            return HealthCheck("aide", "warn", f"the AIDE rebaseline record cannot be read: {e}")
        if row:
            return HealthCheck("aide", *row)
    return HealthCheck("aide", "ok", "AIDE installed with database")


def _aide_first_build(paths: BoxPaths | None) -> HealthCheck | None:
    """The first database is still to be built (bootstrap/aide.sh's mark); None on any other box."""
    if paths is None:
        return None
    from boxmunge import aide_rebaseline, root_record
    try:
        if not aide_rebaseline.first_build_due(paths):
            return None
        # Loaded: running or about to (the unit goes once it ends; bootstrap/aide-dropin.sh).
        unit = _run(["systemctl", "show", "--property=LoadState", "--value",
                     "boxmunge-aide-rebaseline.service"], timeout=5)
        return HealthCheck("aide", *aide_rebaseline.first_build_row(paths, unit.stdout.strip() == "loaded"))
    except (root_record.RecordError, PermissionError) as e:
        return HealthCheck("aide", "warn", f"the AIDE rebaseline record cannot be read: {e}")


def check_aide_status(paths: BoxPaths | None = None) -> HealthCheck:
    """Check if AIDE is installed and the database exists.

    The AIDE database lives under /var/lib/aide, which is root-only (0700).
    A non-root caller (the deploy restricted shell) can tell aide is
    installed but cannot stat the database — Path.exists() raises
    PermissionError. Report SKIP rather than crashing the whole health
    command or warning about a database we simply can't see. The root
    health timer gives the authoritative verdict.
    """
    try:
        result = _run(["which", "aide"], timeout=5)
        if result.returncode != 0:
            # The mark is root's alone; deploy sees the plain row.
            first = _aide_first_build(paths) if running_as_root() else None
            return first or HealthCheck("aide", "warn", "AIDE not installed")
        from pathlib import Path

        try:
            if not Path("/var/lib/aide/aide.db").exists() and (first := _aide_first_build(paths)):
                return first
            for db_path in [
                Path("/var/lib/aide/aide.db"),
                Path("/var/lib/aide/aide.db.new"),
            ]:
                if db_path.exists():
                    return _aide_with_database(paths)
        except PermissionError:
            return HealthCheck(
                "aide", "skip",
                "installed; database not verifiable without root",
            )
        return HealthCheck(
            "aide", "warn", "AIDE installed but database not initialised",
        )
    except subprocess.TimeoutExpired:
        return HealthCheck("aide", "warn", "AIDE check timed out")


def check_auditd() -> HealthCheck:
    """Check if auditd is running; when not, say how to start it. On Debian
    13 audit-rules.service loads the rules and auditd requires it, so a rule
    that failed to load (a watched path missing when it was installed)
    leaves both down until they are started again."""
    try:
        result = _run(["systemctl", "is-active", "auditd"], timeout=10)
        if result.returncode == 0:
            return HealthCheck("auditd", "ok", "Auditd active")
        rules = _run(["systemctl", "is-failed", "audit-rules"], timeout=10)
        if rules.returncode == 0:
            return HealthCheck("auditd", "warn", (
                "Auditd not active: audit-rules.service failed to load the audit rules "
                "(`journalctl -u audit-rules` says why); once they load, "
                "`sudo systemctl restart audit-rules auditd` starts both"))
        return HealthCheck("auditd", "warn", (
            "Auditd not active: `systemctl status auditd` and `auditctl -s` say why "
            "(a host whose kernel offers no audit subsystem cannot run it)"))
    except FileNotFoundError:
        return HealthCheck("auditd", "warn", "systemctl not available")
    except subprocess.TimeoutExpired:
        return HealthCheck("auditd", "warn", "Auditd status timed out")


def check_sysctl_hardening() -> HealthCheck:
    """Check critical kernel hardening parameters."""
    expected = {
        "net.ipv4.tcp_syncookies": "1",
        "kernel.unprivileged_bpf_disabled": "1",
        "kernel.kptr_restrict": "2",
        "fs.suid_dumpable": "0",
    }
    wrong = []
    for key, want in expected.items():
        try:
            result = _run(["sysctl", "-n", key], timeout=5)
            if result.returncode != 0:
                # Key doesn't exist on this system (e.g. macOS, non-Linux)
                continue
            got = result.stdout.strip()
            if got != want:
                wrong.append(f"{key}={got} (expected {want})")
        except FileNotFoundError:
            # sysctl not available (e.g. macOS) — skip all checks
            return HealthCheck("sysctl", "ok", "sysctl not available (non-Linux)")
    if wrong:
        return HealthCheck(
            "sysctl", "warn", f"Non-hardened: {'; '.join(wrong)}",
        )
    return HealthCheck("sysctl", "ok", "Kernel parameters hardened")


def identity_in_use() -> bool:
    """Whether sign-in is on: boxmunge-idp.service is enabled. Raises
    FileNotFoundError or TimeoutExpired when systemctl cannot answer."""
    return _run(["systemctl", "is-enabled", "--quiet", "boxmunge-idp.service"], timeout=5).returncode == 0


def expected_timers() -> tuple[str, ...]:
    """The timers this box should have running: identity's only with the identity service."""
    try:
        in_use = identity_in_use()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        in_use = False
    return (*BOXMUNGE_TIMERS, *IDENTITY_TIMERS) if in_use else BOXMUNGE_TIMERS


# One read of each timer: two reads (the timer, then its service) can fall
# either side of the job finishing and see a healthy timer as unscheduled.
_TIMER_PROPS = "NextElapseUSecRealtime,NextElapseUSecMonotonic,SubState,Unit"
_NO_ELAPSE = ("", "0", "infinity", "n/a")


def _timer_unscheduled(timer: str) -> str | None:
    """Why an active timer has nothing scheduled, or None when it does.

    SubState=running means the timer fired and its job has not ended yet:
    systemd re-arms the timer when the job ends, so it counts as scheduled.
    """
    try:
        shown = _run(["systemctl", "show", "-p", _TIMER_PROPS, timer], timeout=5)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not read {timer} state ({exc})"
    if shown.returncode != 0:
        why = shown.stderr.strip() or f"exit {shown.returncode}"
        return f"could not read {timer} state ({why})"
    props = {k: v.strip() for k, v in
             (line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)}
    if any(props.get(key, "") not in _NO_ELAPSE
           for key in ("NextElapseUSecRealtime", "NextElapseUSecMonotonic")):
        return None
    sub = props.get("SubState", "")
    if not sub:
        return f"could not read {timer} state (no next elapse and SubState missing)"
    if sub == "running":
        return None
    unit = props.get("Unit") or "its unit"
    return (f"{timer} has no next elapse (SubState={sub}, triggers {unit}); "
            f"run: systemctl restart {timer}")


def check_systemd_timers() -> HealthCheck:
    """Check that every boxmunge systemd timer install.sh enables is active.

    Each one is the only thing that runs its job: without auto-update, for
    example, neither security releases nor the OS-update alert happen.
    """
    inactive = []
    unscheduled = []
    for timer in expected_timers():
        try:
            result = _run(["systemctl", "is-active", timer], timeout=5)
            if result.returncode != 0:
                inactive.append(timer)
                continue
        except (FileNotFoundError, subprocess.TimeoutExpired):
            inactive.append(timer)
            continue
        problem = _timer_unscheduled(timer)
        if problem is not None:
            unscheduled.append(problem)
    if unscheduled:
        return HealthCheck("timers", "error", "; ".join(unscheduled))
    try:
        failed = _run(["systemctl", "show", "--property=ActiveState", "--value",
                       "boxmunge-userns-commit.service"], timeout=5)
        if failed.returncode != 0:
            inactive.append("boxmunge-userns-commit.service (status unavailable)")
        elif failed.stdout.strip() == "failed":
            return HealthCheck("timers", "error", "boxmunge-userns-commit.service failed; "
                               "inspect: sudo journalctl -u boxmunge-userns-commit.service")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        inactive.append("boxmunge-userns-commit.service (status unavailable)")
    if inactive:
        return HealthCheck(
            "timers", "warn", f"Inactive: {', '.join(inactive)}",
        )
    return HealthCheck("timers", "ok", "All boxmunge timers active")
