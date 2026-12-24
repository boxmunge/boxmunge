"""Tests for hardening health checks (unit tests with mocked subprocess)."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import subprocess

import pytest


from boxmunge.health_checks.hardening import (
    check_aide_status,
    check_auditd,
    check_crowdsec,
    check_sysctl_hardening,
    check_systemd_timers,
    check_ufw,
)


class TestCheckUFW:
    # ufw status requires root, so the command-evaluation path only runs as
    # root. Simulate that here so these tests are deterministic regardless of
    # the (usually non-root) test/CI user.
    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_active_and_correct(self, mock_run: MagicMock, _euid) -> None:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=(
                "Status: active\n922/tcp ALLOW\n"
                "80/tcp ALLOW\n443/tcp ALLOW\n443/udp ALLOW\n"
            ),
        )
        check = check_ufw(ssh_port=922)
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_http3_rule_missing_warns(self, mock_run: MagicMock, _euid) -> None:
        """bootstrap/caddy-edge.sh adds 443/udp; HTTP/3 over IPv6 through
        docker-proxy needs it."""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: active\n922/tcp ALLOW\n80/tcp ALLOW\n443/tcp ALLOW\n",
        )
        check = check_ufw(ssh_port=922)
        assert check.status == "warn"
        assert check.detail == "Missing rules: HTTP/3 (443/udp)"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_http3_off_needs_no_udp_rule(self, mock_run: MagicMock, _euid) -> None:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: active\n922/tcp ALLOW\n80/tcp ALLOW\n443/tcp ALLOW\n",
        )
        assert check_ufw(ssh_port=922, http3=False).status == "ok"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_inactive(self, mock_run: MagicMock, _euid) -> None:
        mock_run.return_value = MagicMock(
            returncode=0, stdout="Status: inactive\n",
        )
        check = check_ufw(ssh_port=922)
        assert check.status == "error"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_not_installed(self, mock_run: MagicMock, _euid) -> None:
        mock_run.side_effect = FileNotFoundError()
        check = check_ufw(ssh_port=922)
        assert check.status == "error"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=0)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_resolves_ufw_via_sbin_even_without_sbin_on_caller_path(
        self, mock_run: MagicMock, _euid, monkeypatch,
    ) -> None:
        """Regression: ufw lives in sbin. When the caller's PATH lacks sbin
        (e.g. the deploy restricted shell), the check must still find ufw by
        augmenting PATH — not report a false 'not installed' (which escalates
        health to exit 2)."""
        # Simulate the deploy shell's sbin-free PATH.
        monkeypatch.setenv(
            "PATH", "/usr/local/bin:/usr/bin:/bin:/opt/boxmunge/bin",
        )
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Status: active\n922/tcp\n80/tcp\n443/tcp\n443/udp\n",
        )
        check = check_ufw(ssh_port=922)

        # The subprocess must have been invoked with sbin appended to PATH.
        env = mock_run.call_args.kwargs["env"]
        path_dirs = env["PATH"].split(":")
        assert "/usr/sbin" in path_dirs
        assert "/sbin" in path_dirs
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.os.geteuid", return_value=1000)
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_non_root_skips_not_warns_or_errors(
        self, mock_run: MagicMock, _euid,
    ) -> None:
        """Regression: from a non-root caller (deploy restricted shell),
        `ufw status` fails with 'need to be root'. The check must report a
        neutral SKIP — not an error (which escalated health to exit 2 and
        looked like a firewall outage) and not even a warn (which still made
        health 'land in warnings by default' for a non-issue). The root
        health timer remains authoritative."""
        check = check_ufw(ssh_port=922)
        assert check.status == "skip"
        assert "root" in check.detail.lower()
        # Must not even attempt to run ufw as non-root.
        mock_run.assert_not_called()


class TestCheckAideNonRoot:
    @patch("pathlib.Path.exists")
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_permission_error_on_db_skips_not_crashes(
        self, mock_run: MagicMock, mock_exists: MagicMock,
    ) -> None:
        """Regression: AIDE's db dir is root-only; from the deploy shell
        Path.exists() raises PermissionError. The check must SKIP, not let
        the exception crash the whole health command."""
        mock_run.return_value = MagicMock(returncode=0, stdout="/usr/bin/aide\n")
        mock_exists.side_effect = PermissionError(13, "Permission denied")

        check = check_aide_status()
        assert check.status == "skip"
        assert "root" in check.detail.lower()


def _crowdsec_unit(active: int, shown: str, show_rc: int = 0):
    """subprocess.run for `systemctl is-active` then `systemctl show`."""
    def run(args, **_):
        if args[1] == "is-active":
            return MagicMock(returncode=active, stdout="", stderr="")
        return MagicMock(returncode=show_rc, stdout=shown, stderr="")
    return run


class TestCheckCrowdSec:
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_running(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _crowdsec_unit(0, "NRestarts=0\nResult=success\n")
        check = check_crowdsec()
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_not_running_names_the_last_result(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _crowdsec_unit(3, "NRestarts=0\nResult=oom-kill\n")
        check = check_crowdsec()
        assert check.status == "warn"
        assert "oom-kill" in check.detail

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_restarted_by_systemd_warns_while_active(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _crowdsec_unit(0, "NRestarts=3\nResult=success\n")
        check = check_crowdsec()
        assert check.status == "warn"
        assert "restarted it 3 time(s)" in check.detail and "MemoryMax" in check.detail

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_an_unreadable_restart_count_warns(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = _crowdsec_unit(0, "", show_rc=1)
        check = check_crowdsec()
        assert check.status == "warn"
        assert "restart count" in check.detail


class TestCheckAuditd:
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_running(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="")
        check = check_auditd()
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_not_running(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=3, stdout="")
        check = check_auditd()
        assert check.status == "warn"
        assert "`systemctl status auditd`" in check.detail

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_rules_that_failed_to_load_name_the_restart(self, mock_run: MagicMock) -> None:
        """A box installed by 0.12.3: audit-rules failed, so auditd never started."""
        mock_run.side_effect = lambda cmd, **_: MagicMock(
            returncode=0 if cmd[1] == "is-failed" else 3, stdout="")
        check = check_auditd()
        assert check.status == "warn"
        assert "audit-rules.service failed to load the audit rules" in check.detail
        assert "`sudo systemctl restart audit-rules auditd`" in check.detail


class TestCheckSysctl:
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_all_correct(self, mock_run: MagicMock) -> None:
        def sysctl_side_effect(cmd, **kwargs):
            key = cmd[-1]
            values = {
                "net.ipv4.tcp_syncookies": "1",
                "kernel.unprivileged_bpf_disabled": "1",
                "kernel.kptr_restrict": "2",
                "fs.suid_dumpable": "0",
            }
            val = values.get(key, "0")
            return MagicMock(returncode=0, stdout=f"{val}\n")

        mock_run.side_effect = sysctl_side_effect
        check = check_sysctl_hardening()
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_missing_setting(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(
            returncode=0, stdout="0\n",
        )
        check = check_sysctl_hardening()
        assert check.status == "warn"


class TestCheckTimers:
    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_a_box_without_identity_does_not_expect_its_timers(self, mock_run: MagicMock) -> None:
        from pathlib import Path
        from boxmunge.health_checks.hardening import IDENTITY_TIMERS

        def side_effect(cmd, **kwargs):
            if cmd[1] == "is-enabled":
                assert cmd[-1] == "boxmunge-idp.service"
                return MagicMock(returncode=1)
            if cmd[-1] in IDENTITY_TIMERS:       # absent or inactive here: must not be asked
                return MagicMock(returncode=3)
            return MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")

        mock_run.side_effect = side_effect
        check = check_systemd_timers()
        assert check.status == "ok"
        checked = {c.args[0][-1] for c in mock_run.call_args_list if c.args[0][1] == "is-active"}
        shipped = {p.name for p in (Path(__file__).parents[2] / "systemd").glob("*.timer")}
        assert checked == shipped - set(IDENTITY_TIMERS)

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_all_active(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")
        check = check_systemd_timers()
        assert check.status == "ok"

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_some_inactive(self, mock_run: MagicMock) -> None:
        def side_effect(cmd, **kwargs):
            timer = cmd[-1]
            if "backup" in timer:
                return MagicMock(returncode=3)
            return MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")

        mock_run.side_effect = side_effect
        check = check_systemd_timers()
        assert check.status == "warn"
        assert "backup" in check.detail

    @patch("boxmunge.health_checks.hardening.subprocess.run")
    def test_every_shipped_timer_is_checked(self, mock_run: MagicMock) -> None:
        """A disabled auto-update timer would silence platform security
        releases and the OS-update alert, so every timer install.sh enables
        is checked."""
        from pathlib import Path
        mock_run.return_value = MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")
        check_systemd_timers()
        checked = {c.args[0][-1] for c in mock_run.call_args_list if c.args[0][1] == "is-active"}
        shipped = {p.name for p in (Path(__file__).parents[2] / "systemd").glob("*.timer")}
        assert "boxmunge-auto-update.timer" in shipped
        assert checked == shipped
        shown = [c.args[0] for c in mock_run.call_args_list
                 if c.args[0][1] == "show" and c.args[0][-1].endswith(".timer")]
        assert {cmd[-1] for cmd in shown} == shipped
        assert all(cmd[3] == "NextElapseUSecRealtime,NextElapseUSecMonotonic,SubState,Unit"
                   for cmd in shown)


def test_failed_userns_commit_service_makes_timers_an_error(monkeypatch):
    from boxmunge.health_checks import hardening
    def run(args, timeout):
        return MagicMock(returncode=0, stdout="failed\n" if "--value" in args else "NextElapseUSecMonotonic=5min\n")
    monkeypatch.setattr(hardening, "_run", run)
    check = check_systemd_timers()
    assert check.status == "error" and "boxmunge-userns-commit.service" in check.detail


def test_unreadable_userns_commit_service_status_warns(monkeypatch):
    from boxmunge.health_checks import hardening
    def run(args, timeout):
        if args[-1] == "boxmunge-userns-commit.service":
            return MagicMock(returncode=1, stdout="")
        return MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")
    monkeypatch.setattr(hardening, "_run", run)
    check = check_systemd_timers()
    assert check.status == "warn" and "status unavailable" in check.detail


NO_ELAPSE = ["", "NextElapseUSecRealtime=0\nNextElapseUSecMonotonic=0\n",
             "NextElapseUSecRealtime=\nNextElapseUSecMonotonic=infinity\n",
             "NextElapseUSecRealtime=n/a\nNextElapseUSecMonotonic=n/a\n"]


def _one_timer(monkeypatch, timer: str, reply):
    """Every timer is scheduled except <timer>, whose `show` gives reply();
    returns the commands run."""
    from boxmunge.health_checks import hardening
    calls: list[list[str]] = []

    def run(args, timeout):
        calls.append(args)
        if args[1] == "show" and args[-1] == timer:
            return reply()
        if args[-1].endswith(".service"):
            return MagicMock(returncode=0, stdout="inactive\n")
        return MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\nSubState=waiting\n")

    monkeypatch.setattr(hardening, "_run", run)
    return calls


@pytest.mark.parametrize("timer", ["boxmunge-health.timer", "boxmunge-docker-patch.timer"])
@pytest.mark.parametrize("sub", ["running", "waiting", "elapsed", "dead", "failed"])
@pytest.mark.parametrize("shown", NO_ELAPSE)
def test_a_timer_without_next_elapse_is_judged_by_its_own_substate(monkeypatch, timer, sub, shown):
    """A timer whose job is running (or just finishing) is in SubState=running
    and systemd re-arms it when the job ends: scheduled. Any other SubState
    with no next elapse is an error. Judged from the timer alone, never from
    a second read of its service that the job's end can fall between."""
    calls = _one_timer(monkeypatch, timer, lambda: MagicMock(
        returncode=0, stdout=f"{shown}SubState={sub}\nUnit=custom-job.service\n"))
    check = check_systemd_timers()
    if sub == "running":
        assert check.status == "ok"
    else:
        assert check.status == "error"
        assert f"{timer} has no next elapse (SubState={sub}, triggers custom-job.service)" in check.detail
        assert f"systemctl restart {timer}" in check.detail
    assert not any(c[-1] == "custom-job.service" for c in calls)


@pytest.mark.parametrize("sub", ["running", "waiting", "elapsed", "dead", "failed"])
def test_a_timer_with_a_next_elapse_is_scheduled_whatever_its_substate(monkeypatch, sub):
    _one_timer(monkeypatch, "boxmunge-health.timer", lambda: MagicMock(
        returncode=0, stdout=f"NextElapseUSecRealtime=Fri 2026-12-11 12:00:00 UTC\nSubState={sub}\n"))
    assert check_systemd_timers().status == "ok"


def test_each_timer_is_read_once_and_its_service_never(monkeypatch):
    calls = _one_timer(monkeypatch, "boxmunge-health.timer", lambda: MagicMock(
        returncode=0, stdout="NextElapseUSecRealtime=n/a\nSubState=running\nUnit=boxmunge-health.service\n"))
    check_systemd_timers()
    shows = [c for c in calls if c[1] == "show" and c[-1].endswith(".timer")]
    assert sorted(c[-1] for c in shows) == sorted(set(c[-1] for c in shows))
    assert len(shows) == len([c for c in calls if c[1] == "is-active"])
    services = [c[-1] for c in calls if c[-1].endswith(".service")]
    # is-enabled on the identity service picks which timers to expect; it reads no job state.
    assert services == ["boxmunge-idp.service", "boxmunge-userns-commit.service"]


def test_a_job_that_finishes_between_reads_is_not_an_unscheduled_timer(monkeypatch):
    """The overlap seen on a real probation tick: the docker-patch job is
    running when the check first reads its timer and has finished by any
    later read. systemd re-armed the timer as the job ended, so the timer was
    healthy throughout; a second read of the service must not decide it."""
    from boxmunge.health_checks import hardening
    timer, unit = "boxmunge-docker-patch.timer", "boxmunge-docker-patch.service"
    reads = {"timer": 0}

    def run(args, timeout):
        if args[1] == "show" and args[-1] == timer:
            reads["timer"] += 1
            if reads["timer"] == 1:  # the job is running: fired, not yet re-armed
                return MagicMock(returncode=0, stdout="NextElapseUSecRealtime=\nNextElapseUSecMonotonic=infinity\n"
                                 f"SubState=running\nActiveState=active\nUnit={unit}\n")
            return MagicMock(returncode=0, stdout="NextElapseUSecRealtime=Tue 2026-12-22 12:00:00 UTC\n"
                             f"SubState=waiting\nUnit={unit}\n")
        if args[-1] == unit:  # every read after the first: the job has ended
            return MagicMock(returncode=0, stdout="ActiveState=inactive\n")
        if args[-1].endswith(".service"):
            return MagicMock(returncode=0, stdout="inactive\n")
        return MagicMock(returncode=0, stdout="NextElapseUSecMonotonic=5min\nSubState=waiting\n")

    monkeypatch.setattr(hardening, "_run", run)
    check = check_systemd_timers()
    assert check.status == "ok", check.detail


@pytest.mark.parametrize("failure,reason", [
    ("exit", "Failed to connect to bus"),
    ("timeout", "timed out"),
    ("oserror", "cannot execute systemctl"),
    ("no-substate", "SubState missing"),
])
def test_an_unreadable_timer_fails_closed_and_says_so(monkeypatch, failure, reason):
    def reply():
        if failure == "timeout":
            raise subprocess.TimeoutExpired(["systemctl"], 5)
        if failure == "oserror":
            raise OSError(reason)
        if failure == "exit":
            return MagicMock(returncode=1, stdout="", stderr=reason)
        return MagicMock(returncode=0, stdout="NextElapseUSecRealtime=n/a\n")
    _one_timer(monkeypatch, "boxmunge-health.timer", reply)
    check = check_systemd_timers()
    assert check.status == "error"
    assert "could not read boxmunge-health.timer state" in check.detail and reason in check.detail


def test_aide_row_stays_ok_when_the_rebaseline_was_refused_and_warns_when_it_failed(paths, monkeypatch) -> None:
    """A refused rebuild leaves AIDE as it was (no warning); a failed one warns, with no sudo."""
    from boxmunge import aide_rebaseline, root_record
    from boxmunge.health_checks import hardening
    monkeypatch.setattr(hardening, "_run", lambda *a, **k: MagicMock(returncode=0, stdout="/usr/bin/aide\n"))
    monkeypatch.setattr("pathlib.Path.exists", lambda self: True)
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    assert hardening.check_aide_status(paths).status == "ok"
    root_record.write_json(paths, paths.aide_rebaseline, {"status": "refused", "message": aide_rebaseline.REFUSED,
                                                          "count": 7, "examples": ["/etc/passwd"]}, "x")
    check = hardening.check_aide_status(paths)
    assert check.status == "ok" and "database not rebuilt" in check.detail and "7 change(s)" in check.detail
    assert "/etc/passwd" in check.detail
    root_record.write_json(paths, paths.aide_rebaseline, {"status": "failed", "message": "aide --init failed (exit 1); the old database was kept"}, "x")
    check = hardening.check_aide_status(paths)
    assert check.status == "warn" and check.detail.startswith("aide --init failed") and "sudo" not in check.detail


@pytest.mark.parametrize("due, loaded, failure, status, said", [
    (True, True, None, "ok", "first database is being built"),
    (True, True, "aide --init failed (exit 17)", "ok", "first database is being built"),   # a second try runs
    (True, False, None, "warn", "the build was cut off"),
    (True, False, "aide --init failed (exit 17)", "warn", "aide --init failed (exit 17)"),
    (False, True, None, "warn", "database not initialised"),
    (False, False, None, "warn", "database not initialised"),
])
def test_without_a_database_only_a_first_build_that_runs_is_ok(paths, monkeypatch, due, loaded, failure, status, said) -> None:
    from boxmunge import root_record
    from boxmunge.health_checks import hardening
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    if due:
        paths.aide_first_build.touch()
    if failure:
        root_record.write_json(paths, paths.aide_rebaseline, {"status": "failed", "message": failure}, "x")
    monkeypatch.setattr(hardening, "_run", lambda argv, **k: MagicMock(
        returncode=0, stdout="/usr/bin/aide" if argv[0] == "which" else "loaded\n" if loaded else "not-found\n"))
    real = Path.exists
    monkeypatch.setattr("pathlib.Path.exists", lambda self: False if str(self).startswith("/var/lib/aide") else real(self))
    check = hardening.check_aide_status(paths)
    assert check.status == status and said in check.detail
    assert ("sudo boxmunge-server _aide-rebaseline" in check.detail) == (due and status == "warn")


@pytest.mark.parametrize("due, root, said", [(True, True, "the aide program is missing"),
                                             (True, False, "AIDE not installed"), (False, True, "AIDE not installed")])
def test_a_missing_aide_program_names_the_way_out_to_root_while_the_first_build_is_due(
        paths, monkeypatch, due, root, said) -> None:
    from boxmunge import root_record
    from boxmunge.health_checks import hardening
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    if due:
        paths.aide_first_build.touch()
        root_record.write_json(paths, paths.aide_rebaseline, {"status": "failed", "message": "the aide program is missing"}, "x")
    monkeypatch.setattr(hardening, "running_as_root", lambda: root)
    monkeypatch.setattr(hardening, "_run", lambda argv, **k: MagicMock(returncode=1 if argv[0] == "which" else 0, stdout="not-found\n"))
    check = hardening.check_aide_status(paths)
    assert check.status == "warn" and said in check.detail


def test_a_half_made_first_database_does_not_count_as_one(paths, monkeypatch) -> None:
    """aideinit run by hand and cut off leaves aide.db.new alone."""
    from boxmunge.health_checks import hardening
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    paths.aide_first_build.touch()
    monkeypatch.setattr(hardening, "_run", lambda *a, **k: MagicMock(returncode=0, stdout="not-found\n"))
    monkeypatch.setattr("pathlib.Path.exists", lambda self: self.name in ("aide.db.new", "aide-first-build"))
    assert hardening.check_aide_status(paths).status == "warn"
