# SPDX-License-Identifier: Apache-2.0
"""Tests for boxmunge doctor command — host health diagnostic."""

import json
import sys

import pytest

from boxmunge.commands.doctor import cmd_doctor
from boxmunge.paths import BoxPaths

# Doctor probes the docker CLI (Compose version, the system container, Caddy).
pytestmark = pytest.mark.usefixtures("docker_down")


class TestDoctorJson:
    """Audit H-5: `--json` must suppress the banner so output stays parseable."""

    def test_json_output_is_parseable(
        self, paths: BoxPaths, capsys, monkeypatch,
    ) -> None:
        monkeypatch.setattr(
            "boxmunge.commands.doctor.BoxPaths", lambda: paths,
        )
        with pytest.raises(SystemExit):
            cmd_doctor(["--json"])
        out = capsys.readouterr().out
        # No banner pollution: the entire stdout must parse as JSON.
        payload = json.loads(out)
        assert isinstance(payload, list)
        # Each result has the documented shape
        for r in payload:
            assert {"name", "status", "detail"} <= r.keys()

    def test_text_output_includes_banner(
        self, paths: BoxPaths, capsys, monkeypatch,
    ) -> None:
        monkeypatch.setattr(
            "boxmunge.commands.doctor.BoxPaths", lambda: paths,
        )
        with pytest.raises(SystemExit):
            cmd_doctor([])
        out = capsys.readouterr().out
        assert "boxmunge doctor" in out


class TestDoctorUnknownArg:
    """Audit H-N1: cmd_doctor rejects unknown flags."""

    def test_unknown_flag_exits_2(self, capsys) -> None:
        with pytest.raises(SystemExit) as exc:
            cmd_doctor(["--not-a-flag"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "ERROR" in err
        assert "--not-a-flag" in err


class TestDoctorTimers:
    def test_checks_every_shipped_timer(self, paths: BoxPaths, monkeypatch) -> None:
        """doctor checked three of the six timers install.sh enables."""
        import subprocess
        from pathlib import Path
        from boxmunge.commands.doctor import run_doctor

        asked: list[str] = []
        real_run = subprocess.run

        def fake_run(cmd, *args, **kwargs):
            if cmd[:2] == ["systemctl", "is-active"]:
                asked.append(cmd[2])
                return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
            return real_run(cmd, *args, **kwargs)

        monkeypatch.setattr("boxmunge.commands.doctor.subprocess.run", fake_run)
        idp_enabled = [True]
        monkeypatch.setattr("boxmunge.health_checks.hardening._run", lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 0 if idp_enabled[0] else 1, stdout="", stderr=""))
        run_doctor(paths, as_json=True)
        shipped = {p.name for p in (Path(__file__).parents[2] / "systemd").glob("*.timer")}
        assert set(asked) >= shipped
        # Without the identity service its two timers are not expected.
        idp_enabled[0] = False
        asked.clear()
        run_doctor(paths, as_json=True)
        assert set(asked) == shipped - {"boxmunge-identity-journal.timer", "boxmunge-identity-probe.timer"}


class TestDoctorComposeVersion:
    def test_old_compose_fails_doctor(self, paths: BoxPaths, monkeypatch, capsys) -> None:
        from boxmunge.commands.doctor import run_doctor
        monkeypatch.setattr("boxmunge.compose_version.compose_version_problem",
                            lambda: "Docker Compose 2.34.0 is older than 2.35.0")
        monkeypatch.setattr("boxmunge.commands.doctor.shutil.which", lambda _: "/usr/bin/docker")
        assert run_doctor(paths, as_json=True) == 1
        results = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
        line = results["Docker Compose version supported"]
        assert line["status"] == "FAIL"
        assert "older than 2.35.0" in line["detail"]


class TestDoctorMcp:
    """MCP is part of every install; an environment without it is broken."""

    def _mcp_line(self, paths: BoxPaths, capsys) -> dict:
        from boxmunge.commands.doctor import run_doctor
        run_doctor(paths, as_json=True)
        return {r["name"]: r for r in json.loads(capsys.readouterr().out)}["MCP package installed"]

    def test_missing_mcp_fails_doctor_with_the_repair(self, paths: BoxPaths, monkeypatch, capsys) -> None:
        monkeypatch.setitem(sys.modules, "mcp", None)
        line = self._mcp_line(paths, capsys)
        assert line["status"] == "FAIL"
        # The shim's repair-deps, which works during probation, not a re-run
        # of the installer.
        assert "upgrade --repair-deps" in line["detail"]
        assert "boxmunge-upgrade repair-deps" in line["detail"]
        assert "boxmunge-install.sh" not in line["detail"]

    def test_installed_mcp_passes(self, paths: BoxPaths, monkeypatch, capsys) -> None:
        monkeypatch.setattr("boxmunge.commands.mcp_serve_cmd.mcp_import_error", lambda: None)
        assert self._mcp_line(paths, capsys)["status"] == "PASS"


class TestDoctorDeploySessions:
    """SHELL-02: doctor read `Subsystem sftp` from the main sshd_config, so a
    drop-in's internal-sftp (which sshd uses: the first value wins) passed.
    It now asks sshd for deploy's effective settings, as health does."""

    _OK = ("acceptenv LANG\nacceptenv LC_*\nacceptenv COLORTERM\nacceptenv NO_COLOR\n"
           "permituserenvironment no\nforcecommand /opt/boxmunge/bin/boxmunge-shell\n"
           "subsystem sftp internal-sftp\n")

    def _line(self, paths: BoxPaths, monkeypatch, capsys, stdout: str) -> dict:
        import subprocess
        from boxmunge.commands.doctor import run_doctor
        from boxmunge.health_checks import sshd

        def fake_run(cmd, *args, **kwargs):
            assert cmd == ["/usr/sbin/sshd", "-T", "-C",
                           "user=deploy,host=localhost,addr=127.0.0.1"]
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

        monkeypatch.setattr("boxmunge.health_checks.sshd.os.geteuid", lambda: 0)
        monkeypatch.setattr(sshd.check_sshd_deploy_env, "__defaults__", (fake_run,))
        run_doctor(paths, as_json=True)
        results = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
        assert "SFTP subsystem wired" not in results
        return results["deploy sessions confined to the restricted shell"]

    def test_forced_through_the_shell_passes_whatever_the_subsystem(
            self, paths: BoxPaths, monkeypatch, capsys) -> None:
        assert self._line(paths, monkeypatch, capsys, self._OK)["status"] == "PASS"

    def test_an_sftp_subsystem_reaching_deploy_fails(
            self, paths: BoxPaths, monkeypatch, capsys) -> None:
        stdout = self._OK.replace("forcecommand /opt/boxmunge/bin/boxmunge-shell",
                                  "forcecommand none")
        line = self._line(paths, monkeypatch, capsys, stdout)
        assert line["status"] == "FAIL" and "ForceCommand" in line["detail"]

    def test_without_root_and_no_root_record_it_warns_naming_the_timer(
            self, paths: BoxPaths, monkeypatch, capsys) -> None:
        from boxmunge.commands.doctor import run_doctor
        monkeypatch.setattr("boxmunge.health_checks.sshd.os.geteuid", lambda: 1000)
        run_doctor(paths, as_json=True)
        results = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
        line = results["deploy sessions confined to the restricted shell"]
        assert line["status"] == "WARN"
        assert "boxmunge-health.timer" in line["detail"] and "sudo" not in line["detail"]

    @pytest.mark.parametrize("exc, said", [
        (__import__("subprocess").TimeoutExpired(["sshd", "-T"], 30), "did not answer for deploy within 30s"),
        (FileNotFoundError("sshd"), "could not be run for deploy (sshd)")])
    def test_a_probe_that_cannot_run_warns_and_doctor_finishes(
            self, paths: BoxPaths, monkeypatch, capsys, exc, said) -> None:
        from boxmunge.commands.doctor import run_doctor
        from boxmunge.health_checks import sshd

        def boom(cmd, *args, **kwargs):
            raise exc

        monkeypatch.setattr("boxmunge.health_checks.sshd.os.geteuid", lambda: 0)
        monkeypatch.setattr(sshd.check_sshd_deploy_env, "__defaults__", (boom,))
        run_doctor(paths, as_json=True)
        results = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
        line = results["deploy sessions confined to the restricted shell"]
        assert line["status"] == "WARN" and said in line["detail"]
