# SPDX-License-Identifier: Apache-2.0
"""health compares the installed sshd drop-in with the release's copy, and asks
sshd for deploy's effective environment settings."""
import os
import re
import subprocess
import types
from pathlib import Path

import pytest

from boxmunge.health_checks import sshd
from boxmunge.health_checks.sshd import (
    check_sshd_deploy_env, check_sshd_hardening, shipped_dropin,
)

REPO = Path(__file__).resolve().parents[2]


def test_the_shipped_copy_is_the_one_install_sh_installs() -> None:
    assert shipped_dropin() == (REPO / "src/boxmunge/sshd/00-boxmunge.conf").read_text()
    script = (REPO / "bootstrap/sshd-hardening.sh").read_text()
    assert 'SOURCE="$(dirname "${BASH_SOURCE[0]}")/../src/boxmunge/sshd/00-boxmunge.conf"' in script
    assert 'DROPIN="/etc/ssh/sshd_config.d/00-boxmunge.conf"' in script


def test_installed_as_shipped_is_ok(tmp_path: Path) -> None:
    installed = tmp_path / "00-boxmunge.conf"
    installed.write_text(shipped_dropin())
    assert check_sshd_hardening(installed).status == "ok"


def test_a_missing_file_is_an_error_naming_the_fix(tmp_path: Path) -> None:
    result = check_sshd_hardening(tmp_path / "00-boxmunge.conf")
    assert result.status == "error" and "is missing" in result.detail
    assert "boxmunge-install.sh" in result.detail


def test_an_unreadable_file_is_an_error(tmp_path: Path) -> None:
    result = check_sshd_hardening(tmp_path)  # a directory
    assert result.status == "error" and "cannot read" in result.detail


def test_the_settings_lists_match_the_installer() -> None:
    script = (REPO / "bootstrap/sshd-hardening.sh").read_text()

    def array(name: str) -> tuple[str, ...]:
        body = re.search(rf"^{name}=\((.*?)\)", script, re.S | re.M).group(1)
        body = body.replace("${OWNER_KEYS}", re.search(r'^OWNER_KEYS="(.*)"$', script, re.M).group(1))
        return tuple(re.findall(r'"([^"]+)"', body))
    assert sshd.AUTH == array("AUTH")
    assert sshd.FORWARDING == array("FORWARDING")
    assert sshd.SESSION == array("SESSION")
    assert sshd.DEPLOY_ONLY == array("DEPLOY_ONLY")
    accept = re.search(r'^DEPLOY_ACCEPTENV="(.*?)"', script, re.S | re.M).group(1)
    assert tuple(sorted(line.split()[1] for line in accept.splitlines())) == sshd.DEPLOY_ACCEPTENV


_PINNED = ("acceptenv LANG\nacceptenv LC_*\nacceptenv COLORTERM\nacceptenv NO_COLOR\n"
           "permituserenvironment no\nport 922\n"
           "forcecommand /opt/boxmunge/bin/boxmunge-shell\nsubsystem sftp internal-sftp\n")


def _sshd(stdout: str, returncode: int = 0):
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, returncode, stdout, "no hostkeys")
    return run, calls


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)


def test_deploys_pinned_environment_is_ok(as_root) -> None:
    run, calls = _sshd(_PINNED)
    assert check_sshd_deploy_env(run).status == "ok"
    assert calls == [["/usr/sbin/sshd", "-T", "-C", "user=deploy,host=localhost,addr=127.0.0.1"]]


@pytest.mark.parametrize("stdout,problem", [
    (_PINNED + "acceptenv BASH_ENV\n", "BASH_ENV"),
    (_PINNED.replace("acceptenv NO_COLOR\n", ""), "not exactly"),
    (_PINNED.replace("permituserenvironment no", "permituserenvironment yes"),
     "PermitUserEnvironment"),
    # SHELL-02: without the forced command, a drop-in's internal-sftp serves
    # deploy SFTP inside sshd, past the restricted shell.
    (_PINNED.replace("forcecommand /opt/boxmunge/bin/boxmunge-shell", "forcecommand none"),
     "ForceCommand"),
    (_PINNED.replace("forcecommand /opt/boxmunge/bin/boxmunge-shell",
                     "forcecommand internal-sftp"), "ForceCommand"),
])
def test_a_widened_environment_is_an_error(as_root, stdout, problem) -> None:
    result = check_sshd_deploy_env(_sshd(stdout)[0])
    assert result.status == "error" and problem in result.detail
    assert "sshd -T -C user=deploy" in result.detail


def test_sshd_failing_to_run_is_a_warning(as_root) -> None:
    """It could not tell; only a parsed widening is an error (exit 2 rolls back)."""
    result = check_sshd_deploy_env(_sshd("", returncode=255)[0])
    assert result.status == "warn" and "no hostkeys" in result.detail


@pytest.mark.parametrize("failure,said", [
    (subprocess.TimeoutExpired("sshd", 30), "`/usr/sbin/sshd -T` did not answer for deploy within 30s"),
    (FileNotFoundError(2, "No such file or directory", "/usr/sbin/sshd"), "could not be run for deploy"),
])
def test_sshd_that_does_not_answer_is_reported(as_root, later_dropin, failure, said) -> None:
    def run(*_args, **_kwargs):
        raise failure
    env, dropin = check_sshd_deploy_env(run), check_sshd_hardening(later_dropin, run)
    assert (env.status, dropin.status) == ("warn", "warn")
    assert said in env.detail and said in dropin.detail


def test_without_root_it_is_skipped(monkeypatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    run, calls = _sshd(_PINNED)
    assert check_sshd_deploy_env(run).status == "skip" and calls == []


def _effective_for(user: str, drop: str | None = None) -> str:
    lines = [s.lower() for s in sshd.AUTH]
    if user == "deploy":
        lines += [s.lower() for s in sshd.FORWARDING + sshd.SESSION + sshd.DEPLOY_ONLY]
        lines += [f"acceptenv {v}" for v in sshd.DEPLOY_ACCEPTENV]
    return "\n".join(line for line in lines if line != drop) + "\n"


def _per_user(drop: dict[str, str] | None = None, fail: str | None = None):
    drop = drop or {}
    calls = []

    def run(argv, **_kwargs):
        user = argv[3].split(",")[0].removeprefix("user=")
        calls.append(user)
        if user == fail:
            return subprocess.CompletedProcess(argv, 255, "", "no hostkeys")
        return subprocess.CompletedProcess(argv, 0, _effective_for(user, drop.get(user)), "")
    return run, calls


@pytest.fixture
def later_dropin(tmp_path: Path) -> Path:
    installed = tmp_path / "00-boxmunge.conf"
    installed.write_text(shipped_dropin() + "# a later release's\n")
    return installed


def test_a_differing_file_whose_settings_are_all_enforced_is_a_warning(
        as_root, later_dropin) -> None:
    run, calls = _per_user()
    result = check_sshd_hardening(later_dropin, run)
    assert result.status == "warn" and calls == ["deploy", "supervisor"]
    for text in ("differs from the copy this release ships",
                 "still enforces every setting this release needs",
                 "expected after a rollback from a later release", "boxmunge-install.sh"):
        assert text in result.detail


@pytest.mark.parametrize("drop,named", [
    ({"deploy": "passwordauthentication no"}, "deploy: PasswordAuthentication no"),
    ({"supervisor": "permitrootlogin no"}, "supervisor: PermitRootLogin no"),
    ({"deploy": "forcecommand /opt/boxmunge/bin/boxmunge-shell"},
     "deploy: ForceCommand /opt/boxmunge/bin/boxmunge-shell"),
    ({"deploy": "acceptenv NO_COLOR"}, "deploy: AcceptEnv"),
    ({"deploy": "exposeauthinfo yes"}, "deploy: ExposeAuthInfo yes"),
    ({"deploy": f"authorizedkeysfile {sshd.KEY_FILES}"}, "deploy: AuthorizedKeysFile"),
])
def test_a_setting_not_in_force_is_an_error_naming_it(
        as_root, later_dropin, drop, named) -> None:
    result = check_sshd_hardening(later_dropin, _per_user(drop)[0])
    assert result.status == "error" and named in result.detail
    assert "boxmunge-install.sh" in result.detail


def test_a_widened_acceptenv_is_an_error(as_root, later_dropin) -> None:
    def run(argv, **_kwargs):
        out = _effective_for("deploy") + "acceptenv BASH_ENV\n"
        return subprocess.CompletedProcess(argv, 0, out, "")
    result = check_sshd_hardening(later_dropin, run)
    assert result.status == "error" and "AcceptEnv" in result.detail


def test_sshd_failing_for_a_differing_file_is_an_error_with_its_message(
        as_root, later_dropin) -> None:
    result = check_sshd_hardening(later_dropin, _per_user(fail="deploy")[0])
    assert result.status == "error"
    assert "`sshd -T` failed" in result.detail and "no hostkeys" in result.detail


def test_a_differing_file_without_root_is_a_warning_and_does_not_ask_sshd(
        monkeypatch, later_dropin) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    run, calls = _per_user()
    result = check_sshd_hardening(later_dropin, run)
    assert result.status == "warn" and calls == []
    assert "root's health timer checks what sshd enforces" in result.detail


def test_an_identical_file_never_asks_sshd(as_root, tmp_path: Path) -> None:
    installed = tmp_path / "00-boxmunge.conf"
    installed.write_text(shipped_dropin())
    run, calls = _per_user()
    assert check_sshd_hardening(installed, run).status == "ok" and calls == []


@pytest.fixture
def deploy_home(monkeypatch):
    monkeypatch.setattr(sshd.pwd, "getpwnam",
                        lambda name: types.SimpleNamespace(pw_dir="/home/deploy"))


def test_the_key_files_the_dropin_sets_are_ok(as_root, deploy_home) -> None:
    (setting,) = re.findall(r"^ +(AuthorizedKeysFile .*)$", shipped_dropin(), re.M)
    out = _PINNED + setting.replace("AuthorizedKeysFile", "authorizedkeysfile") + "\n"
    assert check_sshd_deploy_env(_sshd(out)[0]).status == "ok"


@pytest.mark.parametrize("keyfile", [
    ".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2",
    "/etc/boxmunge/ssh/deploy.keys", "/etc/boxmunge/ssh/deploy.keys /etc/boxmunge/ssh/p.keys",
    f"{sshd.KEY_FILES} .ssh/authorized_keys",
])
def test_keys_read_from_other_files_are_a_warning(as_root, deploy_home, keyfile) -> None:
    result = check_sshd_deploy_env(_sshd(_PINNED + f"authorizedkeysfile {keyfile}\n")[0])
    assert result.status == "warn"
    assert f"reads deploy's keys from {keyfile}, not {sshd.KEY_FILES}" in result.detail


def test_without_a_deploy_account_nothing_is_said_of_its_keys(as_root, monkeypatch) -> None:
    def getpwnam(name):
        raise KeyError(name)
    monkeypatch.setattr(sshd.pwd, "getpwnam", getpwnam)
    out = _PINNED + "authorizedkeysfile .ssh/authorized_keys\n"
    assert check_sshd_deploy_env(_sshd(out)[0]).status == "ok"


def test_a_widened_environment_stays_an_error_beside_other_key_files(
        as_root, deploy_home) -> None:
    out = _PINNED + "acceptenv BASH_ENV\nauthorizedkeysfile /etc/boxmunge/ssh/deploy.keys\n"
    assert check_sshd_deploy_env(_sshd(out)[0]).status == "error"
