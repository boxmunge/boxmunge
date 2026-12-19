# SPDX-License-Identifier: Apache-2.0
"""ui theme install/remove from the deploy shell (root's fixed helper), the
stdin tar form, and root's caller-owned package check."""
import io
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

import pytest

from boxmunge import theme_store, ui_enable, ui_theme_deploy
from boxmunge.commands.ui_theme import run_theme
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.theme_package import ThemeValidationError, snapshot, validate_package
from tests.theme_helpers import font, package


@pytest.fixture
def paths(tmp_path, monkeypatch):
    result = BoxPaths(tmp_path / "box")
    result.root.mkdir()
    result.config.mkdir()
    monkeypatch.setattr("boxmunge.api.root_state.OWNER", os.geteuid())
    return result


@pytest.fixture
def deploy(paths, monkeypatch):
    """This account is not the store owner: the deploy-shell route."""
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid() + 1)
    helper = paths.bin / ui_enable.HELPER
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("")
    calls = []

    def run(argv, **kw):
        # The package must exist while root's helper runs.
        if argv[3:5] == ["theme", "install"]:
            calls.append((argv, kw, sorted(os.listdir(argv[5]))))
        else:
            calls.append((argv, kw, None))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(ui_enable.subprocess, "run", run)
    return helper, calls


def tar_of(root, *, top=None, extra=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        archive.add(root, arcname=top or ".")
        if extra is not None:
            archive.addfile(extra)
    return buffer.getvalue()


def stdin_bytes(monkeypatch, data):
    class Stdin:
        buffer = io.BytesIO(data)
    monkeypatch.setattr("sys.stdin", Stdin)


# --- the deploy-shell route -------------------------------------------------

def test_deploy_install_validates_then_runs_exactly_the_helper(tmp_path, paths, deploy, capsys):
    helper, calls = deploy
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    (argv, kw, listed), = calls
    assert argv == ["sudo", "-n", str(helper), "theme", "install", os.path.abspath(root)]
    assert kw["stdin"] == subprocess.DEVNULL and kw["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                                               "LC_ALL": "C"}
    assert "theme.json" in listed
    # With --yes root's run prints the warning; deploy does not repeat it.
    assert "Checked:" not in capsys.readouterr().out
    assert not (paths.root / "ui").exists()


def test_deploy_install_without_yes_warns_and_confirms_first(tmp_path, paths, deploy, monkeypatch, capsys):
    _, calls = deploy
    root, _ = package(tmp_path)
    monkeypatch.setattr("boxmunge.commands.ui_theme.confirm", lambda _: False)
    with pytest.raises(SystemExit) as exc:
        run_theme(["install", str(root)], paths)
    assert exc.value.code == 1 and calls == []
    assert "Checked:" in capsys.readouterr().out
    monkeypatch.setattr("boxmunge.commands.ui_theme.confirm", lambda _: True)
    run_theme(["install", str(root)], paths)
    assert len(calls) == 1


def test_deploy_install_refuses_an_invalid_package_before_sudo(tmp_path, paths, deploy):
    _, calls = deploy
    root, _ = package(tmp_path)
    (root / "extra.txt").write_text("x")
    with pytest.raises(ThemeValidationError, match="extra file"):
        run_theme(["install", str(root), "--yes"], paths)
    assert calls == []


def test_deploy_install_refuses_a_path_the_helper_would_refuse(tmp_path, paths, deploy):
    _, calls = deploy
    root, _ = package(tmp_path)
    odd = root.rename(tmp_path / "my theme")
    with pytest.raises(ValueError, match="cannot be passed to root's helper.*install - --yes"):
        run_theme(["install", str(odd), "--yes"], paths)
    assert calls == []


def test_deploy_remove_runs_exactly_the_helper_and_checks_the_id(paths, deploy):
    helper, calls = deploy
    run_theme(["remove", "custom-theme"], paths)
    assert calls[0][0] == ["sudo", "-n", str(helper), "theme", "remove", "custom-theme"]
    for bad in ("Bad", "a", "../x", "a_b", "a" * 33):
        with pytest.raises(ValueError, match="must match"):
            run_theme(["remove", bad], paths)
    with pytest.raises(ValueError, match="must match"):
        ui_theme_deploy.remove(paths, "-x")
    assert len(calls) == 1


def test_deploy_helper_failure_exits_with_its_code(paths, deploy, monkeypatch):
    monkeypatch.setattr(ui_enable.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 5))
    with pytest.raises(SystemExit) as exc:
        run_theme(["remove", "custom-theme"], paths)
    assert exc.value.code == 5


def test_deploy_without_the_helper_says_to_upgrade(tmp_path, paths, deploy):
    helper, calls = deploy
    helper.unlink()
    root, _ = package(tmp_path)
    for args in (["install", str(root), "--yes"], ["remove", "custom-theme"]):
        with pytest.raises(StateError, match="no ui theme helper yet.*Run upgrade.*Nothing was changed"):
            run_theme(args, paths)
    assert calls == []


# --- install - (a tar on stdin) --------------------------------------------

@pytest.mark.parametrize("top", [None, "my-theme"])
def test_stdin_tar_is_unpacked_validated_and_removed(tmp_path, paths, deploy, monkeypatch, top):
    _, calls = deploy
    root, doc = package(tmp_path)
    font(root, doc)
    stdin_bytes(monkeypatch, tar_of(root, top=top))
    run_theme(["install", "-", "--yes"], paths)
    (argv, _, listed), = calls
    assert listed == ["fonts", "theme.json"]
    assert Path(argv[5]).name == "package" and not Path(argv[5]).parent.exists()


def test_stdin_without_yes_is_refused_before_reading(paths, deploy, monkeypatch, capsys):
    _, calls = deploy

    class Stdin:
        class buffer:
            @staticmethod
            def read(*_):
                pytest.fail("stdin read without --yes")
    monkeypatch.setattr("sys.stdin", Stdin)
    with pytest.raises(SystemExit):
        run_theme(["install", "-"], paths)
    assert "--yes" in capsys.readouterr().err and calls == []


def test_stdin_larger_than_the_limit_is_refused(paths, deploy, monkeypatch):
    _, calls = deploy
    stdin_bytes(monkeypatch, b"\0" * (ui_theme_deploy.MAX_ARCHIVE + 1))
    with pytest.raises(ValueError, match="larger than 8388608 bytes"):
        run_theme(["install", "-", "--yes"], paths)
    assert calls == []


def special(kind):
    member = tarfile.TarInfo("evil")
    if kind == "symlink":
        member.type, member.linkname = tarfile.SYMTYPE, "/etc/shadow"
    elif kind == "hardlink":
        member.type, member.linkname = tarfile.LNKTYPE, "theme.json"
    elif kind == "device":
        member.type, member.devmajor, member.devminor = tarfile.CHRTYPE, 1, 3
    else:
        member.type = tarfile.FIFOTYPE
    return member


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "device", "fifo"])
def test_stdin_tar_with_a_special_member_is_refused(tmp_path, paths, deploy, monkeypatch, kind):
    _, calls = deploy
    root, _ = package(tmp_path)
    stdin_bytes(monkeypatch, tar_of(root, extra=special(kind)))
    before = set(os.listdir(tempfile.gettempdir()))
    with pytest.raises(ValueError, match="evil: only regular files and directories"):
        run_theme(["install", "-", "--yes"], paths)
    assert calls == []
    assert not {n for n in set(os.listdir(tempfile.gettempdir())) - before if n.startswith("boxmunge-theme-")}


def test_stdin_that_is_not_a_tar_is_refused(paths, deploy, monkeypatch):
    stdin_bytes(monkeypatch, b"not a tar")
    with pytest.raises(ValueError, match="not a tar archive"):
        run_theme(["install", "-", "--yes"], paths)


def test_root_refuses_the_stdin_form(paths, monkeypatch):
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid())
    with pytest.raises(SystemExit):
        run_theme(["install", "-", "--yes"], paths)


# --- root reads only the caller's files -------------------------------------

def other_owner(monkeypatch, target):
    real = os.fstat
    wanted = os.stat(target, follow_symlinks=False)

    def fstat(fd):
        info = real(fd)
        if (info.st_dev, info.st_ino) == (wanted.st_dev, wanted.st_ino):
            values = list(info)
            values[4] = os.geteuid() + 1
            return os.stat_result(values)
        return info
    monkeypatch.setattr(os, "fstat", fstat)


@pytest.mark.parametrize("target", ["theme.json", "fonts", "fonts/x.woff2", "."])
def test_owner_check_refuses_anything_another_account_owns(tmp_path, monkeypatch, target):
    root, doc = package(tmp_path)
    font(root, doc)
    me = os.geteuid()
    assert snapshot(root, owner=me)[1] == []
    other_owner(monkeypatch, root / target)
    _, reasons = snapshot(root, owner=me)
    label = "package directory" if target == "." else target
    assert any(r.startswith(f"{label}: owned by uid {me + 1}, not by uid {me}") for r in reasons), reasons
    # Without an owner (deploy reading its own package) ownership is not checked.
    assert snapshot(root)[1] == []


def test_root_install_reads_as_the_sudo_caller(tmp_path, paths, monkeypatch):
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid())
    root, _ = package(tmp_path)
    monkeypatch.setattr(ui_theme_deploy, "caller_uid", lambda: os.geteuid() + 1)
    with pytest.raises(ThemeValidationError, match=f"owned by uid {os.geteuid()}, not by uid {os.geteuid() + 1}"):
        run_theme(["install", str(root), "--yes"], paths)
    assert not (paths.root / "ui").exists()
    monkeypatch.setattr(ui_theme_deploy, "caller_uid", lambda: os.geteuid())
    run_theme(["install", str(root), "--yes"], paths)
    assert (paths.root / "ui/themes/custom-theme").is_dir()


@pytest.mark.parametrize("euid, env, expected", [
    (1000, {"SUDO_UID": "1000"}, None),
    (0, {}, None),
    (0, {"SUDO_UID": "0"}, None),
    (0, {"SUDO_UID": "1000"}, 1000),
])
def test_caller_uid(monkeypatch, euid, env, expected):
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    monkeypatch.delenv("SUDO_UID", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert ui_theme_deploy.caller_uid() == expected


@pytest.mark.parametrize("value", ["", "abc", "-1", "1000 ", "１０"])
def test_caller_uid_refuses_a_malformed_sudo_uid(monkeypatch, value):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", value)
    with pytest.raises(ValueError, match="SUDO_UID is not a uid"):
        ui_theme_deploy.caller_uid()


def test_validate_package_passes_owner_through(tmp_path):
    root, _ = package(tmp_path)
    assert validate_package(root, owner=os.geteuid()).metadata["id"] == "custom-theme"
