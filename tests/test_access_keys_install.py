# SPDX-License-Identifier: Apache-2.0
"""The installer's step for deploy's keys: import once, render always, or stop."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from boxmunge.access import keys_file, keys_install, migration, store, version1
from boxmunge.access.ids import AccessFileError
from tests.access_helpers import make_key
from tests.test_access_migration import box, keys, revoke_key  # noqa: F401

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def slot(box, monkeypatch):  # noqa: F811
    for name in keys_file.SLOTS:
        (box.root / name).mkdir()
    monkeypatch.setattr(keys_file.sys, "prefix", str(box.root / "env-b"))
    return box


def sshd(files=".ssh/authorized_keys", command="none", returncode=0):
    def run(argv, **_kwargs):
        assert argv[:2] == ["/usr/sbin/sshd", "-T"] and argv[3] == "user=deploy,host=localhost,addr=127.0.0.1"
        return subprocess.CompletedProcess(
            argv, returncode, f"authorizedkeysfile {files}\nauthorizedkeyscommand {command}\n", "line 3: bad")
    return run


def never(*_args, **_kwargs):
    raise AssertionError("sshd is not asked again")


@pytest.fixture
def home(tmp_path, monkeypatch):
    """deploy's home, with the usual file."""
    file = tmp_path / "home" / ".ssh" / "authorized_keys"
    file.parent.mkdir(parents=True)
    file.write_text(f"{make_key(1).line} laptop\n")
    monkeypatch.setattr(version1, "authorized_keys", lambda: file)
    return file


def enrolled(paths):
    return {row.fingerprint for row in store.load_view(paths).access.credentials.values()}


def test_a_box_that_has_not_moved_gets_its_owner_keys(slot, home):
    assert keys_install.install(slot, run=sshd()) == ["Access: 1 owner key enrolled."]
    assert make_key(1).line in slot.deploy_keys.read_text() and not store.migrated(slot)
    home.write_text(home.read_text() + f"{make_key(2).line} desk\n")      # added before the box moves
    keys_install.install(slot, run=sshd())
    assert make_key(2).line in slot.deploy_keys.read_text()


def test_the_directory_the_gates_unit_names_is_there_first(slot, home):
    """The unit has it without a `-`, so the gate cannot start without it. On a box from before
    the access store it is made here, whatever becomes of the keys."""
    shutil.rmtree(slot.access_state, ignore_errors=True)
    with pytest.raises(AccessFileError):
        keys_install.install(slot, run=sshd(returncode=1))
    assert slot.access_state.is_dir()


def _steps(script):
    lines = (REPO / script).read_text().replace("\\\n", " ").splitlines()
    return [line for line in lines if line.strip() and not line.lstrip().startswith("#")]


def test_the_gates_unit_is_installed_after_that_directory_is_made():
    """On a fresh install and on an upgrade: install.sh runs both steps, unconditionally and in this
    order, and stops when the first fails. Until then an upgrade from 0.14.0 has the unit of that
    release, which does not name the directory. A changed unit always runs install.sh again."""
    unit = (REPO / "systemd/boxmunge-apid-gate.service").read_text().splitlines()
    (writable,) = [line for line in unit if line.startswith("ReadWritePaths=")]
    assert "/var/lib/boxmunge/access" in writable.partition("=")[2].split()
    install = _steps("install.sh")
    assert "set -euo pipefail" in install
    (made,) = [i for i, line in enumerate(install) if "bootstrap/deploy-keys.sh" in line]
    (units,) = [i for i, line in enumerate(install) if "bootstrap/systemd-units.sh" in line]
    assert made < units
    assert install[made].startswith("BOXMUNGE_ROOT=") and install[made].endswith('/bootstrap/deploy-keys.sh"')
    # Neither is inside an `if`: every block opened before it is closed.
    for at in (made, units):
        words = [line.split()[0].rstrip(";") for line in install[:at] if line[0] not in " \t"]
        one_line = sum(line.startswith("if ") and line.rstrip().endswith("fi") for line in install[:at])
        assert words.count("if") - one_line == words.count("fi")
    copies = [line for script in ("install.sh", *(f"bootstrap/{file.name}" for file in (REPO / "bootstrap").glob("*.sh")))
              for line in _steps(script) if ".service" in line and line.split()[0] in ("cp", "install", "ln", "mv")]
    assert [line.split()[0] for line in copies] == ["cp"] and '"${DEST}/"' in copies[0]
    fingerprint = (REPO / "scripts/boxmunge-upgrade.d/system.sh").read_text()
    assert "-o -path './systemd/*'" in fingerprint


def test_a_box_that_has_moved_is_only_rendered(slot, home):
    migration.migrate(slot)
    before = slot.access_file.read_bytes()
    home.write_text(f"{make_key(2).line} added later\n")
    slot.deploy_keys.unlink()
    assert keys_install.install(slot, run=never) == []
    assert slot.access_file.read_bytes() == before and enrolled(slot) == {make_key(1).fingerprint}
    assert make_key(1).line in slot.deploy_keys.read_text() and make_key(2).line not in slot.deploy_keys.read_text()


def test_the_installer_stops_when_no_owner_key_is_left(slot, home):
    migration.migrate(slot)
    revoke_key(slot, 1)
    with pytest.raises(AccessFileError, match="no owner key"):
        keys_install.install(slot, run=never)


@pytest.mark.parametrize("moved", [True, False])
def test_the_state_directory_the_gate_s_unit_names_exists_afterwards(slot, home, moved):
    if moved:
        migration.migrate(slot)
    shutil.rmtree(slot.access_state, ignore_errors=True)
    if moved:
        store.write_marker(slot, "test\n")
    keys_install.install(slot, run=sshd())
    assert slot.access_state.is_dir() and store.migrated(slot) is moved


def test_no_deploy_user(slot, monkeypatch):
    monkeypatch.setattr(version1, "authorized_keys", lambda: None)
    with pytest.raises(AccessFileError, match="no deploy user"):
        keys_install.install(slot, run=never)


@pytest.mark.parametrize("name,setting", [
    (".ssh/authorized_keys2", ".ssh/authorized_keys .ssh/authorized_keys2"),
    (".ssh/more", "%h/.ssh/more"), ("keys/deploy", "%h/keys/%u"),
])
def test_keys_in_another_file_sshd_reads_are_not_left_behind(slot, home, name, setting):
    other = home.parent.parent / name
    keys_install.install(slot, run=sshd(setting))                          # not there
    slot.deploy_keys.unlink()
    other.parent.mkdir(exist_ok=True)
    other.write_text("# none\n\n")
    keys_install.install(slot, run=sshd(setting))                          # holds no key
    slot.deploy_keys.unlink()
    other.write_text(f"{make_key(3).line} old desk\n")
    with pytest.raises(AccessFileError) as caught:
        keys_install.install(slot, run=sshd(setting))
    assert str(other) in str(caught.value) and str(home) in str(caught.value)
    assert not slot.deploy_keys.exists()


def test_a_link_among_the_files_sshd_reads_is_named(slot, home):
    link = home.with_name("authorized_keys2")
    link.symlink_to(home)
    with pytest.raises(AccessFileError) as caught:
        keys_install.install(slot, run=sshd(".ssh/authorized_keys .ssh/authorized_keys2"))
    assert f"sshd also reads {link}" in str(caught.value) and f"remove {link}" in str(caught.value)
    assert not slot.deploy_keys.exists()


def test_sshd_that_names_no_key_file_stops_it(slot, home):
    def run(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 0, "port 922\n", "")
    with pytest.raises(AccessFileError, match="sudo sshd -T -C user=deploy,host=localhost,addr=127.0.0.1"):
        keys_install.install(slot, run=run)
    assert not slot.deploy_keys.exists()


@pytest.mark.parametrize("answer,problem", [
    (sshd(command="/usr/local/bin/keys --token abc"), r"asks /usr/local/bin/keys for .*AuthorizedKeysCommand"), (sshd(returncode=255), "line 3: bad")])
def test_keys_boxmunge_cannot_see_stop_it(slot, home, answer, problem):
    with pytest.raises(AccessFileError, match=problem):
        keys_install.install(slot, run=answer)
    assert not slot.deploy_keys.exists()


@pytest.mark.parametrize("shim,slot_used", [("1", "env-b"), ("0", "env-a")])
def test_the_script_runs_the_release_being_installed(tmp_path, shim, slot_used):
    for name in keys_file.SLOTS:
        python = tmp_path / name / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text(f'#!/bin/sh\necho {name} "$@"\nexit 3\n')
        python.chmod(0o755)
    (tmp_path / "env-active").symlink_to("env-a")
    done = subprocess.run(["bash", str(REPO / "bootstrap/deploy-keys.sh")], capture_output=True, text=True, check=False,
                          env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(tmp_path), "FROM_UPGRADE_SHIM": shim})
    assert done.returncode == 3, done.stderr                               # a failure stops install.sh
    assert done.stdout.endswith(f" -I -m boxmunge.access.keys_install {tmp_path}\n")
    assert done.stdout.startswith(slot_used) or (shim == "0" and done.stdout.startswith("env-active"))
