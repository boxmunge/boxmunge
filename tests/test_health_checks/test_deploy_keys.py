# SPDX-License-Identifier: Apache-2.0
"""deploy-keys: what came apart from the access store, and never as an error."""
import subprocess

import pytest

from boxmunge.access import keys_file, migration, store, version1
from boxmunge.health_checks import deploy_keys
from boxmunge.health_checks.deploy_keys import SETTINGS, check_deploy_keys
from tests.access_helpers import make_key
from tests.test_access_migration import box, keys, revoke_key  # noqa: F401

GOOD = "".join(f"{name} {value}\n" for name, value in SETTINGS.items())


@pytest.fixture
def moved(box, monkeypatch):  # noqa: F811
    for name in keys_file.SLOTS:
        (box.root / name).mkdir()
    monkeypatch.setattr(keys_file.sys, "prefix", str(box.root / "env-b"))
    monkeypatch.setattr(deploy_keys, "running_as_root", lambda: True)
    migration.migrate(box)
    return box


def sshd(stdout=GOOD, returncode=0):
    return lambda argv, **_kwargs: subprocess.CompletedProcess(argv, returncode, stdout, "no hostkeys")


def warning(paths, run=None):
    row = check_deploy_keys(paths, run or sshd())
    assert (row.name, row.status) == ("deploy-keys", "warn"), row
    return row.detail


def test_in_step_is_ok(moved):
    assert check_deploy_keys(moved, sshd()).status == "ok"


@pytest.mark.parametrize("name,value", [
    ("exposeauthinfo", "no"), ("authorizedkeysfile", ".ssh/authorized_keys"), ("authorizedkeyscommand", "/bin/x")])
def test_sshd_set_otherwise(moved, name, value):
    detail = warning(moved, sshd(GOOD.replace(f"{name} {SETTINGS[name]}", f"{name} {value}")))
    assert f"{name} is {value}" in detail and "sudo sshd -T -C" in detail


def test_sshd_that_does_not_answer(moved):
    def slow(argv, **_kwargs):
        raise subprocess.TimeoutExpired(argv, 30)
    def absent(argv, **_kwargs):
        raise FileNotFoundError(argv[0])
    for run in (slow, absent, sshd("", 255)):
        assert "could not be asked" in warning(moved, run)


def test_out_of_date_names_the_command(moved):
    moved.deploy_keys.unlink()
    assert "sudo boxmunge-server access render" in warning(moved)


def test_the_old_file_no_longer_counts(moved, keys):  # noqa: F811
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    detail = warning(moved)
    assert "not enrolled (line 2)" in detail and "sudo boxmunge-server access import-keys" in detail
    assert make_key(2).line not in detail
    keys.write_text("")
    detail = warning(moved)
    assert "still works until it is revoked" in detail and "sudo boxmunge-server access revoke ID" in detail
    keys.write_text('from="192.0.2.1" ' + make_key(1).line + "\n")
    assert "cannot be imported" in warning(moved)
    keys.unlink()
    assert check_deploy_keys(moved, sshd()).status == "ok"


def test_a_revoked_key_left_in_the_old_file_is_not_news(moved, keys):  # noqa: F811
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    migration.import_owner_keys(moved)
    revoke_key(moved, 2)
    keys_file.refresh(moved)
    assert check_deploy_keys(moved, sshd()).status == "ok"


def test_an_access_file_that_cannot_be_read(moved):
    moved.access_file.write_text("nonsense")
    assert "could not be compared" in warning(moved)


def test_where_there_is_nothing_to_check(moved, monkeypatch):
    monkeypatch.setattr(store, "migrated", lambda paths: False)
    assert check_deploy_keys(moved, sshd()).status == "skip"
    monkeypatch.setattr(version1, "authorized_keys", lambda: None)
    assert check_deploy_keys(moved, sshd()).status == "skip"
    monkeypatch.setattr(deploy_keys, "running_as_root", lambda: False)
    assert check_deploy_keys(moved, sshd()).status == "skip"
