# SPDX-License-Identifier: Apache-2.0
"""Every snapshot is published with its signature, or not at all.

The real backup core runs; the dump, age (the fake system container) and
root's signer (tests/fake_signer.py) are stood in for. A sidecar is checked
the way restore checks one: backup_signing.verify against the box's key.
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import backup, backup_sign_entry, signer_client
from boxmunge.backup import BackupKind, parse_snapshot, prune_backups, sidecar_path
from boxmunge.backup_evidence import project_evidence
from boxmunge.backup_signing import parse_sidecar, project_scope, verify
from boxmunge.backup_signing_key import ensure, read_record, trusted_keys
from boxmunge.commands import backup_cmd
from boxmunge.commands.backup_cmd import run_backup_all, snapshot_locked, sweep_stale_dumps
from boxmunge.restore_safety import RestoreError, take_safety_snapshot
from boxmunge.signer_client import SignerError
from tests.backup_alert_helpers import CONFIG, Alerts, backed_up_project
from tests.fake_system_container import fake_age

P = "shop"
REFUSED = SignerError("sudo refused the backup signer",
                      "run: sudo /opt/boxmunge/bin/boxmunge-upgrade install-sudoers")


@pytest.fixture
def project(paths, system_container) -> Path:
    system_container.handler = fake_age(paths)
    return backed_up_project(paths, P)


class Dumps:
    """execute_dump's stand-in: counts the dumps it made."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, paths_, project, *a, **k) -> Path:
        self.calls += 1
        raw = paths_.project_backups(project) / f".dump-{self.calls}"
        raw.write_bytes(b"rows")
        return raw


def _backup(paths, kind=BackupKind.MANUAL, dumps=None, **kw):
    with patch.object(backup_cmd, "execute_dump", dumps or Dumps()):
        return snapshot_locked(P, paths, kind=kind, **kw)


def _files(paths, project=P) -> list[str]:
    return sorted(f.name for f in paths.project_backups(project).iterdir())


def _verified(path: Path, fake_signer, project=P):
    sidecar = sidecar_path(path)
    st = os.lstat(sidecar)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
    stmt = verify(parse_sidecar(sidecar.read_bytes()), fake_signer.trusted)
    data = path.read_bytes()
    assert (stmt.name, stmt.scope, stmt.size, stmt.sha256, stmt.adopted) == (
        path.name, project_scope(project), len(data), hashlib.sha256(data).hexdigest(), False)
    return stmt


@pytest.mark.parametrize("kind", list(BackupKind), ids=lambda k: k.value)
def test_every_kind_is_published_with_its_signature(paths, project, fake_signer, kind) -> None:
    result = _backup(paths, kind)
    assert result.rc == 0 and result.snapshot is not None
    assert parse_snapshot(result.snapshot, P)[1] is kind
    assert _files(paths) == [result.snapshot.name, f"{result.snapshot.name}.sig"]
    stmt = _verified(result.snapshot, fake_signer)
    assert stmt.box == fake_signer.box
    [(project_name, temp, final)] = fake_signer.signed
    assert (project_name, final) == (P, result.snapshot.name)
    assert temp.startswith(".encrypt-") and temp.endswith(".tmp")


def test_the_pre_restore_safety_snapshot_is_signed(paths, project, fake_signer) -> None:
    with patch("boxmunge.restore_safety.execute_dump", Dumps()):
        out = take_safety_snapshot(P, paths, "dump", "web")
    assert parse_snapshot(out, P)[1] is BackupKind.PRERESTORE
    assert _files(paths) == [out.name, f"{out.name}.sig"]
    _verified(out, fake_signer)


def test_a_signer_that_cannot_sign_stops_the_backup_before_the_dump(
        paths, project, fake_signer) -> None:
    fake_signer.fail_check = REFUSED
    dumps = Dumps()
    for offline in (False, True):   # the offline dump (data chown) too
        result = _backup(paths, BackupKind.PRECHOWN, dumps, offline=offline)
        assert result.rc == 1
        assert "nothing was dumped" in result.cause and "install-sudoers" in result.cause
    assert dumps.calls == 0 and _files(paths) == [] and fake_signer.signed == []


def test_a_safety_snapshot_whose_signer_cannot_sign_is_refused_before_the_dump(
        paths, project, fake_signer) -> None:
    fake_signer.fail_check = REFUSED
    dumps = Dumps()
    with patch("boxmunge.restore_safety.execute_dump", dumps), \
            pytest.raises(RestoreError, match="sudo refused.*--no-safety-snapshot"):
        take_safety_snapshot(P, paths, "dump", "web")
    assert dumps.calls == 0 and _files(paths) == []


def test_backup_all_asks_the_signer_once_and_records_its_failure_for_each_project(
        paths, project, fake_signer) -> None:
    backed_up_project(paths, "blog")
    fake_signer.fail_check = REFUSED
    alerts, dumps = Alerts(), Dumps()
    with patch.object(backup_cmd, "execute_dump", dumps), \
            patch.object(backup_cmd, "notify", alerts):
        assert run_backup_all(paths) == 1
    assert fake_signer.checks == 1 and dumps.calls == 0
    for name in ("blog", P):
        assert project_evidence(paths, name).failing_since is not None
        assert _files(paths, name) == []
    assert sorted(title for title, _body, _p in alerts.sent) == [
        "blog: scheduled backup failed", "shop: scheduled backup failed"]
    assert all("sudo refused the backup signer" in body for _t, body, _p in alerts.sent)


def test_backup_all_checks_once_for_every_project_it_backs_up(
        paths, project, fake_signer) -> None:
    backed_up_project(paths, "blog")
    with patch.object(backup_cmd, "execute_dump", Dumps()), \
            patch.object(backup_cmd, "notify", Alerts()):
        assert run_backup_all(paths) == 0
    assert fake_signer.checks == 1 and len(fake_signer.signed) == 2
    for name in ("blog", P):
        [snapshot] = backup_cmd.list_snapshots(paths, name)
        _verified(snapshot, fake_signer, name)


def test_a_refused_signature_publishes_nothing_and_alerts(paths, project, fake_signer) -> None:
    fake_signer.fail_sign = SignerError("the backup signer refused (exit 65): wrong-owner",
                                        "nothing was signed")
    alerts = Alerts()
    with patch.object(backup_cmd, "execute_dump", Dumps()), \
            patch.object(backup_cmd, "notify", alerts):
        assert run_backup_all(paths) == 1
    assert _files(paths) == []   # no snapshot, no sidecar, no temp, no dump
    [(title, body, _priority)] = alerts.sent
    assert title == "shop: scheduled backup failed"
    assert "Snapshot not stored: the backup signer did not sign it" in body
    assert "wrong-owner" in body


def test_a_temp_swapped_before_signing_publishes_nothing(paths, project, fake_signer) -> None:
    """The real signer refuses a link (backup_sign_entry); whatever it
    refuses, nothing is published and the link is removed, not followed."""
    victim = paths.project_dir(P) / "secrets.env"
    victim.write_bytes(b"VICTIM=1\n")

    def swap(temp: Path) -> None:
        temp.unlink()
        temp.symlink_to(victim)
        raise SignerError("the backup signer refused (exit 65): not-plain-file", "nothing")
    fake_signer.fail_sign = swap
    result = _backup(paths)
    assert result.rc == 1 and "not-plain-file" in result.cause
    assert _files(paths) == [] and victim.read_bytes() == b"VICTIM=1\n"


def test_a_sidecar_that_cannot_be_stored_publishes_nothing(paths, project, monkeypatch) -> None:
    real = backup.link_nofollow

    def no_sidecar(src, dst):
        if dst.name.endswith(".sig"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(src, dst)
    monkeypatch.setattr(backup, "link_nofollow", no_sidecar)
    result = _backup(paths)
    assert result.rc == 1
    assert "its signature could not be stored" in result.cause
    assert "No space left on device" in result.cause
    assert _files(paths) == []


def test_a_snapshot_that_cannot_be_named_takes_its_sidecar_back(
        paths, project, monkeypatch) -> None:
    real = backup.link_nofollow

    def no_snapshot(src, dst):
        if dst.name.endswith(".tar.gz.age"):
            raise OSError(errno.EPERM, "Operation not permitted")
        return real(src, dst)
    monkeypatch.setattr(backup, "link_nofollow", no_snapshot)
    result = _backup(paths)
    assert result.rc == 1 and "Nothing was stored" in result.cause
    assert _files(paths) == []


def test_prune_removes_each_snapshot_with_its_sidecar(paths) -> None:
    bdir = paths.project_backups(P)
    bdir.mkdir(parents=True)
    names = [f"{P}-2026-01-0{d}T000000-ab12cd3{d}-nightly.tar.gz.age" for d in range(1, 5)]
    for name in names:
        (bdir / name).write_bytes(b"sealed")
        sidecar_path(bdir / name).write_bytes(b"{}")
    pruned = prune_backups(bdir, P, BackupKind.NIGHTLY, 2, keep={names[0]})
    assert [p.name for p in pruned] == [names[1]]
    assert _files(paths) == sorted([names[0], *names[2:]]
                                   + [f"{n}.sig" for n in (names[0], *names[2:])])


def test_the_sweep_removes_what_an_interrupted_backup_left(paths, project) -> None:
    bdir = paths.project_backups(P)
    kept = f"{P}-2026-01-01T000000-ab12cd34-nightly.tar.gz.age"
    orphan = f"{P}-2026-01-02T000000-ab12cd35-nightly.tar.gz.age.sig"
    left = [".dump-x.tar.gz", ".encrypt-0123456789ab.tmp", ".sig-0123456789ab.tmp", orphan]
    for name in [kept, f"{kept}.sig", "notes.sig", *left]:
        (bdir / name).write_bytes(b"x")
    sweep_stale_dumps(paths, P)
    assert _files(paths) == sorted([kept, f"{kept}.sig", "notes.sig"])
    log = paths.log_file.read_text()
    for what in ("stale plaintext dump .dump-x", "unsigned encryption temp .encrypt-",
                 "signature temp .sig-", f"signature with no snapshot {orphan}"):
        assert f"Removed {what}" in log


@pytest.fixture
def real_signer(paths, project, monkeypatch, capfd):
    """signer_client's own check and sign, reaching the real signer entry
    in-process as sudo would (test_signer_client): the box's own key."""
    paths.config_file.write_text(CONFIG)
    ensure(paths)
    real = subprocess.run
    wrapper = str(paths.backup_sign_wrapper)

    def run(argv, **kwargs):
        if wrapper not in argv:   # ssh-keygen, run by the signer itself
            return real(argv, **kwargs)
        assert argv[:3] == ["sudo", "-n", wrapper]
        capfd.readouterr()        # what the backup printed so far is not the signer's
        rc = backup_sign_entry.run(argv[3:], {"SUDO_UID": str(os.getuid())}, paths, 0)
        out, err = capfd.readouterr()
        return subprocess.CompletedProcess(argv, rc, out.encode(), err.encode())
    monkeypatch.setattr(signer_client, "running_as_root", lambda: False)
    monkeypatch.setattr(signer_client.subprocess, "run", run)


@pytest.mark.real_signer
def test_the_signature_verifies_against_the_boxs_own_key(paths, real_signer) -> None:
    result = _backup(paths)
    assert result.rc == 0 and result.snapshot is not None
    assert _files(paths) == [result.snapshot.name, f"{result.snapshot.name}.sig"]
    stmt = verify(parse_sidecar(sidecar_path(result.snapshot).read_bytes()),
                  trusted_keys(paths, []))
    data = result.snapshot.read_bytes()
    assert (stmt.name, stmt.scope, stmt.size, stmt.sha256, stmt.box) == (
        result.snapshot.name, project_scope(P), len(data), hashlib.sha256(data).hexdigest(),
        read_record(paths).box)


@pytest.mark.real_signer
def test_the_real_signer_refuses_a_temp_swapped_for_a_link(
        paths, real_signer, monkeypatch) -> None:
    victim = paths.project_dir(P) / "secrets.env"
    victim.write_bytes(b"VICTIM=1\n")
    encrypt = backup.encrypt_to_temp

    def then_swap(dump, backups_dir, paths_):
        temp = encrypt(dump, backups_dir, paths_)
        temp.unlink()
        temp.symlink_to(victim)
        return temp
    monkeypatch.setattr(backup, "encrypt_to_temp", then_swap)
    result = _backup(paths)
    assert result.rc == 1 and "not-plain-file" in result.cause
    assert _files(paths) == [] and victim.read_bytes() == b"VICTIM=1\n"
