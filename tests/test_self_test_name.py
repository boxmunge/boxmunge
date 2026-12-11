# SPDX-License-Identifier: Apache-2.0
"""The self-test's project name (SELF_TEST_PROJECT): no project may be
admitted under it, yet the self-test stores, signs, verifies and runs its
canary under it like any project.

0.12.7 renamed the canary to a reserved name, and the root backup signer,
which checked names with the admission rule, refused every self-test
backup. Unit tests of the self-test replace backup and restore, and every
other test signs through tests/fake_signer.py, so nothing ran the real
signer with this name. Here it runs unstubbed: backup_sign_entry itself
(directly, and through signer_client with only the sudo hop replaced), the
publish check of its signature, and snapshot_trust's check before restore.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from boxmunge import backup_sign_entry as entry
from boxmunge import signer_client
from boxmunge.backup import ENCRYPT_TEMP_PREFIX, TEMP_SUFFIX, BackupKind, Encrypted, backup_filename
from boxmunge.backup_sign_entry import SignerExit
from boxmunge.backup_signing import parse_sidecar, parse_statement, verify
from boxmunge.backup_signing_key import trusted_keys
from boxmunge.docker import check_compose_project_name, compose_command
from boxmunge.fs_tree import mkstemp_beneath
from boxmunge.paths import SELF_TEST_PROJECT, BoxPaths, InvalidProjectName, validate_project_name
from boxmunge.snapshot_publish import publish_signed
from boxmunge.snapshot_trust import TrustOptions, open_verified
from tests.in_process_signer import use_in_process_signer
from tests.snapshot_signing_helpers import signing_box

S = SELF_TEST_PROJECT
TEMP = ".encrypt-0123456789ab.tmp"
DATA = b"age-encryption.org/v1\n" + b"c" * 4096


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    signing_box(paths)
    paths.project_backups(S).mkdir(parents=True)
    return paths


# -- stored, signed, verified and run under the self-test's name ----------------

def test_the_root_signer_signs_a_self_test_snapshot(box, capsysbinary) -> None:
    """backup_sign_entry as root runs it: `sign boxmunge-selftest ...`."""
    (box.project_backups(S) / TEMP).write_bytes(DATA)
    final = backup_filename(S, BackupKind.MANUAL)
    rc = entry.run(["sign", S, TEMP, final], {"SUDO_UID": str(os.getuid())}, box, 0)
    out, err = capsysbinary.readouterr()
    assert (rc, err) == (SignerExit.OK, b"")
    stmt = verify(parse_sidecar(out), trusted_keys(box, []))
    assert (stmt.scope, stmt.name, stmt.sha256) == (
        f"project:{S}", final, hashlib.sha256(DATA).hexdigest())


@pytest.mark.real_signer
def test_a_self_test_backup_is_published_signed_and_restore_trusts_it(
        box, monkeypatch) -> None:
    """The backup's publish step and restore's trust check, end to end with
    the real signer: what `self-test` does between its backup and restore."""
    calls = use_in_process_signer(monkeypatch, box)
    info = signer_client.check(box)
    fd, temp = mkstemp_beneath(box.project_backups(S), prefix=ENCRYPT_TEMP_PREFIX,
                               suffix=TEMP_SUFFIX)
    with os.fdopen(fd, "wb") as f:
        f.write(DATA)
    final = box.project_backups(S) / backup_filename(S, BackupKind.MANUAL)

    publish_signed(box, S, Encrypted(temp, hashlib.sha256(DATA).hexdigest(), len(DATA)),
                   final, info)

    assert [c[:2] for c in calls] == [["check"], ["sign", S]]
    with open_verified(box, S, final.name, TrustOptions()) as v:
        assert (v.name, v.status) == (final.name, "signed")
        assert os.read(v.fd, 1 << 16) == DATA


def test_the_signature_scope_of_the_self_test_is_a_valid_scope() -> None:
    stmt = (f'{{"adopted":false,"box":"{"0" * 26}","created":"2026-12-01T02:00:05Z",'
            f'"name":"{S}-2026-12-01T020005-0a1b2c3d-manual.tar.gz.age",'
            f'"scope":"project:{S}","sha256":"{"a" * 64}",'
            f'"signed_at":"2026-12-01T02:00:05Z","size":1,"v":1}}')
    assert parse_statement(stmt).scope == f"project:{S}"


def test_the_self_test_runs_as_its_own_compose_project() -> None:
    check_compose_project_name(S)
    assert compose_command(S, ["compose.yml"])[:4] == ["docker", "compose", "-p", S]


def test_the_storage_rule_accepts_the_self_test_and_refuses_unsafe_names(
        tmp_path: Path) -> None:
    from boxmunge.paths import validate_storage_project_name
    validate_storage_project_name(S)
    BoxPaths(root=tmp_path).project_backups(S)
    for bad in ("", "..", "a/b", "caddy", "system", "shop-staging", f"{S}-staging", "UPPER"):
        with pytest.raises(InvalidProjectName):
            validate_storage_project_name(bad)


# -- never admitted as a project ------------------------------------------------

def test_no_project_is_admitted_under_the_self_tests_name() -> None:
    with pytest.raises(InvalidProjectName, match="reserved"):
        validate_project_name(S)


def test_project_add_refuses_the_self_tests_name(paths: BoxPaths) -> None:
    from boxmunge.project_registry import add_project, read_registry
    with pytest.raises(ValueError, match="reserved"):
        add_project(S, paths)
    assert S not in read_registry(paths).names


def test_an_uploaded_bundle_for_the_self_tests_name_is_refused(
        paths: BoxPaths, tmp_path: Path) -> None:
    from boxmunge.reception import receive_bundle
    from tests.test_reception import VALID_MANIFEST, _make_bundle
    bundle = _make_bundle(tmp_path, name=S,
                          manifest=VALID_MANIFEST.replace("testapp", S))
    with pytest.raises(ValueError, match="invalid project name.*reserved"):
        receive_bundle(bundle, paths)
    assert not paths.inbox.exists() or not any(paths.inbox.glob(f"{S}-*"))


@pytest.mark.parametrize("command", ["prod-deploy", "project-add", "stage", "backup", "restore"])
def test_commands_naming_a_project_refuse_the_self_tests_name(command: str, capsys) -> None:
    from boxmunge.commands.argv import require_project_name
    with pytest.raises(SystemExit) as e:
        require_project_name(command, S)
    assert e.value.code == 2 and "reserved" in capsys.readouterr().err


def test_staging_is_never_set_up_for_the_self_tests_name() -> None:
    from boxmunge.docker import staging_compose_project
    with pytest.raises(InvalidProjectName):
        staging_compose_project(S)
