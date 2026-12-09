# SPDX-License-Identifier: Apache-2.0
"""The root backup signer (backup_sign_entry): signs only what deploy could
have produced as a snapshot of the project the file sits in, and nothing a
caller can steer elsewhere.

Tests run unprivileged with euid passed as 0: the test user stands in for
root and, as owner of projects/, for the platform owner (deploy)."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import sys

import pytest

from boxmunge import backup_sign_entry as entry
from boxmunge import ssh_signing
from boxmunge.backup_sign_entry import SignerExit
from boxmunge.backup_signing import (
    parse_sidecar, parse_statement, public_from_ssh_blob, verify,
)
from boxmunge.backup_signing_key import ensure, load_private_key, trusted_keys

P = "myapp"
TEMP = ".encrypt-0123456789ab.tmp"
FINAL = "myapp-2026-12-01T020000-0a1b2c3d-nightly.tar.gz.age"
ME = os.getuid()
DATA = b"age-encryption.org/v1\n" + b"x" * 5000


@pytest.fixture
def box(paths):
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    ensure(paths)
    backups = paths.project_backups(P)
    backups.mkdir(parents=True)
    (backups / TEMP).write_bytes(DATA)
    return paths


def _run(box, capsysbinary, argv, env=None, euid=0):
    rc = entry.run(argv, env or {}, box, euid)
    out, err = capsysbinary.readouterr()
    return rc, out, err.decode()


def _sign(box, capsysbinary, *, project=P, temp=TEMP, final=FINAL, env=None):
    return _run(box, capsysbinary, ["sign", project, temp, final], env=env)


def _refused(result, code, reason):
    rc, out, err = result
    assert rc == code, err
    assert out == b"" and err.startswith(f"boxmunge-backup-sign: {reason}: ")
    assert err.count("\n") == 1, f"stderr carries one line per refusal: {err!r}"


def test_signs_a_temp_with_scope_from_its_directory(box, capsysbinary) -> None:
    rc, out, err = _sign(box, capsysbinary)
    assert (rc, err) == (SignerExit.OK, "")   # nothing on stderr on success
    assert len(out) <= 4096
    stmt = verify(parse_sidecar(out), trusted_keys(box, []))
    assert (stmt.scope, stmt.name, stmt.size) == (f"project:{P}", FINAL, len(DATA))
    assert stmt.sha256 == hashlib.sha256(DATA).hexdigest() and not stmt.adopted
    assert stmt.created == stmt.signed_at
    assert not (box.project_backups(P) / FINAL).exists()   # the signer writes nothing


def test_deploy_through_sudo_may_sign(box, capsysbinary) -> None:
    rc, out, _ = _sign(box, capsysbinary, env={"SUDO_UID": str(ME)})
    assert rc == SignerExit.OK and parse_sidecar(out)


def test_check_prints_the_box_and_fingerprint(box, capsysbinary) -> None:
    rc, out, _ = _run(box, capsysbinary, ["check"], env={"SUDO_UID": str(ME)})
    doc = json.loads(out)
    assert rc == SignerExit.OK and set(doc) == {"box", "fingerprint", "public_key"}


def test_a_project_named_host_still_gets_a_project_scope(box, capsysbinary) -> None:
    backups = box.project_backups("host")
    backups.mkdir(parents=True)
    (backups / TEMP).write_bytes(DATA)
    final = FINAL.replace("myapp", "host")
    rc, out, _ = _sign(box, capsysbinary, project="host", final=final)
    assert rc == SignerExit.OK
    assert parse_statement(parse_sidecar(out).statement).scope == "project:host"


# --- who may ask -------------------------------------------------------------

def test_a_supervisor_through_sudo_may_sign_and_is_logged(box, capsysbinary) -> None:
    """Anyone who can sudo to the signer can be root; deploy only reaches it
    through its exact sudoers entries."""
    rc, out, err = _sign(box, capsysbinary, env={"SUDO_UID": str(ME + 1)})
    assert (rc, err) == (SignerExit.OK, "") and parse_sidecar(out)
    assert f"for sudo (uid {ME + 1})" in box.log_file.read_text()
    rc, out, err = _run(box, capsysbinary, ["check"], env={"SUDO_UID": str(ME + 1)})
    assert (rc, err) == (SignerExit.OK, "")


@pytest.mark.parametrize("value", ["", "abc", "1000 0", "-1", "１０００", "0x0"])
def test_a_sudo_uid_that_is_not_digits_is_refused(box, capsysbinary, value) -> None:
    _refused(_sign(box, capsysbinary, env={"SUDO_UID": value}),
             SignerExit.CALLER_REFUSED, "caller-refused")


def test_not_running_as_root_is_refused(box, capsysbinary) -> None:
    _refused(_run(box, capsysbinary, ["check"], euid=ME or 1000), SignerExit.CALLER_REFUSED,
             "not-root")


def test_sudo_uid_zero_is_root() -> None:
    owner = 40000   # a fixed platform owner: independent of the uid running the tests
    assert entry.caller({"SUDO_UID": "0"}, 0, owner).kind == "root"
    assert entry.caller({}, 0, owner).kind == "root"
    assert entry.caller({"SUDO_UID": str(owner)}, 0, owner) == entry.Caller("deploy", owner)
    assert entry.caller({"SUDO_UID": "40001"}, 0, owner) == entry.Caller("sudo", 40001)


# --- arguments ----------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    [], ["sign"], ["sign", "a", "b"], ["check", "extra"], ["sign", P, TEMP],
    ["sign", P, TEMP, FINAL, "x"], ["adopt", P, FINAL], ["sign", P, TEMP, "myapp-é.tar.gz.age"],
    ["sign", P, "../x", FINAL], ["sign", "p", "../x", "y"], ["sign", P, TEMP, "a/b"],
    ["sign", "p", ".encrypt-000000000000.tmp", "name; id"], ["--help"], ["-h"],
    ["sign", "-p", TEMP, FINAL], ["sign", P, "--", FINAL], ["sign", P, TEMP, "-" + FINAL],
    ["sign", P, ".hidden", FINAL], ["sign", P, ".encrypt-0123.tmp", FINAL],
    ["sign", P, ".dump-0123456789ab.tmp", FINAL], ["sign", P, TEMP, "." + FINAL], ["sign", P, TEMP, "a" * 256],
    ["sign", "My/App", TEMP, FINAL], ["sign", P, ".encrypt-0123456789AB.tmp", FINAL],
])
def test_bad_argv_is_a_usage_error_with_no_side_effects(box, capsysbinary, argv) -> None:
    before = box.log_file.read_text() if box.log_file.exists() else ""
    rc, out, err = _run(box, capsysbinary, argv)
    assert (rc, out) == (SignerExit.USAGE, b"") and err.count("\n") == 1, err
    assert err.startswith(("boxmunge-backup-sign: usage: boxmunge-backup-sign check | ",
                           "boxmunge-backup-sign: usage: an argument is not")), err
    assert (box.log_file.read_text() if box.log_file.exists() else "") == before
    assert sorted(p.name for p in box.project_backups(P).iterdir()) == [TEMP]


@pytest.mark.parametrize("argv", [["--help"], ["-h"], ["help"], ["sign", "--help"]])
def test_help_gets_the_usage_line(box, capsysbinary, argv) -> None:
    rc, out, err = _run(box, capsysbinary, argv)
    assert (rc, out) == (SignerExit.USAGE, b"")
    assert err == ("boxmunge-backup-sign: usage: boxmunge-backup-sign check | "
                   "boxmunge-backup-sign sign <project> <temp-name> <final-name>\n"), err


@pytest.mark.parametrize("project,temp,final,reason", [
    ("MyApp", TEMP, FINAL, "bad-project"),
    (P, "encrypt-0123456789ab.tmp", FINAL, "bad-temp-name"),
    (P, FINAL, FINAL, "bad-temp-name"),
    (P, TEMP, "myapp-2026-12-01T020000-0a1b2c3d-nightly.tar.gz", "bad-final-name"),
    (P, TEMP, "myapp-2026-12-01T020000-0a1b2c3d-weird.tar.gz.age", "bad-final-name"),
    (P, TEMP, "other-2026-12-01T020000-0a1b2c3d-nightly.tar.gz.age", "bad-final-name"),
])
def test_names_are_checked(box, capsysbinary, project, temp, final, reason) -> None:
    _refused(_sign(box, capsysbinary, project=project, temp=temp, final=final),
             SignerExit.REFUSED_INPUT, reason)


def test_a_final_name_already_taken_is_refused(box, capsysbinary) -> None:
    (box.project_backups(P) / FINAL).write_bytes(b"old")
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "final-exists")


def test_another_projects_temp_cannot_be_signed_into_this_projects_scope(box, capsysbinary
                                                                          ) -> None:
    other = box.project_backups("other")
    other.mkdir(parents=True)
    # The temp sits only in myapp's backups/: asking for it as other's finds nothing there.
    _refused(_sign(box, capsysbinary, project="other",
                   final=FINAL.replace("myapp", "other")), SignerExit.REFUSED_INPUT, "no-temp")


# --- the file and its directories --------------------------------------------

def test_a_symlinked_temp_is_refused(box, capsysbinary, tmp_path) -> None:
    temp = box.project_backups(P) / TEMP
    target = tmp_path / "secret"
    target.write_bytes(b"root's secret")
    temp.unlink()
    temp.symlink_to(target)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-file")


def test_a_hardlinked_temp_is_refused(box, capsysbinary, tmp_path) -> None:
    os.link(box.project_backups(P) / TEMP, tmp_path / "other-name")
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-file")


def test_a_fifo_temp_is_refused_without_blocking(box, capsysbinary) -> None:
    temp = box.project_backups(P) / TEMP
    temp.unlink()
    os.mkfifo(temp)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-file")


def test_a_directory_temp_is_refused(box, capsysbinary) -> None:
    temp = box.project_backups(P) / TEMP
    temp.unlink()
    temp.mkdir()
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-file")


def test_a_symlinked_backups_dir_is_refused(box, capsysbinary, tmp_path) -> None:
    backups = box.project_backups(P)
    elsewhere = tmp_path / "elsewhere"
    os.replace(backups, elsewhere)
    backups.symlink_to(elsewhere)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-dir")


def test_a_symlinked_project_dir_is_refused(box, capsysbinary, tmp_path) -> None:
    project = box.project_dir(P)
    elsewhere = tmp_path / "elsewhere"
    os.replace(project, elsewhere)
    project.symlink_to(elsewhere)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "not-plain-dir")


@pytest.mark.parametrize("uid", [ME + 1, 0])
def test_a_temp_not_owned_by_the_platform_owner_is_refused(box, capsysbinary, monkeypatch,
                                                           uid) -> None:
    real = os.fstat

    def fstat(fd: int) -> os.stat_result:
        st = real(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        fields = list(st)
        fields[4] = uid
        return os.stat_result(fields)
    monkeypatch.setattr(entry.os, "fstat", fstat)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "wrong-owner")


def test_an_oversize_temp_is_refused_naming_the_setting(box, capsysbinary) -> None:
    box.config_file.write_text(box.config_file.read_text() + "backup_signing:\n  max_size: 1M\n")
    (box.project_backups(P) / TEMP).write_bytes(b"x" * (1024 * 1024 + 1))
    rc, _out, err = _sign(box, capsysbinary)
    assert rc == SignerExit.REFUSED_INPUT and "backup_signing.max_size" in err


def test_a_wrong_max_size_setting_is_a_config_refusal(box, capsysbinary) -> None:
    box.config_file.write_text(box.config_file.read_text() + "backup_signing:\n  max_size: 1\n")
    _refused(_sign(box, capsysbinary), SignerExit.CONFIG, "config")


def test_hashing_past_the_time_limit_is_refused(box, capsysbinary, monkeypatch) -> None:
    monkeypatch.setattr(entry, "time_limit", lambda size: -1)
    _refused(_sign(box, capsysbinary), SignerExit.TIMEOUT, "timeout")


def test_a_temp_that_changes_size_while_hashed_is_refused(box, capsysbinary, monkeypatch) -> None:
    real = os.fstat

    def fstat(fd: int) -> os.stat_result:
        st = real(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        fields = list(st)
        fields[6] = st.st_size - 10
        return os.stat_result(fields)
    monkeypatch.setattr(entry.os, "fstat", fstat)
    _refused(_sign(box, capsysbinary), SignerExit.REFUSED_INPUT, "changed")


# --- the key -----------------------------------------------------------------

def test_a_key_open_to_others_is_a_key_refusal(box, capsysbinary) -> None:
    box.backup_signing_key.chmod(0o644)
    _refused(_sign(box, capsysbinary), SignerExit.KEY, "key")
    _refused(_run(box, capsysbinary, ["check"]), SignerExit.KEY, "key")


def test_the_signer_never_reads_stdin(box, capsysbinary, monkeypatch) -> None:
    class Untouchable(io.RawIOBase):
        def read(self, *_a):  # type: ignore[override]
            pytest.fail("the signer read stdin")
    monkeypatch.setattr(sys, "stdin", Untouchable())
    rc, _out, _err = _sign(box, capsysbinary)
    assert rc == SignerExit.OK


def test_without_ssh_keygen_nothing_is_signed(box, capsysbinary, monkeypatch) -> None:
    monkeypatch.setattr(ssh_signing.shutil, "which", lambda *_a, **_k: None)
    rc, out, err = _sign(box, capsysbinary)
    assert (rc, out) == (SignerExit.KEY, b"") and "openssh-client" in err


def test_a_key_whose_secret_is_not_its_public_key_signs_nothing(box, capsysbinary,
                                                                tmp_path) -> None:
    """A key file naming another key (in its header and private part alike)
    signs with its own secret: the signer checks its signature first."""
    lines = box.backup_signing_key.read_text().split("\n")
    binary = base64.b64decode("".join(lines[1:-2]))
    mine = load_private_key(box)
    ssh_signing.generate(tmp_path / "other")
    other = public_from_ssh_blob(ssh_signing.private_key_public_blob(
        (tmp_path / "other").read_bytes()))
    body = base64.b64encode(binary.replace(mine.raw, other.raw)).decode()
    box.backup_signing_key.write_text("\n".join(
        [lines[0], *[body[i:i + 70] for i in range(0, len(body), 70)], lines[-2], ""]))
    box.backup_signing_record.write_text(
        box.backup_signing_record.read_text().replace(mine.text, other.text))
    rc, out, err = _sign(box, capsysbinary)
    assert (rc, out) == (SignerExit.KEY, b"") and "does not verify" in err


def test_signs_the_shipped_canary_scope_without_admitting_a_project_name(box, capsysbinary):
    from boxmunge.paths import InvalidProjectName, validate_project_name
    project = "boxmunge-selftest"
    with pytest.raises(InvalidProjectName):
        validate_project_name(project)
    backups = box.project_backups(project)
    backups.mkdir(parents=True)
    (backups / TEMP).write_bytes(DATA)
    final = FINAL.replace(P, project)
    rc, out, err = _sign(box, capsysbinary, project=project, final=final)
    assert (rc, err) == (SignerExit.OK, "")
    assert verify(parse_sidecar(out), trusted_keys(box, [])).scope == "project:" + project
