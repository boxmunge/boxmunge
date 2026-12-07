# SPDX-License-Identifier: Apache-2.0
"""The signing key and its public record (backup_signing_key): made once,
read only through checked descriptors, never repaired by guesswork.

Tests run as an ordinary user, who stands in for root: "root's" is "the
reader's own", as the code compares owners with the effective uid."""
from __future__ import annotations

import json
import os
import stat

import pytest

from boxmunge import backup_signing_key as bk
from boxmunge import ssh_signing
from boxmunge.backup_signing import ULID, parse_key_text, public_from_ssh_blob
from boxmunge.config import ConfigError


@pytest.fixture
def box(paths):
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    return paths


def _foreign_key(tmp_path) -> str:
    """Another box's key, as text."""
    ssh_signing.generate(tmp_path / "foreign")
    blob = ssh_signing.private_key_public_blob((tmp_path / "foreign").read_bytes())
    return public_from_ssh_blob(blob).text


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_ensure_makes_the_key_and_record_with_their_modes(box) -> None:
    result = bk.ensure(box)
    assert result.created
    assert _mode(box.signing_dir) == 0o700
    assert _mode(box.backup_signing_key) == 0o600
    assert _mode(box.backup_signing_record) == 0o640
    record = json.loads(box.backup_signing_record.read_text())
    assert set(record) == {"v", "box", "public_key", "created", "retired"}   # no label, no host
    assert ULID.fullmatch(record["box"]) and record["retired"] == []
    key, rec = bk.load_signer(box)
    assert key.text == rec.public_key == record["public_key"]
    assert sorted(p.name for p in box.signing_dir.iterdir()) == ["backup-signing.key"]


def test_ensure_is_idempotent(box) -> None:
    first = bk.ensure(box)
    key = box.backup_signing_key.read_bytes()
    second = bk.ensure(box)
    assert not second.created and second.record == first.record
    assert box.backup_signing_key.read_bytes() == key


def test_a_key_without_its_record_is_refused_naming_its_fingerprint(box) -> None:
    bk.ensure(box)
    key = bk.load_private_key(box)
    box.backup_signing_record.unlink()
    with pytest.raises(bk.SigningKeyProblem) as e:
        bk.ensure(box)
    assert key.fingerprint in str(e.value) and "rotate" in e.value.fix
    assert not box.backup_signing_record.exists()


def test_a_record_without_its_key_is_a_lost_key(box) -> None:
    bk.ensure(box)
    box.backup_signing_key.unlink()
    with pytest.raises(bk.SigningKeyProblem, match="lost") as e:
        bk.ensure(box)
    assert "backup-key rotate" in e.value.fix and not box.backup_signing_key.exists()


def test_a_mismatched_key_and_record_are_refused_naming_both(box, tmp_path) -> None:
    bk.ensure(box)
    old = bk.read_record(box)
    key = bk.load_private_key(box)
    box.backup_signing_record.chmod(0o600)
    other = bk.PublicRecord(box=old.box, public_key=_foreign_key(tmp_path),
                            created=old.created, retired=())
    box.backup_signing_record.write_bytes(other.to_json())
    with pytest.raises(bk.SigningKeyProblem) as e:
        bk.ensure(box)
    assert key.fingerprint in str(e.value)
    assert parse_key_text(other.public_key).fingerprint in str(e.value)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_a_key_readable_by_others_is_refused(box, mode) -> None:
    bk.ensure(box)
    box.backup_signing_key.chmod(mode)
    with pytest.raises(bk.SigningKeyProblem, match="mode 0600") as e:
        bk.load_private_key(box)
    assert "chmod 0600" in e.value.fix


@pytest.mark.parametrize("mode", [0o750, 0o705, 0o755])
def test_a_signing_dir_open_to_others_is_refused(box, mode) -> None:
    bk.ensure(box)
    box.signing_dir.chmod(mode)
    with pytest.raises(bk.SigningKeyProblem, match="mode 0700"):
        bk.load_private_key(box)
    with pytest.raises(bk.SigningKeyProblem, match="mode 0700"):
        bk.ensure(box)


def test_a_symlinked_key_is_refused_and_never_followed(box, tmp_path) -> None:
    bk.ensure(box)
    real = tmp_path / "elsewhere.key"
    os.replace(box.backup_signing_key, real)
    box.backup_signing_key.symlink_to(real)
    with pytest.raises(bk.SigningKeyProblem, match="link"):
        bk.load_private_key(box)


def test_a_hardlinked_key_is_refused(box, tmp_path) -> None:
    bk.ensure(box)
    os.link(box.backup_signing_key, tmp_path / "second-name")
    with pytest.raises(bk.SigningKeyProblem, match="link"):
        bk.load_private_key(box)


def test_a_symlinked_signing_dir_is_refused(box, tmp_path) -> None:
    bk.ensure(box)
    real = tmp_path / "signing-real"
    os.replace(box.signing_dir, real)
    box.signing_dir.symlink_to(real)
    with pytest.raises(bk.SigningKeyProblem, match="directory"):
        bk.load_private_key(box)


def test_a_key_owned_by_someone_else_is_refused(box, monkeypatch) -> None:
    bk.ensure(box)
    monkeypatch.setattr(bk.os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(bk.SigningKeyProblem, match="owned by uid"):
        bk.load_private_key(box)


def test_garbage_or_an_oversize_key_is_refused(box) -> None:
    bk.ensure(box)
    box.backup_signing_key.write_bytes(b"-----BEGIN PRIVATE KEY-----\nAAAA\n")
    with pytest.raises(bk.SigningKeyProblem, match="OpenSSH Ed25519"):
        bk.load_private_key(box)
    box.backup_signing_key.write_bytes(b"x" * (bk.KEY_LIMIT + 1))
    with pytest.raises(bk.SigningKeyProblem, match="over"):
        bk.load_private_key(box)


@pytest.mark.parametrize("change", [
    {"v": 2}, {"box": "x"}, {"label": "prod"}, {"public_key": "nope"},
    {"retired": [{"key": "nope", "retired_at": "2026-01-01T00:00:00Z", "distrusted": False}]},
])
def test_a_malformed_record_is_refused(box, change) -> None:
    bk.ensure(box)
    doc = json.loads(box.backup_signing_record.read_text()) | change
    box.backup_signing_record.write_text(json.dumps(doc))
    with pytest.raises(bk.SigningKeyProblem):
        bk.read_record(box)


def test_a_group_writable_record_is_refused(box) -> None:
    bk.ensure(box)
    box.backup_signing_record.chmod(0o660)
    with pytest.raises(bk.SigningKeyProblem, match="0640"):
        bk.read_record(box)


def test_rotate_keeps_the_box_id_and_the_old_key_trusted(box) -> None:
    first = bk.ensure(box).record
    rotated = bk.rotate(box, distrust_old=False)
    assert rotated.box == first.box and rotated.public_key != first.public_key
    assert [(r.key, r.distrusted) for r in rotated.retired] == [(first.public_key, False)]
    assert bk.load_signer(box)[1] == rotated
    trusted = bk.trusted_keys(box, [])
    assert set(trusted) == {first.public_key, rotated.public_key}


def test_rotate_with_distrust_old_drops_the_old_key(box) -> None:
    first = bk.ensure(box).record
    rotated = bk.rotate(box, distrust_old=True)
    assert rotated.retired[0].distrusted
    assert set(bk.trusted_keys(box, [])) == {rotated.public_key}
    assert first.public_key in bk.trusted_keys(box, [first.public_key])


def test_rotate_repairs_a_lost_key(box) -> None:
    first = bk.ensure(box).record
    box.backup_signing_key.unlink()
    rotated = bk.rotate(box, distrust_old=False)
    assert rotated.box == first.box and not bk.ensure(box).created


def test_trusted_keys_add_the_operators_list_and_refuse_a_bad_one(box, tmp_path) -> None:
    bk.ensure(box)
    foreign = _foreign_key(tmp_path)
    box.config_file.write_text(box.config_file.read_text()
                               + f"backup_signing:\n  trusted:\n    - key: {foreign}\n"
                                 f"      label: old box\n")
    assert foreign in bk.trusted_keys(box, [])
    box.config_file.write_text(box.config_file.read_text().replace(foreign, "nope"))
    with pytest.raises(ConfigError, match=r"backup_signing\.trusted\[0\]\.key"):
        bk.trusted_keys(box, [])
