# SPDX-License-Identifier: Apache-2.0
"""snapshot_trust: the one gate before a snapshot's bytes are used.

Each refusal cause is driven here with a real signature (ssh-keygen), and
each acceptance: this box's key, a retired key, an operator-trusted key,
one run's --trust-key, an adopted snapshot and --allow-unsigned. Tests run
as an ordinary user, who stands in for root (backup_signing_key's tests)."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from boxmunge import backup_signing_key as bk
from boxmunge.snapshot_trust import (
    EXIT_REFUSED, SnapshotRefused, TrustOptions, list_statuses, open_verified, preview, survey,
)
from tests.snapshot_signing_helpers import foreign_key, sign_snapshot, signing_box

P = "myapp"
OLD = f"{P}-2026-11-01T020000-0a1b2c3d-nightly.tar.gz.age"
NEW = f"{P}-2026-12-01T020000-1a2b3c4d-nightly.tar.gz.age"
OTHER_BOX = "7" + "Z" * 25


@pytest.fixture
def box(paths):
    signing_box(paths)
    paths.project_backups(P).mkdir(parents=True)
    return paths


def _snap(paths, name: str = NEW, data: bytes = b"ciphertext", **sign) -> Path:
    """A snapshot and its sidecar; `sign` replaces statement fields or
    names another key (key_path)."""
    (paths.project_backups(P) / name).write_bytes(data)
    return sign_snapshot(paths, P, name, **sign)


def _unsigned(paths, name: str = NEW, data: bytes = b"x") -> None:
    (paths.project_backups(P) / name).write_bytes(data)


def _refused(paths, name: str | None = NEW, options: TrustOptions = TrustOptions(),
             verb: str = "restore") -> SnapshotRefused:
    with pytest.raises(SnapshotRefused) as excinfo:
        with open_verified(paths, P, name, options, verb):
            pass
    return excinfo.value


def _verified(paths, name: str | None = NEW, options: TrustOptions = TrustOptions()):
    with open_verified(paths, P, name, options) as v:
        return v, os.read(v.fd, 1 << 16)


def _trust_in_config(paths, key_text: str) -> None:
    paths.config_file.write_text(paths.config_file.read_text() + (
        f"backup_signing:\n  trusted:\n    - key: {key_text}\n      label: old box\n"))


def _tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()}


# -- accepted ------------------------------------------------------------------

def test_this_boxs_signature_is_accepted_and_the_bytes_read_from_the_start(box) -> None:
    _snap(box)
    v, data = _verified(box)
    assert (v.name, v.status, data) == (NEW, "signed", b"ciphertext")
    assert v.signer.startswith("this box's key SHA256:")
    text = "\n".join(v.describe())
    assert f"box {bk.read_record(box).box}" in text and "Taken 2026-12-01T02:00:05Z" in text


def test_a_retired_key_is_still_trusted_unless_distrusted(box) -> None:
    _snap(box)
    bk.rotate(box, distrust_old=False)
    v, _ = _verified(box)
    assert v.signer.startswith("a retired key of this box")
    bk.rotate(box, distrust_old=True)   # the first key keeps its standing
    assert _verified(box)[0].status == "signed"


def test_a_key_distrusted_at_rotation_is_refused(box) -> None:
    _snap(box)
    bk.rotate(box, distrust_old=True)
    retired = bk.read_record(box).retired[0]
    e = _refused(box)
    assert (e.reason, e.exit_code) == ("unknown-key", EXIT_REFUSED)
    assert "this box's retired key" in e.cause and "no longer trusts" in e.cause
    assert retired.retired_at in e.cause and "--distrust-old" in e.cause
    assert f"restore {P} {NEW} --trust-key {retired.key}" in e.fix
    assert "another box" not in str(e) + e.fix
    v, _ = _verified(box, options=TrustOptions(trust_key=retired.key))
    assert v.signer.startswith("a retired key of this box")


def test_a_key_the_operator_trusts_in_boxmunge_yml_is_accepted(box, tmp_path) -> None:
    key_path, pub = foreign_key(tmp_path / "old-box")
    _snap(box, key_path=key_path, box=OTHER_BOX)
    _trust_in_config(box, pub.text)
    v, _ = _verified(box)
    assert v.signer == f"a key trusted in boxmunge.yml (backup_signing.trusted) {pub.fingerprint}"


def test_trust_key_trusts_another_boxs_key_for_this_run_only(box, tmp_path) -> None:
    key_path, pub = foreign_key(tmp_path / "old-box")
    _snap(box, key_path=key_path, box=OTHER_BOX)
    e = _refused(box)
    assert (e.reason, e.exit_code) == ("unknown-key", EXIT_REFUSED)
    assert pub.fingerprint in e.cause
    assert f"restore {P} {NEW} --trust-key <that key>" in e.fix and "backup-key show" in e.fix
    before = _tree(box.root)
    v, _ = _verified(box, options=TrustOptions(trust_key=pub.text))
    assert v.signer == f"the key given with --trust-key {pub.fingerprint}"
    assert _tree(box.root) == before   # written nowhere: not boxmunge.yml, not the record
    assert _refused(box).reason == "unknown-key"   # the next run does not trust it


def test_trust_key_for_a_different_key_is_refused_naming_both(box, tmp_path) -> None:
    key_path, pub = foreign_key(tmp_path / "old-box")
    _, wrong = foreign_key(tmp_path / "unrelated")
    _snap(box, key_path=key_path, box=OTHER_BOX)
    e = _refused(box, options=TrustOptions(trust_key=wrong.text))
    assert e.reason == "unknown-key"
    assert pub.fingerprint in e.cause and wrong.fingerprint in e.cause


def test_an_adopted_snapshot_is_signed_and_says_it_was_adopted(box) -> None:
    _snap(box, adopted=True, created="2026-12-01T02:00:00Z", signed_at="2026-12-05T10:00:00Z")
    v, _ = _verified(box)
    assert v.status == "adopted"
    assert "Adopted (signed 2026-12-05T10:00:00Z; not signed when taken)." in v.describe()


def test_an_unsigned_snapshot_is_refused_unless_allow_unsigned(box) -> None:
    _unsigned(box)
    e = _refused(box)
    assert (e.reason, e.exit_code) == ("unsigned", EXIT_REFUSED)
    assert f"restore {P} {NEW} --allow-unsigned" in e.fix
    assert f"test-restore {P} {NEW} --allow-unsigned" in _refused(box, verb="test-restore").fix
    v, data = _verified(box, options=TrustOptions(allow_unsigned=True))
    assert (v.status, v.statement, data) == ("unsigned", None, b"x")
    assert v.describe()[0].startswith("UNSIGNED")


def test_allow_unsigned_needs_no_signing_record(box) -> None:
    _unsigned(box)
    box.backup_signing_record.unlink()
    assert _verified(box, options=TrustOptions(allow_unsigned=True))[0].status == "unsigned"


# -- default pick --------------------------------------------------------------

def test_the_default_is_the_newest_signed_time_not_the_newest_mtime(box, capsys) -> None:
    _snap(box, OLD, b"old", created="2026-11-01T02:00:05Z", signed_at="2026-11-01T02:00:05Z")
    _snap(box, NEW, b"new")
    os.utime(box.project_backups(P) / OLD, (2_000_000_000, 2_000_000_000))  # replayed: newest mtime
    assert _verified(box, None)[0].name == NEW
    v, data = _verified(box, OLD)   # named, it is accepted as what it is
    assert data == b"old" and any("Taken 2026-11-01T02:00:05Z" in t for t in v.describe())


def test_unsigned_and_untrusted_are_never_the_default(box, tmp_path, capsys) -> None:
    key_path, _ = foreign_key(tmp_path / "old-box")
    _snap(box, OLD, b"old", created="2026-11-01T02:00:05Z")
    newer = f"{P}-2026-12-02T020000-aaaaaaaa-manual.tar.gz.age"
    _unsigned(box, newer)
    newest = f"{P}-2026-12-03T020000-bbbbbbbb-manual.tar.gz.age"
    _snap(box, newest, b"foreign", key_path=key_path, box=OTHER_BOX,
          created="2026-12-03T02:00:05Z")
    for options in (TrustOptions(), TrustOptions(allow_unsigned=True)):
        assert preview(box, P, None, options).name == OLD
    err = capsys.readouterr().err
    assert f"Passed over {newer}" in err and f"Passed over {newest}" in err


def test_no_trusted_snapshot_at_all_is_refused_naming_the_way_out(box) -> None:
    _unsigned(box)
    e = _refused(box, None, TrustOptions(allow_unsigned=True))
    assert (e.reason, e.exit_code) == ("none-trusted", EXIT_REFUSED)
    assert f"restore {P} <snapshot>" in e.fix


def test_no_snapshots_is_a_plain_failure(box) -> None:
    e = _refused(box, None)
    assert (e.reason, e.exit_code) == ("no-snapshots", 1)


def test_a_snapshot_dated_in_the_future_is_never_the_default(box, capsys) -> None:
    """A trusted key's (or an adopted planted name's) time ahead of the
    clock would otherwise be the pick for good."""
    _snap(box, OLD, b"old", created="2026-11-01T02:00:05Z")
    future = f"{P}-2099-01-01T000000-0f0f0f0f-manual.tar.gz.age"
    _snap(box, future, b"future", created="2099-01-01T00:00:00Z")
    assert preview(box, P, None, TrustOptions()).name == OLD
    assert f"Passed over {future}: dated in the future (2099-01-01T00:00:00Z)" in (
        capsys.readouterr().err)
    assert preview(box, P, future, TrustOptions()).name == future   # by name it is used
    assert list_statuses(box, P, [OLD, future]) == {OLD: "signed", future: "future"}


def test_a_signed_time_that_is_no_real_date_is_refused_not_a_crash(box) -> None:
    _snap(box, created="2026-13-45T99:99:99Z")
    assert _refused(box).reason == "bad-time"
    assert list_statuses(box, P, [NEW]) == {NEW: "invalid"}


# -- always refused --------------------------------------------------------------

@pytest.mark.parametrize("data", [b"cipher", b"ciphertext and more"])
def test_a_truncated_or_extended_snapshot_is_refused(box, data) -> None:
    _snap(box)
    (box.project_backups(P) / NEW).write_bytes(data)
    assert _refused(box).reason == "size-mismatch"


def test_another_projects_backup_put_in_its_place_is_refused(box) -> None:
    """Project B's genuine snapshot and sidecar, renamed as A's."""
    _snap(box, scope="project:other")
    e = _refused(box)
    assert e.reason == "wrong-scope" and "project:other" in e.cause


def test_a_renamed_snapshot_is_refused(box) -> None:
    renamed = NEW.replace("-nightly", "-manual")
    _snap(box)
    (box.project_backups(P) / NEW).rename(box.project_backups(P) / renamed)
    (box.project_backups(P) / f"{NEW}.sig").rename(box.project_backups(P) / f"{renamed}.sig")
    e = _refused(box, renamed)
    assert e.reason == "renamed" and NEW in e.cause


def test_this_boxs_key_on_another_box_id_is_refused(box) -> None:
    _snap(box, box=OTHER_BOX)
    e = _refused(box)
    assert e.reason == "wrong-box" and OTHER_BOX in e.cause


def _edit_sidecar(paths, **fields) -> None:
    sidecar = paths.project_backups(P) / f"{NEW}.sig"
    sidecar.write_text(json.dumps(json.loads(sidecar.read_text()) | fields))


def test_an_unknown_format_version_is_refused(box) -> None:
    _snap(box)
    _edit_sidecar(box, v=2)
    e = _refused(box)
    assert e.reason == "bad-version" and "version 2" in e.cause and "upgrade" in e.cause


def test_a_truncated_signature_is_refused(box) -> None:
    _snap(box)
    sig = json.loads((box.project_backups(P) / f"{NEW}.sig").read_text())["sig"]
    blob = base64.b64decode(sig)
    _edit_sidecar(box, sig=base64.b64encode(blob[:-8]).decode())
    assert _refused(box).reason == "malformed"


def test_a_statement_altered_after_signing_is_refused(box) -> None:
    _snap(box)
    stmt = json.loads((box.project_backups(P) / f"{NEW}.sig").read_text())["statement"]
    _edit_sidecar(box, statement=stmt.replace('"adopted":false', '"adopted":true'))
    assert _refused(box).reason == "bad-signature"


@pytest.mark.parametrize("content, reason", [
    (b"x" * 5000, "oversize"), (b"not json", "malformed"), (b"{}", "bad-version")])
def test_a_broken_sidecar_is_refused(box, content, reason) -> None:
    _snap(box)
    (box.project_backups(P) / f"{NEW}.sig").write_bytes(content)
    assert _refused(box).reason == reason


def test_a_linked_sidecar_or_snapshot_is_refused(box, tmp_path) -> None:
    sidecar = _snap(box)
    real = tmp_path / "elsewhere.sig"
    sidecar.rename(real)
    sidecar.symlink_to(real)
    assert _refused(box).reason == "sidecar-not-plain"
    snap = box.project_backups(P) / NEW
    snap.rename(tmp_path / "elsewhere")
    snap.symlink_to(tmp_path / "elsewhere")
    assert _refused(box).reason == "not-plain-file"


@pytest.mark.parametrize("name", ["../other/myapp-2026-12-01T020000.tar.gz.age",
                                  "other-2026-12-01T020000.tar.gz.age", "myapp-handmade.tar.gz.age",
                                  "myapp-\x1b[31mred\x1b[0m.tar.gz.age"])
def test_a_name_that_is_not_this_projects_snapshot_is_refused(box, name) -> None:
    e = _refused(box, name)
    assert (e.reason, e.exit_code) == ("bad-name", EXIT_REFUSED)
    assert "\x1b" not in str(e)


def test_a_missing_signing_record_is_refused_naming_the_fix(box) -> None:
    _snap(box)
    box.backup_signing_record.unlink()
    e = _refused(box)
    assert e.reason == "no-record" and "sudo boxmunge-server backup-key rotate" in e.fix


def test_bytes_swapped_in_after_verifying_are_never_read(box, tmp_path) -> None:
    """A different file renamed over the name once verified: the descriptor
    still reads the bytes that were hashed."""
    _snap(box)
    with open_verified(box, P, NEW, TrustOptions()) as v:
        swap = box.project_backups(P) / ".swap"
        swap.write_bytes(b"forgedtext")
        swap.rename(box.project_backups(P) / NEW)
        assert os.read(v.fd, 100) == b"ciphertext"


def test_a_trust_key_that_is_not_a_key_is_refused_without_repeating_it() -> None:
    with pytest.raises(ValueError) as excinfo:
        TrustOptions(trust_key="bmsig-ed25519:\x1b]0;evil\x07")
    assert "evil" not in str(excinfo.value) and "backup-key show" in str(excinfo.value)


# -- listings --------------------------------------------------------------------

def test_list_statuses(box, tmp_path) -> None:
    key_path, _ = foreign_key(tmp_path / "old-box")
    names = {"signed": NEW, "adopted": f"{P}-2026-11-02T020000-0b0b0b0b-manual.tar.gz.age",
             "unsigned": f"{P}-2026-11-03T020000-0c0c0c0c-manual.tar.gz.age",
             "untrusted": f"{P}-2026-11-04T020000-0d0d0d0d-manual.tar.gz.age",
             "invalid": f"{P}-2026-11-05T020000-0e0e0e0e-manual.tar.gz.age"}
    _snap(box, names["signed"])
    _snap(box, names["adopted"], adopted=True)
    _unsigned(box, names["unsigned"])
    _snap(box, names["untrusted"], key_path=key_path, box=OTHER_BOX)
    _snap(box, names["invalid"], scope="project:other")
    assert list_statuses(box, P, list(names.values())) == {v: k for k, v in names.items()}
    assert list_statuses(box, P, []) == {}


def test_a_listing_honours_the_runs_trust_key(box, tmp_path) -> None:
    key_path, pub = foreign_key(tmp_path / "old-box")
    _snap(box, key_path=key_path, box=OTHER_BOX)
    assert list_statuses(box, P, [NEW]) == {NEW: "untrusted"}
    assert list_statuses(box, P, [NEW], TrustOptions(trust_key=pub.text)) == {NEW: "signed"}


def test_without_a_signing_record_a_listing_says_unknown_per_row(box) -> None:
    _snap(box)
    _unsigned(box, OLD)
    box.backup_signing_record.unlink()
    assert list_statuses(box, P, [NEW, OLD]) == {NEW: "unknown", OLD: "unsigned"}


def test_a_listing_and_the_pick_check_each_signature_once(box, monkeypatch) -> None:
    from boxmunge import ssh_signing
    _snap(box, OLD, b"old", created="2026-11-01T02:00:05Z")
    _snap(box, NEW, b"new")
    calls: list[int] = []
    real = ssh_signing.verify
    monkeypatch.setattr(ssh_signing, "verify", lambda *a: calls.append(1) or real(*a))
    shown: list[dict] = []
    claim = survey(box, P, [NEW, OLD], TrustOptions(), shown.append)
    assert claim.name == NEW and shown == [{NEW: "signed", OLD: "signed"}]
    assert len(calls) == 2
