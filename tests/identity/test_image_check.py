# SPDX-License-Identifier: Apache-2.0
"""The pinned identity service image, checked on the box before it runs."""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from boxmunge.identity import host_paths, image_check
from boxmunge.identity.image_check import ImageRefused, Verified, box_pin, ensure_image, is_rehearsal_box
from boxmunge.identity.image_pin import IDP_IMAGE_REPOSITORY, IdpPin, ImageSource
from boxmunge.supply_chain.verify import VerifyError

DIGEST = "sha256:" + "a" * 64
SOURCE = ImageSource("owner/tungstenn-ng", "contract-v2.1", "d" * 40)
RELEASE_PIN = IdpPin(DIGEST, SOURCE)
LOCAL_PIN = IdpPin(DIGEST, SOURCE, local_build=True)
LABELS = {"tungstenn.contract": "2", "org.opencontainers.image.version": "0.1.0"}


def _pin_file(tmp_path, local=False):
    doc = {"digest": DIGEST, "source": SOURCE.as_dict(), **({"local_build": True} if local else {})}
    path = tmp_path / "image_pin.json"
    path.write_text(json.dumps(doc))
    return path


def _marker(tmp_path, mode=0o644):
    marker = tmp_path / "rehearsal"
    marker.write_text("rehearsal VM\n")
    marker.chmod(mode)
    return marker


def test_a_rehearsal_pin_is_refused_on_a_box_without_the_marker(tmp_path):
    with pytest.raises(ImageRefused, match="Only a rehearsal box runs one"):
        box_pin(pin_file=_pin_file(tmp_path, local=True), marker=tmp_path / "absent")


@pytest.mark.skipif(os.geteuid() == 0, reason="the marker must be root's; tests run unprivileged")
def test_a_marker_not_owned_by_root_does_not_make_a_rehearsal_box(tmp_path):
    assert is_rehearsal_box(_marker(tmp_path)) is False


def test_a_root_owned_marker_nobody_else_can_write_makes_a_rehearsal_box(tmp_path, monkeypatch):
    marker = _marker(tmp_path)
    real = os.lstat
    monkeypatch.setattr(image_check.os, "lstat", lambda p: os.stat_result(
        (*real(p)[:4], 0, *real(p)[5:])) if p == marker else real(p))
    assert is_rehearsal_box(marker) is True
    assert box_pin(pin_file=_pin_file(tmp_path, local=True), marker=marker).local_build
    marker.chmod(0o666)
    assert is_rehearsal_box(marker) is False
    assert not box_pin(pin_file=_pin_file(tmp_path), marker=marker).local_build


class Docker:
    def __init__(self, present=True, labels=LABELS, repo_digests=None, image_id=DIGEST, pull_ok=True):
        self.calls: list[tuple] = []
        self.present, self.labels, self.pull_ok, self.image_id = present, labels, pull_ok, image_id
        self.repo_digests = [f"{IDP_IMAGE_REPOSITORY}@{DIGEST}"] if repo_digests is None else repo_digests

    def __call__(self, *args, timeout=60):
        self.calls.append(args)
        if args[0] == "pull":
            self.present = self.pull_ok
            return subprocess.CompletedProcess(args, 0 if self.pull_ok else 1, "", "denied")
        if not self.present:
            return subprocess.CompletedProcess(args, 1, "", "No such image")
        doc = {"Id": self.image_id, "RepoDigests": self.repo_digests, "Config": {"Labels": self.labels}}
        return subprocess.CompletedProcess(args, 0, json.dumps([doc]), "")


@pytest.fixture
def box(paths, monkeypatch):
    host_paths.identity_root(paths).mkdir(parents=True)
    signed = []
    monkeypatch.setattr("boxmunge.identity.image_pin.verify_signature", lambda pin, v: signed.append((pin, v)))
    return paths, signed


def test_a_release_image_is_pulled_by_digest_labels_checked_and_signature_verified(box, monkeypatch):
    paths, signed = box
    docker = Docker(present=False)
    monkeypatch.setattr(image_check, "_docker", docker)
    verified = ensure_image(paths, RELEASE_PIN, "0.14.0")
    assert verified == Verified(DIGEST, "0.1.0", False)
    assert ("pull", f"{IDP_IMAGE_REPOSITORY}@{DIGEST}") in docker.calls
    assert signed == [(RELEASE_PIN, "0.14.0")]
    assert verified.reference == f"{IDP_IMAGE_REPOSITORY}@{DIGEST}"
    # A later start of the same digest needs no network: no pull, no signature check.
    docker.calls.clear()
    assert ensure_image(paths, RELEASE_PIN, "0.14.0") == verified
    assert [c[0] for c in docker.calls] == ["image"] and len(signed) == 1
    assert (host_paths.service_state_file(paths).stat().st_mode & 0o777) == 0o600


def test_a_wrong_contract_label_is_refused_naming_the_fix(box, monkeypatch):
    monkeypatch.setattr(image_check, "_docker", Docker(labels={**LABELS, "tungstenn.contract": "1"}))
    with pytest.raises(ImageRefused, match="tungstenn.contract='1'.*speaks contract 2.*Install"):
        ensure_image(box[0], RELEASE_PIN, "0.14.0")
    assert not host_paths.service_state_file(box[0]).exists()


def test_an_image_without_a_version_label_is_refused(box, monkeypatch):
    monkeypatch.setattr(image_check, "_docker", Docker(labels={"tungstenn.contract": "2"}))
    with pytest.raises(ImageRefused, match="no org.opencontainers.image.version label"):
        ensure_image(box[0], RELEASE_PIN, "0.14.0")


def test_an_image_held_under_another_digest_is_refused(box, monkeypatch):
    monkeypatch.setattr(image_check, "_docker", Docker(repo_digests=[f"{IDP_IMAGE_REPOSITORY}@sha256:{'b' * 64}"]))
    with pytest.raises(ImageRefused, match="does not carry that digest"):
        ensure_image(box[0], RELEASE_PIN, "0.14.0")


def test_a_failed_pull_names_the_network(box, monkeypatch):
    monkeypatch.setattr(image_check, "_docker", Docker(present=False, pull_ok=False))
    with pytest.raises(ImageRefused, match="could not be pulled.*network"):
        ensure_image(box[0], RELEASE_PIN, "0.14.0")


def test_a_wrong_signature_is_refused_and_nothing_recorded(box, monkeypatch):
    paths, _ = box
    monkeypatch.setattr(image_check, "_docker", Docker())

    def unsigned(pin, version):
        raise VerifyError("no matching signatures")
    monkeypatch.setattr("boxmunge.identity.image_pin.verify_signature", unsigned)
    with pytest.raises(ImageRefused, match="does not carry boxmunge 0.14.0's release signature"):
        ensure_image(paths, RELEASE_PIN, "0.14.0")
    assert not host_paths.service_state_file(paths).exists()


def test_a_rehearsal_image_is_used_by_id_without_a_pull_or_signature(box, monkeypatch):
    paths, signed = box
    docker = Docker()
    monkeypatch.setattr(image_check, "_docker", docker)
    verified = ensure_image(paths, LOCAL_PIN, "0.14.0")
    assert verified.reference == DIGEST and verified.local_build
    assert signed == [] and not any(c[0] == "pull" for c in docker.calls)


def test_a_missing_rehearsal_image_is_never_pulled(box, monkeypatch):
    docker = Docker(present=False)
    monkeypatch.setattr(image_check, "_docker", docker)
    with pytest.raises(ImageRefused, match="not in this box's image store"):
        ensure_image(box[0], LOCAL_PIN, "0.14.0")
    assert not any(c[0] == "pull" for c in docker.calls)


def test_the_last_four_checked_digests_are_kept_so_a_rollback_needs_no_network(box, monkeypatch):
    paths, signed = box
    digests = ["sha256:" + c * 64 for c in "123456"]
    for d in digests:
        docker = Docker(repo_digests=[f"{IDP_IMAGE_REPOSITORY}@{d}"])
        monkeypatch.setattr(image_check, "_docker", docker)
        ensure_image(paths, IdpPin(d, SOURCE), "0.14.0")
    assert [v.digest for v in image_check.read_verified(paths)] == digests[-image_check.VERIFIED_KEEP:]
    signed.clear()
    monkeypatch.setattr(image_check, "_docker", Docker(repo_digests=[f"{IDP_IMAGE_REPOSITORY}@{digests[-2]}"]))
    ensure_image(paths, IdpPin(digests[-2], SOURCE), "0.14.0")      # back to the previous pin
    assert signed == []
    assert image_check.verified_for(paths, digests[0]) is None


def test_only_the_new_digest_gets_a_new_check_time(box, monkeypatch):
    paths, _ = box
    a, b = "sha256:" + "1" * 64, "sha256:" + "2" * 64
    for d in (a, b):
        monkeypatch.setattr(image_check, "_docker", Docker(repo_digests=[f"{IDP_IMAGE_REPOSITORY}@{d}"]))
        if d == b:
            monkeypatch.setattr(image_check, "datetime", type("Later", (), {
                "now": staticmethod(lambda tz: __import__("datetime").datetime(2030, 1, 1, tzinfo=tz))}))
        ensure_image(paths, IdpPin(d, SOURCE), "0.14.0")
    rows = json.loads(host_paths.service_state_file(paths).read_text())["verified"]
    assert rows[0]["digest"] == a and not rows[0]["verified_at"].startswith("2030")
    assert rows[1]["digest"] == b and rows[1]["verified_at"].startswith("2030")
