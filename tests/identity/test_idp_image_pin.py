# SPDX-License-Identifier: Apache-2.0
"""The identity service image pin a box reads, and the one signer it accepts."""
from __future__ import annotations

import json
import re

import pytest

from boxmunge.identity import image_pin
from boxmunge.supply_chain.verify import VerifyError

DIGEST = "sha256:" + "a" * 64
SOURCE = {"repo": "owner/tungstenn-ng", "tag": "contract-v2.1", "commit": "d" * 40}


def _pin(**changes) -> str:
    doc = {"digest": DIGEST, "source": dict(SOURCE), **changes}
    return json.dumps({k: v for k, v in doc.items() if v is not None})


def test_the_committed_source_pins_a_tag_and_full_commit():
    source = image_pin.load_source()
    assert re.fullmatch(r"[0-9a-f]{40}", source.commit)
    assert source.repo.endswith("/tungstenn-ng") and source.tag


def test_no_pin_is_committed_with_local_build():
    """A rehearsal pin never lands in the tree: the release writes the pin,
    and release.yml's tree gate refuses a tagged tree that holds one."""
    if image_pin.PIN_FILE.exists():
        assert "local_build" not in image_pin.PIN_FILE.read_text()


def test_a_release_pin_parses():
    pin = image_pin.parse_pin(_pin())
    assert pin.digest == DIGEST and not pin.local_build
    assert pin.source == image_pin.ImageSource(**SOURCE)
    assert pin.reference == "ghcr.io/boxmunge/tungstenn-ng@" + DIGEST


def test_render_round_trips_and_never_writes_local_build():
    text = image_pin.render_pin(DIGEST, image_pin.ImageSource(**SOURCE))
    assert "local_build" not in text
    assert image_pin.parse_pin(text) == image_pin.IdpPin(DIGEST, image_pin.ImageSource(**SOURCE))


def test_a_local_build_is_refused_unless_allowed():
    with pytest.raises(image_pin.PinError, match="rehearsal"):
        image_pin.parse_pin(_pin(local_build=True))
    assert image_pin.parse_pin(_pin(local_build=True), allow_local_build=True).local_build


@pytest.mark.parametrize("text", [
    _pin(local_build=False),
    _pin(local_build="yes"),
    _pin(digest="sha256:" + "A" * 64),
    _pin(digest="latest"),
    _pin(extra=1),
    _pin(source={**SOURCE, "commit": "d" * 7}),
    _pin(source={**SOURCE, "tag": "bad tag"}),
    _pin(source={**SOURCE, "extra": "x"}),
    json.dumps({"digest": DIGEST}),
    "[]",
    "not json",
])
def test_malformed_pins_are_refused(text):
    with pytest.raises(image_pin.PinError):
        image_pin.parse_pin(text, allow_local_build=True)


def test_a_missing_pin_names_the_fix(tmp_path):
    with pytest.raises(image_pin.PinError, match="does not pin an identity service image"):
        image_pin.load_pin(tmp_path / "image_pin.json")


def test_the_signer_is_this_release_s_workflow_and_tag_only():
    identity = image_pin.release_identity("0.14.0-rc.2")
    subject = "https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v0.14.0-rc.2"
    assert identity.issuer == "https://token.actions.githubusercontent.com"
    assert identity.source_repository == "boxmunge/boxmunge"
    assert identity.covers("ghcr.io/boxmunge/tungstenn-ng")
    assert not identity.covers("ghcr.io/boxmunge/dashboard-starter")
    assert re.fullmatch(identity.subject_regexp, subject)
    for other in (subject.replace("rc.2", "rc.1"), subject + "x", subject.replace("release.yml", "ci.yml"),
                  subject.replace("boxmunge/boxmunge", "fork/boxmunge")):
        assert not re.fullmatch(identity.subject_regexp, other)


@pytest.mark.parametrize("version", ["0.14", "v0.14.0", "0.14.0-beta", "", "0.14.0\n"])
def test_a_non_release_version_has_no_signer(version):
    with pytest.raises(image_pin.PinError):
        image_pin.release_identity(version)


def test_verify_checks_the_pinned_digest_against_the_release_identity(monkeypatch):
    calls = []
    monkeypatch.setattr("boxmunge.supply_chain.signatures.verify_identity",
                        lambda identity, repository, digest: calls.append((identity, repository, digest)))
    image_pin.verify_signature(image_pin.parse_pin(_pin()), "0.14.0")
    ((identity, repository, digest),) = calls
    assert (repository, digest) == ("ghcr.io/boxmunge/tungstenn-ng", DIGEST)
    assert identity == image_pin.release_identity("0.14.0")


def test_an_unsigned_or_foreign_signed_image_is_refused(monkeypatch):
    def refuse(identity, repository, digest):
        raise VerifyError(f"cosign verify {repository}@{digest} failed (exit 10): no matching signatures")
    monkeypatch.setattr("boxmunge.supply_chain.signatures.verify_identity", refuse)
    with pytest.raises(VerifyError, match="no matching signatures"):
        image_pin.verify_signature(image_pin.parse_pin(_pin()), "0.14.0")
