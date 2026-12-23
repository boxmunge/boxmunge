# SPDX-License-Identifier: Apache-2.0
"""An identity image is started with the seccomp profiles it ran with, not this release's:
a failed switch puts the old image back on its own profiles, a release rollback does the
same for the image it leaves, and a missing record or file refuses instead of mismatching
(identity.seccomp_record)."""
# ruff: noqa: F811  (the imported fixtures are used by name)
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from boxmunge.identity import host_paths, seccomp, seccomp_record, service
from boxmunge.identity.image_switch import SwitchFailed
from boxmunge.identity.seccomp import ROLES, SeccompError
from tests.identity.test_service import (  # noqa: F401  (fixtures)
    HEALTH, NEW, OLD, FakeDocker, SwitchBackups, _verified, started, switching)

IMAGE = "ghcr.io/boxmunge/niobiumm@"
OLD_SET = {r: b'{"defaultAction": "SCMP_ACT_ERRNO", "old": "%s"}' % r.encode() for r in ROLES}
NEW_SET = {r: b'{"defaultAction": "SCMP_ACT_ERRNO", "new": "%s"}' % r.encode() for r in ROLES}


class Docker(FakeDocker):
    """Runs `image`; a compose file naming a digest in `broken` doesn't come up."""

    def __init__(self, image=None, broken=()):
        super().__init__(image=image)
        self.broken = broken

    def bring_up(self, compose_file):
        text = Path(compose_file).read_text()
        self.calls.append(("up", text))
        if any(digest in text for digest in self.broken):
            raise service.ServiceError("boxmunge-idp-admin is unhealthy")
        self.image = yaml.safe_load(text)["services"]["signer"]["image"]


def _release(monkeypatch, digest, profiles):
    """The release being installed: its pin and its vendored set."""
    monkeypatch.setattr(service, "ensure_image", lambda paths, pin, release: _verified(digest))
    monkeypatch.setattr(seccomp, "role_profiles", lambda **_: profiles)


def _run(paths, docker, *, health=HEALTH):
    return service.start(paths, docker=docker, prepare_host=lambda p: None,
                         backups_factory=lambda p: SwitchBackups(health), progress=lambda t: None)


def _profile_contents(compose_text: str) -> dict[str, bytes]:
    services = yaml.safe_load(compose_text)["services"]
    return {role: Path(services[role]["security_opt"][1].removeprefix("seccomp=")).read_bytes() for role in ROLES}


def _old_runs(paths, monkeypatch, profiles=OLD_SET):
    """A box whose old image was started by its own release."""
    _release(monkeypatch, OLD, profiles)
    docker = Docker()
    _run(paths, docker)
    return Docker(image=IMAGE + OLD)


def test_a_failed_switch_puts_the_old_image_back_on_its_own_profiles(started, switching, monkeypatch):
    docker = _old_runs(started, monkeypatch)
    _release(monkeypatch, NEW, NEW_SET)
    docker.broken = (NEW,)
    with pytest.raises(SwitchFailed, match="runs again"):
        _run(started, docker)
    new_up, old_up = [c[1] for c in docker.calls if c[0] == "up"]
    assert NEW in new_up and _profile_contents(new_up) == NEW_SET
    assert OLD in old_up and _profile_contents(old_up) == OLD_SET
    assert _profile_contents(host_paths.compose_file(started).read_text()) == OLD_SET


def test_a_successful_switch_uses_the_new_releases_profiles(started, switching, monkeypatch):
    docker = _old_runs(started, monkeypatch)
    _release(monkeypatch, NEW, NEW_SET)
    _run(started, docker)
    ups = [c[1] for c in docker.calls if c[0] == "up"]
    assert len(ups) == 1 and _profile_contents(ups[0]) == NEW_SET
    assert list(json.loads((host_paths.identity_root(started) / seccomp_record.RECORD).read_text())) == [OLD, NEW]


def test_a_first_install_has_no_previous_image_to_put_back(started, monkeypatch):
    _release(monkeypatch, NEW, NEW_SET)
    docker = Docker(broken=(NEW,))
    with pytest.raises(service.ServiceError, match="unhealthy"):
        _run(started, docker)
    assert [c[0] for c in docker.calls] == ["up"]


def test_an_interrupted_switch_still_has_the_old_images_profiles(started, switching, monkeypatch):
    """The new image's compose was written, then the process died: the next start (the same
    release trying again) fails on the new image and still puts the old one back on its set."""
    old = _old_runs(started, monkeypatch)
    _release(monkeypatch, NEW, NEW_SET)
    seccomp.install(host_paths.identity_root(started), NEW_SET)
    service._write_compose(started, IMAGE + NEW)            # ...the process dies here
    docker = Docker(image=old.image, broken=(NEW,))
    with pytest.raises(SwitchFailed, match="runs again"):
        _run(started, docker)
    assert _profile_contents([c[1] for c in docker.calls if c[0] == "up"][-1]) == OLD_SET


def test_a_release_rollback_puts_the_image_it_leaves_back_on_that_images_profiles(started, switching, monkeypatch):
    """The old release is installed again; its image doesn't start (here), so the new image,
    which was running, comes back with the profiles it ran with, not the old release's."""
    _old_runs(started, monkeypatch)
    _release(monkeypatch, NEW, NEW_SET)
    docker = Docker(image=IMAGE + OLD)
    _run(started, docker)                                    # the upgrade: NEW runs
    _release(monkeypatch, OLD, OLD_SET)                      # the rollback to the old release
    docker.broken = (OLD,)
    with pytest.raises(SwitchFailed, match="runs again"):
        _run(started, docker)
    assert _profile_contents([c[1] for c in docker.calls if c[0] == "up"][-1]) == NEW_SET


def test_docker_default_is_recalled_as_docker_default(started, switching, monkeypatch):
    docker = _old_runs(started, monkeypatch, profiles={})
    _release(monkeypatch, NEW, NEW_SET)
    docker.broken = (NEW,)
    with pytest.raises(SwitchFailed, match="runs again"):
        _run(started, docker)
    services = yaml.safe_load([c[1] for c in docker.calls if c[0] == "up"][-1])["services"]
    assert all(services[r]["security_opt"] == [seccomp.NO_NEW_PRIVILEGES] for r in ROLES)


def test_an_old_image_without_a_record_is_not_started_on_other_profiles(started, switching, monkeypatch):
    docker = Docker(image=IMAGE + OLD, broken=(NEW,))        # started before profiles were recorded
    _release(monkeypatch, NEW, NEW_SET)
    with pytest.raises(SwitchFailed, match="did not start again.*No record of the seccomp profiles"):
        _run(started, docker)
    assert [c[0] for c in docker.calls if c[0] == "up"] == ["up"]       # only the new image was tried
    assert ("finish", "failed") in switching


def test_an_old_profile_that_is_gone_or_changed_is_refused(started, switching, monkeypatch):
    docker = _old_runs(started, monkeypatch)
    root = host_paths.identity_root(started)
    files = sorted(root.glob("seccomp-signer-*.json"))
    assert len(files) == 1
    files[0].write_bytes(b"{}")
    _release(monkeypatch, NEW, NEW_SET)
    docker.broken = (NEW,)
    with pytest.raises(SwitchFailed, match="has changed since"):
        _run(started, docker)
    files[0].unlink()
    with pytest.raises(SeccompError, match="is missing"):
        seccomp_record.recall(started, OLD)


def test_only_the_two_newest_images_stay_recorded(paths):
    host_paths.identity_root(paths).mkdir(parents=True)
    for digest in ("sha256:a", "sha256:b", "sha256:c", "sha256:d"):
        seccomp_record.remember(paths, digest, {})
    assert _recorded_digests(paths) == ["sha256:c", "sha256:d"]
    assert seccomp_record.recall(paths, "sha256:d") == {}
    with pytest.raises(SeccompError, match="No record"):
        seccomp_record.recall(paths, "sha256:a")


def _recorded_digests(paths):
    return list(json.loads((host_paths.identity_root(paths) / seccomp_record.RECORD).read_text()))


DAMAGED = {"empty": "", "invalid json": "{not json", "not a map": "[1, 2]"}


@pytest.mark.parametrize("text", DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_record_never_blocks_a_start_and_is_replaced(started, monkeypatch, text):
    (host_paths.identity_root(started) / seccomp_record.RECORD).write_text(text)
    warned = []
    from boxmunge.log import log_warning  # noqa: F401  (the name patched below)
    monkeypatch.setattr("boxmunge.log.log_warning", lambda component, message, paths, **kw: warned.append(message))
    _release(monkeypatch, NEW, NEW_SET)
    _run(started, Docker())
    assert _recorded_digests(started) == [NEW]
    assert len(warned) == 1 and "seccomp-by-image.json" in warned[0] and "unprotected" in warned[0]


@pytest.mark.parametrize("text", DAMAGED.values(), ids=DAMAGED)
def test_recall_refuses_a_damaged_record_and_says_what_recovers(started, text):
    (host_paths.identity_root(started) / seccomp_record.RECORD).write_text(text)
    with pytest.raises(SeccompError, match="Deleting the file doesn't bring that image's entry back"):
        seccomp_record.recall(started, OLD)


def test_the_image_being_left_survives_an_interrupted_switch_and_a_later_release(started, switching, monkeypatch):
    """A runs; A->B renders B and dies; a later release renders C, which fails: A is still recalled.
    The from-digest is the image of the containers, A, as long as B never replaced them."""
    docker = _old_runs(started, monkeypatch)                        # A = OLD
    b = "sha256:" + "3" * 64
    _release(monkeypatch, b, NEW_SET)
    seccomp.install(host_paths.identity_root(started), NEW_SET)
    service._write_compose(started, IMAGE + b)                      # A->B rendered, then interrupted
    _release(monkeypatch, NEW, NEW_SET)                             # a later release: C = NEW
    docker.broken = (NEW,)
    with pytest.raises(SwitchFailed, match="runs again"):
        _run(started, docker)
    assert OLD in _recorded_digests(started) and NEW in _recorded_digests(started)
    assert len(_recorded_digests(started)) == 2
    assert _profile_contents([c[1] for c in docker.calls if c[0] == "up"][-1]) == OLD_SET
