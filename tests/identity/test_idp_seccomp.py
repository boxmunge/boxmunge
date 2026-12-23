# SPDX-License-Identifier: Apache-2.0
"""Each identity role's seccomp profile comes from the vendored set for this
pin (identity.seccomp): none vendored is Docker's default, explicitly; a
vendored set is used on amd64, refused loudly when incomplete or of another
commit, and not used on other architectures (measured on amd64 only)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from boxmunge.identity import host_paths, image_check, seccomp, service
from boxmunge.identity.image_check import ImageRefused
from boxmunge.identity.image_pin import load_source
from boxmunge.identity.seccomp import NO_NEW_PRIVILEGES, ROLES, SeccompError, role_profiles, security_opts
from tests.identity.conftest import REAL_BOX_PIN

COMMIT = "d974010" + "0" * 33
IMAGE = "ghcr.io/boxmunge/niobiumm@sha256:" + "2" * 64


def _vendor(directory, *, commit=COMMIT, roles=ROLES, files=ROLES):
    directory.mkdir(exist_ok=True)
    (directory / seccomp.MANIFEST).write_text(json.dumps(
        {"commit": commit, "profiles": {r: f"{r}.json" for r in roles}}))
    for role in files:
        (directory / f"{role}.json").write_text('{"defaultAction": "SCMP_ACT_ERRNO"}')
    return directory


def _profiles(directory, machine="x86_64"):
    return role_profiles(directory=directory, machine=machine, source_commit=lambda: COMMIT)


# deploy/seccomp/<role>.json at the niobiumm commit image_source.json pins.
VENDORED_SHA256 = {
    "signer": "4f2079bc5fa352474c6cf5ca99dbdd8bacece5240472b7cad9182662773ad84a",
    "admin": "48ede4432fa55eae6a93f56e1706e4ab29d8b91f4a2008f08cd8401c573bbda8",
    "front": "621c306909f5de60fa86391f20d3a603b3228c3032e3537917adafd25bb9b03b",
}


def test_the_vendored_profiles_are_of_the_commit_this_release_builds():
    manifest = json.loads((seccomp.DIRECTORY / seccomp.MANIFEST).read_text())
    assert manifest["commit"] == load_source().commit


def test_the_vendored_profiles_are_niobiumms_files_unchanged_and_used_on_amd64():
    profiles = role_profiles(machine="x86_64", source_commit=lambda: load_source().commit)
    assert {r: hashlib.sha256(p).hexdigest() for r, p in profiles.items()} == VENDORED_SHA256
    assert all(json.loads(p)["defaultAction"] == "SCMP_ACT_ERRNO" for p in profiles.values())


@pytest.mark.parametrize("machine", ["x86_64", "amd64"])
def test_vendored_profiles_are_used_on_amd64(tmp_path, machine):
    directory = _vendor(tmp_path / "seccomp")
    assert _profiles(directory, machine) == {r: (directory / f"{r}.json").read_bytes() for r in ROLES}


@pytest.mark.parametrize("machine", ["aarch64", "arm64"])
def test_arm64_keeps_dockers_default_profile(tmp_path, machine):
    directory = _vendor(tmp_path / "seccomp")
    assert _profiles(directory, machine) == {}
    assert security_opts(tmp_path, {}) == {r: [NO_NEW_PRIVILEGES] for r in ROLES}


def test_a_listed_profile_that_is_missing_fails_the_render(tmp_path):
    directory = _vendor(tmp_path / "seccomp", files=("signer", "admin"))
    with pytest.raises(SeccompError, match="front seccomp profile .* is missing"):
        _profiles(directory)


@pytest.mark.parametrize("roles", [("signer", "admin"), ("signer", "admin", "front", "worker")])
def test_a_manifest_without_exactly_the_three_roles_is_refused(tmp_path, roles):
    directory = _vendor(tmp_path / "seccomp", roles=roles, files=roles)
    with pytest.raises(SeccompError, match="is not \\{commit, profiles"):
        _profiles(directory)


def test_profiles_of_another_commit_are_refused(tmp_path):
    directory = _vendor(tmp_path / "seccomp", commit="e" * 40)
    with pytest.raises(SeccompError, match="measured on niobiumm eeeeeeeeeeee.*Re-vendor"):
        _profiles(directory)


def test_an_unreadable_manifest_is_refused(tmp_path):
    directory = tmp_path / "seccomp"
    directory.mkdir()
    (directory / seccomp.MANIFEST).write_text("{")
    with pytest.raises(SeccompError, match="can't be read"):
        _profiles(directory)


def _installed_from(monkeypatch, directory):
    monkeypatch.setattr(seccomp, "DIRECTORY", directory)
    monkeypatch.setattr(seccomp, "_source_commit", lambda: COMMIT)
    monkeypatch.setattr(seccomp.platform, "machine", lambda: "x86_64")


def test_the_written_compose_names_a_root_only_copy_of_each_roles_profile(paths, tmp_path, monkeypatch):
    directory = _vendor(tmp_path / "seccomp")
    _installed_from(monkeypatch, directory)
    host_paths.identity_root(paths).mkdir(parents=True)
    assert service._write_compose(paths, IMAGE)
    services = yaml.safe_load(host_paths.compose_file(paths).read_text())["services"]
    for role in ROLES:
        nnp, profile = services[role]["security_opt"]
        copy = Path(profile.removeprefix("seccomp="))
        assert nnp == NO_NEW_PRIVILEGES and copy.is_absolute()
        assert copy.parent == host_paths.identity_root(paths)
        assert copy.read_bytes() == (directory / f"{role}.json").read_bytes()
        assert copy.stat().st_mode & 0o777 == 0o600


def test_only_a_changed_profile_changes_the_definition_never_the_install_slot(paths, tmp_path, monkeypatch):
    host_paths.identity_root(paths).mkdir(parents=True)
    _installed_from(monkeypatch, _vendor(tmp_path / "env-a"))
    assert service._write_compose(paths, IMAGE)
    other_slot = _vendor(tmp_path / "env-b")
    _installed_from(monkeypatch, other_slot)
    assert not service._write_compose(paths, IMAGE)
    (other_slot / "front.json").write_text('{"defaultAction": "SCMP_ACT_KILL"}')
    assert service._write_compose(paths, IMAGE)


def test_an_install_without_an_image_pin_refuses_to_render(paths, tmp_path, monkeypatch):
    _vendor(tmp_path / "seccomp")
    monkeypatch.setattr(seccomp, "DIRECTORY", tmp_path / "seccomp")
    monkeypatch.setattr(seccomp.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(image_check, "box_pin", REAL_BOX_PIN)
    with pytest.raises(ImageRefused):
        service.render_compose(paths, IMAGE)


def test_a_render_with_an_incomplete_vendored_set_fails_as_a_start_error(paths, tmp_path, monkeypatch):
    directory = _vendor(tmp_path / "seccomp", files=())
    monkeypatch.setattr(seccomp, "DIRECTORY", directory)
    monkeypatch.setattr(seccomp, "_source_commit", lambda: COMMIT)
    monkeypatch.setattr(seccomp.platform, "machine", lambda: "x86_64")
    with pytest.raises(service.start_errors()):
        service.render_compose(paths, IMAGE)


# ---- the commit compared is the deployed image's (the box's effective pin) ----------------------

def _pin(monkeypatch, commit: str, *, local_build: bool):
    from boxmunge.identity import image_check
    from boxmunge.identity.image_pin import IdpPin, ImageSource, load_source
    source = load_source() if commit == "release" else ImageSource("boxmunge/niobiumm", "rehearsal-m4", commit)
    monkeypatch.setattr(image_check, "box_pin", lambda: IdpPin("sha256:" + "4" * 64, source, local_build))
    return source.commit


def test_a_rehearsal_pin_of_another_commit_uses_profiles_measured_on_its_own_commit(tmp_path, monkeypatch):
    commit = _pin(monkeypatch, "1" * 40, local_build=True)
    directory = _vendor(tmp_path / "seccomp", commit=commit)
    assert set(role_profiles(directory=directory, machine="x86_64")) == set(ROLES)
    with pytest.raises(SeccompError, match="image deployed here is built from 111111111111"):
        role_profiles(directory=_vendor(tmp_path / "other", commit=COMMIT), machine="x86_64")


def test_a_release_pin_is_compared_with_image_source(tmp_path, monkeypatch):
    commit = _pin(monkeypatch, "release", local_build=False)
    assert role_profiles(directory=_vendor(tmp_path / "seccomp", commit=commit), machine="x86_64")


def test_a_release_pin_whose_source_is_not_image_source_is_refused(tmp_path, monkeypatch):
    _pin(monkeypatch, "1" * 40, local_build=False)
    with pytest.raises(SeccompError, match="pin names niobiumm 111111111111, but this release builds it"):
        role_profiles(directory=_vendor(tmp_path / "seccomp", commit="1" * 40), machine="x86_64")
