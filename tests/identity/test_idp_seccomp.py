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

from boxmunge.identity import seccomp, service
from boxmunge.identity.image_pin import load_source
from boxmunge.identity.seccomp import NO_NEW_PRIVILEGES, ROLES, SeccompError, security_opts

COMMIT = "d974010" + "0" * 33
IMAGE = "ghcr.io/boxmunge/niobiumm@sha256:" + "2" * 64


def _vendor(directory, *, commit=COMMIT, roles=ROLES, files=ROLES):
    directory.mkdir(exist_ok=True)
    (directory / seccomp.MANIFEST).write_text(json.dumps(
        {"commit": commit, "profiles": {r: f"{r}.json" for r in roles}}))
    for role in files:
        (directory / f"{role}.json").write_text('{"defaultAction": "SCMP_ACT_ERRNO"}')
    return directory


def _opts(directory, machine="x86_64"):
    return security_opts(directory=directory, machine=machine, source_commit=lambda: COMMIT)


# deploy/seccomp/<role>.json at the niobiumm commit image_source.json pins.
VENDORED_SHA256 = {
    "signer": "1d3f71c85293e46ea588dae06a46342d511a7505648d14bf64cf63364807dfd5",
    "admin": "a40ff3f98e007da73bf9c4385c763225e21cf8f3ca70deae60b4ffa520ec58de",
    "front": "d70150666ca2af73c7a872bea89ce76c0ed1b5f9961c4e5daaed9019601c7c89",
}


def test_the_vendored_profiles_are_of_the_commit_this_release_builds():
    manifest = json.loads((seccomp.DIRECTORY / seccomp.MANIFEST).read_text())
    assert manifest["commit"] == load_source().commit


def test_the_vendored_profiles_are_niobiumms_files_unchanged_and_used_on_amd64():
    opts = security_opts(machine="x86_64", source_commit=lambda: load_source().commit)
    for role in ROLES:
        path = Path(opts[role][1].removeprefix("seccomp="))
        assert path.parent == seccomp.DIRECTORY
        assert hashlib.sha256(path.read_bytes()).hexdigest() == VENDORED_SHA256[role]
        assert json.loads(path.read_text())["defaultAction"] == "SCMP_ACT_ERRNO"


@pytest.mark.parametrize("machine", ["x86_64", "amd64"])
def test_vendored_profiles_are_used_on_amd64_by_absolute_host_path(tmp_path, machine):
    directory = _vendor(tmp_path / "seccomp")
    opts = _opts(directory, machine)
    for role in ROLES:
        assert opts[role] == [NO_NEW_PRIVILEGES, f"seccomp={(directory / f'{role}.json').resolve()}"]
        assert opts[role][1].removeprefix("seccomp=").startswith("/")


@pytest.mark.parametrize("machine", ["aarch64", "arm64"])
def test_arm64_keeps_dockers_default_profile(tmp_path, machine):
    directory = _vendor(tmp_path / "seccomp")
    assert _opts(directory, machine) == {r: [NO_NEW_PRIVILEGES] for r in ROLES}


def test_a_listed_profile_that_is_missing_fails_the_render(tmp_path):
    directory = _vendor(tmp_path / "seccomp", files=("signer", "admin"))
    with pytest.raises(SeccompError, match="front seccomp profile .* is missing"):
        _opts(directory)


@pytest.mark.parametrize("roles", [("signer", "admin"), ("signer", "admin", "front", "worker")])
def test_a_manifest_without_exactly_the_three_roles_is_refused(tmp_path, roles):
    directory = _vendor(tmp_path / "seccomp", roles=roles, files=roles)
    with pytest.raises(SeccompError, match="is not \\{commit, profiles"):
        _opts(directory)


def test_profiles_of_another_commit_are_refused(tmp_path):
    directory = _vendor(tmp_path / "seccomp", commit="e" * 40)
    with pytest.raises(SeccompError, match="measured on niobiumm eeeeeeeeeeee.*Re-vendor"):
        _opts(directory)


def test_an_unreadable_manifest_is_refused(tmp_path):
    directory = tmp_path / "seccomp"
    directory.mkdir()
    (directory / seccomp.MANIFEST).write_text("{")
    with pytest.raises(SeccompError, match="can't be read"):
        _opts(directory)


def test_the_rendered_compose_carries_each_roles_profile(paths, tmp_path, monkeypatch):
    directory = _vendor(tmp_path / "seccomp")
    monkeypatch.setattr(seccomp, "DIRECTORY", directory)
    monkeypatch.setattr(seccomp, "_source_commit", lambda: COMMIT)
    monkeypatch.setattr(seccomp.platform, "machine", lambda: "x86_64")
    services = yaml.safe_load(service.render_compose(paths, IMAGE))["services"]
    for role in ROLES:
        assert services[role]["security_opt"] == [NO_NEW_PRIVILEGES, f"seccomp={directory.resolve()}/{role}.json"]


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
    opts = security_opts(directory=directory, machine="x86_64")
    assert opts["front"][1] == f"seccomp={(directory / 'front.json').resolve()}"
    with pytest.raises(SeccompError, match="image deployed here is built from 111111111111"):
        security_opts(directory=_vendor(tmp_path / "other", commit=COMMIT), machine="x86_64")


def test_a_release_pin_is_compared_with_image_source(tmp_path, monkeypatch):
    commit = _pin(monkeypatch, "release", local_build=False)
    assert security_opts(directory=_vendor(tmp_path / "seccomp", commit=commit), machine="x86_64")


def test_a_release_pin_whose_source_is_not_image_source_is_refused(tmp_path, monkeypatch):
    _pin(monkeypatch, "1" * 40, local_build=False)
    with pytest.raises(SeccompError, match="pin names niobiumm 111111111111, but this release builds it"):
        security_opts(directory=_vendor(tmp_path / "seccomp", commit="1" * 40), machine="x86_64")
