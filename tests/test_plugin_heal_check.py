# SPDX-License-Identifier: Apache-2.0
"""Heal names a reinstall the install command accepts, tells a missing image
apart from a Docker that cannot answer, and one plugin's failed check never
stops heal for the others."""
import copy
import shlex
import subprocess
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from boxmunge import bounded_run
from boxmunge.plugin_backend import DockerPluginBackend, ImageCheckError
from boxmunge.plugin_heal_check import record_problem
from boxmunge.supply_chain.verify import Identity
from tests.test_plugin_lifecycle import install, manager  # noqa: F401 (fixture)

GITHUB = Identity("https://token.actions.githubusercontent.com",
                  r"^https://github\.com/owner/dashboard/\.github/workflows/publish\.yml"
                  r"@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$",
                  "ghcr.io/owner/dashboard", "owner/dashboard")
OTHER = Identity("https://issuer.example.com", r"^ci@example\.com$", "registry.example.com/plugins/dashboard")


def entry(publisher):
    return {"release": {"version": "1.2.3", "publisher": asdict(publisher),
                        "image": publisher.match_prefix + "@sha256:" + "a" * 64}}


@pytest.mark.parametrize("publisher,expected", [
    (GITHUB, "sudo boxmunge-server plugin install ghcr.io/owner/dashboard --version 1.2.3 "
             "--publisher-issuer https://token.actions.githubusercontent.com --publisher-subject "
             r"'^https://github\.com/owner/dashboard/\.github/workflows/publish\.yml"
             r"@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$' --publisher-repository owner/dashboard"),
    (OTHER, "sudo boxmunge-server plugin install registry.example.com/plugins/dashboard --version 1.2.3 "
            r"--publisher-issuer https://issuer.example.com --publisher-subject '^ci@example\.com$'"),
], ids=["github", "other-issuer"])
def test_a_missing_image_names_the_full_reinstall_of_the_stored_pin(publisher, expected):
    problem = record_problem("dashboard", entry(publisher), lambda image: False)
    assert f"Run `{expected}` over SSH" in problem
    # Through a shell, the command reproduces the stored pin exactly.
    argv = shlex.split(expected)
    options = dict(zip(argv[5::2], argv[6::2]))
    assert Identity(options["--publisher-issuer"], options["--publisher-subject"], argv[4],
                    options.get("--publisher-repository")) == publisher
    assert options["--version"] == "1.2.3"


def test_a_record_without_a_version_is_unreadable():
    record = entry(OTHER)
    del record["release"]["version"]
    assert "release record is unreadable" in record_problem("dashboard", record, lambda image: True)


def _inspect(monkeypatch, returncode=1, stderr="", timeout=False):
    def run(cmd, **kwargs):
        if timeout:
            raise subprocess.TimeoutExpired(cmd, 60)
        return SimpleNamespace(returncode=returncode, stderr=stderr)
    monkeypatch.setattr(bounded_run, "run_bounded", run)
    return lambda: DockerPluginBackend.image_present(None, OTHER.match_prefix + "@sha256:" + "a" * 64)


def test_only_a_definite_not_found_means_the_image_is_missing(monkeypatch):
    assert _inspect(monkeypatch, stderr="Error response from daemon: No such image: x")() is False
    assert _inspect(monkeypatch, returncode=0)() is True


@pytest.mark.parametrize("kwargs,detail", [
    ({"stderr": "Cannot connect to the Docker daemon at unix:///var/run/docker.sock."}, "Cannot connect"),
    ({"timeout": True}, "took over 60s"),
    ({"returncode": 125, "stderr": ""}, "exited 125: (no stderr)"),
])
def test_a_docker_that_cannot_answer_is_not_reported_as_a_missing_image(monkeypatch, kwargs, detail):
    with pytest.raises(ImageCheckError, match="Docker (could not check|timed out checking) the image") as raised:
        _inspect(monkeypatch, **kwargs)()
    assert detail in str(raised.value)


def test_a_failed_image_check_skips_that_plugin_and_heals_the_next(manager, monkeypatch):  # noqa: F811
    install(manager)
    entries = manager.store.entries()
    other = copy.deepcopy(entries["dashboard"])
    other.update(host="other.example.com", uid=62002)
    other["release"]["image"] = other["release"]["image"].rsplit("@", 1)[0] + "@sha256:" + "b" * 64
    entries["other"] = other
    manager.store.write(entries)
    def image_present(image):
        if image.endswith("a" * 64):
            raise ImageCheckError("Docker could not check the image: Cannot connect")
        return True
    monkeypatch.setattr(manager.backend, "image_present", image_present)
    provisioned = []
    monkeypatch.setattr(manager.backend, "provision", lambda name, *args: provisioned.append(name))
    (problem,) = manager.heal()
    assert problem.startswith("Plugin dashboard was skipped: its record or image could not be checked")
    assert "Docker could not check the image: Cannot connect" in problem
    assert "not on this box" not in problem
    assert provisioned == ["other"]
