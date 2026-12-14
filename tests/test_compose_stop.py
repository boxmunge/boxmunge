# SPDX-License-Identifier: Apache-2.0
"""Platform stops reset lifecycle hooks without reading service names from files."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from boxmunge import compose_stop as stops, docker
from boxmunge.docker_run import DockerError

FIRST, SECOND = "a" * 64, "b" * 64


@pytest.fixture
def engine(monkeypatch):
    class Engine:
        listing = f"{FIRST}\tweb\n{SECOND}\tdb\n"
        compose_error = None
        fail_stop = False

        def __init__(self):
            self.calls = []
            self.overlays = []

        def run(self, cmd, **kwargs):
            self.calls.append((cmd, kwargs))
            if cmd[:2] == ["docker", "ps"]:
                assert "--no-trunc" in cmd and "-a" in cmd
                assert docker.compose_project_filter("shop") == cmd[4:6]
                output = self.listing if cmd[-1] != "{{.ID}}" else f"{FIRST}\n{SECOND}\n"
                return subprocess.CompletedProcess(cmd, 0, output, "")
            if cmd[:2] == ["docker", "compose"]:
                files = [Path(cmd[i + 1]) for i, word in enumerate(cmd) if word == "-f"]
                overlay = files[-1]
                assert stat.S_IMODE(overlay.parent.stat().st_mode) == 0o700
                assert stat.S_IMODE(overlay.stat().st_mode) == 0o600
                assert overlay.stat().st_uid == os.geteuid()
                self.overlays.append((overlay, overlay.read_text()))
                if self.compose_error:
                    raise self.compose_error
            if cmd[:2] == ["docker", "stop"] and self.fail_stop:
                raise DockerError("stop unavailable")
            return subprocess.CompletedProcess(cmd, 0, "", "")

    fake = Engine()
    monkeypatch.setattr(stops, "_run", fake.run)
    monkeypatch.setattr(docker, "_run", fake.run)
    return fake


@pytest.mark.parametrize("operation", ["stop", "down"])
def test_stop_uses_labels_and_a_private_last_overlay(operation, engine, tmp_path):
    # The current file adds hooks and no longer declares the db container.
    (tmp_path / "compose.yml").write_text(
        "services:\n  web:\n    image: example\n"
        "    pre_stop: [{command: /bin/true, privileged: true, user: root}]\n"
        "  new: {image: example}\n")
    getattr(stops, f"compose_{operation}")(tmp_path, project_name="shop")
    cmd, kwargs = engine.calls[-1]
    assert cmd[:6] == ["docker", "compose", "-p", "shop", "-f", "compose.yml"]
    assert cmd[6:8] == ["-f", str(engine.overlays[0][0])]
    assert cmd[8:] == (["down"] if operation == "down" else ["stop", "-t", "15"])
    assert kwargs["cwd"] == tmp_path
    overlay, text = engine.overlays[0]
    assert text.count("pre_stop: !reset []") == 2
    assert text.count("post_start: !reset []") == 2
    assert set(yaml.compose(text).value[0][1].value[i][0].value for i in range(2)) == {"web", "db"}
    assert not overlay.parent.exists()


def test_stop_preserves_target_files_directory_environment_and_timeout(engine, tmp_path):
    files = ["compose.yml", "compose.boxmunge.yml", "slot.yml"]
    stops.compose_stop(tmp_path, files, project_name="shop",
                       project_directory=tmp_path / "live", env_file=tmp_path / ".env", timeout=7)
    cmd = engine.calls[-1][0]
    assert cmd[:8] == ["docker", "compose", "-p", "shop", "--project-directory",
                       str(tmp_path / "live"), "--env-file", str(tmp_path / ".env")]
    assert cmd[8:14] == ["-f", "compose.yml", "-f", "compose.boxmunge.yml", "-f", "slot.yml"]
    assert cmd[-3:] == ["stop", "-t", "7"]
    assert files == ["compose.yml", "compose.boxmunge.yml", "slot.yml"]


def test_down_can_remove_volumes_and_orphans(engine, tmp_path):
    stops.compose_down(tmp_path, project_name="shop", remove_volumes=True, remove_orphans=True)
    assert engine.calls[-1][0][-3:] == ["down", "-v", "--remove-orphans"]


def test_no_containers_still_runs_down_for_network_cleanup(engine, tmp_path):
    engine.listing = ""
    stops.compose_down(tmp_path, project_name="shop")
    assert engine.calls[-1][0][-1] == "down"
    assert engine.overlays[0][1] == "services: {}\n"


def test_service_labels_are_quoted_as_single_yaml_keys(engine, tmp_path):
    service = 'web: "quoted" ${NAME}'
    engine.listing = f"{FIRST}\t{service}\n"
    stops.compose_stop(tmp_path, project_name="shop")
    mapping = yaml.compose(engine.overlays[0][1]).value[0][1]
    assert mapping.value[0][0].value == service.replace("$", "$$")


@pytest.mark.parametrize("operation", ["stop", "down"])
@pytest.mark.parametrize("failure", ["listing", "labels", "scratch", "write", "compose", "cleanup"])
def test_failures_stop_all_containers_directly_and_report_the_cause(
        operation, failure, engine, tmp_path, monkeypatch):
    if failure == "listing":
        real_run = engine.run

        def run(cmd, **kwargs):
            if cmd[-1] == stops._FORMAT:
                engine.calls.append((cmd, kwargs))
                raise DockerError("listing unavailable")
            return real_run(cmd, **kwargs)
        monkeypatch.setattr(stops, "_run", run)
    elif failure == "labels":
        engine.listing = f"{FIRST}\t\n"
    elif failure in {"scratch", "write"}:
        def refuse(*args, **kwargs):
            raise OSError(f"{failure} unavailable")
        if failure == "scratch":
            monkeypatch.setattr(stops.tempfile, "TemporaryDirectory", refuse)
        else:
            monkeypatch.setattr(stops, "_overlay", refuse)
    elif failure == "compose":
        engine.compose_error = DockerError("compose unavailable")
    else:
        real_scratch = stops.tempfile.TemporaryDirectory

        class Scratch(real_scratch):
            def __exit__(self, *args):
                super().__exit__(*args)
                raise OSError("cleanup unavailable")
        monkeypatch.setattr(stops.tempfile, "TemporaryDirectory", Scratch)

    with pytest.raises(DockerError) as raised:
        getattr(stops, f"compose_{operation}")(tmp_path, project_name="shop")
    message = str(raised.value)
    assert f"Guarded Compose {operation} failed:" in message
    assert "direct container stop completed" in message
    assert "Repair the reported cause and retry" in message
    cause = "repair the project's container labels" if failure == "labels" else f"{failure} unavailable"
    assert cause in message
    assert [cmd[-1] for cmd, _ in engine.calls if cmd[:2] == ["docker", "stop"]] == [FIRST, SECOND]
    assert [cmd[-1] for cmd, _ in engine.calls if cmd[:2] == ["docker", "rm"]] == (
        [FIRST, SECOND] if operation == "down" else [])
    assert all(not path.exists() for path, _ in engine.overlays)


def test_direct_down_attempts_each_container_after_an_error(engine, tmp_path):
    engine.compose_error = DockerError("compose unavailable")
    engine.fail_stop = True
    with pytest.raises(DockerError, match=f"stopping {FIRST} failed: stop unavailable"):
        stops.compose_down(tmp_path, project_name="shop", remove_volumes=True)
    assert [cmd[-1] for cmd, _ in engine.calls if cmd[:2] == ["docker", "stop"]] == [FIRST, SECOND]
    assert [cmd for cmd, _ in engine.calls if cmd[:2] == ["docker", "rm"]] == [
        ["docker", "rm", "--force", "--volumes", "--", FIRST],
        ["docker", "rm", "--force", "--volumes", "--", SECOND],
    ]


def test_unreadable_direct_listing_is_reported_without_using_names(engine, tmp_path, monkeypatch):
    engine.listing = "missing labels\n"
    real_run = engine.run

    def run(cmd, **kwargs):
        if cmd[-1] == "{{.ID}}":
            return subprocess.CompletedProcess(cmd, 0, "--option\n", "")
        return real_run(cmd, **kwargs)
    monkeypatch.setattr(stops, "_run", run)
    with pytest.raises(DockerError, match="listing containers for the direct stop failed"):
        stops.compose_down(tmp_path, project_name="shop")
    assert all(cmd[:2] not in (["docker", "stop"], ["docker", "rm"]) for cmd, _ in engine.calls)


def test_interruption_stops_containers_and_keeps_the_interruption(engine, tmp_path):
    engine.compose_error = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt) as raised:
        stops.compose_stop(tmp_path, project_name="shop")
    assert "direct container stop completed" in raised.value.__notes__[0]
    assert [cmd[-1] for cmd, _ in engine.calls if cmd[:2] == ["docker", "stop"]] == [FIRST, SECOND]


def test_invalid_project_name_runs_no_commands(engine, tmp_path):
    with pytest.raises(ValueError):
        stops.compose_down(tmp_path, project_name="../other")
    assert engine.calls == []
