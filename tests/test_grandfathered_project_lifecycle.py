# SPDX-License-Identifier: Apache-2.0
"""Registered platform-prefix projects retain the complete operator workflow."""
import hashlib
import os
import subprocess

import pytest
import yaml

from boxmunge import backup_signing, paths as paths_module, service_exec
from boxmunge.commands import backup_cmd, deploy, project_cmd, restore, stage_cmd
from boxmunge.staged_release import load_slot, release_dir, slot_dir
from boxmunge.state import read_state
from tests.bundle_helpers import manifest_text, place_bundle
from tests.fake_system_container import read_fd
from tests.snapshot_signing_helpers import trust_backup_signer
from tests.stage_helpers import V1, V2, staging_docker_off

PROJECT = "boxmunge-web"
DUMP = b"-- grandfathered project database\nCREATE TABLE version (version TEXT);\n"
REAL_RUN = subprocess.run


def _invoke(command, args):
    with pytest.raises(SystemExit) as stopped:
        command(args)
    assert stopped.value.code == 0


def _command_paths(paths, monkeypatch):
    # CLI argument validation also resolves the configured box root.
    monkeypatch.setattr(paths_module, "BoxPaths", lambda: paths)
    for module in (backup_cmd, deploy, project_cmd, restore):
        monkeypatch.setattr(module, "BoxPaths", lambda: paths)


def test_registered_prefix_project_deploys_stages_backs_up_and_restores(
    paths, monkeypatch, system_container, fake_signer,
):
    # This registry predates 0.13; no call to new-project admission seeds it.
    (paths.state / "projects.txt").write_text(PROJECT + "\n")
    _command_paths(paths, monkeypatch)
    manifest = manifest_text(PROJECT, backup="custom")
    place_bundle(paths, PROJECT, V1, files={"manifest.yml": manifest, "VERSION": "production\n"})
    place_bundle(paths, PROJECT, V2, files={"manifest.yml": manifest, "VERSION": "staged\n"})
    paths.backup_key.write_text("# public key: age1test\nAGE-SECRET-KEY-1TEST\n")

    age_calls = []
    def age(command, stdin=None, stdout=None):
        data = read_fd(stdin)
        age_calls.append(command)
        if "--encrypt" in command:
            os.write(stdout, b"test-ciphertext:" + data)
        else:
            assert "--decrypt" in command and data.startswith(b"test-ciphertext:")
            os.write(stdout, data.removeprefix(b"test-ciphertext:"))
        return subprocess.CompletedProcess(command, 0)
    system_container.handler = age

    service_calls = []
    restored = paths.root / "restored.sql"
    def service_process(command, **kwargs):
        assert command[:2] == ["docker", "compose"]
        assert command[command.index("-p") + 1] == PROJECT
        service_calls.append(command[-1])
        if command[-1] == "dump.sh":
            kwargs["stdout"].write(DUMP)
        else:
            assert command[-1] == "restore.sh"
            restored.write_bytes(kwargs["stdin"].read())
        return subprocess.CompletedProcess(command, 0, stdout="", stderr=b"")
    monkeypatch.setattr(service_exec, "run_bounded", service_process)

    def docker_inspect(command, *args, **kwargs):
        if command[:2] == ["docker", "inspect"]:
            assert command[-1] == PROJECT + "-web-1"
            return subprocess.CompletedProcess(command, 0, stdout="running healthy 0", stderr="")
        return REAL_RUN(command, *args, **kwargs)
    monkeypatch.setattr(restore.subprocess, "run", docker_inspect)
    stopped = []
    monkeypatch.setattr(restore, "compose_down", lambda *a, **kw: stopped.append(kw["project_name"]))

    with staging_docker_off() as docker:
        _invoke(deploy.cmd_deploy, [PROJECT, "--ref", V1, "--no-snapshot"])
        assert (paths.project_dir(PROJECT) / "VERSION").read_text() == "production\n"
        assert read_state(paths.project_deploy_state(PROJECT))["current_ref"] == PROJECT + "-" + V1
        assert (paths.project_compose_override(PROJECT)).exists()
        assert PROJECT + "-web:8080" in paths.project_caddy_site(PROJECT).read_text()

        _invoke(stage_cmd.cmd_stage, [PROJECT, "--ref", V2])
        assert load_slot(paths, PROJECT).state == "ready"
        assert (release_dir(slot_dir(paths, PROJECT)) / "VERSION").read_text() == "staged\n"
        assert (paths.project_dir(PROJECT) / "VERSION").read_text() == "production\n"
        assert "staging." + PROJECT + ".example.com" in paths.project_staging_caddy_site(PROJECT).read_text()
        starts = [call.kwargs["project_name"] for call in docker["up"].call_args_list]
        assert PROJECT in starts and PROJECT + "-staging" in starts

        _invoke(backup_cmd.cmd_backup, [PROJECT])
        [snapshot] = backup_cmd.list_snapshots(paths, PROJECT)
        encrypted = b"test-ciphertext:" + DUMP
        assert snapshot.read_bytes() == encrypted
        sidecar = backup_signing.parse_sidecar(snapshot.with_name(snapshot.name + ".sig").read_bytes())
        statement = backup_signing.verify(sidecar, fake_signer.trusted)
        assert statement.scope == "project:" + PROJECT
        assert (statement.name, statement.size, statement.sha256) == (
            snapshot.name, len(encrypted), hashlib.sha256(encrypted).hexdigest(),
        )
        assert fake_signer.signed[-1][0] == PROJECT
        trust_backup_signer(paths, PROJECT)

        _invoke(restore.cmd_restore, [PROJECT, snapshot.name, "--yes", "--no-safety-snapshot"])
        assert restored.read_bytes() == DUMP
        assert service_calls == ["dump.sh", "restore.sh"]
        assert stopped == [PROJECT]
        assert docker["up"].call_args.kwargs["force_recreate"] is True

    assert len(age_calls) == 2
    assert not list(paths.project_backups(PROJECT).glob(".dump-*"))
    assert not paths.restore_scratch.exists() or not list(paths.restore_scratch.iterdir())
    assert yaml.safe_load(paths.project_manifest(PROJECT).read_text())["project"] == PROJECT
    assert (paths.state / "projects.txt").read_text() == PROJECT + "\n"


def test_new_prefix_project_is_still_refused_by_registration_command(paths, monkeypatch, capsys):
    (paths.state / "projects.txt").write_text(PROJECT + "\n")
    _command_paths(paths, monkeypatch)
    with pytest.raises(SystemExit) as refused:
        project_cmd.cmd_project_add(["boxmunge-new"])
    assert refused.value.code == 2
    assert "reserved" in capsys.readouterr().err
    assert (paths.state / "projects.txt").read_text() == PROJECT + "\n"
    assert not (paths.projects / "boxmunge-new").exists()
