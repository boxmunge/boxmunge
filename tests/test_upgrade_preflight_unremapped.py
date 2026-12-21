# SPDX-License-Identifier: Apache-2.0
"""0.12.10's shim runs this release's dry run and readiness check against the
standby before its userns migration step. Both must pass on a box that is
not remapped yet: a failed dry run blocklists the release on every box."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from boxmunge import cli
from boxmunge.commands.upgrade_cmd import run_upgrade
from boxmunge.paths import BoxPaths
from boxmunge.readiness_contract import parse
from tests.readiness_helpers import Recorder, add_project, make_box


def _not_consulted(name):
    def refuse(*args, **kwargs):
        raise AssertionError(f"the pre-flight consulted {name} on an unremapped box")
    return refuse


@pytest.fixture
def unremapped(tmp_path: Path, monkeypatch) -> BoxPaths:
    monkeypatch.setattr("boxmunge.docker_run.subprocess.run", Recorder())
    paths = make_box(tmp_path / "bm")
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    add_project(paths, "alpha")
    # What 0.12.10 leaves: no journal, no plugins, no UI, and a daemon that is
    # not remapped (conftest's docker info). The guards for remapped-only
    # features must not be reached.
    assert not paths.userns_journal.exists()
    assert not (paths.config / "plugins.yml").exists()
    assert not (paths.config / "ui-state").exists()
    from boxmunge.userns import offset, requirement
    for module, name in ((requirement, "require_remap_committed"),
                         (requirement, "existing_plugin_offset"),
                         (offset, "required_offset")):
        monkeypatch.setattr(module, name, _not_consulted(name))
    return paths


def test_the_dry_run_passes_before_the_migration(unremapped, capsys) -> None:
    unremapped.upgrade_root.mkdir(mode=0o700)  # root's, with no journal in it
    assert run_upgrade(unremapped, dry_run=True) == 0
    out = capsys.readouterr().out
    assert "alpha: configs render OK" in out and "Nothing was written" in out


def test_the_readiness_check_passes_before_the_migration(unremapped, monkeypatch,
                                                          capsys) -> None:
    # It runs as deploy, which cannot enter root's upgrade-root.
    unremapped.upgrade_root.mkdir(mode=0o000)
    try:
        monkeypatch.setattr(sys, "argv", ["boxmunge", "upgrade-readiness", "--json"])
        with pytest.raises(SystemExit) as exc:
            cli.main()
    finally:
        os.chmod(unremapped.upgrade_root, 0o700)
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["contract"] == 1
    readiness = parse(doc)
    assert exc.value.code == 0 and readiness.result == "pass", out
    assert [p.name for p in readiness.projects] == ["alpha"] and readiness.installed == "0.12.10"
