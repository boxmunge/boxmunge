# SPDX-License-Identifier: Apache-2.0
"""A reused project name exposes the root-held access it inherits."""
import os
from unittest.mock import patch

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.plugin_policy import AccessUnavailable
from tests.bundle_helpers import place_bundle
from tests.txn_helpers import docker_off


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def retained_entries(paths):
    for name, doc in {
        "plugin-access.yml": {"version": 1, "entries": {
            "myapp": {"dashboard": {"tier": "manage", "origin": "root"}},
            "other": {"unrelated": {"tier": "observe", "origin": "root"}},
        }},
        "plugin-root-flags.yml": {"version": 1, "sensitive": {
            "myapp": {"metrics": ["project.logs"]},
            "other": {"unrelated": ["security.project"]},
        }, "security": ["unrelated"]},
    }.items():
        file = paths.config / name
        file.write_text(yaml.safe_dump(doc))
        file.chmod(0o644)


@pytest.mark.parametrize("empty_file", [False, True])
def test_no_retained_entries_has_no_notice(paths, empty_file):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    if empty_file:
        file = paths.config / "plugin-access.yml"
        file.write_text("version: 1\nentries: {}\n")
        file.chmod(0o644)
    assert project_name_reuse_notices(paths, "myapp") == []


def test_notice_names_each_retained_entry_and_remedy(paths):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths)
    lines = project_name_reuse_notices(paths, "myapp")
    assert len(lines) == 2
    assert all("myapp" in line and "plugin access" in line and "revoke" in line for line in lines)
    assert "plugin-access.yml" in lines[0] and "dashboard" in lines[0] and "manage" in lines[0]
    assert "plugin-root-flags.yml" in lines[1] and "metrics" in lines[1] and "project.logs" in lines[1]
    assert "unrelated" not in "\n".join(lines)


def test_root_wildcard_access_also_applies_to_reused_name(paths):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths)
    file = paths.config / "plugin-access.yml"
    file.write_text(file.read_text().replace("myapp:", "'*':"))
    lines = project_name_reuse_notices(paths, "myapp")
    assert any("dashboard" in line and "*:" in line for line in lines)


@pytest.mark.parametrize("problem", ["malformed", "symlink"])
@pytest.mark.parametrize("name", ["plugin-access.yml", "plugin-root-flags.yml"])
def test_unavailable_retained_state_is_not_treated_as_empty(paths, problem, name):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths)
    file = paths.config / name
    if problem == "malformed":
        file.write_text("{broken")
    else:
        file.rename(file.with_suffix(".real"))
        file.symlink_to(file.with_suffix(".real"))
    with pytest.raises(AccessUnavailable, match=name):
        project_name_reuse_notices(paths, "myapp")


def test_project_add_prints_retained_access_as_note(paths, capsys):
    from boxmunge.commands.project_cmd import cmd_project_add
    retained_entries(paths)
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_add(["myapp"])
    lines = capsys.readouterr().out.splitlines()
    assert any("NOTE:" in line and "dashboard" in line and "plugin access" in line for line in lines)
    assert any("NOTE:" in line and "metrics" in line and "plugin access" in line for line in lines)


def test_project_add_without_entries_prints_no_note(paths, capsys):
    from boxmunge.commands.project_cmd import cmd_project_add
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_add(["myapp"])
    output = capsys.readouterr()
    assert "NOTE:" not in output.out + output.err


def test_unavailable_access_is_reported_without_undoing_registration(paths, capsys):
    from boxmunge.commands.project_cmd import cmd_project_add
    from boxmunge.project_registry import is_registered
    retained_entries(paths)
    (paths.config / "plugin-access.yml").write_text("{broken")
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_add(["myapp"])
    assert is_registered("myapp", paths)
    err = capsys.readouterr().err
    assert "NOTE:" in err and "plugin-access.yml" in err and "plugin access" in err


def test_first_deploy_prints_retained_access_only_once(paths, capsys):
    from boxmunge.commands.deploy import run_deploy
    from boxmunge.project_registry import add_project
    retained_entries(paths)
    add_project("myapp", paths)
    for i, version in enumerate(("2026-10-16T090000000000", "2026-10-16T100000000000")):
        place_bundle(paths, timestamp=version)
        with docker_off():
            assert run_deploy("myapp", paths, ref=version) == 0
        out = capsys.readouterr().out
        assert ("NOTE:" in out and "plugin access" in out and "dashboard" in out) is (i == 0)
        assert ("plugin-root-flags.yml" in out and "metrics" in out) is (i == 0)
