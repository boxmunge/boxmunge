# SPDX-License-Identifier: Apache-2.0
"""A reused project name exposes the root-held access it inherits."""
import os
from unittest.mock import patch

import pytest

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_policy import AccessUnavailable
from boxmunge.plugin_root_flags import RootFlags
from tests.bundle_helpers import place_bundle
from tests.txn_helpers import docker_off


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def retained_entries(paths, scope="myapp"):
    BoxConsent.add(paths, scope, "dashboard", "manage", "root")
    BoxConsent.add(paths, "other", "unrelated", "observe", "root")
    RootFlags.grant_sensitive(paths, "myapp", "metrics", "project.logs")
    RootFlags.grant_sensitive(paths, "other", "unrelated", "security.project")
    RootFlags.set_security(paths, "unrelated", True)


@pytest.mark.parametrize("empty_file", [False, True])
def test_no_retained_entries_has_no_notice(paths, empty_file):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    if empty_file:
        BoxConsent.create_empty(paths)
    assert project_name_reuse_notices(paths, "myapp") == []


def test_notice_names_each_retained_entry_and_remedy(paths):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths)
    lines = project_name_reuse_notices(paths, "myapp")
    assert len(lines) == 2
    assert all("myapp" in line and "plugin access" in line and "revoke" in line for line in lines)
    assert "config/access.yml" in lines[0] and "dashboard" in lines[0] and "manage" in lines[0]
    assert "config/access.yml" in lines[1] and "metrics" in lines[1] and "project.logs" in lines[1]
    assert "unrelated" not in "\n".join(lines)


def test_root_wildcard_access_also_applies_to_reused_name(paths):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths, scope="*")
    lines = project_name_reuse_notices(paths, "myapp")
    assert any("dashboard" in line and "*:" in line for line in lines)


@pytest.mark.parametrize("problem", ["malformed", "symlink"])
def test_unavailable_retained_state_is_not_treated_as_empty(paths, problem):
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    retained_entries(paths)
    file = paths.access_file
    if problem == "malformed":
        file.write_text("{broken")
    else:
        file.rename(file.with_suffix(".real"))
        file.symlink_to(file.with_suffix(".real"))
    with pytest.raises(AccessUnavailable, match="config/access.yml"):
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


def test_unavailable_access_refuses_the_registration_and_names_the_file(paths, capsys):
    """Without it, nobody can tell whether the name would take over a deleted project's access."""
    from boxmunge.commands.project_cmd import cmd_project_add
    from boxmunge.project_registry import is_registered
    retained_entries(paths)
    paths.access_file.write_text("{broken")
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths), pytest.raises(SystemExit) as refused:
        cmd_project_add(["myapp"])
    assert refused.value.code and not is_registered("myapp", paths)
    err = capsys.readouterr().err
    assert "config/access.yml" in err and "sudo boxmunge-server access verify" in err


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
        assert ("config/access.yml" in out and "metrics" in out) is (i == 0)
