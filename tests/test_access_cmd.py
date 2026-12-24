# SPDX-License-Identifier: Apache-2.0
"""access import-keys | render, for root."""
import pytest

from boxmunge.access import keys_file, migration, store
from boxmunge.commands import access_cmd as cmd
from tests.access_helpers import make_key
from tests.test_access_migration import box, keys, revoke_key  # noqa: F401


@pytest.fixture
def root(box, monkeypatch):  # noqa: F811
    for name in keys_file.SLOTS:
        (box.root / name).mkdir()
    monkeypatch.setattr(keys_file.sys, "prefix", str(box.root / "env-b"))
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: box)
    return box


def fails(args, capsys, code=1):
    with pytest.raises(SystemExit) as caught:
        cmd.cmd_access(args)
    assert caught.value.code == code
    return capsys.readouterr().err


def test_import_keys_enrols_what_the_old_file_adds(root, keys, capsys):  # noqa: F811
    migration.migrate(root)
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")
    cmd.cmd_access(["import-keys"])
    assert "1 owner key" in capsys.readouterr().out
    assert make_key(2).line in root.deploy_keys.read_text() and len(store.load_view(root).access.credentials) == 2


def test_import_keys_does_not_move_a_box(root, capsys):
    assert "next upgrade" in fails(["import-keys"], capsys)
    assert not root.access_file.exists()


def test_render_writes_the_files_again(root, capsys):
    migration.migrate(root)
    root.deploy_keys.write_text("")
    cmd.cmd_access(["render"])
    assert keys_file.out_of_date(root, store.load_view(root)) is None
    revoke_key(root, 1)
    assert "no owner key in force" in fails(["render"], capsys)


@pytest.mark.parametrize("verb", list(cmd.VERBS))
def test_root_only(root, monkeypatch, capsys, verb):
    monkeypatch.setattr(cmd, "running_as_root", lambda: False)
    assert f"sudo boxmunge-server access {verb}" in fails([verb], capsys)


@pytest.mark.parametrize("args", [[], ["add"], ["render", "x"]])
def test_usage(root, capsys, args):
    fails(args, capsys, code=2)
