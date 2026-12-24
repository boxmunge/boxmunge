# SPDX-License-Identifier: Apache-2.0
"""access import-keys | render, for root."""
import re

import pytest

from boxmunge.access import keys_file, migration, store
from boxmunge.commands import access_cmd as cmd, access_verify_cmd
from tests.access_helpers import make_key
from tests.access_p5_helpers import audit_lines
from tests.test_access_migration import box, keys, revoke_key  # noqa: F401


@pytest.fixture
def root(box, monkeypatch):  # noqa: F811
    for name in keys_file.SLOTS:
        (box.root / name).mkdir()
    monkeypatch.setattr(keys_file.sys, "prefix", str(box.root / "env-b"))
    monkeypatch.setattr(access_verify_cmd, "running_as_root", lambda: True)
    for name in ("caller", "session"):
        monkeypatch.setattr(f"boxmunge.access.{name}.running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: box)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *args, **options: None)
    box.audit_log.parent.mkdir(parents=True, exist_ok=True)
    box.audit_log.touch()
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


    row = audit_lines(root, "access.import_keys")[-1]
    assert row["outcome"] == "succeeded" and len(row["params"]["ids"]) == 1


def test_an_import_whose_keys_were_not_written_names_them_in_the_audit_log(root, keys, capsys, monkeypatch):  # noqa: F811
    migration.migrate(root)
    keys.write_text(f"{make_key(1).line} laptop\n{make_key(2).line} desk\n")

    def broken(*args):
        raise OSError("disk full")
    monkeypatch.setattr(keys_file, "render", broken)
    assert "disk full" in fails(["import-keys"], capsys)
    row = audit_lines(root, "access.import_keys")[-1]
    assert row["outcome"] == "failed" and row["params"]["ids"][0] in store.load_view(root).access.credentials


def test_add_and_revoke_change_the_file_sshd_reads_for_project_keys(root, capsys):
    migration.migrate(root)
    file, owners = root.root / "env-b" / keys_file.PROJECT_KEYS, root.deploy_keys.read_bytes()
    cmd.cmd_access(["add", "blog", "--label", "ci", "--public-key", make_key(2).line])
    key = re.search(r"cr_\w+", capsys.readouterr().out)[0]
    assert f"{make_key(2).line} {key}" in file.read_text()
    cmd.cmd_access(["revoke", key])
    assert make_key(2).line not in file.read_text() and root.deploy_keys.read_bytes() == owners
    assert keys_file.out_of_date(root, store.load_view(root)) is None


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


@pytest.mark.parametrize("verb", ["import-keys", "render"])
def test_root_only(root, monkeypatch, capsys, verb):
    monkeypatch.setattr(access_verify_cmd, "running_as_root", lambda: False)
    assert f"sudo boxmunge-server access {verb}" in fails([verb], capsys)


@pytest.mark.parametrize("args", [[], ["render", "x"], ["import-keys", "x"]])
def test_usage(root, capsys, args):
    fails(args, capsys, code=2)
