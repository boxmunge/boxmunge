# SPDX-License-Identifier: Apache-2.0
"""backup-key show / rotate and _backup-key-ensure, and the backup_signing
block of boxmunge.yml (backup_signing_config)."""
from __future__ import annotations

import json

import pytest

from boxmunge.backup_signing_config import DEFAULT_MAX_SIZE, GIB, MIB, signing_settings
from boxmunge.commands import backup_key_cmd as cmd
from boxmunge.config import ConfigError, load_config, read_config

KEY = "bmsig-ed25519:" + "A" * 43


@pytest.fixture
def box(paths, monkeypatch):
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    return paths


def _as_root(monkeypatch, root: bool = True) -> None:
    monkeypatch.setattr(cmd, "running_as_root", lambda: root)


def test_ensure_then_show_gives_the_recovery_lines(box, monkeypatch, capsys) -> None:
    _as_root(monkeypatch)
    cmd.cmd_backup_key_ensure([])
    assert "Backup signing key created" in capsys.readouterr().out
    cmd.cmd_backup_key_ensure([])
    assert "present" in capsys.readouterr().out
    _as_root(monkeypatch, False)
    cmd.cmd_backup_key(["show"])
    out = capsys.readouterr().out
    assert "bmsig-ed25519:" in out and "SHA256:" in out and "ssh-ed25519 " in out
    cmd.cmd_backup_key(["show", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert set(doc) == {"box", "public_key", "fingerprint", "ssh_public_key", "namespace",
                        "created", "retired"}


def test_show_without_a_key_names_the_fix(box, capsys) -> None:
    with pytest.raises(SystemExit):
        cmd.cmd_backup_key(["show"])
    assert "_backup-key-ensure" in capsys.readouterr().err


@pytest.mark.parametrize("call", [lambda: cmd.cmd_backup_key(["rotate"]),
                                  lambda: cmd.cmd_backup_key_ensure([])])
def test_writing_the_key_is_roots(box, monkeypatch, capsys, call) -> None:
    _as_root(monkeypatch, False)
    with pytest.raises(SystemExit):
        call()
    assert "sudo boxmunge-server" in capsys.readouterr().err
    assert not box.signing_dir.exists()


def test_rotate_says_what_happened_to_the_old_key(box, monkeypatch, capsys) -> None:
    _as_root(monkeypatch)
    cmd.cmd_backup_key_ensure([])
    capsys.readouterr()
    cmd.cmd_backup_key(["rotate", "--distrust-old"])
    out = capsys.readouterr().out
    assert "distrusted" in out and "backup-all" in out


@pytest.mark.parametrize("args", [["rotate", "--json"], ["show", "--distrust-old"], ["list"]])
def test_unknown_forms_are_usage_errors(box, args) -> None:
    with pytest.raises(SystemExit) as e:
        cmd.cmd_backup_key(args)
    assert e.value.code == 2


# --- the backup_signing block ------------------------------------------------

def _config(box, block: str) -> None:
    box.config_file.write_text(box.config_file.read_text() + block)


def test_no_block_means_no_trusted_keys_and_the_default_cap(box) -> None:
    settings = signing_settings(load_config(box, strict=True))
    assert settings.trusted == () and settings.max_size == DEFAULT_MAX_SIZE


def test_a_valid_block_is_read(box) -> None:
    _config(box, f"backup_signing:\n  trusted:\n    - key: {KEY}\n      label: old box\n"
                 f"    - key: {KEY}\n  max_size: 500M\n")
    settings = signing_settings(load_config(box, strict=True))
    assert [t.label for t in settings.trusted] == ["old box", ""]
    assert settings.max_size == 500 * MIB


@pytest.mark.parametrize("block,setting", [
    ("backup_signing: yes\n", "backup_signing"),
    ("backup_signing:\n  trust: []\n", "backup_signing"),
    ("backup_signing:\n  trusted: nope\n", "backup_signing.trusted"),
    ("backup_signing:\n  trusted:\n    - nope\n", "backup_signing.trusted[0]"),
    ("backup_signing:\n  trusted:\n    - key: ssh-ed25519 AAAA\n", "backup_signing.trusted[0].key"),
    (f"backup_signing:\n  trusted:\n    - key: {KEY}\n      label: [1]\n",
     "backup_signing.trusted[0].label"),
    (f"backup_signing:\n  trusted:\n    - key: {KEY}\n      note: x\n", "backup_signing.trusted[0]"),
    ("backup_signing:\n  max_size: 100\n", "backup_signing.max_size"),
    ("backup_signing:\n  max_size: 0G\n", "backup_signing.max_size"),
    ("backup_signing:\n  max_size: 16385G\n", "backup_signing.max_size"),
])
def test_a_wrong_setting_is_named_without_its_value(box, block, setting) -> None:
    _config(box, block)
    _config_, problems = read_config(box)
    assert [p.setting for p in problems] == [setting]
    assert "ssh-ed25519 AAAA" not in problems[0].message
    with pytest.raises(ConfigError, match=setting.replace("[", r"\[").replace("]", r"\]")):
        load_config(box, reads=("backup_signing",))
    load_config(box, reads=("backup_remote",))   # a job not reading it is not refused


def test_the_largest_cap_is_accepted(box) -> None:
    _config(box, "backup_signing:\n  max_size: 16384G\n")
    assert signing_settings(load_config(box, strict=True)).max_size == 16384 * GIB


def test_rotate_refuses_a_non_root_caller_whatever_the_shell(box, monkeypatch, capsys) -> None:
    """Defence in depth: the command checks root itself, not only the deploy shell."""
    _as_root(monkeypatch)
    cmd.cmd_backup_key_ensure([])
    key = box.backup_signing_key.read_bytes()
    _as_root(monkeypatch, False)
    for args in (["rotate"], ["rotate", "--distrust-old"]):
        with pytest.raises(SystemExit) as e:
            cmd.cmd_backup_key(args)
        assert e.value.code == 1
    assert box.backup_signing_key.read_bytes() == key
    assert "writes the root-only signing key" in capsys.readouterr().err


def test_show_reveals_only_the_public_record(box, monkeypatch, capsys) -> None:
    _as_root(monkeypatch)
    cmd.cmd_backup_key_ensure([])
    capsys.readouterr()
    secret = box.backup_signing_key.read_text().splitlines()
    _as_root(monkeypatch, False)
    for args in (["show"], ["show", "--json"]):
        cmd.cmd_backup_key(args)
        out = capsys.readouterr().out
        assert "PRIVATE KEY" not in out and str(box.backup_signing_key) not in out
        assert not any(line in out for line in secret[1:-1])
