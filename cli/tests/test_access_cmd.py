# SPDX-License-Identifier: Apache-2.0
"""boxmunge access: passed to the server, and --new makes the key here."""

import json
import shlex
import stat
from pathlib import Path

import pytest

from boxmunge_cli.cli import main
from boxmunge_cli.init_cmd import run_init


def server(version: str) -> str:
    return json.dumps({"server_version": version, "min_client_version": "0.1.0", "schema_version": 3})


@pytest.fixture
def box(tmp_path, monkeypatch, fake_remote):
    root = tmp_path / "myapp"
    assert run_init(root, server="box.example.com", host="myapp.example.com") == 0
    monkeypatch.chdir(root)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    fake_remote.respond("ssh", "handshake", stdout=server("0.14.1"))
    return fake_remote


def run_cli(*argv: str) -> int:
    with pytest.raises(SystemExit) as exc:
        main(["access", *argv])
    return exc.value.code


def sent(box) -> list[list[str]]:
    return [shlex.split(argv[-1]) for argv in box.calls("ssh") if argv[-1] != "handshake"]


def keys(tmp_path) -> list[Path]:
    return sorted((tmp_path / "home" / ".config/boxmunge/keys").glob("*"))


@pytest.mark.parametrize("argv", [
    ["whoami"], ["requests", "--json"], ["revoke", "cr_1", "--reason", "left the team"],
    ["request", "plugin", "pulse", "--project", "shop", "--level", "manage"],
    ["add", "shop", "--label", "ci bot", "--public-key", "ssh-ed25519 AAAA x"],
])
def test_a_verb_goes_to_the_server_as_typed(box, tmp_path, argv):
    assert run_cli(*argv) == 0
    assert sent(box) == [["access", *argv]]
    assert keys(tmp_path) == []


@pytest.mark.parametrize("before,after", [
    (["add", "shop", "--label", "ci bot"], ["--observe"]),
    (["request", "key", "shop", "--label", "ci"], []),
])
def test_new_makes_the_pair_here_and_sends_only_the_public_line(box, tmp_path, capsys, before, after):
    assert run_cli(*before, "--new", *after) == 0
    private, public = keys(tmp_path)
    assert sent(box) == [["access", *before, "--public-key", public.read_text().strip(), *after]]
    assert public.read_text().startswith("ssh-ed25519 ")
    assert "PRIVATE KEY" in private.read_text()
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    assert stat.S_IMODE(private.parent.stat().st_mode) == 0o700
    secret = private.read_text().splitlines()[1]
    assert not any(secret in arg for call in box.calls("ssh") for arg in call)
    assert not any(secret in (data or "") for data in box.stdins("ssh"))
    assert str(private) in capsys.readouterr().out


def test_a_key_the_server_did_not_confirm_is_kept_and_named(box, tmp_path, capsys):
    before = {argv[-1] for argv in box.calls("ssh")}
    assert before == set()
    box.respond("ssh", "access", rc=1)
    assert run_cli("add", "shop", "--label", "ci", "--new") == 1
    private, _ = keys(tmp_path)
    said = capsys.readouterr()
    assert str(private) in said.err and "did not confirm" in said.err and str(private) not in said.out


@pytest.mark.parametrize("argv", [
    ["whoami", "--new"], ["request", "project", "shop", "--new"], ["revoke", "cr_1", "--new"],
    ["add", "shop", "--new", "--new"], ["add", "shop", "--new", "--public-key", "ssh-ed25519 AAAA"],
])
def test_new_in_the_wrong_place_is_refused_before_anything_happens(box, tmp_path, argv):
    assert run_cli(*argv) == 2
    assert box.calls("ssh") == [] and keys(tmp_path) == []


def test_an_older_server_is_refused_before_a_key_is_made(box, tmp_path, capsys):
    box.respond("ssh", "handshake", stdout=server("0.14.0"))
    assert run_cli("add", "shop", "--label", "ci", "--new") == 3
    assert sent(box) == [] and keys(tmp_path) == []
    assert "0.14.1" in capsys.readouterr().err


def test_a_key_directory_open_to_others_is_refused(box, tmp_path, capsys):
    directory = tmp_path / "home/.config/boxmunge/keys"
    directory.mkdir(parents=True)
    directory.chmod(0o755)
    assert run_cli("add", "shop", "--label", "ci", "--new") == 1
    assert keys(tmp_path) == [] and sent(box) == []
    assert "chmod 700" in capsys.readouterr().err
