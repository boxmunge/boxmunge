# SPDX-License-Identifier: Apache-2.0
"""UI bootstrap uses supervisor SSH/sudo with the existing host-key checks."""
import pytest

from boxmunge_cli.cli import main


def run(args):
    with pytest.raises(SystemExit) as exited:
        main(["ui", "enable", *args])
    return exited.value.code


def test_enable_uses_supervisor_sudo_without_the_deploy_handshake(fake_remote):
    assert run(["auth.example.com", "--server", "box.example.com"]) == 0
    [command] = fake_remote.calls("ssh")
    assert "StrictHostKeyChecking=yes" in command
    assert any(part.startswith("UserKnownHostsFile=") for part in command)
    assert command[-2:] == ["supervisor@box.example.com", "sudo -n boxmunge-server ui enable auth.example.com"]
    assert command[command.index("--") + 1] == "supervisor@box.example.com"
    assert "handshake" not in command


def test_enable_preserves_custom_supervisor_connection(fake_remote):
    assert run(["auth.example.com", "--server", "2001:db8::1", "--port", "2222", "--user", "admin"]) == 0
    [command] = fake_remote.calls("ssh")
    assert command[:2] == ["-p", "2222"] and command[-2] == "admin@2001:db8::1"


@pytest.mark.parametrize("remote_status, expected", [(1, 1), (2, 2), (255, 4)])
def test_enable_returns_refusal_and_connection_exit_codes(fake_remote, remote_status, expected):
    fake_remote.respond("ssh", "ui enable", rc=remote_status)
    assert run(["auth.example.com", "--server", "box.example.com"]) == expected


@pytest.mark.parametrize("args", [
    ["auth.example.com"],
    ["auth.example.com", "--server", "box.example.com", "--user", "deploy"],
    ["auth.example.com;id", "--server", "box.example.com"],
    ["auth.example.com", "--server", "box.example.com;id"],
    ["auth.example.com", "--server", "box.example.com", "--port", "0"],
    ["auth.example.com", "--server", "box.example.com", "--port", "65536"],
])
def test_invalid_enable_arguments_send_nothing(fake_remote, args):
    assert run(args) == 2
    assert fake_remote.calls() == []


def test_enable_requests_a_remote_terminal_when_stdin_is_a_terminal(fake_remote, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    assert run(["auth.example.com", "--server", "box.example.com"]) == 0
    assert "-t" in fake_remote.calls("ssh")[0]
