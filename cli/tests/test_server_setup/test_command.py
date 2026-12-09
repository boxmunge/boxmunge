# SPDX-License-Identifier: Apache-2.0
"""Tests for the server-setup command orchestrator."""

import pytest

from boxmunge_cli.server_setup.args import parse_args


class TestParseArgs:
    def test_minimal(self) -> None:
        args = parse_args(["myserver.example.com"])
        assert args.user == "root"
        assert args.host == "myserver.example.com"
        assert args.port == 22
        assert not hasattr(args, "email")

    def test_user_at_host(self) -> None:
        args = parse_args(["admin@myserver.example.com"])
        assert args.user == "admin"
        assert args.host == "myserver.example.com"

    def test_custom_port(self) -> None:
        args = parse_args(["myserver.example.com", "-p", "322"])
        assert args.port == 322

    def test_all_flags(self) -> None:
        args = parse_args([
            "myserver.example.com",
            "--ssh-key", "/tmp/key.pub",
            "--hostname", "custom.example.com",
            "--boxmunge-ssh-port", "2222",
            "--no-aide", "--no-crowdsec", "--no-auto-updates",
        ])
        assert args.ssh_key_arg == "/tmp/key.pub"
        assert args.hostname == "custom.example.com"
        assert args.boxmunge_ssh_port == 2222
        assert args.no_aide is True
        assert args.no_crowdsec is True
        assert args.no_auto_updates is True

    def test_email_is_not_needed(self, capsys) -> None:
        parse_args(["myserver.example.com"])
        assert "--email" not in capsys.readouterr().err

    def test_email_is_accepted_ignored_and_warned_about_once(self, capsys) -> None:
        args = parse_args(["myserver.example.com", "--email", "not even an address"])
        err = capsys.readouterr().err
        assert err.count("--email is deprecated") == 1
        assert "ignored" in err and "no longer needs an email address" in err
        assert "not even an address" not in repr(vars(args))

    def test_email_is_hidden_from_help(self, capsys) -> None:
        with pytest.raises(SystemExit):
            parse_args(["--help"])
        assert "--email" not in capsys.readouterr().out

    def test_missing_target_raises(self) -> None:
        with pytest.raises(SystemExit):
            parse_args([])

    def test_hostname_defaults_from_target(self) -> None:
        args = parse_args(["myserver.example.com"])
        assert args.hostname == "myserver.example.com"

    def test_ip_target_requires_hostname(self, capsys) -> None:
        with pytest.raises(SystemExit) as exc:
            parse_args(["203.0.113.50"])
        assert exc.value.code == 2
        assert "--hostname" in capsys.readouterr().err

    def test_self_signed_tls_flag(self) -> None:
        args = parse_args([
            "myserver.example.com",
            "--self-signed-tls",
        ])
        assert args.self_signed_tls is True

    def test_self_signed_tls_default_false(self) -> None:
        args = parse_args(["myserver.example.com"])
        assert args.self_signed_tls is False

    def test_yes_flag(self) -> None:
        args = parse_args([
            "myserver.example.com", "--yes",
        ])
        assert args.yes is True

    def test_yes_short_flag(self) -> None:
        args = parse_args([
            "myserver.example.com", "-y",
        ])
        assert args.yes is True

    def test_yes_default_false(self) -> None:
        args = parse_args(["myserver.example.com"])
        assert args.yes is False


def test_installer_is_never_given_an_email() -> None:
    from boxmunge_cli.server_setup.command import installer_args
    args = parse_args(["myserver.example.com", "--email", "a@b.com"])
    assert "--email" not in installer_args(args, "myserver.example.com", "ssh-ed25519 AAAA")
