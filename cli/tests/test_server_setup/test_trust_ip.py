# SPDX-License-Identifier: Apache-2.0
"""server-setup offers to exempt the address the user connects from."""

import io
import subprocess
import tarfile
from pathlib import Path

import pytest

from boxmunge_cli.server_setup import trust_ip
from boxmunge_cli.server_setup.args import parse_args
from boxmunge_cli.server_setup.command import installer_args
from boxmunge_cli.server_setup.release import VerifiedInstaller
from boxmunge_cli.server_setup.remote import Target

BASE = ["root@203.0.113.5", "--hostname", "box.example.com"]
TARGET = Target("root", "203.0.113.5", 22, Path("/dev/null"))
IP = "198.51.100.9"


def release(tag="v0.14.1"):
    return VerifiedInstaller(tag=tag, path=Path("x"), sha256="0")


@pytest.fixture
def seen(monkeypatch):
    """The server reports `seen["conn"]`; prompts are recorded and answered."""
    state = {"conn": f"{IP} 50000 203.0.113.5 22", "answers": [""], "prompts": [], "argv": []}

    def run(argv, **kw):
        state["argv"].append(argv)
        return subprocess.CompletedProcess(argv, 0, state["conn"], "")
    monkeypatch.setattr(trust_ip.subprocess, "run", run)
    monkeypatch.setattr("builtins.input",
                        lambda p: state["prompts"].append(p) or state["answers"].pop(0))
    return state


def choose(*extra, installer=None):
    return trust_ip.choose_trusted_ip(TARGET, parse_args([*BASE, *extra]), installer or release())


@pytest.mark.parametrize(("answers", "expected"), [
    ([""], IP), (["Y"], IP), (["yes"], IP), (["n"], None), (["No"], None), (["what", "n"], None)])
def test_asks_about_the_address_the_server_sees(seen, capsys, answers, expected):
    seen["answers"] = answers
    assert choose() == expected
    assert seen["prompts"][0] == (f"Trust your current IP {IP} and exclude it from automatic "
                                  "bans? [Y/n] ")
    assert "sudo -n" not in seen["argv"][0][-1]   # sudo drops SSH_CONNECTION
    out = capsys.readouterr().out
    assert "VPN" in out and "can change" in out


@pytest.mark.parametrize(("conn", "expected"), [
    ("::ffff:198.51.100.9 1 ::ffff:203.0.113.5 22", IP), ("2001:DB8::9 1 2001:db8::5 22", "2001:db8::9")])
def test_addresses_are_normalised(seen, conn, expected):
    seen["conn"] = conn
    assert choose() == expected


@pytest.mark.parametrize("conn", ["", "garbage", "fe80::1%eth0 1 fe80::2%eth0 22", "127.0.0.1 1 127.0.0.1 22"])
def test_an_unusable_address_is_said_not_asked(seen, capsys, conn):
    seen["conn"] = conn
    assert choose() is None
    assert seen["prompts"] == [] and "Trusted address: none" in capsys.readouterr().out


def test_yes_trusts_nothing_and_says_so(seen, capsys):
    assert choose("--yes") is None
    assert seen["prompts"] == [] and "--trust-ip" in capsys.readouterr().out


def test_the_flag_answers_without_asking(seen):
    assert choose("--yes", "--trust-ip", IP) == IP
    assert choose("--trust-ip", IP) == IP
    assert seen["prompts"] == []


@pytest.mark.parametrize("extra", [[], ["--yes"], ["--trust-ip", IP]])
def test_an_older_release_never_gets_the_flag_and_it_is_said(seen, capsys, extra):
    assert choose(*extra, installer=release("v0.14.0")) is None
    out = capsys.readouterr().out
    assert seen["prompts"] == [] and "0.14.1" in out
    assert ("NOT trusted" in out) == ("--trust-ip" in extra)


@pytest.mark.parametrize(("script", "takes"), [(b"  --trust-ip)  X\n", True), (b"  --ssh-key)\n", False)])
def test_a_local_bundle_is_asked_itself(tmp_path, seen, script, takes):
    bundle = tmp_path / "b.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        info = tarfile.TarInfo("boxmunge-x/bootstrap/init-host.sh")
        info.size = len(script)
        tar.addfile(info, io.BytesIO(script))
    args = parse_args([*BASE, "--local-bundle", str(bundle), "--trust-ip", IP])
    assert (trust_ip.choose_trusted_ip(TARGET, args, None) == IP) is takes


@pytest.mark.parametrize("bad", ["198.51.100.0/24", "home.example.com", "0.0.0.0", "::1", "fe80::1%en0"])
def test_the_flag_takes_one_usable_address(bad, capsys):
    with pytest.raises(SystemExit) as e:
        parse_args([*BASE, "--trust-ip", bad])
    assert e.value.code == 2


def test_passed_to_the_installer_only_when_set():
    key = "ssh-ed25519 AAAA"
    args = installer_args(parse_args([*BASE, "--trust-ip", IP]), "box.example.com", key)
    assert args[args.index("--trust-ip") + 1] == IP
    assert "--trust-ip" not in installer_args(parse_args(BASE), "box.example.com", key)
