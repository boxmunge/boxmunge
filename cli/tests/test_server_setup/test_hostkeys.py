# SPDX-License-Identifier: Apache-2.0
"""Host-key verification for server-setup."""

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from boxmunge_cli.server_setup import command
from boxmunge_cli.server_setup.args import parse_args
from boxmunge_cli.server_setup.hostkeys import (
    HostKeyError,
    ensure_trusted,
    fingerprint,
    record_for_port,
)
from boxmunge_cli.server_setup.release import VerifiedInstaller
from boxmunge_cli.server_setup.remote import Target

HOST = "box.example.com"


def _keygen(tmp_path: Path, name: str, key_type: str = "ed25519") -> tuple[str, str, str]:
    path = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", key_type, "-N", "", "-f", str(path)], check=True)
    key_type_s, b64 = Path(f"{path}.pub").read_text().split()[:2]
    fp = subprocess.run(["ssh-keygen", "-lf", str(Path(f"{path}.pub"))],
                        capture_output=True, text=True, check=True).stdout.split()[1]
    return key_type_s, b64, fp


@pytest.fixture
def keys(tmp_path: Path):
    return {"ed": _keygen(tmp_path, "host_ed.key"),
            "other": _keygen(tmp_path, "attacker.key")}


@pytest.fixture
def target(tmp_path: Path) -> Target:
    return Target("root", HOST, 22, tmp_path / "home" / ".ssh" / "known_hosts")


def _offer(fake_remote, *key_lines: tuple[str, str, str]) -> None:
    """Each scan type answers with the keys of its own type, as a real server does."""
    for scan_type, wire_type in (("ed25519", "ssh-ed25519"), ("ecdsa", "ecdsa-sha2-nistp256"),
                                 ("rsa", "ssh-rsa")):
        out = "".join(f"{HOST} {t} {b}\n" for t, b, _ in key_lines if t == wire_type)
        fake_remote.respond("ssh-keyscan", f"-t {scan_type} -p", stdout=out)


@pytest.fixture(autouse=True)
def _no_retry_pause(monkeypatch) -> None:
    monkeypatch.setattr("boxmunge_cli.server_setup.hostkeys._RETRY_PAUSE", 0)


def test_fingerprint_matches_ssh_keygen(keys) -> None:
    key_type, b64, fp = keys["ed"]
    assert fingerprint(b64) == fp


def test_scan_asks_one_recordable_key_type_per_call_ed25519_first(target, keys,
                                                                  fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    ensure_trusted(target, keys["ed"][2], None)
    asked = [argv[argv.index("-t") + 1] for argv in fake_remote.calls("ssh-keyscan")]
    assert asked == ["ed25519", "ecdsa", "rsa"]


def test_a_type_that_fails_does_not_lose_the_keys_that_succeed(target, keys,
                                                               fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    fake_remote.respond("ssh-keyscan", "-t rsa -p", stderr="write (h): Connection reset\n", rc=1)
    ensure_trusted(target, keys["ed"][2], None)
    assert keys["ed"][1] in target.known_hosts.read_text()


def test_a_reset_connection_is_retried(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    # The fake answers the same way every time, so count the attempts instead.
    fake_remote.respond("ssh-keyscan", "-t ecdsa -p", stderr="write (h): Broken pipe\n", rc=1)
    ensure_trusted(target, keys["ed"][2], None)
    ecdsa_calls = [a for a in fake_remote.calls("ssh-keyscan") if "ecdsa" in a]
    assert len(ecdsa_calls) == 2


def test_a_type_the_server_lacks_is_not_retried(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    ensure_trusted(target, keys["ed"][2], None)
    assert len(fake_remote.calls("ssh-keyscan")) == 3


def test_empty_scan_reports_what_every_type_said_without_blaming_rate_limits(
        target, keys, fake_remote) -> None:
    fake_remote.respond("ssh-keyscan", HOST, stderr="write (localhost): Broken pipe\n", rc=1)
    with pytest.raises(HostKeyError) as exc:
        ensure_trusted(target, keys["ed"][2], None)
    message = str(exc.value)
    assert message.count("Broken pipe") == 3
    for scan_type in ("ed25519", "ecdsa", "rsa"):
        assert scan_type in message
    assert "reset" in message and "PerSourcePenalties" not in message
    assert "--host-key-fingerprint" in message and str(target.known_hosts) in message
    assert not target.known_hosts.exists()


def test_a_scan_killed_by_sigpipe_is_named_and_does_not_silently_die(
        target, keys, tmp_path, monkeypatch) -> None:
    # The child must start with SIGPIPE ignored, so a reset connection becomes
    # an error message instead of a silent exit -13.
    bin_dir = tmp_path / "pipebin"
    bin_dir.mkdir()
    scan = bin_dir / "ssh-keyscan"
    # A shell, not Python: Python would ignore SIGPIPE itself and hide the bug.
    scan.write_text("#!/bin/sh\nkill -PIPE $$\necho 'write (h): Broken pipe' >&2\nexit 1\n")
    scan.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(HostKeyError) as exc:
        ensure_trusted(target, keys["ed"][2], None)
    assert "Broken pipe" in str(exc.value) and "-13" not in str(exc.value)


def test_a_scan_that_dies_from_a_signal_says_which(target, keys, tmp_path, monkeypatch) -> None:
    bin_dir = tmp_path / "killbin"
    bin_dir.mkdir()
    scan = bin_dir / "ssh-keyscan"
    scan.write_text(f"#!{sys.executable}\nimport os, signal\n"
                    "os.kill(os.getpid(), signal.SIGTERM)\n")
    scan.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(HostKeyError, match="SIGTERM"):
        ensure_trusted(target, keys["ed"][2], None)


def test_mismatch_names_the_types_that_could_not_be_scanned(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["other"])
    fake_remote.respond("ssh-keyscan", "-t ecdsa -p", stderr="boom\n", rc=1)
    with pytest.raises(HostKeyError, match="does not match") as exc:
        ensure_trusted(target, keys["ed"][2], None)
    assert "ecdsa" in str(exc.value) and "boom" in str(exc.value)


def test_duplicate_keys_are_recorded_once(target, keys, fake_remote) -> None:
    t, b, _ = keys["ed"]
    fake_remote.respond("ssh-keyscan", HOST, stdout=f"{HOST} {t} {b}\n")
    ensure_trusted(target, keys["ed"][2], None)
    assert target.known_hosts.read_text() == f"{HOST} {t} {b}\n"


def test_known_host_is_left_to_ssh(target: Target, keys, fake_remote) -> None:
    target.known_hosts.parent.mkdir(parents=True)
    t, b, _ = keys["ed"]
    target.known_hosts.write_text(f"{HOST} {t} {b}\n")
    ensure_trusted(target, None, None)
    assert fake_remote.calls("ssh-keyscan") == []


def test_matching_fingerprint_records_only_the_verified_key(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["other"], keys["ed"])
    ensure_trusted(target, keys["ed"][2], None)
    t, b, _ = keys["ed"]
    assert target.known_hosts.read_text() == f"{HOST} {t} {b}\n"
    assert target.known_hosts.stat().st_mode & 0o777 == 0o600


def test_mismatching_fingerprint_is_refused(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["other"])
    with pytest.raises(HostKeyError, match="does not match"):
        ensure_trusted(target, keys["ed"][2], None)
    assert not target.known_hosts.exists()


def test_new_host_without_a_way_to_confirm_is_refused(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    with pytest.raises(HostKeyError, match="--host-key-fingerprint"):
        ensure_trusted(target, None, None)
    assert not target.known_hosts.exists()


def test_interactive_confirmation_shows_the_fingerprint(target, keys, fake_remote,
                                                        capsys) -> None:
    _offer(fake_remote, keys["ed"])
    ensure_trusted(target, None, lambda prompt: True)
    assert keys["ed"][2] in capsys.readouterr().out
    assert target.known_hosts.read_text().startswith(f"{HOST} ssh-ed25519 ")


def test_declined_confirmation_records_nothing(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    with pytest.raises(HostKeyError, match="not trusted"):
        ensure_trusted(target, None, lambda prompt: False)
    assert not target.known_hosts.exists()


def test_verified_key_is_recorded_for_the_new_port(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    ensure_trusted(target, keys["ed"][2], None)
    record_for_port(target, 922)
    t, b, _ = keys["ed"]
    assert f"[{HOST}]:922 {t} {b}\n" in target.known_hosts.read_text()


def test_verified_key_is_also_recorded_for_the_hostname(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    ensure_trusted(target, keys["ed"][2], None)
    patterns = record_for_port(target, 922, "app.example.org")
    t, b, _ = keys["ed"]
    text = target.known_hosts.read_text()
    assert f"[app.example.org]:922 {t} {b}\n" in text
    assert patterns == [f"[{HOST}]:922", "[app.example.org]:922"]
    assert record_for_port(target, 922, "app.example.org") == patterns
    assert text == target.known_hosts.read_text()


def test_every_setup_connection_checks_host_keys(target) -> None:
    for argv in (target.ssh("true"), target.ssh("true", True), target.scp("a", "/tmp/b")):
        assert "StrictHostKeyChecking=yes" in argv
        assert f"UserKnownHostsFile={target.known_hosts}" in argv
        assert not any("/dev/null" in a or "accept-new" in a for a in argv)


def _installer(tmp_path: Path) -> VerifiedInstaller:
    path = tmp_path / "boxmunge-install.sh"
    path.write_bytes(b"installer")
    return VerifiedInstaller("v0.11.0", path, hashlib.sha256(b"installer").hexdigest())


def _healthy_debian(fake_remote) -> None:
    fake_remote.respond("ssh", "echo ok", stdout="ok\n")
    fake_remote.respond("ssh", "cat /etc/os-release", stdout='ID=debian\nVERSION_ID="13"\n')
    fake_remote.respond("ssh", "uname -m", stdout="x86_64\n")
    fake_remote.respond("ssh", "test -f /opt/boxmunge", rc=1)
    fake_remote.respond("ssh", "id -u", stdout="0\n")
    fake_remote.respond("ssh", "test -d /opt/boxmunge", rc=1)
    fake_remote.respond("ssh", "mktemp -d", stdout="/tmp/boxmunge-setup.AbC123xy\n")


def test_full_setup_refuses_an_unverified_host_before_any_ssh(tmp_path, keys, fake_remote,
                                                             monkeypatch) -> None:
    _offer(fake_remote, keys["other"])
    monkeypatch.setattr(command, "fetch_verified_installer",
                        lambda tag, workdir: _installer(tmp_path))
    args = parse_args([f"root@{HOST}", "--email", "admin@example.com", "--yes",
                       "--ssh-key", keys_line(keys), "--host-key-fingerprint", keys["ed"][2]])
    rc = command.run_server_setup(args, known_hosts=tmp_path / "kh")
    assert rc == 1
    assert fake_remote.calls("ssh") == [] and fake_remote.calls("scp") == []


def test_full_setup_with_a_verified_host(tmp_path, keys, fake_remote, monkeypatch) -> None:
    _offer(fake_remote, keys["ed"])
    _healthy_debian(fake_remote)
    monkeypatch.setattr(command, "fetch_verified_installer",
                        lambda tag, workdir: _installer(tmp_path))
    args = parse_args([f"root@{HOST}", "--email", "admin@example.com", "--yes",
                       "--ssh-key", keys_line(keys), "--host-key-fingerprint", keys["ed"][2]])
    known_hosts = tmp_path / "kh"
    assert command.run_server_setup(args, known_hosts=known_hosts) == 0
    assert f"[{HOST}]:922 ssh-ed25519" in known_hosts.read_text()
    for argv in fake_remote.calls("ssh") + fake_remote.calls("scp"):
        assert "StrictHostKeyChecking=yes" in argv


def keys_line(keys) -> str:
    t, b, _ = keys["ed"]
    return f"{t} {b} me@example.com"


def test_banner_comment_on_stderr_is_not_a_failure(target, keys, fake_remote) -> None:
    _offer(fake_remote, keys["ed"])
    fake_remote.respond("ssh-keyscan", "-t rsa -p", stderr="# box.example.com:22 SSH-2.0-x\n")
    ensure_trusted(target, keys["ed"][2], None)
    assert len([a for a in fake_remote.calls("ssh-keyscan") if "rsa" in a]) == 1


def test_an_unknown_signal_number_is_still_reported() -> None:
    from boxmunge_cli.server_setup.hostkeys import _exit_text
    result = subprocess.CompletedProcess([], returncode=-63, stdout="", stderr="")
    assert "63" in _exit_text(result)


def test_silent_empty_scan_does_not_list_connection_failures(target, keys, fake_remote) -> None:
    with pytest.raises(HostKeyError) as exc:
        ensure_trusted(target, keys["ed"][2], None)
    message = str(exc.value)
    assert "no error" in message and "Likely causes" not in message
    assert "--host-key-fingerprint" in message


def test_mismatch_after_a_failed_type_does_not_cry_man_in_the_middle(
        target, keys, fake_remote, tmp_path) -> None:
    _offer(fake_remote, _keygen(tmp_path, "ec2.key", "ecdsa"))
    fake_remote.respond("ssh-keyscan", "-t ed25519 -p", stderr="boom\n", rc=1)
    with pytest.raises(HostKeyError) as exc:
        ensure_trusted(target, keys["ed"][2], None)
    message = str(exc.value)
    assert "could not be scanned" in message
    assert "man-in-the-middle" not in message


def test_confirmation_names_the_types_that_could_not_be_scanned(target, keys, fake_remote,
                                                                tmp_path, capsys) -> None:
    ecdsa = _keygen(tmp_path, "ec.key", "ecdsa")
    _offer(fake_remote, ecdsa)
    fake_remote.respond("ssh-keyscan", "-t ed25519 -p", stderr="boom\n", rc=1)
    ensure_trusted(target, None, lambda prompt: True)
    out = capsys.readouterr().out
    assert "ed25519" in out.split("fingerprint")[0] and "boom" in out
