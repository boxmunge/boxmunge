# SPDX-License-Identifier: Apache-2.0
"""An unattended upgrade that stops at deploy's keys says why, through the alert channels."""
import os
import pty
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from boxmunge.access import keys_install, keys_install_alert
from boxmunge.access.ids import AccessFileError
from boxmunge.alert_channels import send as alert_send
from boxmunge.paths import BoxPaths

REASON = "/home/deploy/.ssh/authorized_keys line 3 holds a key that is enrolled as cred-1. Remove that line, then try again."
PRINTED = "ERROR: deploy's SSH keys are not ready, so sshd's settings were not changed. " + REASON
BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


class Tty:
    def isatty(self):
        return True

    def write(self, _text):
        return 0

    def flush(self):
        pass


def failing(exc):
    def install(_paths):
        raise exc
    return install


@pytest.fixture
def sent(monkeypatch):
    """Every alert delivered, with a Pushover channel configured; under the shim, no terminal."""
    got = []
    monkeypatch.setenv("FROM_UPGRADE_SHIM", "1")
    monkeypatch.delenv("BM_CALLER_TTY", raising=False)
    monkeypatch.setattr(keys_install_alert, "load_config", lambda _p: {
        "hostname": "box1", "pushover": {"user_key": "u", "app_token": "t"}})
    monkeypatch.setattr("boxmunge.version.get_release_semver", lambda: "0.14.1")

    def deliver(_paths, _channels, alert):
        got.append(alert)
        return [alert_send.Outcome("pushover", "pushover", True, None)]
    monkeypatch.setattr(alert_send, "deliver", deliver)
    monkeypatch.setattr(keys_install, "install", failing(AccessFileError(REASON)))
    return got


def run(tmp_path):
    with pytest.raises(SystemExit) as stop:
        keys_install.main(["x", str(tmp_path)])
    return stop.value.code


def test_an_unattended_stop_under_the_shim_sends_one_alert_with_the_reason_and_the_way_out(sent, tmp_path, capsys):
    assert run(tmp_path) == PRINTED
    (alert,) = sent
    assert REASON in alert.message and alert.box == "box1" and alert.component == "upgrade"
    assert "stopped before anything was switched over" in alert.message
    assert "then run upgrade --clear-blocklist 0.14.1, then upgrade, from the deploy shell." in alert.message
    assert "sudo" not in alert.message and capsys.readouterr().err == ""


def test_an_unexpected_failure_is_alerted_by_its_class_and_still_raised(sent, tmp_path, monkeypatch):
    monkeypatch.setattr(keys_install, "install", failing(KeyError("secret ssh-ed25519 " + BLOB)))
    with pytest.raises(KeyError):
        keys_install.main(["x", str(tmp_path)])
    (alert,) = sent
    assert "KeyError" in alert.message and BLOB not in alert.message


def test_no_alert_on_success(sent, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(keys_install, "install", lambda _p: ["Access: 1 owner key enrolled."])
    keys_install.main(["x", str(tmp_path)])
    assert sent == [] and "Access: 1 owner key enrolled." in capsys.readouterr().out


def test_no_alert_at_a_terminal(sent, tmp_path, monkeypatch):
    monkeypatch.setattr(keys_install_alert.sys, "stderr", Tty())
    assert run(tmp_path) == PRINTED and sent == []


@pytest.fixture
def terminal():
    """A terminal the shim's caller may have: its two ends and its path."""
    ends = list(pty.openpty())
    yield ends, os.ttyname(ends[1])
    for fd in ends:
        os.close(fd)


def test_no_alert_when_the_shims_caller_is_at_a_terminal(sent, tmp_path, monkeypatch, terminal):
    monkeypatch.setenv("BM_CALLER_TTY", terminal[1])
    assert run(tmp_path) == PRINTED and sent == []


@pytest.mark.skipif(sys.platform != "linux", reason="the shim names the terminal by its /proc path")
def test_the_alert_goes_out_once_that_terminal_is_gone(sent, tmp_path, monkeypatch, terminal):
    """A dropped ssh session: the relay still holds its stderr, but nobody reads it."""
    ends, _path = terminal
    monkeypatch.setenv("BM_CALLER_TTY", f"/proc/{os.getpid()}/fd/{ends[1]}")
    assert not keys_install_alert.unattended()
    os.close(ends.pop(0))
    assert run(tmp_path) == PRINTED and len(sent) == 1


@pytest.mark.parametrize("value", ["", "1", "/dev/null", "/proc/0/fd/2"])
def test_a_value_that_is_not_an_open_terminal_sends_the_alert(sent, tmp_path, monkeypatch, value):
    monkeypatch.setenv("BM_CALLER_TTY", value)
    assert run(tmp_path) == PRINTED and len(sent) == 1


SRC = Path(keys_install_alert.__file__).parents[2]
SHIM_LOCKS = Path(__file__).resolve().parents[1] / "scripts" / "boxmunge-upgrade.d" / "locks.sh"
PROBE = ("import os, sys; from boxmunge.access.keys_install_alert import unattended; "
         "print(sys.stderr.isatty(), os.environ.get('BM_CALLER_TTY'), unattended(), flush=True)")


def relayed(tmp_path, stderr) -> list[str]:
    """What a run started by the shim's own relay sees, with the relay's stderr on `stderr`."""
    text = SHIM_LOCKS.read_text()
    relay = re.search(r"exec python3 -I -c '\n(.*?)\n' ", text[text.index("detach_from_caller() {"):], re.S).group(1)
    out = tmp_path / "out"
    probe = f"import sys; sys.stdout = open({str(out)!r}, 'w'); {PROBE}"
    subprocess.run([sys.executable, "-I", "-c", relay, str(tmp_path), sys.executable, "-c", probe], stderr=stderr,
                   check=True, timeout=30, env={**os.environ, "PYTHONPATH": str(SRC), "FROM_UPGRADE_SHIM": "1", "BM_CALLER_TTY": "/dev/stale"})
    return out.read_text().split()


def test_the_shim_names_its_callers_terminal_to_the_run(tmp_path, terminal):
    isatty, named, unattended = relayed(tmp_path, terminal[0][1])
    assert isatty == "False" and re.fullmatch(r"/proc/\d+/fd/2", named)
    if sys.platform == "linux":
        assert unattended == "False"


def test_the_shim_names_none_without_a_terminal(tmp_path):
    with (tmp_path / "err").open("w") as err:
        assert relayed(tmp_path, err) == ["False", "None", "True"]


@pytest.mark.parametrize("value", ["0", None])
def test_no_alert_outside_the_shim(sent, tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("FROM_UPGRADE_SHIM")
    else:
        monkeypatch.setenv("FROM_UPGRADE_SHIM", value)
    assert run(tmp_path) == PRINTED and sent == []


@pytest.mark.parametrize("how", ["raises", "refused", "no channel", "slow"])
def test_an_alert_that_cannot_be_sent_changes_neither_the_error_nor_the_exit(sent, tmp_path, monkeypatch, capsys, how):
    if how == "raises":
        monkeypatch.setattr(alert_send, "deliver", lambda *_a: (_ for _ in ()).throw(RuntimeError("boom")))
    elif how == "refused":
        monkeypatch.setattr(alert_send, "deliver", lambda *_a: [alert_send.Outcome("p", "pushover", False, "x")])
    elif how == "no channel":
        monkeypatch.setattr(keys_install_alert, "load_config", lambda _p: {"hostname": "box1"})
    else:
        monkeypatch.setattr(keys_install_alert, "SEND_SECONDS", 0.2)
        monkeypatch.setattr(alert_send, "deliver", lambda *_a: time.sleep(3))
    start = time.monotonic()
    assert run(tmp_path) == PRINTED
    assert time.monotonic() - start < 2.5
    err = capsys.readouterr().err.splitlines()
    assert len(err) == 1 and err[0].startswith("WARNING: the owner could not be alerted")
    assert ("RuntimeError" in err[0]) == (how == "raises") and "boom" not in err[0]


def test_a_key_blob_never_reaches_the_alert(sent, tmp_path, monkeypatch):
    leaky = f"line 3 holds ssh-ed25519 {BLOB} laptop and ecdsa-sha2-nistp256 {BLOB}"
    monkeypatch.setattr(keys_install, "install", failing(AccessFileError(leaky)))
    run(tmp_path)
    (alert,) = sent
    assert BLOB not in alert.message and "ssh-ed25519 [key left out] laptop" in alert.message


def test_the_stop_comes_from_the_real_install_path(tmp_path, monkeypatch):
    """No deploy user: install() itself refuses, and the alert gets that text and real paths."""
    seen = []
    monkeypatch.setattr(keys_install.version1, "authorized_keys", lambda: None)
    monkeypatch.setattr(keys_install_alert, "alert_stop", lambda p, reason: seen.append((p, reason)))
    with pytest.raises(SystemExit):
        keys_install.main(["x", str(tmp_path)])
    ((paths, reason),) = seen
    assert isinstance(paths, BoxPaths) and "no deploy user" in reason
