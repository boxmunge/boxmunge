"""fail2ban, crowdsec-bouncer and swap health checks (probes faked)."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from boxmunge.health_checks import host_defences
from boxmunge.health_checks.host_defences import (
    check_crowdsec_bouncer, check_fail2ban, check_swap,
)

F2B_STATUS = """Status for the jail: sshd
|- Filter
|  |- Currently failed:\t2
|  `- Journal matches:\t_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
`- Actions
   |- Currently banned:\t4
   `- Banned IP list:\t192.0.2.1
"""
PULLED = {"name": "boxmunge-firewall-bouncer", "revoked": False,
          "type": "crowdsec-firewall-bouncer", "last_pull": "2026-12-05T16:37:07Z"}

as_root = pytest.mark.usefixtures("root")


@pytest.fixture
def root(monkeypatch):
    monkeypatch.setattr(host_defences.os, "geteuid", lambda: 0)


@pytest.fixture(autouse=True)
def cscli_installed(monkeypatch):
    monkeypatch.setattr(host_defences, "_cscli_installed", lambda: True)


@pytest.fixture
def box(paths):
    paths.config.mkdir(parents=True, exist_ok=True)
    (paths.config / "boxmunge.yml").write_text("hostname: h.example.com\nadmin_email: a@example.com\n")
    return paths


class Runner:
    """A fake _run answering per command name with (returncode, stdout); records calls."""

    def __init__(self, **by_command: tuple[int, str]) -> None:
        self.by_command = by_command
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], **_) -> MagicMock:
        self.calls.append(args)
        rc, out = self.by_command[args[0]]
        return MagicMock(returncode=rc, stdout=out, stderr="boom" if rc else "")


@as_root
def test_fail2ban_ok_reports_bans() -> None:
    check = check_fail2ban(Runner(**{"fail2ban-client": (0, F2B_STATUS)}))
    assert check.status == "ok" and "4 address(es) banned" in check.detail


@as_root
def test_fail2ban_jail_not_running_warns() -> None:
    check = check_fail2ban(Runner(**{"fail2ban-client": (255, "")}))
    assert check.status == "warn"
    assert "sshd jail is not running (boom)" in check.detail
    assert "journalctl -u fail2ban" in check.detail


@as_root
def test_fail2ban_missing_warns() -> None:
    def run(args, **_):
        raise FileNotFoundError(args[0])
    check = check_fail2ban(run)
    assert check.status == "warn" and "not installed" in check.detail


def test_fail2ban_skips_without_root(monkeypatch) -> None:
    monkeypatch.setattr(host_defences.os, "geteuid", lambda: 1000)
    run = Runner()
    assert check_fail2ban(run).status == "skip" and run.calls == []


@as_root
def test_bouncer_active_and_pulling_is_ok() -> None:
    run = Runner(systemctl=(0, "active\n"), cscli=(0, json.dumps([PULLED])))
    check = check_crowdsec_bouncer(run)
    assert check.status == "ok" and "2026-12-05T16:37:07Z" in check.detail
    assert run.calls[1] == ["cscli", "bouncers", "list", "-o", "json"]


@as_root
def test_bouncer_inactive_warns_without_asking_cscli() -> None:
    run = Runner(systemctl=(3, "inactive\n"))
    check = check_crowdsec_bouncer(run)
    assert check.status == "warn" and "bans do not reach the firewall" in check.detail
    assert len(run.calls) == 1


@as_root
@pytest.mark.parametrize("listed", [
    None,                                                    # cscli prints null for none
    [],
    [{**PULLED, "revoked": True}],
    [{**PULLED, "type": ""}],                                # registered, never pulled
])
def test_bouncer_without_a_registered_puller_warns(listed) -> None:
    run = Runner(systemctl=(0, "active\n"), cscli=(0, json.dumps(listed)))
    check = check_crowdsec_bouncer(run)
    assert check.status == "warn" and "no firewall bouncer registered" in check.detail


@as_root
@pytest.mark.parametrize("stdout", ["not json", "5"])
def test_bouncer_unreadable_listing_warns(stdout) -> None:
    check = check_crowdsec_bouncer(Runner(systemctl=(0, ""), cscli=(0, stdout)))
    assert check.status == "warn" and "cannot read" in check.detail


@as_root
def test_bouncer_listing_failure_warns() -> None:
    check = check_crowdsec_bouncer(Runner(systemctl=(0, ""), cscli=(1, "")))
    assert check.status == "warn" and "`cscli bouncers list` failed (boom)" in check.detail


def test_bouncer_registration_skips_without_root(monkeypatch) -> None:
    monkeypatch.setattr(host_defences.os, "geteuid", lambda: 1000)
    run = Runner(systemctl=(0, "active\n"))
    assert check_crowdsec_bouncer(run).status == "skip" and len(run.calls) == 1


def test_bouncer_skips_quietly_without_crowdsec(monkeypatch) -> None:
    monkeypatch.setattr(host_defences, "_cscli_installed", lambda: False)
    run = Runner()
    check = check_crowdsec_bouncer(run)
    assert check.status == "skip" and "not installed" in check.detail and run.calls == []


NO_SWAP = "Filename\tType\tSize\tUsed\tPriority\n"


def test_swap_on_is_ok(box, tmp_path: Path) -> None:
    swaps = tmp_path / "swaps"
    swaps.write_text(NO_SWAP + "/swapfile                               file\t\t2097148\t\t0\t\t-2\n")
    check = check_swap(box, swaps)
    assert check.status == "ok" and "/swapfile 2047 MiB" in check.detail


def test_no_swap_warns(box, tmp_path: Path) -> None:
    swaps = tmp_path / "swaps"
    swaps.write_text(NO_SWAP)
    check = check_swap(box, swaps)
    assert check.status == "warn" and "no swap is on" in check.detail


def test_unmanaged_swap_skips_quietly(box, tmp_path: Path) -> None:
    with box.config_file.open("a") as f:
        f.write("swap:\n  managed: false\n")
    swaps = tmp_path / "swaps"
    swaps.write_text(NO_SWAP)
    check = check_swap(box, swaps)
    assert check.status == "skip" and "managed: false" in check.detail


def test_swap_without_proc_warns(box, tmp_path: Path) -> None:
    assert check_swap(box, tmp_path / "missing").status == "warn"
