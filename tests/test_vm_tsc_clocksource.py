# SPDX-License-Identifier: Apache-2.0
"""The VM harness keeps the guest on the TSC clocksource: under QEMU/hvf on a
loaded Mac the kernel can fall back to the emulated HPET and the guest wedges.
user-data adds tsc=reliable through a grub drop-in; pin_tsc_clocksource
reboots once so it takes effect, and fails loudly otherwise."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

VM = Path(__file__).resolve().parent / "vm"
sys.path.insert(0, str(VM))
import vm_guest_access as vga  # noqa: E402

PINNED = "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro console=ttyS0 tsc=reliable\n"
UNPINNED = "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro console=ttyS0\n"


class Guest:
    def __init__(self, cmdlines: list[str], source: str = "tsc") -> None:
        self.boots = [(f"boot-{i}", c) for i, c in enumerate(cmdlines)]
        self.boot, self.source, self.commands = 0, source, []

    def ssh_run(self, user, port, command, check=True):
        self.commands.append(command)
        if command == "sudo systemctl reboot":
            self.boot += 1
            return subprocess.CompletedProcess([], 255, "", "connection closed")
        if "boot_id" in command:
            boot_id, cmdline = self.boots[self.boot]
            return subprocess.CompletedProcess([], 0, f"{boot_id}\n{cmdline}", "")
        return subprocess.CompletedProcess([], 0, f"{self.source}\n", "")


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch) -> None:
    monkeypatch.setattr(vga.time, "sleep", lambda s: None)


def test_an_already_pinned_guest_is_not_rebooted() -> None:
    guest = Guest([PINNED])
    vga.pin_tsc_clocksource(guest.ssh_run, 1, lambda port: None)
    assert "sudo systemctl reboot" not in guest.commands


def test_an_unpinned_guest_reboots_once_onto_tsc_reliable() -> None:
    guest = Guest([UNPINNED, PINNED])
    vga.pin_tsc_clocksource(guest.ssh_run, 1, lambda port: None)
    assert guest.commands.count("sudo systemctl reboot") == 1


def test_a_guest_left_on_hpet_fails_loudly() -> None:
    guest = Guest([PINNED], source="hpet")
    with pytest.raises(RuntimeError, match="'hpet'"):
        vga.pin_tsc_clocksource(guest.ssh_run, 1, lambda port: None)


def test_a_reboot_without_the_parameter_fails_loudly() -> None:
    guest = Guest([UNPINNED, UNPINNED])
    with pytest.raises(RuntimeError, match="not pinned"):
        vga.pin_tsc_clocksource(guest.ssh_run, 1, lambda port: None)


def test_user_data_writes_the_grub_drop_in_once_at_boot(tmp_path: Path) -> None:
    text = (VM / "cloud-init" / "user-data").read_text()
    for placeholder in ("__SSH_PUBLIC_KEY__", "__HOST_KEY_CONFIG__", "__OFFLINE_CROWDSEC_CONFIG__"):
        text = text.replace(placeholder, "")
    (cmd,) = yaml.safe_load(text)["bootcmd"]
    assert cmd[:3] == ["cloud-init-per", "once", "vm-test-tsc"]
    drop_in = tmp_path / "90-vm-test-tsc.cfg"
    script = cmd[-1].replace("/etc/default/grub.d/90-vm-test-tsc.cfg", str(drop_in))
    subprocess.run(["sh", "-c", script.replace(" && update-grub", "")], check=True)
    out = subprocess.run(["sh", "-c", f'GRUB_CMDLINE_LINUX_DEFAULT="quiet"; . {drop_in}; '
                                      f'echo "$GRUB_CMDLINE_LINUX_DEFAULT"'],
                         capture_output=True, text=True, check=True).stdout
    assert out.split() == ["quiet", "tsc=reliable"]
