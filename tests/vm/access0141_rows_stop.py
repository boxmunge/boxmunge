# SPDX-License-Identifier: Apache-2.0
"""K rows: an upgrade that stops because of deploy's keys, from s140."""
from __future__ import annotations

import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
AUTHORIZED = "~deploy/.ssh/authorized_keys"


def option_line() -> str:
    return f'from="10.0.2.2" {box.public("owner2")}'


def put_line(line: str, file: str = AUTHORIZED) -> None:
    box.push(f"{line}\n".encode(), "/root/vm-line")
    box.root(f"cat /root/vm-line >> {file}; chown deploy:deploy {file}; chmod 600 {file}")


def still_old(r) -> None:
    r.deploy("version", say=inside.BASE)
    r.deploy("status", say="alpha")
    r.root("cat /opt/boxmunge/upgrade-state/blocklist.json; test ! -e /opt/boxmunge/config/access.yml && echo no access file",
           say=("no access file",))


@row("K.1", "auto-update meets a key it cannot enrol: nothing is switched, and the alert says why and what to do",
     base="s140", source="extra rows")
def alerted(r):
    put_line(option_line())
    before = len(steps.alerts())
    inside.offer(inside.NEW)
    r.root("systemctl start boxmunge-auto-update.service; "
           "journalctl -u boxmunge-auto-update.service -n 40 --no-pager -o cat", timeout=3000,
           say="from=")
    time.sleep(3)
    told = [a for a in steps.alerts_since(r, before) if "stopped" in a["title"]]
    r.check(len(told) == 1, "one alert that the upgrade stopped")
    text = told[0]["message"]
    for words in ("before anything was switched over", f"upgrade --clear-blocklist {inside.NEW}", "from the deploy shell"):
        r.check(words in text, f"the alert says {words!r}")
    r.check(box.public("owner2").split()[1] not in text, "the alert has no key body")
    still_old(r)
    r.deploy("health", expect=(0, 1), say="platform-updates")


@row("K.2", "doing what the alert says upgrades the box; the key without options signs in", base="after K.1",
     source="extra rows")
def fixed(r):
    box.root(f"sed -i 's/^from=\"[^\"]*\" //' {AUTHORIZED}")
    r.deploy(f"upgrade --clear-blocklist {inside.NEW}")
    inside.wrap_tools()  # the stopped install put the released cosign back
    # The deploy shell's upgrade asks boxmunge.dev; here it must ask the VM's own service.
    box.push(f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL}\n".encode(), "/root/vm-sudo-env")
    box.push(b"Defaults env_file=/root/vm-sudo-env\n", "/etc/sudoers.d/vm-row")
    try:
        r.deploy("upgrade", timeout=3000, say="Access: 2 owner keys")
    finally:
        box.root("rm /etc/sudoers.d/vm-row")
    r.deploy("version", identity="owner2", say=inside.NEW)


@row("K.3", "in a terminal the reason is printed and no alert is sent", base="s140", source="extra rows")
def terminal(r):
    put_line(option_line())
    inside.offer(inside.NEW)
    before = len(steps.alerts())
    r.deploy(f"upgrade --target {inside.NEW}", options=("-tt",), expect=None, timeout=3000, say="from=")
    time.sleep(3)
    still_old(r)
    r.check(not [a for a in steps.alerts_since(r, before) if "stopped" in a["title"]], "no such alert")


@row("K.4", "a second key file with content, and /etc/boxmunge closed to deploy, each stop it by name",
     base="after K.3", source="p2 rows 6, 11")
def others(r):
    box.root(f"cp /root/vm-owner-keys {AUTHORIZED} 2>/dev/null || sed -i '/^from=/d' {AUTHORIZED}")
    put_line(box.public("owner2"), "~deploy/.ssh/authorized_keys2")
    steps.settled(r)
    # A health tick holds the upgrade lock for a moment; the rows here are about the keys.
    box.root("systemctl stop boxmunge-health.timer")
    attempt = f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}"
    inside.wrap_tools()
    r.root(attempt, expect=(1, 2), timeout=3000, say="authorized_keys2")
    still_old(r)
    box.root("rm ~deploy/.ssh/authorized_keys2; mkdir -p /etc/boxmunge; stat -c '%a' /etc/boxmunge > /root/vm-mode; "
             "chmod 700 /etc/boxmunge")
    try:
        steps.settled(r)
        inside.wrap_tools()
        r.root(attempt, expect=(1, 2), timeout=3000, say=("/etc/boxmunge", "chmod"))
        still_old(r)
    finally:
        box.root("chmod $(cat /root/vm-mode) /etc/boxmunge")


@row("K.5", "the installer killed between writing the key files and sshd's reload: the owner signs in; the next try finishes",
     base="after K.4", source="p2 row 8")
def killed(r):
    steps.settled(r)
    inside.wrap_tools()
    box.root("systemctl stop boxmunge-health.timer")
    watcher = (f"until [ -s {steps.OWNER_KEYS} ]; do sleep 0.02; done; pkill -9 -f 'boxmunge-upgrade (target|run)'; "
               "pkill -9 -f install.sh; date +%T.%N")
    box.root(f"rm -f {steps.OWNER_KEYS}; systemd-run --unit=vm-kill --collect bash -c {box.shlex.quote(watcher)}")
    r.root(f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}; echo ended $?", expect=None,
           timeout=3000)
    r.root("journalctl -u vm-kill --no-pager -o cat | tail -4; ls -la /etc/boxmunge/ssh")
    r.deploy("status", say="alpha")
    box.power_off(cut=True)
    box.start()
    r.deploy("status", say="alpha")
    steps.settled(r)
    box.root("systemctl stop boxmunge-health.timer")
    inside.wrap_tools()
    r.root(f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}", timeout=3000,
           say="Access: ")
    r.deploy("version", say=inside.NEW)


@row("K.6", "the key files cannot be written on 0.14.1: the old configuration stays and the installer fails",
     base="after K.5", source="G8d, extra rows")
def forced_render(r):
    box.root(f"chattr +i {steps.OWNER_KEYS}")
    try:
        r.root(f"rm -rf /root/vm-again; mkdir /root/vm-again; cd /root/vm-again; "
               f"tar xzf /root/vm-release/{inside.NEW}/boxmunge-{inside.NEW}.tar.gz; bash boxmunge/install.sh </dev/null",
               expect=tuple(range(1, 126)), timeout=3000)
        r.deploy("status", say="alpha")
    finally:
        box.root(f"chattr -i {steps.OWNER_KEYS}")
    r.root("cd /root/vm-again && bash boxmunge/install.sh </dev/null", timeout=3000)
    r.deploy("status", say="alpha")
