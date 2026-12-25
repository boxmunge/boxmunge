# SPDX-License-Identifier: Apache-2.0
"""K rows: an upgrade that stops because of deploy's keys, from s140 (K.1-K.6) and s141 (K.7-K.9)."""
from __future__ import annotations

import subprocess
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
AUTHORIZED = "~deploy/.ssh/authorized_keys"


def option_line() -> str:
    return f'from="10.0.2.2" {box.public("owner2")}'


def put_line(line: str, file: str = AUTHORIZED) -> None:
    box.push(f"{line}\n".encode(), "/opt/boxmunge/vm-test/line")
    box.root(f"cat /opt/boxmunge/vm-test/line >> {file}; chown deploy:deploy {file}; chmod 600 {file}")


def stops(r, since: int) -> list[dict]:
    return [a for a in steps.alerts_since(r, since) if "stopped" in a["title"]]


def still_old(r, begun: bool = False) -> None:
    """0.14.0 is live and serves. Once the keys are enrolled (begun) an access file may be there, but
    without the marker that would make it count."""
    r.deploy("version", say=inside.BASE)
    r.deploy("status", say="alpha")
    absent = "/var/lib/boxmunge/access/migrated" if begun else "/opt/boxmunge/config/access.yml"
    r.root(f"cat /opt/boxmunge/upgrade-state/blocklist.json; test ! -e {absent} && echo not moved over", say="not moved over")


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
    told = stops(r, before)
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
    box.push(f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL}\n".encode(), "/opt/boxmunge/vm-test/sudo-env")
    box.push(b"Defaults env_file=/opt/boxmunge/vm-test/sudo-env\n", "/etc/sudoers.d/vm-row")
    try:
        r.deploy("upgrade", timeout=3000, say="Access: 2 owner keys")
    finally:
        box.root("rm /etc/sudoers.d/vm-row")
    r.deploy("version", identity="owner2", say=inside.NEW)


@row("K.3", "from 0.14.0 in a terminal the reason is printed; 0.14.0's upgrader names no terminal, so the alert comes too", base="s140", source="extra rows")
def terminal(r):
    put_line(option_line())
    inside.offer(inside.NEW)
    before = len(steps.alerts())
    r.deploy(f"upgrade --target {inside.NEW}", options=("-tt",), expect=None, timeout=3000, say="from=")
    time.sleep(3)
    still_old(r)
    r.check(len(stops(r, before)) == 1, "one alert, as expected from 0.14.0's upgrader")


@row("K.4", "a second key file with content, and /etc/boxmunge closed to deploy, each stop it by name",
     base="after K.3", source="p2 rows 6, 11")
def others(r):
    box.root(f"cp /opt/boxmunge/vm-test/owner-keys {AUTHORIZED} 2>/dev/null || sed -i '/^from=/d' {AUTHORIZED}")
    put_line(box.public("owner2"), "~deploy/.ssh/authorized_keys2")
    steps.settled(r)
    # A health tick holds the upgrade lock for a moment; the rows here are about the keys.
    box.root("systemctl stop boxmunge-health.timer")
    attempt = f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}"
    inside.wrap_tools()
    r.root(attempt, expect=(1, 2), timeout=3000, say="authorized_keys2")
    still_old(r)
    box.root("rm ~deploy/.ssh/authorized_keys2; mkdir -p /etc/boxmunge; stat -c '%a' /etc/boxmunge > /opt/boxmunge/vm-test/mode; "
             "chmod 700 /etc/boxmunge")
    try:
        steps.settled(r)
        inside.wrap_tools()
        r.root(attempt, expect=(1, 2), timeout=3000, say=("/etc/boxmunge", "chmod"))
        still_old(r, begun=True)
    finally:
        box.root("chmod $(cat /opt/boxmunge/vm-test/mode) /etc/boxmunge")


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
    steps.refuse_keys(r)
    try:
        r.root(f"rm -rf /opt/boxmunge/vm-test/again; mkdir /opt/boxmunge/vm-test/again; cd /opt/boxmunge/vm-test/again; "
               f"tar xzf /opt/boxmunge/vm-test/release/{inside.NEW}/boxmunge-{inside.NEW}.tar.gz; bash boxmunge/install.sh </dev/null",
               expect=tuple(range(1, 126)), timeout=3000)
        r.deploy("status", say="alpha")
    finally:
        steps.accept_keys()
    r.root("cd /opt/boxmunge/vm-test/again && bash boxmunge/install.sh </dev/null", timeout=3000)
    r.deploy("status", say="alpha")


def _stopping(r, options: tuple[str, ...] = (), *, drop: bool = False) -> list[dict]:
    """deploy upgrades 0.14.1 to the next version, whose key step fails; returns the alerts about it."""
    steps.settled(r)
    inside.upload_release(inside.NEXT)
    inside.wrap_tools()
    inside.offer(inside.NEXT)
    box.root("systemctl stop boxmunge-health.timer")
    steps.refuse_keys(r)
    before, command = len(steps.alerts()), f"upgrade --target {inside.NEXT}"
    try:
        if drop:
            session = subprocess.Popen(box.ssh_argv("deploy", command, options=options), stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            r.root("until pgrep -f 'bash .*install[.]sh' >/dev/null; do sleep 0.2; done; pgrep -af 'bash .*install[.]sh'",
                   say="install.sh", timeout=1200)
            session.kill()
            r.step("deploy with key owner (session killed while the installer ran)", command, session.wait(),
                   session.communicate()[0], 0)
            r.root("sleep 3; pgrep -af 'bash .*install[.]sh'", say="install.sh")
            # The run's own output had only the closed terminal to go to; the alert carries the reason.
            r.root("while pgrep -f 'bash .*install[.]sh' >/dev/null; do sleep 1; done; sleep 35; "
                   "ps -eo pid,ppid,args | grep -E '[b]oxmunge-upgrade|[i]nstall[.]sh'; echo listed",
                   timeout=1800, say="listed", not_say="_detached")
        else:
            r.deploy(command, options=options, expect=None, timeout=3000, say="deploy's SSH keys are not ready")
            time.sleep(3)
        r.deploy("version", say=inside.NEW)
        return stops(r, before)
    finally:
        steps.accept_keys()


@row("K.7", "0.14.1's own upgrader stops on the keys at a terminal: the reason is read there and no alert is sent",
     base="s141", source="after fresh-aide")
def at_terminal(r):
    r.check(not _stopping(r, ("-tt",)), "no alert that the upgrade stopped")


@row("K.8", "the same without a terminal: one alert", base="s141", source="after fresh-aide")
def no_terminal(r):
    r.check(len(_stopping(r)) == 1, "one alert that the upgrade stopped")


@row("K.9", "the same started at a terminal whose ssh session drops: one alert", base="s141", source="after fresh-aide")
def dropped(r):
    r.check(len(_stopping(r, ("-tt",), drop=True)) == 1, "one alert that the upgrade stopped")


@row("K.10", "an upgrade that stops early leaves nothing holding its lock: the documented way out works at once",
     base="s140", source="after watcher-sleep (PR #682)")
def at_once(r):
    put_line(option_line())
    inside.offer(inside.NEW)
    # A health tick takes the same lock for a moment, which is not what this row looks at.
    box.root("systemctl stop boxmunge-health.timer")
    r.deploy(f"upgrade --target {inside.NEW}", expect=None, timeout=3000, say="from=")
    began = time.time()
    r.root("pgrep -af 'sleep [6]0'; echo listed; cat /proc/locks", say="listed", not_say="sleep 60")
    box.root(f"sed -i 's/^from=\"[^\"]*\" //' {AUTHORIZED}")
    inside.wrap_tools()
    r.deploy(f"upgrade --clear-blocklist {inside.NEW}", not_say="Another upgrade is in progress")
    r.note(f"The next try starts {time.time() - began:.0f} s after the stop.")
    r.deploy(f"upgrade --target {inside.NEW}", timeout=3000, say="Access: 2 owner keys",
             not_say="Another upgrade is in progress")
    r.deploy("version", identity="owner2", say=inside.NEW)
