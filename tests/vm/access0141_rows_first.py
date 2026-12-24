# SPDX-License-Identifier: Apache-2.0
"""N rows: AIDE's first database on a new box, from the moment the installer ends."""
from __future__ import annotations

import io
import tarfile
import threading
import time

import access0141_bases as bases
import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps
from access0141_rows_aide import JOB, JOB_ENDED, MARKER, RECORD, listed, serve_offers

row = box.row
MARK = "/opt/boxmunge/upgrade-root/aide-first-build"
HEALTH = "boxmunge-server health 2>&1 | grep -i -A2 aide"
BUILDING = "AIDE installed; its first database is being built in the background"
COMMAND = "sudo boxmunge-server _aide-rebaseline"
STATE = f"ls -la {MARK} {MARKER} {RECORD} /var/lib/aide 2>&1; cat {MARKER} {RECORD} 2>&1; true"


def install(r, **options) -> None:
    began = time.time()
    bases.install(inside.NEW, **options)
    r.step("root on a new box", "install.sh of 0.14.1 (whole log: install-0.14.1.log)", 0,
           (box.EVIDENCE / f"install-{inside.NEW}.log").read_text()[-1500:], time.time() - began)


def built(r) -> None:
    r.root(f"{JOB_ENDED}; journalctl -u {JOB} --no-pager -o short-iso | tail -5; {STATE}", timeout=2400,
           say=('"status": "built"', "AIDE's first database was built under boxmunge's rules", "aide.db"))
    r.root(f"test ! -e {MARK} && echo the mark is gone; cat {MARKER}", say=("the mark is gone", "3"))


def gate(r, name: str, say) -> None:
    r.root(f"rm -rf /root/vm-evidence-{name}; python3 /root/vm-gate/gate-check --expect-version {inside.NEW} --profile fresh "
           f"--only AIDE-DB AIDE-LEFTOVER --evidence-dir /root/vm-evidence-{name}", say=say, not_say="FAIL ")


@row("N.1", "straight after install.sh: health is OK, the gate harness skips, a forced daily check waits; then all run",
     base="raw", source="after fresh-aide")
def during(r):
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:
        tar.add(box.REPO / "scripts/gate", arcname="vm-gate")
    box.push(packed.getvalue(), "/root/vm-gate.tar.gz", port=box.FIRST_SSH)
    install(r)
    r.root("tar xzf /root/vm-gate.tar.gz -C /root; "
           f"systemctl show {JOB} -p LoadState,ActiveState,Type,Before; {STATE}", say=("ActiveState=activating", MARK))
    gate(r, "during", ("AIDE-DB", "AIDE-LEFTOVER", "SKIP", "still running"))
    r.root(HEALTH, say=BUILDING)
    r.root("systemctl start --no-block dailyaidecheck.service; sleep 5; systemctl list-jobs --no-pager; "
           f"systemctl show dailyaidecheck {JOB} -p Id,ActiveState", say=("dailyaidecheck.service", "waiting"))
    built(r)
    r.root("while systemctl is-active dailyaidecheck | grep -q activating; do sleep 3; done; "
           "systemctl show dailyaidecheck -p Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp; "
           "journalctl -u dailyaidecheck --no-pager -o short-iso | tail -8; ls -la --time-style=full-iso /var/lib/aide",
           say=("Result=success", "ExecMainStatus=0"), not_say="ExecMainStartTimestamp=\n", timeout=2400)
    gate(r, "after", ("AIDE-DB", "AIDE-LEFTOVER", "PASS"))
    r.root(HEALTH, not_say=("being built", "WARN", "nothing yet"))


@row("N.2", "the new box's `aide --check` before and after a restart lists no file of a slot", base="after N.1",
     source="after fresh-aide")
def lists(r):
    before = listed(r, "fresh-before-restart")
    box.power_off()
    box.start()
    r.root("until [ $(cut -d. -f1 /proc/uptime) -ge 75 ]; do sleep 2; done; uptime -s", say="20")
    after = listed(r, "fresh-after-restart")
    for name, paths in (("before", before), ("after", after)):
        r.note(f"{name} the restart: {len(paths)} paths\n" + "\n".join(paths[:60]))
    r.check(not [p for p in before + after if p.startswith("/opt/boxmunge/env-")], "no slot file is listed")


@row("N.3", "a restart during the first build: health warns, and its command completes the build", base="raw",
     source="after fresh-aide")
def cut_off(r):
    install(r)
    r.root(f"systemctl show {JOB} -p ActiveState; {STATE}", say=("ActiveState=activating", MARK))
    box.power_off()
    box.start()
    r.root(STATE, say=MARK)
    r.root(HEALTH, say=("AIDE checks nothing yet", "the build was cut off", COMMAND))
    r.run("supervisor", COMMAND, timeout=2400)
    built(r)
    r.root(HEALTH, not_say=("nothing yet", "being built"))


@row("N.4", "the installer killed after AIDE is installed, then run again: the box ends with a database", base="raw",
     source="after fresh-aide")
def interrupted(r):
    failed: list[str] = []

    def first_try() -> None:
        try:
            bases.install(inside.NEW)
        except box.BoxError as error:
            failed.append(str(error))

    trying = threading.Thread(target=first_try)
    trying.start()
    port = {"port": box.FIRST_SSH}
    seen = box.root("until [ -e /etc/cron.daily/boxmunge-aide-check ]; do sleep 0.3; done; pkill -9 -f 'install[.]sh'; "
                    f"pkill -9 -f 'bootstrap[/]'; sleep 2; pgrep -af 'install[.]sh|bootstrap[/]'; {STATE}", timeout=2400, **port)
    trying.join(300)
    r.step("root", "kill the installer once AIDE is installed", 0, seen, 0)
    r.check(bool(failed), "the first install did not finish")
    r.check(MARK in seen and "aide.db" not in seen, "the mark is there and no database")
    # The first try got past its sshd and firewall steps, so the box answers on its new port only.
    install(r, user="supervisor", port=box.SSH)
    built(r)


@row("N.5", "a database moved away on an existing box: health warns, and an upgrade does not build one", base="after N.3",
     source="after fresh-aide")
def moved_away(r):
    r.root(f"mkdir /root/vm-aide; mv /var/lib/aide/aide.db* /root/vm-aide/; {STATE}")
    warned = ("AIDE", "missing")
    r.root("boxmunge-server health --json | python3 -c \"import json, sys; "
           "print(*[c for c in json.load(sys.stdin)['checks'] if c['name'] == 'aide'])\"", say="aide")
    r.root(COMMAND.removeprefix("sudo ") + f"; cat {RECORD}", say=(*warned, "run aideinit to make one"), expect=None)
    r.root(HEALTH, say=("WARN aide", "database not initialised"))
    serve_offers()
    inside.upload_release(inside.NEXT)
    steps.settled_lock(r)
    r.root(inside.upgrade(inside.NEXT), timeout=3000, say=f"Upgrade to {inside.NEXT} complete")
    r.root(f"{JOB_ENDED}; ls -la /var/lib/aide; test ! -e /var/lib/aide/aide.db && echo still no database",
           say="still no database", timeout=2400)
    r.root(HEALTH, say=("WARN aide", "database not initialised"))


@row("N.6", "an image that has AIDE without a database: the install ends with one", base="raw", source="after fresh-aide")
def in_the_image(r):
    port = {"port": box.FIRST_SSH}
    said = box.root("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq aide aide-common; "
                    "ls -la /var/lib/aide; dpkg -l aide aide-common | tail -2", timeout=1200, **port)
    r.step("root on the image", "apt-get install aide aide-common; ls -la /var/lib/aide", 0, said, 0)
    r.check("aide.db" not in said, "the package made no database")
    install(r)
    built(r)


@row("N.7", "aide.conf removed while the first build is due: the build names it, and health's two commands finish it",
     base="raw", source="after fresh-aide")
def without_config(r):
    install(r)
    box.root(f"systemctl stop {JOB}; rm /etc/aide/aide.conf")
    r.root(STATE, say=MARK)
    r.root(COMMAND.removeprefix("sudo "), expect=tuple(range(1, 126)), say="AIDE's config /etc/aide/aide.conf is missing")
    told = " ".join(r.root(HEALTH, say=("aide.conf is missing", COMMAND)).split())
    first = steps.found(r"first put it back with '([^']+)'", told, r)
    r.run("supervisor", first, timeout=1200)
    r.run("supervisor", COMMAND, timeout=2400)
    built(r)
    r.root(HEALTH, not_say=("nothing yet", "missing"))
