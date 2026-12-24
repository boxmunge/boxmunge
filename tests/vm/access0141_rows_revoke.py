# SPDX-License-Identifier: Apache-2.0
"""R rows: ending access, on s141 after the S rows (S.1 made the first keys)."""
from __future__ import annotations

import json
import subprocess
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
ENDED = "are refused from now on"


@row("R.1", "a revoked key is refused at its next command and at sign-in, with the reason", base="s141 after S",
     source="G3")
def revoke(r):
    r.deploy("access whoami", identity="keeper", say="project alpha")
    r.deploy(f"access revoke {steps.kept('keeper')} --reason vm-test", say=ENDED)
    r.deploy("status", identity="keeper", expect=(1, 2, 126, 255), not_say="alpha", quiet=True)
    r.root(f"cat {steps.PROJECT_KEYS}", not_say=box.public("keeper").split()[1], quiet=True)
    r.root(f"tail -2 {steps.LEDGER}", say=(steps.kept("keeper"), "vm-test"))
    r.root(f"stat -c '%U:%G %a' {steps.LEDGER}", say="root:deploy 644")
    r.deploy("access whoami", identity="watcher", say="project alpha: observe")


@row("R.2", "an open terminal and an open MCP session are refused after the revoke", base="s141 after S",
     source="p3b row 4, p5 row 8")
def open_sessions(r):
    ident = steps.issue(r, "alpha", "sessioner")
    session = steps.Mcp(r, "sessioner")
    session.call("check", {"project": "alpha"})
    shell = subprocess.Popen(box.ssh_argv("deploy", None, identity="sessioner", options=("-tt",)), text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    shell.stdin.write("access whoami\n")
    shell.stdin.flush()
    time.sleep(8)
    r.deploy(f"access revoke {ident} --reason ended", say=ENDED)
    session.call("check", {"project": "alpha"}, error=True, say="revoked")
    shell.stdin.write("check alpha\nexit\n")
    shell.stdin.flush()
    text = shell.communicate(timeout=120)[0]
    r.step("deploy terminal with key sessioner", "access whoami; [key revoked]; check alpha", shell.returncode, text, 0)
    r.judge(text, 0, None, ("project alpha: maintain", "This key was revoked at"), (), False)


@row("R.3", "a queued job of a key revoked before it runs is refused at execution", base="s141 after S",
     source="G3, p4 row 2")
def queued(r):
    ident = steps.issue(r, "alpha", "heldback")
    # The lock may not be held while the job is queued, so the runner is held back until it is.
    box.root("systemctl stop boxmunge-jobs.path")
    try:
        said = r.deploy("""job run project.backup '{"project":"alpha"}' --detach""", identity="heldback", say="queued")
        job = steps.found(r"job (\S+) queued", said, r)
        box.root("systemd-run --unit=vm-hold --collect flock /opt/boxmunge/state/alpha.lock sleep 90; sleep 1; "
                 "systemctl start boxmunge-jobs.path; systemctl start --no-block boxmunge-jobs.service; sleep 6")
        held = json.loads(box.ssh("deploy", f"job show {job} --json").stdout)
        r.note(json.dumps(held))
        r.check(held.get("state") in ("queued", "running", "waiting"), "the job waits for the project's lock")
        r.deploy(f"access revoke {ident}", say=ENDED)
    finally:
        box.root("systemctl stop vm-hold; systemctl start boxmunge-jobs.path", check=False)
    deadline = time.time() + 180
    while (shown := json.loads(box.ssh("deploy", f"job show {job} --json").stdout)).get("state") in (
            "queued", "running", "waiting") and time.time() < deadline:
        time.sleep(3)
    r.note(json.dumps(shown))
    r.deploy(f"job show {job} --events", expect=(0, 1), say="forbidden")


@row("R.4", "a revoked key comes back only with --reinstate", base="s141 after S", source="contract")
def reinstate(r):
    add = f"access add alpha --label again --public-key '{box.public('keeper')}'"
    r.deploy(add, expect=(1, 2), say="--reinstate")
    ident = steps.found(r"cr_[0-9a-z]{26}", r.deploy(add + " --reinstate", say="Added key"), r)
    r.deploy("access whoami", identity="keeper", say="project alpha: maintain")
    r.deploy(f"access revoke {ident}", say=ENDED)
    r.deploy("access whoami", identity="keeper", expect=(1, 2, 126, 255), quiet=True, not_say="maintain")


@row("R.5", "record of revocations not readable by deploy: project keys refused, the owner works", base="s141 after S",
     source="p3b row 5, p4 row 3")
def unreadable(r):
    box.root(f"chmod 600 {steps.LEDGER}")
    try:
        r.deploy("check alpha", identity="watcher", expect=(1, 2, 126), not_say="Traceback")
        r.deploy("status", say="alpha")
    finally:
        box.root(f"chmod 644 {steps.LEDGER}")
    r.deploy("check alpha", identity="watcher")
    box.root(f"chmod 600 {steps.ACCESS}")
    try:
        r.deploy("check alpha", identity="watcher", expect=(1, 2, 126), not_say="Traceback")
        r.deploy("status", expect=None)
    finally:
        box.root(f"chmod 644 {steps.ACCESS}")
    r.deploy("check alpha", identity="watcher")


@row("R.6", "a damaged record: health names the repair, the owner works, project keys wait; the repair mends it",
     base="s141 after S", source="p1 row 6")
def damaged(r):
    box.root(f"cp -p {steps.LEDGER} /opt/boxmunge/vm-test/ledger; sed -i '2,$d; s/./x/5' {steps.LEDGER}")
    r.deploy("health", expect=(1, 2), say="access verify --repair")
    r.deploy("status", say="alpha")
    r.deploy("check alpha", identity="watcher", expect=(1, 2, 126), not_say="Traceback")
    r.run("supervisor", "sudo -n boxmunge-server access verify", expect=(1, 2), say="repair")
    r.run("supervisor", "sudo -n boxmunge-server access verify --repair", options=("-tt",), expect=0,
          stdin="repair\n", say="repair")
    r.run("supervisor", "sudo -n boxmunge-server access verify", say="are sound")
    r.deploy("access whoami", identity="keeper", expect=(1, 2, 126, 255), quiet=True, not_say="maintain")
    r.deploy("check alpha", identity="watcher")


@row("R.7", "a plugin grant removed on 0.14.1 is refused at the plugin's next call", base="s141 after S",
     source="extra rows, p1 row 1")
def plugin(r):
    steps.browse(r, "main", steps.read("bravo", "project.health"), say="200 {")
    for project in ("bravo", "'*'"):
        r.root(inside.plugin_access(f"remove {inside.PLUGIN} --project {project}"), say="Plugin access updated.")
    steps.browse(r, "main", steps.read("bravo", "project.health"), say=("403 {", "forbidden"))
    steps.record_decisions(r, "revoked")


@row("R.8", "a deleted and re-added project does not let the old key back in", base="s141 after S", source="p1 row 7")
def readded(r):
    r.root("boxmunge-server project-add gitapp")
    steps.issue(r, "gitapp", "leaver")
    r.deploy("access whoami", identity="leaver", say="project gitapp: maintain")
    r.deploy("project-delete gitapp --yes")
    r.root("boxmunge-server project-add gitapp")
    r.deploy("secrets list gitapp", identity="leaver", expect=(1, 2, 126, 255), quiet=True, not_say="Traceback")
    r.deploy("access whoami", identity="leaver", expect=None, quiet=True, not_say="project gitapp")


@row("R.9", "power cut in the middle of a revoke: the record comes first, and the key stays out", base="s141 after S",
     source="p1 row 3")
def cut(r):
    ident = steps.issue(r, "alpha", "cutter")
    helper = "/opt/boxmunge/env-active/bin/boxmunge-server"
    owner = steps.found(r"cr_[0-9a-z]{26}", r.deploy("access whoami"), r)
    out = box.root(f"cd /; BOXMUNGE_TEST_CRASH_AT=access-tombstones-appended {helper} access-helper revoke {owner} "
                   f"'{json.dumps({'id': ident, 'reason': 'cut'})}' </dev/null; echo exit $?", check=False)
    r.note(f"the helper, killed after the record was written:\n\n````\n{out}\n````")
    r.check("exit 137" in out, "the helper died at the crash point")
    box.power_off(cut=True)
    box.start()
    r.root(f"grep -c {ident} {steps.LEDGER}", say="1")
    r.deploy("check alpha", identity="cutter", expect=(1, 2, 126, 255), quiet=True, not_say="Traceback")
    r.deploy(f"access revoke {ident}", expect=None)
    r.run("supervisor", "sudo -n boxmunge-server access verify", say="are sound")
    r.deploy("health", expect=(0, 1), not_say="access verify --repair")
