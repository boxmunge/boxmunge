# SPDX-License-Identifier: Apache-2.0
"""Q rows: requests and the owner's answers, on s141 after the R rows."""
from __future__ import annotations

import subprocess
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
UNITS = "journalctl -u boxmunge-apid-gate -u boxmunge-access-render --since '-3 min' --no-pager -o cat"
QUIET = ("Permission denied", "Read-only file system", "Traceback", "Failed to connect")


def approver(r) -> str:
    listed = r.root("boxmunge-server ui passkeys list", say="vm")
    return listed.strip().splitlines()[-1].split()[0]


@row("Q.1", "a passkey enrolled as deploy cannot open the Approvals page until the supervisor names it", base="s141 after R",
     source="p5 row 5")
def choose(r):
    steps.browse(r, "main", steps.APPROVALS, expect=None, say="supervisor")
    ident = approver(r)
    r.deploy(f"ui passkeys approver {ident}", expect=(1, 2), say="sudo boxmunge-server")
    r.root(f"boxmunge-server ui passkeys approver {ident}")
    steps.browse(r, "main", steps.APPROVALS, not_say="supervisor")


@row("Q.2", "a project key asks for another project over SSH; one notice; the passkey approves; it works there", base="s141 after R",
     source="G4, p5 row 1, extra rows")
def approve(r):
    steps.issue(r, "alpha", "asker")
    before = len(steps.alerts())
    ident = steps.request(r, "asker", "project bravo")
    r.deploy("check bravo", identity="asker", expect=(1, 2, 126))
    r.deploy("access requests", identity="asker", say=ident)
    time.sleep(3)
    told = steps.alerts_since(r, before)
    r.check(len(told) == 1 and "open Approvals" in str(told[0]) and ident in str(told[0]),
            "one notice, naming the request and the page")
    steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", say=(ident, "Approved. The change is made."))
    r.deploy("check bravo", identity="asker")
    r.deploy("access whoami", identity="asker", say=("project alpha: maintain", "project bravo: maintain"))
    r.deploy("access requests", identity="asker", say=(ident,))
    r.root(UNITS, not_say=QUIET)
    time.sleep(3)
    r.check(len(steps.alerts_since(r, before)) == 2, "one more notice, that it was approved")
    steps.keep("approved_request", ident)


@row("Q.3", "a new key asked for over MCP signs in once approved; sshd's files have it", base="s141 after R",
     source="G4, p5 rows 1, 2")
def new_key(r):
    session = steps.Mcp(r, "asker")
    said = session.call("access_request", {"change": "key", "name": "alpha", "label": "second",
                                           "public_key": box.public("second")}, say="rq_")
    session.close()
    ident = steps.found(r"rq_[0-9a-z]{26}", said, r)
    r.deploy("access whoami", identity="second", expect=255, say="Permission denied")
    steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", say="Approved. The change is made.")
    r.root(f"cat {steps.PROJECT_KEYS}", say=box.public("second").split()[1])
    r.deploy("access whoami", identity="second", say="project alpha: maintain")
    r.root(UNITS, not_say=QUIET)


@row("Q.4", "deny changes nothing and the asker sees it", base="s141 after R", source="G4, p5 row 3")
def deny(r):
    ident = steps.request_key(r, "asker", "alpha", "denied")
    before = r.root(f"sha256sum {steps.ACCESS}")
    steps.browse(r, "main", steps.APPROVALS, f"deny={ident}", say="Denied. Nothing changed.")
    r.root(f"sha256sum {steps.ACCESS}", say=before.split()[0])
    r.deploy("access requests", identity="asker", say=(ident, "denied"))
    r.deploy("access whoami", identity="denied", expect=255, say="Permission denied")


@row("Q.5", "an approval of a page that is out of date is refused, and nothing changes", base="s141 after R",
     source="G4, p5 row 3")
def stale(r):
    ident = steps.request_key(r, "asker", "alpha", "stale")
    go = box.CACHE / "tmp/go"
    go.unlink(missing_ok=True)
    page = subprocess.Popen([*steps.driver("main"), steps.APPROVALS, f"pause={go}", f"approve={ident}"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    said = ""
    for line in page.stdout:
        said += line
        if line.strip() == "READY":
            break
    steps.issue(r, "bravo", "between")
    before = box.root(f"sha256sum {steps.ACCESS}").split()[0]
    go.touch()
    said += page.communicate(timeout=120)[0]
    r.step("workstation", f"approvals page open, access changed, approve {ident}", page.returncode, said, 0)
    r.judge(said, 0, None, "changed since", "Approved. The change is made.", False)
    r.root(f"sha256sum {steps.ACCESS}", say=before)
    r.deploy("access whoami", identity="stale", expect=255, say="Permission denied")
    r.root(f"boxmunge-server access requests | grep {ident}", not_say="approved")


@row("Q.6", "with the dashboard off the page is off, and the supervisor approves with a typed word", base="s141 after R",
     source="p5 row 4")
def supervisor(r):
    ident = steps.request_key(r, "asker", "alpha", "typed")
    r.root("systemctl disable --now boxmunge-gate.service")
    approve = f"sudo -n boxmunge-server access approve {ident}"
    try:
        r.local(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--resolve",
                 f"{inside.AUTH}:{box.HTTPS}:127.0.0.1", f"https://{inside.AUTH}:{box.HTTPS}/approvals"], say="50")
        r.run("supervisor", approve, options=("-tt",), stdin="no\n", expect=1, say="Type approve", not_say="Approved.")
        r.run("supervisor", approve + " </dev/null", expect=1, say="stdin is not a terminal")
        r.run("supervisor", approve, options=("-tt",), stdin="approve\n", say="Approved. The change is made.")
        r.deploy("access whoami", identity="typed", say="project alpha: maintain")
    finally:
        box.root("systemctl enable --now boxmunge-gate.service")
    r.until("systemctl is-active boxmunge-gate && docker ps --filter name=boxmunge-gate --format '{{.Status}}'", "Up")
    r.deploy(f"access approve {ident}", expect=(1, 2, 126))


DROP = "/etc/systemd/system/{}.service.d/vm-row.conf"


def crash_gate(point: str | None) -> None:
    path = DROP.format("boxmunge-apid-gate")
    if point:
        box.push(f"[Service]\nEnvironment=BOXMUNGE_TEST_CRASH_AT={point}\nRestart=no\n".encode(), path)
    else:
        box.root(f"rm -f {path}")
    box.root("systemctl daemon-reload; systemctl stop boxmunge-apid-gate.service; "
             "systemctl reset-failed boxmunge-apid-gate.service boxmunge-apid-gate.socket 2>/dev/null; "
             "systemctl start boxmunge-apid-gate.socket")


@row("Q.7", "gate killed between the record and the change: the request is voided, with one notice", base="s141 after R",
     source="p5 row 9")
def killed_before(r):
    ident = steps.request_key(r, "asker", "alpha", "marked")
    before = len(steps.alerts())
    crash_gate("access-request-marked")
    try:
        steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", expect=None, not_say="The change is made")
        r.root("journalctl -u boxmunge-apid-gate --since '-2 min' --no-pager -o cat | tail -8", say="137")
    finally:
        crash_gate(None)
    steps.browse(r, "main", steps.APPROVALS, not_say=f"Request {ident}")
    r.root(f"boxmunge-server access requests | grep -A3 {ident}", say="void")
    r.deploy("access whoami", identity="marked", expect=255, say="Permission denied")
    time.sleep(3)
    r.check(len(steps.alerts_since(r, before)) == 1, "one notice")


@row("Q.8", "gate killed between the change and its end: one health tick settles it, the key signs in, one notice",
     base="s141 after R", source="extra rows, p5 row 9")
def killed_after(r):
    ident = steps.request_key(r, "asker", "alpha", "applied")
    before = len(steps.alerts())
    crash_gate("access-request-applied")
    try:
        steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", expect=None)
        r.root("journalctl -u boxmunge-apid-gate --since '-2 min' --no-pager -o cat | tail -8", say="137")
        r.root(f"boxmunge-server access requests | grep -A3 {ident}")
        steps.tick(r)
    finally:
        crash_gate(None)
    r.root(f"boxmunge-server access requests | grep -A3 {ident}", say="approved")
    r.deploy("access whoami", identity="applied", say="project alpha: maintain")
    time.sleep(3)
    r.check(len(steps.alerts_since(r, before)) == 1, "one notice")


@row("Q.9", "the keys cannot be written: the change stands, and page and notice name access render", base="s141 after R",
     source="extra rows, p5 row 2")
def render_fails(r):
    ident = steps.request_key(r, "asker", "alpha", "unwritten")
    before = len(steps.alerts())
    path = DROP.format("boxmunge-access-render")
    box.push(b"[Service]\nExecStart=\nExecStart=/bin/false\n", path)
    box.root("systemctl daemon-reload")
    try:
        steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", say="access render")
        r.root(f"grep -c {box.public('unwritten').split()[1]} {steps.ACCESS}", say="1")
        time.sleep(3)
        told = steps.alerts_since(r, before)
        r.check("access render" in str(told), "a notice names the command")
        r.root("boxmunge-server health", expect=(1, 2), say="access render")
    finally:
        box.root(f"rm -f {path}; systemctl daemon-reload; systemctl reset-failed boxmunge-access-render 2>/dev/null; true")
    r.root("boxmunge-server access render", say="are written")
    r.deploy("access whoami", identity="unwritten", say="project alpha: maintain")


@row("Q.10", "the gate unit's masks hold, and root can replace the access and plugin files while it runs",
     base="s141 after R", source="extra rows, p5 row 12")
def masks(r):
    steps.browse(r, "main", steps.APPROVALS)
    enter = "nsenter -t $(systemctl show -p MainPID --value boxmunge-apid-gate) -m "
    r.root(enter + "head -c 40 /opt/boxmunge/config/backup.key | wc -c; "
           + enter + "sh -c ': >> /opt/boxmunge/config/plugins.yml'", expect=(1, 2), say="0", quiet=True)
    r.root("boxmunge-server access render; "
           + inside.plugin_access(f"add {inside.PLUGIN} --project alpha --level observe"), say="Plugin access updated.")
    r.root(f"{enter} sha256sum {steps.ACCESS}; sha256sum {steps.ACCESS}")
    out = r.root(f"{enter} sha256sum {steps.ACCESS} | cut -c1-64; sha256sum {steps.ACCESS} | cut -c1-64").split()
    r.check(out[0] == out[1], "the gate sees the file root replaced")
    r.root(inside.plugin_access(f"remove {inside.PLUGIN} --project alpha"), say="Plugin access updated.")


@row("Q.11", "a plugin's level is asked for, approved and applied", base="s141 after R", source="contract")
def plugin(r):
    ident = steps.request(r, "asker", f"plugin {inside.PLUGIN} --project alpha --level operate")
    steps.browse(r, "main", steps.APPROVALS, f"approve={ident}", say="Approved. The change is made.")
    r.root(f"boxmunge-server plugin access show {inside.PLUGIN}", say=("alpha", "operate"))


@row("Q.12", "a holder's requests stop at 16 and the notices do not flood", base="s141 after R", source="contract")
def many(r):
    before = len(steps.alerts())
    for number in range(16):
        steps.request_key(r, "between", "bravo", f"many{number}")
    r.deploy(f"access request key bravo --label more --public-key '{box.public('many16')}'", identity="between",
             expect=(1, 2), say="16")
    time.sleep(3)
    r.check(len(steps.alerts_since(r, before)) == 1, "one notice for the hour")


@row("Q.13", "after 7 days a request has expired, and so has a key with an end date", base="s141 after R",
     source="G4, p5 row 3")
def expiry(r):
    steps.issue(r, "alpha", "brief", "--expires 12h")
    r.root(f"cat {steps.PROJECT_KEYS}", say="expiry-time=")
    ident = steps.request_key(r, "asker", "alpha", "late")
    r.deploy("access whoami", identity="brief", say="project alpha")
    box.root("systemctl stop systemd-timesyncd chrony 2>/dev/null; hwclock --test >/dev/null 2>&1; date -s '+8 days'")
    try:
        r.root("date")
        r.deploy("access whoami", identity="brief", expect=(1, 2, 126, 255), quiet=True, not_say="project alpha")
        steps.browse(r, "main", steps.APPROVALS, not_say=f"Request {ident}", expect=None)
        r.run("supervisor", f"sudo -n boxmunge-server access approve {ident} </dev/null", expect=(1, 2), say="expired")
        r.deploy("access requests", identity="asker", say=(ident, "expired"))
    finally:
        box.root("date -s '-8 days'; systemctl start systemd-timesyncd 2>/dev/null; true")


@row("Q.14", "revoking and adding: AIDE names deploy.keys only after an owner key changed", base="s141 after R",
     source="p5 row 11")
def aide(r):
    check = ("aide --config=/etc/aide/aide.conf --check 2>&1 | grep -E 'AIDE found|deploy.keys|project.keys|access.yml'; true")
    if not box.root("command -v aide || true").strip():
        raise box.NotRun("AIDE is not installed on this box")
    box.root("aide --config=/etc/aide/aide.conf --init >/dev/null 2>&1; "
             "cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db", check=False)
    steps.issue(r, "alpha", "aided")
    r.root(check, say="AIDE found", not_say="deploy.keys", timeout=1800)
    who = r.deploy("access whoami")
    second = next((line for line in who.splitlines() if box.fingerprint("owner2") in line), "")
    ident = steps.found(r"cr_[0-9a-z]{26}", second, r)
    r.deploy(f"access revoke {ident} --reason second-owner-key", say="are refused from now on")
    r.deploy("version", identity="owner2", expect=255, say="Permission denied")
    r.root(check, say="deploy.keys", timeout=1800)
