# SPDX-License-Identifier: Apache-2.0
"""U rows: 0.14.0 to 0.14.1 and what must be the same afterwards.
Start from s140. U.4 is the upgrade; U.12 closes its probation."""
from __future__ import annotations

import json

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps
from access0141_rows_aide import rebuilt

row = box.row


@row("U.1", "0.14.0: the documented sshd check prints the documented lines", base="s140",
     source="extra rows; OPERATIONS 'Which SSH keys deploy accepts'")
def documented_check(r):
    r.run("supervisor", "sudo sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 "
                        "| grep -E '^authorizedkeys(file|command) '",
          say=("authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2", "authorizedkeyscommand none"))


@row("U.2", "0.14.0: a passkey is enrolled and the sensitive read works through the dashboard plugin", base="s140",
     source="G1")
def passkey_before(r):
    steps.settled(r)
    steps.enroll(r, "main")
    steps.browse(r, "main", steps.read("alpha", "project.logs"), say="200 {")


@row("U.3", "0.14.0: keys, files and every plugin decision recorded", base="s140", source="G2")
def before(r):
    steps.record_decisions(r, "before")
    box.root(f"echo '{box.public('owner2')}' >> ~deploy/.ssh/authorized_keys")
    r.deploy("version", identity="owner2", say=inside.BASE)
    r.root("cp ~deploy/.ssh/authorized_keys /opt/boxmunge/vm-test/owner-keys; cat /opt/boxmunge/vm-test/owner-keys; "
           "ls -la /opt/boxmunge/config; cat /opt/boxmunge/config/plugins.yml")
    r.root("docker exec $(docker ps -qf name=ops | head -1) python /app/call.py POST /v1/actions/jobs.list "
           "'{\"params\":{}}'", say="200 ")
    # So that this test's own units are in AIDE's database, as an owner's own files are.
    r.root("aideinit -y -f; ls -la /var/lib/aide", say="aide.db", timeout=2400)


@row("U.4", "deploy upgrades 0.14.0 to 0.14.1 over SSH and reads the one-line enrolment summary", base="s140",
     source="G1, p2 row 1")
def upgrade(r):
    box.root(f"test -d /opt/boxmunge/vm-test/release/{inside.NEW}")
    r.deploy(f"upgrade --target {inside.NEW}", timeout=3000,
             say=("Access: 2 owner keys", "2 projects enrolled; plugin access unchanged."))
    r.deploy("version", say=inside.NEW)
    r.root(inside.AIDE_READY, timeout=1500)
    r.root("cat /opt/boxmunge/upgrade-state/probation.json; cat /opt/boxmunge/upgrade-state/active-slot",
           say="expires_at")


@row("U.5", "the owner's key, a terminal and the supervisor work; sshd shows the new settings", base="s141 in probation",
     source="G2, G8d, p2 row 1")
def sign_in(r):
    r.deploy("access whoami", say="owner")
    r.deploy("status", say="alpha")
    r.run("deploy", "", options=("-tt",), stdin="access whoami\nexit\n", say="owner", expect=None)
    r.run("supervisor", "sudo -n id -u", say="0")
    r.root("sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 | "
           "grep -iE '^(authorizedkeysfile|forcecommand|exposeauthinfo|authorizedkeyscommand) '",
           say=(steps.OWNER_KEYS, steps.PROJECT_KEYS.rsplit("/", 1)[1], "forcecommand", "exposeauthinfo yes"))
    r.root("sshd -T -C user=supervisor,host=localhost,addr=127.0.0.1 | grep -iE '^(authorizedkeysfile|forcecommand) '",
           not_say=steps.OWNER_KEYS)
    r.root(f"cut -d' ' -f1-2 /opt/boxmunge/vm-test/owner-keys; grep -v '^#' {steps.OWNER_KEYS}",
           say=box.public("owner").split()[1])


@row("U.6", "owner and mode of the access files", base="s141 in probation", source="p1 row 5")
def modes(r):
    r.root(f"stat -c '%n %U:%G %a' {steps.ACCESS} /var/lib/boxmunge/access "
           f"/var/lib/boxmunge/access/migrated /etc/boxmunge /etc/boxmunge/ssh {steps.OWNER_KEYS} "
           f"$(readlink -f /opt/boxmunge/env-active)/project.keys",
           say=(f"{steps.ACCESS} root:deploy 644", "/var/lib/boxmunge/access root:deploy 751",
                f"{steps.OWNER_KEYS} root:root 644", "project.keys root:root 644"))


@row("U.7", "every plugin decision is the same as on 0.14.0", base="s141 in probation", source="G2")
def decisions(r):
    steps.record_decisions(r, "after")
    r.root(f"python3 -c \"import json; a, b = (json.load(open('{steps.DECIDED}.' + n)) for n in ('before', 'after')); "
           "print(len(a), 'decisions before,', len(b), 'after'); "
           "print('differ:', [k for k in a if a[k] != b.get(k)]); print('new:', [k for k in b if k not in a])\"",
           say=("differ: []",))


@row("U.8", "the installed plugin still reads its default data and the sensitive read works", base="s141 in probation",
     source="extra rows, p1 row 1")
def plugin_reads(r):
    call = "docker exec $(docker ps -qf name=ops | head -1) python /app/call.py POST /v1/actions/"
    r.root(call + "jobs.list '{\"params\":{}}'", say="200 ")
    for project, name in (("alpha", "project.logs"), ("bravo", "project.health")):
        steps.browse(r, "main", steps.read(project, name), say="200 {")


@row("U.9", "health has no error; the self-test and rehearsal lines and timers are there", base="s141 in probation",
     source="self-test step 1, p6")
def health(r):
    r.deploy("health", expect=(0, 1), say=("deploy-keys", "self-test"))
    r.root("systemctl list-timers --all --no-pager | grep -E 'self-test|rehearsal'; "
           "systemctl show -p Persistent boxmunge-self-test.timer; systemctl --failed --no-pager",
           say=("boxmunge-self-test.timer", "boxmunge-rehearsal.timer", "Persistent=no", "0 loaded units listed"))


@row("U.10", "AppArmor and AIDE say nothing about /etc/boxmunge", base="s141 in probation", source="p2 row 9")
def quiet(r):
    rebuilt(r)
    r.root("journalctl -k -b --no-pager | grep -i 'apparmor=\"DENIED\"' | grep -c boxmunge || true", say="0")
    out = r.root("systemctl list-units --all --no-pager | grep -i aide; aide --version 2>&1 | head -1; "
                 "aide --config=/etc/aide/aide.conf --check 2>&1 | grep -E 'AIDE found|/etc/boxmunge|/var/lib/boxmunge' | head; true",
                 say="AIDE found", timeout=1800)
    r.check("/etc/boxmunge" not in out, "AIDE lists nothing below /etc/boxmunge")


@row("U.11", "sudo -iu deploy from the supervisor's session opens no deploy session", base="s141 in probation",
     source="p2 row 10")
def no_key_session(r):
    r.run("supervisor", "sudo -n -iu deploy status </dev/null", expect=(1, 2, 126),
          say="does not say which key opened it")


@row("U.13", "probation closes by its own check", base="s141 in probation", source="scope")
def close(r):
    out = r.root(inside.END_PROBATION)
    r.check("probation.json" not in out.splitlines(), "no probation record is left")
    inside.wrap_tools()


@row("U.12", "owner's daily commands and MCP answer as before", base="s141", source="p3b row 10")
def daily(r):
    for command in ("status", "inbox", "jobs", "check alpha", "backup bravo", "logs alpha", "log --project alpha"):
        r.deploy(command, say="" if command == "inbox" else ())
    calls = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "vm", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}]
    r.deploy("mcp-serve", stdin="\n".join(map(json.dumps, calls)) + "\n", expect=None, say=('"id":2', "tools"))
