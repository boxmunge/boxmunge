# SPDX-License-Identifier: Apache-2.0
"""V rows (restore rehearsals), W rows (ready before the first smoke test), F rows
(a fresh install), and what is left over (X)."""
from __future__ import annotations

import json
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
IDLE = 75
STORE = f"/srv/offsite/{box.NAME}"
LEFT = ("{ docker ps -a --format '{{.Names}}'; docker volume ls -q; docker network ls --format '{{.Name}}'; } "
        "| grep -c -- -rehearsal; true")
PRODUCTION = "docker ps --no-trunc --format '{{.ID}} {{.Names}}' | grep -vE 'rehearsal|selftest' | sort | sha256sum"


def record(r, project: str = "alpha") -> dict:
    return json.loads(r.root(f"cat /opt/boxmunge/state/recovery/{project}.json"))


def fresh_backup(r, project: str = "alpha") -> None:
    r.deploy(f"backup {project}")
    r.deploy("backup-sync", quiet=True)


def deploy_ref(r, project: str, number: int, **options) -> str:
    expect, say = options.pop("expect", 0), options.pop("say", ())
    ref = inside.put_bundle(project, number, **options)
    return r.deploy(f"prod-deploy {project} --ref {ref}", expect=expect, say=say, timeout=1800)


@row("V.1", "a production restore of alpha leaves the access file byte for byte as it was", base="s141", source="G6")
def restore(r):
    steps.issue(r, "alpha", "restorer")
    before = r.root(f"sha256sum {steps.ACCESS} {steps.LEDGER}")
    r.deploy("restore alpha --yes", timeout=1800, expect=0)
    r.root(f"sha256sum {steps.ACCESS} {steps.LEDGER}", say=before.strip().replace("\n", " "))
    r.deploy("check alpha", identity="restorer")


@row("V.2", "a rehearsal passes; production, the proxy's network and the access file are as before; nothing is left",
     base="s141", source="G6, p6 rows 1, 5")
def passes(r):
    fresh_backup(r)
    before = r.root(f"{PRODUCTION}; sha256sum {steps.ACCESS}")
    r.deploy("rehearse alpha", timeout=1800, say="PASSED: alpha")
    r.root(f"{PRODUCTION}; sha256sum {steps.ACCESS}", say=before.split("\n")[0].split()[0])
    r.root("docker network inspect boxmunge-proxy --format '{{range .Containers}}{{.Name}} {{end}}'",
           not_say="rehearsal")
    r.root(LEFT, say="0")
    done = record(r)
    r.check(done["last_pass"]["coverage"] == "restore_and_checks", "the app's checks were part of it")


@row("V.3", "a project key may rehearse its own project, not another's, and not the schedule", base="s141", source="p6")
def by_key(r):
    r.deploy("rehearse alpha", identity="restorer", timeout=1800, say="PASSED: alpha")
    r.deploy("rehearse bravo", identity="restorer", expect=(1, 2, 126), not_say="PASSED")
    r.deploy("rehearse schedule off", identity="restorer", expect=(1, 2, 126))


REACH = """#!/bin/sh
wget -q -O- -T 5 http://127.0.0.1:8080/ >/dev/null || exit 1
case "$(cat /uploads/reach 2>/dev/null)" in on) ;; *) exit 0 ;; esac
gw=$(ip route | awk '/default/ {print $3}'); own=$(hostname -i | cut -d. -f1-3).1; said=
for to in "${gw:-$own}:922" "$own:22" "$own:2019" 10.0.2.15:922 10.0.2.3:53 1.1.1.1:443; do
    if nc -w 3 -z "${to%:*}" "${to#*:}" 2>/dev/null; then said="$said $to"; fi
done
nslookup -timeout=3 example.org >/dev/null 2>&1 && said="$said dns"
echo "reached:${said:- nothing}" >&2
exit 1
"""


@row("V.4", "from inside the copy: gateway, sshd, Caddy's admin port, outside addresses and DNS cannot be reached",
     base="s141", source="G6, p6 row 9")
def isolated(r):
    deploy_ref(r, "alpha", 31, smoke=REACH)
    box.root("d=/opt/boxmunge/projects/alpha/data/uploads; echo on > $d/reach; chmod 644 $d/reach")
    fresh_backup(r)
    r.deploy("rehearse alpha", timeout=1800, expect=1, say=("FAILED: alpha", "reached: nothing"))
    r.deploy("check alpha", expect=None)
    box.root("rm /opt/boxmunge/projects/alpha/data/uploads/reach")
    fresh_backup(r)


@row("V.5", "a failing smoke test: failed and named; the timer's run sends one alert; the last pass is kept", base="s141",
     source="G6, p6 row 2")
def failing(r):
    r.deploy("rehearse alpha", timeout=1800, say="PASSED")
    r.deploy("rehearse schedule off bravo")
    box.root("echo on > /opt/boxmunge/projects/alpha/data/uploads/reach")
    fresh_backup(r)
    box.root("rm /opt/boxmunge/projects/alpha/data/uploads/reach")
    before = len(steps.alerts())
    for _ in range(2):
        r.root("systemctl start boxmunge-rehearsal.service; journalctl -u boxmunge-rehearsal -n 25 --no-pager -o cat",
               timeout=2400, say="FAILED: ")
    time.sleep(3)
    told = [a for a in steps.alerts_since(r, before) if "alpha" in a["title"]]
    r.check(len(told) == 1 and "App checks failed on the restored backup" in told[0]["title"], "one alert, by its cause")
    r.check("last_pass" in record(r), "the last pass is kept")
    r.deploy("health", expect=(0, 1), say="rehears")
    r.deploy("rehearse schedule on bravo")
    fresh_backup(r)
    r.deploy("rehearse alpha", timeout=1800, say="PASSED")


@row("V.6", "the off-site copy gone: missing. The store unreachable: could not run", base="s141", source="G6, p6 row 3")
def gone(r):
    fresh_backup(r)
    r.root(f"cd {STORE} && ls -la alpha/backups | tail -4; mkdir -p /root/vm-gone; "
           "n=$(ls -t alpha/backups | grep -v -E '[.](sig|json|minisig)$' | head -1); echo newest $n; "
           "mv alpha/backups/$n* /root/vm-gone/", say="newest")
    r.deploy("rehearse alpha", expect=1, timeout=900, say=("MISSING: alpha", "no longer on the remote"))
    box.root(f"mv /root/vm-gone/* {STORE}/alpha/backups/; docker stop vm-offsite")
    r.deploy("rehearse alpha", expect=IDLE, timeout=900, say=("COULD NOT RUN: alpha", "could not be listed"))
    box.root("docker start vm-offsite; sleep 3")
    r.deploy("rehearse alpha --snapshot no-such", expect=2, say="nothing was run")


@row("V.7", "too little free disk: deferred, and nothing was made", base="s141", source="G6, p6 row 4")
def full(r):
    box.root("a=$(df --output=avail -B1M / | tail -1); fallocate -l $((a - 2600))M /root/vm-fill")
    try:
        r.deploy("rehearse alpha", expect=IDLE, say=("DEFERRED: alpha", "MB free"))
        r.root(LEFT, say="0")
    finally:
        box.root("rm -f /root/vm-fill")


@row("V.8", "the disk fills while a restore runs: could not run, naming the disk, and no alert", base="s141",
     source="p6 row 12")
def filling(r):
    before = len(steps.alerts())
    box.push(b"""until docker ps --format '{{.Names}}' | grep -q -- -rehearsal; do sleep 0.2; done
a=$(df --output=avail -B1M / | tail -1); fallocate -l $((a - 1500))M /root/vm-fill\n""", "/root/vm-fill.sh")
    box.root("systemd-run --unit=vm-fill --collect bash /root/vm-fill.sh")
    try:
        r.deploy("rehearse alpha", expect=IDLE, timeout=900, say=("COULD NOT RUN: alpha", "less than the"))
    finally:
        box.root("systemctl stop vm-fill 2>/dev/null; rm -f /root/vm-fill")
    r.root(LEFT, say="0")
    r.check(not [a for a in steps.alerts_since(r, before) if "alpha" in a["title"]], "no alert")


@row("V.9", "killed, and cut by a power loss: the next tick clears it and records it as interrupted", base="s141",
     source="p6 row 7")
def interrupted(r):
    start = ("systemd-run --unit=vm-rehearse --collect -p User=root boxmunge-server rehearse --scheduled; "
             "until docker ps --format '{{.Names}}' | grep -q -- -rehearsal; do sleep 0.3; done; ")
    r.root(start + "systemctl kill -s KILL vm-rehearse; sleep 2; " + LEFT)
    steps.tick(r)
    r.root(LEFT, say="0")
    r.root("grep -l interrupted /opt/boxmunge/state/recovery/*.json", say="json")
    box.root("systemctl reset-failed vm-rehearse 2>/dev/null; " + start + "true")
    box.power_off(cut=True)
    box.start()
    r.until("docker info >/dev/null 2>&1 && echo docker is up", "docker is up")
    steps.tick(r)
    r.root(LEFT, say="0")
    r.root("cat /opt/boxmunge/state/recovery/*.json", say="interrupted", not_say='"running"')
    r.deploy("check alpha")


@row("V.10", "health and the scans do not report the copy while it runs", base="s141", source="p6 row 10")
def unseen(r):
    box.root("systemd-run --unit=vm-rehearse --collect boxmunge-server rehearse alpha; "
             "until docker ps --format '{{.Names}}' | grep -q -- -rehearsal; do sleep 0.3; done")
    r.root("docker ps --format '{{.Names}}' | grep -- -rehearsal; boxmunge-server health; "
           "boxmunge-server status", expect=(0, 1), not_say=("alpha-rehearsal is", "unknown container"))
    r.until("systemctl is-active vm-rehearse; true", "inactive", limit=900)


@row("V.11", "files the container's own user keeps to itself (0600) are read in the copy", base="s141 (remapped)",
     source="p6 rows 8, 11")
def private(r):
    smoke = ("#!/bin/sh\nwget -q -O- -T 5 http://127.0.0.1:8080/ >/dev/null || exit 1\n"
             "[ \"$(cat /uploads/private 2>&1)\" = kept ] || { echo 'smoke: the private file is not readable' >&2; exit 1; }\n")
    r.root("docker info --format '{{.SecurityOptions}}'", say="userns")
    box.root("docker exec $(docker ps -qf name=alpha-web | head -1) "
             "sh -c 'echo kept > /uploads/private; chmod 600 /uploads/private; ls -ln /uploads'")
    deploy_ref(r, "alpha", 32, smoke=smoke)
    r.root("ls -ln /opt/boxmunge/projects/alpha/data/uploads")
    fresh_backup(r)
    r.deploy("rehearse alpha", timeout=1800, say="PASSED: alpha")


@row("V.12", "in probation the weekly run is skipped", base="s141p", source="p6 row 6")
def probation(r):
    r.root("systemctl start boxmunge-rehearsal.service; journalctl -u boxmunge-rehearsal -n 8 --no-pager -o cat",
           say="SKIPPED")


@row("V.13", "a plain (not remapped) daemon rehearses and heals too", base="an older box without remapping", source="p6 row 8")
def plain(r):
    raise box.NotRun("0.13.2 and later install with remapping, so this VM cannot be a plain one; the Docker test "
                     "covers it")


# --- ready before the first smoke test ---------------------------------------

SLOW = {"command": ["sh", "-c", "sleep 25; exec sh /start.sh"]}
CHECK = {"healthcheck": {"test": ["CMD-SHELL", "wget -q -O- http://127.0.0.1:8080/ || exit 1"], "interval": "3s",
                         "timeout": "3s", "retries": 20, "start_period": "2s"}}


@row("W.1", "an app that needs 25 s to answer deploys at its first release, with and without a healthcheck",
     base="s141", source="brief 'Ready before the first smoke test'")
def slow(r):
    r.root("boxmunge-server project-add slow")
    deploy_ref(r, "slow", 41, web={**SLOW, **CHECK})
    deploy_ref(r, "slow", 42, web=SLOW)
    r.deploy("check slow")


@row("W.2", "the same through stage and promote", base="after W.1", source="brief 'Ready before the first smoke test'")
def slow_stage(r):
    ref = inside.put_bundle("slow", 43, web={**SLOW, **CHECK})
    r.deploy(f"stage slow --ref {ref}", timeout=1800)
    r.deploy("promote slow", timeout=1800)
    r.deploy("check slow")


@row("W.3", "a container that ends at once fails the deploy without the full wait", base="after W.1",
     source="brief 'Ready before the first smoke test'")
def ends(r):
    began = time.time()
    deploy_ref(r, "slow", 44, web={"command": ["sh", "-c", "echo gone >&2; exit 3"], "restart": "no", **CHECK},
               expect=(1, 2))
    r.note(f"took {time.time() - began:.0f} s")
    r.deploy("check slow")


@row("W.4", "never healthy but the smoke test passes: the deploy succeeds and warns, naming the service",
     base="after W.1", source="brief 'Ready before the first smoke test'")
def unhealthy(r):
    bad = {"healthcheck": {"test": ["CMD", "false"], "interval": "2s", "timeout": "2s", "retries": 2}}
    out = deploy_ref(r, "slow", 45, web=bad)
    r.check("web" in out and "health" in out, "a warning names the service")


@row("W.5", "without a smoke test nothing is waited for", base="after W.1",
     source="brief 'Ready before the first smoke test'")
def no_smoke(r):
    manifest = {"services": {"web": {"port": 8080, "routes": [{"path": "/"}], "writable": {"external": True}},
                             "db": {"internal": True, "writable": {"external": True}, "security": inside.IMAGE_USER}}}
    began = time.time()
    deploy_ref(r, "slow", 46, web={**SLOW, **CHECK}, manifest=manifest, expect=None)
    r.note(f"took {time.time() - began:.0f} s")


# --- a fresh install ---------------------------------------------------------

@row("F.1", "a fresh 0.14.1: root's key file, the owner known, health clean", base="fresh141", source="G7")
def fresh(r):
    r.root(f"stat -c '%n %U:%G %a' {steps.OWNER_KEYS}", say=f"{steps.OWNER_KEYS} root:root 644")
    r.deploy("access whoami", say=("owner", box.fingerprint("owner")))
    r.deploy("health", expect=(0, 1), say="deploy-keys")
    r.root("ls -d /opt/boxmunge/env-*; readlink /opt/boxmunge/env-active")


@row("F.2", "the first project and its first key on a fresh box", base="fresh141", source="G7")
def first_key(r):
    r.root("boxmunge-server project-add alpha")
    ref = inside.put_bundle("alpha", 1)
    r.deploy(f"prod-deploy alpha --ref {ref}", timeout=1800)
    steps.issue(r, "alpha", "freshkey")
    r.deploy("check alpha", identity="freshkey")
    r.root("boxmunge-server project-add bravo")
    r.deploy("check bravo", identity="freshkey", expect=(1, 2, 126))


@row("F.3", "one slot only: a request approved with a passkey, with quiet unit logs", base="fresh141",
     source="extra rows (P5)")
def approve_fresh(r):
    box.push(inside.plugin_bundle(), "/opt/boxmunge/inbox/ops.tar.gz", mode="0644")
    r.root(f"boxmunge-server plugin install --source /opt/boxmunge/inbox/ops.tar.gz --host {inside.PLUGIN_HOST} "
           f"--auth-host {inside.AUTH} --yes", timeout=1800)
    steps.enroll(r, "fresh", user="supervisor")
    ident = steps.request_key(r, "freshkey", "alpha", "freshsecond")
    steps.browse(r, "fresh", steps.APPROVALS, f"approve={ident}", say="Approved. The change is made.")
    r.deploy("check alpha", identity="freshsecond")
    r.root("journalctl -u boxmunge-apid-gate -u boxmunge-access-render --since '-5 min' --no-pager -o cat",
           not_say=("Permission denied", "Read-only file system", "Traceback", "Failed to connect"))


# --- the rest ----------------------------------------------------------------

@row("X.1", "the documented address limit: sshd's check shows it, other addresses are out, taking it away restores it",
     base="s141", source="extra rows; OPERATIONS 'Limiting the addresses deploy signs in from'")
def address(r):
    file = "/etc/ssh/sshd_config.d/10-deploy-address.conf"
    box.push(b"Match User deploy Address *,!203.0.113.0/24\n    DenyUsers deploy\n", file)
    r.root("sshd -t && echo syntax is fine; sshd -T -C user=deploy,host=x,addr=10.0.2.2 | grep -i denyusers",
           say="denyusers deploy")
    r.root("sshd -T -C user=deploy,host=x,addr=203.0.113.5 | grep -ci denyusers; true", say="0")
    r.root("systemctl reload ssh", quiet=True)
    r.deploy("version", expect=255, quiet=True)
    r.run("supervisor", "sudo -n id -u", say="0")
    box.root(f"rm {file}; systemctl reload ssh")
    r.deploy("version", say=inside.NEW)


@row("X.2", "what the audit log says about owner, key and dashboard", base="s141 after S", source="p4 rows 4, 5")
def audit(r):
    r.root(f"tail -400 {steps.AUDIT} | python3 -c \"import json, sys; rows = [json.loads(x) for x in sys.stdin]; "
           "print(len(rows)); print(json.dumps(max(rows, key=len), indent=1)); "
           "print(sorted({(str(x.get('via')), str(x.get('executor')), bool(x.get('credential')), bool(x.get('project'))) "
           "for x in rows}))\"", say=("principal", "credential", "via"))
    r.deploy("jobs")
