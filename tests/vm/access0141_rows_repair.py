# SPDX-License-Identifier: Apache-2.0
"""H rows (gate repair) and T rows (weekly self-test), on s141."""
from __future__ import annotations

import json
import re
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
HEAL = "/opt/boxmunge/upgrade-root/gate-heal.json"
STATE = "systemctl show boxmunge-gate.service -p ActiveState -p Job -p UnitFileState"
RECORD = "/opt/boxmunge/state/self-test.json"
DOCKER_BLINK = ("systemctl stop docker.socket docker.service; sleep 5; systemctl start docker.socket docker.service; "
                "until docker info >/dev/null 2>&1; do sleep 1; done")
NOTHING_LEFT = ("{ docker ps -a --format '{{.Names}}'; docker volume ls -q; docker network ls --format '{{.Name}}'; "
                "ls /opt/boxmunge/projects; } | grep -c boxmunge-selftest; true")


@row("H.1", "Docker stopped and started: the row says it is being repaired, and one root tick brings the gate back",
     base="s141", source="extra rows (gate repair)")
def blink(r):
    steps.settled(r)
    r.root(STATE, say=("ActiveState=active", "UnitFileState=enabled"))
    box.root("systemctl stop boxmunge-health.timer")
    r.root(DOCKER_BLINK + "; " + STATE, say="ActiveState=inactive")
    out = r.root("boxmunge-server health", expect=(1, 2), say="Root's health check is starting it again")
    r.check("0 of 3" in out, "no try has been used")
    steps.tick(r)
    r.root(STATE + f"; cat {HEAL}", say=("ActiveState=active",), expect=(0, 1))
    r.root(f"grep -o '\"failures\": [0-9]*' {HEAL} || echo no failures recorded", not_say='"failures": 1')
    r.root("systemctl show -p Job boxmunge-gate.service", not_say=re.compile(r"Job=\d").pattern)
    time.sleep(5)
    r.local(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--resolve",
             f"{inside.AUTH}:{box.HTTPS}:127.0.0.1", f"https://{inside.AUTH}:{box.HTTPS}/login"], not_say="502")


@row("H.2", "a gate the owner disabled stays down", base="s141", source="extra rows (gate repair)")
def disabled(r):
    steps.settled(r)
    box.root("systemctl disable --now boxmunge-gate.service")
    steps.tick(r)
    r.root(STATE, say=("ActiveState=inactive", "UnitFileState=disabled"))
    box.root("systemctl enable --now boxmunge-gate.service")


@row("H.3", "while an upgrade holds its lock nothing is started and no try is used", base="s141",
     source="extra rows (gate repair)")
def locked(r):
    steps.settled(r)
    box.root("systemctl stop boxmunge-gate.service; "
             "systemd-run --unit=vm-hold --collect flock /opt/boxmunge/upgrade-root/upgrade.lock sleep 120; sleep 1")
    steps.tick(r)
    r.root(STATE + f"; cat {HEAL} 2>/dev/null; true", say="ActiveState=inactive", not_say='"failures": 1')
    box.root("systemctl stop vm-hold")
    steps.tick(r)
    r.root(STATE, say="ActiveState=active")


@row("H.4", "three failed starts and it stops trying, with the command; the command then works", base="s141",
     source="extra rows (gate repair)")
def gives_up(r):
    steps.settled(r)
    path = "/etc/systemd/system/boxmunge-gate.service.d/vm-row.conf"
    box.push(b"[Service]\nExecStartPre=/bin/false\n", path)
    box.root("systemctl daemon-reload; systemctl stop boxmunge-gate.service")
    try:
        for _ in range(4):
            steps.tick(r, expect=None)
            box.root("systemctl reset-failed boxmunge-gate.service", check=False)
        r.root(f"cat {HEAL}; boxmunge-server health", expect=(1, 2),
               say=("tried 3 times to start it and stopped trying", "sudo systemctl restart boxmunge-gate.service"))
    finally:
        box.root(f"rm {path}; systemctl daemon-reload")
    r.root("systemctl restart boxmunge-gate.service; sleep 5; boxmunge-server health", expect=(0, 1),
           not_say="stopped trying")


@row("H.5", "the container removed under a running unit: health gives the command, claims no repair, and it works",
     base="s141", source="extra rows (gate repair)")
def removed(r):
    steps.settled(r)
    box.root("docker rm -f boxmunge-gate")
    out = r.root(STATE + "; boxmunge-server health", expect=(1, 2), say="boxmunge-gate")
    if "ActiveState=active" in out:
        r.check("is starting it again" not in out, "no repair is claimed")
        r.check("sudo systemctl restart boxmunge-gate.service" in out, "the command is given")
    r.root("systemctl restart boxmunge-gate.service; sleep 5; boxmunge-server health", expect=(0, 1),
           say="boxmunge-gate running")


@row("H.6", "after `ui teardown` the gate is not started again", base="s141 (last H row)",
     source="extra rows (gate repair)")
def torn_down(r):
    steps.settled(r)
    r.root(f"boxmunge-server plugin remove {inside.PLUGIN} --help >/dev/null; "
           f"printf 'y\\n' | script -qec 'boxmunge-server plugin remove {inside.PLUGIN} --purge' /dev/null", expect=None,
           timeout=600)
    r.root("boxmunge-server ui teardown --yes", timeout=600)
    steps.tick(r)
    r.root("systemctl is-active boxmunge-gate.service; docker ps -a --format '{{.Names}}'", expect=None,
           not_say="boxmunge-gate")


# --- self-test ---------------------------------------------------------------

def record(r) -> dict:
    return json.loads(r.root(f"cat {RECORD}"))


def scheduled(r, **options) -> str:
    return r.root("systemctl start boxmunge-self-test.service; systemctl show -p Result boxmunge-self-test; "
                  "journalctl -u boxmunge-self-test -n 30 --no-pager -o cat", timeout=2700, **options)


def titles(r, since: int) -> list[str]:
    time.sleep(3)
    return [a["title"] for a in steps.alerts_since(r, since)]


@row("T.1", "in probation: the timer's run is skipped; by hand it passes and leaves the probation open", base="s141p",
     source="self-test steps 2, 2a")
def in_probation(r):
    scheduled(r)
    r.check("skipped" in record(r), "a skip is recorded")
    state = "/opt/boxmunge/upgrade-state/probation.json"
    before = r.root(f"sha256sum {state}")
    r.deploy("self-test", timeout=1800, say="ALL PASSED", not_say="Probation ended early")
    r.root(f"sha256sum {state}", say=before.split()[0])


@row("T.2", "the scheduled run passes and leaves nothing behind", base="s141", source="self-test step 2")
def passes(r):
    scheduled(r, say=("ALL PASSED", "Result=success"))
    r.check(record(r)["result"]["trigger"] == "scheduled", "the record says scheduled")
    r.root(NOTHING_LEFT, say="0")


@row("T.3", "deploy's run after root's and root's after deploy's; --scheduled is not deploy's", base="s141",
     source="self-test step 3")
def owners(r):
    r.deploy("self-test", timeout=1800, say="ALL PASSED")
    r.root("ls -la /opt/boxmunge/state | grep self-test")
    r.deploy("self-test --scheduled", expect=(1, 2, 126))
    scheduled(r, say="ALL PASSED")


@row("T.4", "one at a time", base="s141", source="self-test step 4")
def one(r):
    box.root("systemctl start --no-block boxmunge-self-test.service; sleep 8")
    r.deploy("self-test", expect=1, say="already running")
    r.until("systemctl is-active boxmunge-self-test; true", "inactive", limit=900)
    r.check(record(r)["result"]["trigger"] == "scheduled", "the refused run did not write the record")


@row("T.5", "a broken restore: one alert that names it, a warning in health, and one when it passes again", base="s141",
     source="self-test step 6")
def restore_fails(r):
    path, before = "/opt/boxmunge/canary/manifest.yml", len(steps.alerts())
    box.root(f"cp -p {path} /opt/boxmunge/vm-test/canary; grep -q restore_command {path}; "
             f"sed -i 's/^\\( *restore_command:\\).*/\\1 \"false\"/' {path}")
    try:
        scheduled(r, expect=None)
        r.check(any("Self-test failed: backup or restore" in t for t in titles(r, before)), "the alert names the step")
        r.deploy("health", expect=1, say="self-test")
    finally:
        box.root(f"cp -p /opt/boxmunge/vm-test/canary {path}")
    before = len(steps.alerts())
    r.deploy("self-test", timeout=1800, say="ALL PASSED")
    r.check(len([t for t in titles(r, before) if "passes again" in t]) == 1, "one notice that it passes again")
    r.root(NOTHING_LEFT, say="0")


@row("T.6", "stopped, killed and cut by a power loss: cleaned up, no alert, the projects untouched", base="s141",
     source="self-test step 7, extra rows")
def ended(r):
    before = len(steps.alerts())
    running = "docker ps --format '{{.Names}} {{.ID}}' | grep -E '^(alpha|bravo)-' | sort | sha256sum"
    projects = r.root(running)
    start = "systemctl start --no-block boxmunge-self-test.service; sleep 25; "
    r.root(start + "systemctl stop boxmunge-self-test; " + NOTHING_LEFT, say="0")
    r.root(start + "systemctl kill -s KILL boxmunge-self-test; sleep 2; systemctl reset-failed boxmunge-self-test; "
           + NOTHING_LEFT)
    steps.tick(r)
    r.root(NOTHING_LEFT, say="0")
    r.root(running, say=projects.split()[0])
    box.root(start + "true")
    box.power_off(cut=True)
    box.start()
    r.until("docker info >/dev/null 2>&1 && echo docker is up", "docker is up")
    steps.tick(r)
    r.root(NOTHING_LEFT, say="0")
    r.check("scheduled" not in record(r), "no run is left marked")
    r.check(not [t for t in titles(r, before) if t.startswith("Self-test")], "no alert")
    r.deploy("check alpha")


@row("T.7", "the time limit and running out of memory: one alert each from the next tick", base="s141",
     source="self-test step 7")
def limits(r):
    drop = "/run/systemd/system/boxmunge-self-test.service.d/vm.conf"
    for lines, result, named in (("TimeoutStartSec=30s", "timeout", "time-limit"),
                                 ("MemoryMax=20M\nMemorySwapMax=0", "oom-kill", "out-of-memory")):
        box.push(f"[Service]\n{lines}\n".encode(), drop)
        box.root("systemctl daemon-reload")
        before = len(steps.alerts())
        scheduled(r, expect=None, say=f"Result={result}")
        steps.tick(r)
        steps.tick(r)
        time.sleep(3)
        told = [a for a in steps.alerts_since(r, before) if "elf-test" in a["title"]]
        r.check(len(told) == 1 and named in str(told), f"one alert that names {named}")
        box.root(f"rm {drop}; systemctl daemon-reload; systemctl reset-failed boxmunge-self-test", check=False)
    r.root(NOTHING_LEFT, say="0")
    r.deploy("self-test", timeout=1800, say="ALL PASSED")


@row("T.8", "an alert that no channel took is sent once the channel works", base="s141", source="self-test step 7, extra rows")
def channel_down(r):
    drop, before = "/run/systemd/system/boxmunge-self-test.service.d/vm.conf", len(steps.alerts())
    box.push(b"[Service]\nTimeoutStartSec=30s\n", drop)
    box.root("systemctl daemon-reload; touch /opt/boxmunge/vm-test/receiver-down")
    scheduled(r, expect=None, say="Result=timeout")
    steps.tick(r)
    r.check("scheduled" in record(r), "the run is kept until its alert is delivered")
    box.root("rm /opt/boxmunge/vm-test/receiver-down")
    steps.tick(r)
    steps.tick(r)
    r.check(len([t for t in titles(r, before) if "elf-test" in t]) == 1, "delivered once")
    r.check("scheduled" not in record(r), "nothing is left to deliver")
    box.root(f"rm {drop}; systemctl daemon-reload; systemctl reset-failed boxmunge-self-test", check=False)


@row("T.9", "skipped when a reboot is due, and when it is turned off", base="s141", source="self-test steps 8, 10")
def skips(r):
    box.root("shutdown -r +60")
    try:
        scheduled(r)
        r.check("reboot or shutdown" in str(record(r).get("skipped")), "the skip says why")
    finally:
        box.root("shutdown -c")
    inside.set_config({"self_test": {"weekly": False}})
    r.root("systemctl start boxmunge-self-test.service; systemctl show -p Result boxmunge-self-test", say="success")
    r.deploy("health", expect=(0, 1), say="weekly run is off")
    inside.set_config({"self_test": {"weekly": True}})


@row("T.10", "a directory of that name that is not the self-test's is left alone", base="s141", source="self-test step 9a")
def foreign(r):
    box.root("mkdir /opt/boxmunge/projects/boxmunge-selftest; echo mine > /opt/boxmunge/projects/boxmunge-selftest/file")
    r.deploy("self-test", expect=(1, 2), timeout=1800)
    steps.tick(r)
    r.root("cat /opt/boxmunge/projects/boxmunge-selftest/file", say="mine")
    box.root("rm -r /opt/boxmunge/projects/boxmunge-selftest")


@row("T.11", "its port held: three attempts, one alert that it could not run, a warning and not an error", base="s141",
     source="self-test step 5")
def port_held(r):
    r.deploy("self-test", timeout=1800, say="ALL PASSED")  # an earlier failure would make this one "still"
    before = len(steps.alerts())
    box.root("systemd-run --unit=vm-port --collect python3 -c \"import socket, time; s = socket.socket(); "
             "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
             "s.bind(('127.0.0.1', 19876)); s.listen(); time.sleep(6000)\"; sleep 2; systemctl is-active vm-port")
    try:
        scheduled(r, expect=None)
        r.check(record(r)["not_run_count"] >= 1, "it is counted as not run")
        told = titles(r, before)
        r.check(told.count("Self-test could not run") == 1, "one alert")
        r.deploy("health", expect=1, say="self-test")
    finally:
        box.root("systemctl stop vm-port")
    r.deploy("self-test", timeout=1800, say="ALL PASSED")


@row("T.12", "an owner's upgrade and a rollback during a run stop it with one line and no alert", base="s141",
     source="self-test steps 8a, 8b, 11")
def makes_way(r):
    before = len(steps.alerts())
    box.root("systemctl start --no-block boxmunge-self-test.service; sleep 20")
    r.root(f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL} {inside.SHIM} force-target {inside.BASE}", timeout=3000,
           say="Stopping the weekly self-test, which is running", not_say="killing it")
    r.deploy("version", say=inside.BASE)
    r.root("systemctl --failed --no-pager; systemctl list-timers --all --no-pager", not_say="self-test")
    r.deploy("health", expect=(0, 1))
    r.root(NOTHING_LEFT, say="0")
    r.check("stopped because an upgrade or rollback started" in json.dumps(record(r)), "the record says why")
    r.check(not [t for t in titles(r, before) if t.startswith("Self-test")], "no alert")
    inside.wrap_tools()
