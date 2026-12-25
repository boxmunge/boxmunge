# SPDX-License-Identifier: Apache-2.0
"""M rows: what the reports asked for beyond the other groups, and what was left out and why."""
from __future__ import annotations

import json
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
SELF_TEST = "systemctl show boxmunge-self-test.service -p MainPID -p InvocationID"
STOPPING = "Stopping the weekly self-test"
SKIPPED = "stopped because an upgrade or rollback started"


@row("M.1", "a slot's key file that still lists a revoked key: it connects, and every command is refused", base="s141",
     source="p3b row 6")
def still_listed(r):
    ident = steps.issue(r, "alpha", "lister")
    box.root(f"cp -p {steps.PROJECT_KEYS} /opt/boxmunge/vm-test/project-keys")
    r.deploy(f"access revoke {ident} --reason listed", say="are refused from now on")
    r.root(f"cat /opt/boxmunge/vm-test/project-keys > {steps.PROJECT_KEYS}; grep -c {ident} {steps.PROJECT_KEYS}", say="1")
    for command in ("status", "check alpha", "access whoami", "version"):
        r.deploy(command, identity="lister", expect=(1, 2, 126), quiet=True, say="This key was revoked at",
                 not_say="project alpha")
    r.root("boxmunge-server access render", say="are written")
    r.deploy("status", identity="lister", expect=255, say="Permission denied")


COPY = "alpha-rehearsal"   # the name a rehearsal of alpha gives its copy
REGISTRY = "/opt/boxmunge/state/projects.txt"


@row("M.2", "a real project with the copy's name: the rehearsal does not run, and nothing of the project is touched",
     base="s141", source="p6 row 7")
def foreign_copy(r):
    r.root(f"boxmunge-server project-add {COPY}", expect=2, say="overlaps registered project 'alpha'")
    r.deploy("backup alpha")
    r.deploy("backup-sync", quiet=True)
    r.deploy("rehearse alpha", timeout=1800, say="PASSED")   # a health tick clears up only once there was a run
    # So such a project is one registered before that rule. Its container and
    # volume also wear a rehearsal's label, which any release may write.
    labels = f"--label com.docker.compose.project={COPY} --label boxmunge.rehearsal=alpha/0123456789abcdef"
    r.root(f"install -d -o deploy -g deploy /opt/boxmunge/projects/{COPY}; echo kept > /opt/boxmunge/projects/{COPY}/note; "
           f"echo {COPY} >> {REGISTRY}; docker volume create {labels} {COPY}_data; "
           f"docker run -d --name {COPY}-web-1 {labels} -v {COPY}_data:/kept --entrypoint sh postgres:16-alpine "
           "-c 'echo kept > /kept/note; exec sleep 86400'; sleep 2", say=f"{COPY}_data")
    look = (f"cat /opt/boxmunge/projects/{COPY}/note; docker exec {COPY}-web-1 cat /kept/note; "
            f"docker inspect -f '{{{{.Id}}}} {{{{.State.StartedAt}}}} {{{{.State.Running}}}}' {COPY}-web-1")
    before = r.root(look, say=("kept kept", "true"))
    r.deploy("rehearse alpha", expect=75, timeout=1800, say=f"a project called {COPY} exists")
    steps.tick(r, expect=None)
    r.check(r.root(look) == before, "its files, volume and running container are as they were")
    # The same things without the project are a rehearsal's leftovers: the tick clears them.
    r.root(f"sed -i '/^{COPY}$/d' {REGISTRY}; rm -r /opt/boxmunge/projects/{COPY}", quiet=True)
    steps.tick(r, expect=None)
    r.root(f"docker ps -aq --filter name={COPY}; docker volume ls -q --filter name={COPY}; echo listed", say="listed",
           not_say=f"{COPY}_data")
    r.root(f"docker inspect {COPY}-web-1", expect=1, say="no such object")


def attempt() -> None:
    box.root("systemctl start --no-block boxmunge-self-test.service; "
             "until docker ps --format '{{.Names}}' | grep -q boxmunge-selftest; do sleep 0.3; done", timeout=300)


@row("M.3", "a health tick, a probation check and an idle auto-update do not stop a self-test", base="s141",
     source="self-test step 8d")
def not_stopped(r):
    inside.offer(inside.NEW)
    attempt()
    before = r.root(SELF_TEST)
    r.root(f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL} {inside.SHIM} check-probation; "
           "systemctl start boxmunge-health.service; systemctl start boxmunge-auto-update.service; " + SELF_TEST,
           expect=None, say=before.strip().splitlines()[-1], not_say=STOPPING)
    r.until("systemctl is-active boxmunge-self-test; true", "inactive", limit=900)
    r.root("journalctl -u boxmunge-self-test -n 12 --no-pager -o cat", say="ALL PASSED")


@row("M.4", "repairing the slot's packages stops a self-test with one line, records a skip and does its work",
     base="s141", source="self-test step 8e")
def stopped(r):
    attempt()
    r.root(f"{inside.SHIM} repair-deps", timeout=1800, say=STOPPING, not_say="killing it")
    r.root("cat /opt/boxmunge/state/self-test.json", say=SKIPPED)
    r.deploy("version", say=inside.NEW)


@row("M.5", "the same command ends a scheduled rehearsal within seconds, as skipped", base="s141", source="p6 row 6")
def rehearsal_stopped(r):
    box.root("systemd-run --unit=vm-rehearse --collect boxmunge-server rehearse --scheduled; "
             "until docker ps --format '{{.Names}}' | grep -q -- -rehearsal; do sleep 0.3; done", timeout=600)
    began = time.time()
    r.root(f"{inside.SHIM} repair-deps", timeout=1800)
    r.note(f"took {time.time() - began:.0f} s")
    r.until("systemctl is-active vm-rehearse; true", "inactive", limit=600)
    r.root("journalctl -u vm-rehearse -n 12 --no-pager -o cat", say="SKIPPED")
    r.root("docker ps -a --format '{{.Names}}' | grep -c -- -rehearsal; true", say="0")
    r.note(json.dumps(steps.alerts()[-2:]))


@row("M.6", "stage and promote a git project with a project key, the ref moved between check and core", base="s141",
     source="p3a rows 1, 3")
def git_project(r):
    raise box.NotRun("needs a git host the box can reach with a deploy key; none was set up inside the VM")


@row("M.7", "`boxmunge-server upgrade` run directly by root while a self-test runs or never ends", base="s141",
     source="self-test step 9")
def direct(r):
    raise box.NotRun("left out for time: 20 minutes of holding a lock for a path the shim replaces")


@row("M.8", "auto-update already waiting for the lock when the owner upgrades", base="s140", source="self-test step 8f")
def waiting(r):
    raise box.NotRun("a race between two waiting processes that this script cannot place reliably")


@row("M.9", "the same on arm64", base="an arm64 VM", source="scope of this parcel")
def arm(r):
    raise box.NotRun("this parcel has one x86-64 VM")
