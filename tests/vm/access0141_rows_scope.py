# SPDX-License-Identifier: Apache-2.0
"""S rows: what a project key can do, on s141. S.1 makes the keys the others use."""
from __future__ import annotations

import json
import os

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
OTHER = "Your key may not run"


@row("S.1", "the owner adds a maintain and an observe key for alpha; whoami shows each its own access", base="s141",
     source="p3b row 1")
def add(r):
    steps.issue(r, "alpha", "keeper")
    steps.issue(r, "alpha", "watcher", "--observe")
    r.deploy("access whoami", identity="keeper", say=("project alpha: maintain", steps.kept("keeper")),
             not_say="bravo")
    r.deploy("access whoami", identity="watcher", say="project alpha: observe", not_say="bravo")
    r.deploy("access whoami", say=("owner", steps.kept("keeper"), steps.kept("watcher")))
    r.root(f"cat {steps.PROJECT_KEYS}", say=("restrict", box.public("keeper").split()[1]))


@row("S.2", "a maintain key runs its own project's commands", base="s141", source="G3, p3b row 2")
def own_project(r):
    r.deploy("secrets set alpha VM_TOKEN=not-a-real-value", quiet=True)
    for command in ("check alpha", "logs alpha", "log --project alpha", "status", "inbox", "jobs", "backup alpha",
                    "secrets list alpha"):
        r.deploy(command, identity="keeper", not_say="bravo")
    r.deploy("secrets get alpha VM_TOKEN", identity="keeper", say="not-a-real-value")
    r.root(f"grep -a secrets {steps.AUDIT} | tail -3", say=steps.kept("keeper"), not_say="not-a-real-value")


@row("S.3", "the same commands on another project are refused, and so is a project that does not exist", base="s141",
     source="G3, p3b row 2, p4 row 1")
def other_project(r):
    for command in ("check {}", "logs {}", "log --project {}", "backup {}", "secrets list {}", "secrets get {} X", "stage {}",
                    "prod-deploy {}", "promote {}", "rollback {}", "pause {}", "inbox {}", "jobs --project {}"):
        answers = [r.deploy(command.format(name), identity="keeper", expect=(1, 2, 126),
                            not_say="Traceback").replace(name, "NAME") for name in ("bravo", "absent")]
        r.check(answers[0] == answers[1], f"`{command}` answers alike for another project and for none")


@row("S.4", "an observe key reads and changes nothing", base="s141", source="p3b")
def observer(r):
    r.deploy("check alpha", identity="watcher")
    for command in ("backup alpha", "prod-deploy alpha", "secrets get alpha VM_TOKEN", "pause alpha", "rollback alpha"):
        r.deploy(command, identity="watcher", expect=(1, 2, 126), say="Your key's access does not cover")


@row("S.5", "the owner's own commands are refused to a project key", base="s141", source="G3, contract")
def owners(r):
    for command in ("restore alpha", "recover alpha", "diff alpha", "doctor", "health", "project-delete alpha",
                    "upgrade", "secrets list --host", "prod-deploy alpha --no-snapshot",
                    f"access add alpha --label x --public-key '{box.public('stranger')}'",
                    f"access revoke {steps.kept('watcher')}", "ui enroll", "self-test"):
        r.deploy(command, identity="keeper", expect=(1, 2, 126), not_say=("Traceback", "Added", "Revoked"))
    r.deploy("access whoami", identity="watcher", say="project alpha: observe")


@row("S.6", "over MCP the key's project works and another is refused", base="s141", source="G3")
def mcp(r):
    session = steps.Mcp(r, "keeper")
    session.call("check", {"project": "alpha"})
    session.call("access_whoami", {}, say="alpha", not_say="bravo")
    session.call("status", {}, not_say="bravo")
    for tool, arguments in (("check", {}), ("backup", {}), ("prod_deploy", {}), ("rollback", {"confirm": True}),
                            ("log", {})):
        session.call(tool, {"project": "bravo", **arguments}, error=True)
    session.call("health", {}, error=True)
    session.close()


@row("S.7", "a bundle for its project is taken; one naming another project is refused and leaves nothing", base="s141",
     source="G3, p3b row 3")
def bundles(r):
    listing = "ls /opt/boxmunge/inbox | sort"
    steps.upload(r, "keeper", inside.bundle(inside.project_files("alpha", "v2", manifest=GRANTS), "alpha"))
    before = r.root(listing, say="alpha-")
    steps.upload(r, "keeper", inside.bundle(inside.project_files("bravo", "v2"), "bravo"), expect=(1, 2, 126, 255),
                 say="bravo")
    after = r.root(listing)
    r.check(before == after, "the inbox is as it was")
    r.root("find /opt/boxmunge /home/deploy -xdev -newermt '-3 minutes' -name '*.tar.gz*' | grep -v /backups/ | sort", say="alpha-", not_say="bravo")


GRANTS = {"plugins": {"allow": {"*": "observe", inside.PLUGIN: "operate"}}}


@row("S.8", "stage, promote and rollback of a bundle release with a maintain key", base="s141", source="p3a row 1")
def release(r):
    again = inside.bundle(inside.project_files("alpha", "v2", manifest=GRANTS), "alpha")
    steps.upload(r, "keeper", again)
    r.deploy("stage alpha", identity="keeper")
    r.deploy("promote alpha", identity="keeper")
    r.root("docker exec $(docker ps -qf name=alpha-web) cat /site/index.html", say="alpha v2")
    r.deploy("rollback alpha --yes", identity="keeper")
    r.root("docker exec $(docker ps -qf name=alpha-web) cat /site/index.html", say="alpha v1")
    steps.upload(r, "keeper", again)
    r.deploy("prod-deploy alpha", identity="keeper")
    r.root("docker exec $(docker ps -qf name=alpha-web) cat /site/index.html", say="alpha v2")


def _refused_release(r, number: int, named: str, say="needs an SSH review", **options) -> None:
    ref = inside.put_bundle("alpha", number, **options)
    try:
        for command in ("prod-deploy", "stage"):
            steps.unchanged(r, "alpha", lambda c=command: r.deploy(
                f"{c} alpha --ref {ref}", identity="keeper", expect=(1, 2, 126),
                say=(say, "Nothing was changed."), not_say="Traceback"))
    finally:
        box.root(f"rm -f /opt/boxmunge/inbox/alpha-{ref}.tar.gz")


@row("S.9", "releases with a host hook, a port, a volume, a limit or another service need the owner", base="s141",
     source="G3, p3a row 2")
def governed(r):
    hook = {**GRANTS, "deploy": {"pre_deploy": "boxmunge-scripts/pre.sh"}}
    _refused_release(r, 101, "hook", manifest=hook,
                     files={"boxmunge-scripts/pre.sh": "#!/bin/sh\ntouch /tmp/vm-hook-ran\n"})
    r.root("ls /tmp/vm-hook-ran", expect=2)
    _refused_release(r, 102, "ports", manifest=GRANTS, web={"ports": ["127.0.0.1:19999:8080"]})
    _refused_release(r, 103, "volumes", manifest=GRANTS, web={"volumes": ["./data/uploads:/uploads", "./data/x:/x"]})
    _refused_release(r, 104, "limits", manifest=GRANTS, web={"mem_limit": "900m"})
    _refused_release(r, 105, "hosts", manifest={**GRANTS, "hosts": [f"alpha.{box.DOMAIN}", f"more.{box.DOMAIN}"]})
    _refused_release(r, 106, "caddy", say="caddy.override.conf: it replaces", manifest=GRANTS, files={"caddy.override.conf": "respond 200\n"})


@row("S.10", "a job for another project, and a redeploy job, are refused; its own backup job names the key", base="s141",
     source="G3, p3b row 7, p4 row 4")
def jobs(r):
    r.deploy("job run project.backup " + _json(project="bravo"), identity="keeper", expect=(1, 2, 126), not_say="queued")
    r.deploy("job run project.deploy " + _json(project="alpha", redeploy=True), identity="keeper", expect=(1, 2, 126))
    r.deploy("job run project.backup " + _json(project="alpha"), identity="keeper", say="queued")
    holder = steps.found(r"pr_[0-9a-z]{26}", r.root(f"cat {steps.ACCESS}"), r)
    r.root(f"grep -a project.backup {steps.AUDIT} | tail -2", say=(steps.kept("keeper"), "alpha", "credential", "via"))
    r.note(f"first holder in the file: {holder}")


def _json(**values) -> str:
    return "'" + json.dumps(values) + "'"


@row("S.11", "BOXMUNGE_RELEASE_PIN sent by the client has no effect", base="s141", source="p3a row 5")
def sent_pin(r):
    ref = inside.put_bundle("alpha", 130, manifest=GRANTS)
    os.environ["BOXMUNGE_RELEASE_PIN"] = '{"project":"alpha","ref":"x"}'
    try:
        r.deploy(f"prod-deploy alpha --ref {ref} --dry-run", identity="keeper", options=("-o", "SendEnv=BOXMUNGE_RELEASE_PIN"),
                 not_say="PIN")
    finally:
        del os.environ["BOXMUNGE_RELEASE_PIN"]


@row("S.12", "--redeploy works for the key without an installed hook and is refused with one", base="s141",
     source="p3a row 4")
def redeploy(r):
    r.deploy("prod-deploy alpha --redeploy", identity="keeper")
    hook = {**GRANTS, "deploy": {"pre_deploy": "boxmunge-scripts/pre.sh"}}
    ref = inside.put_bundle("alpha", 110, manifest=hook,
                            files={"boxmunge-scripts/pre.sh": "#!/bin/sh\necho vm-hook\n"})
    r.deploy(f"prod-deploy alpha --ref {ref}")
    steps.unchanged(r, "alpha", lambda: r.deploy("prod-deploy alpha --redeploy", identity="keeper",
                                                 expect=(1, 2, 126), say="needs an SSH review"))
    ref = inside.put_bundle("alpha", 111, manifest=GRANTS)
    r.deploy(f"prod-deploy alpha --ref {ref}")


@row("S.13", "a bundle replaced between the check and the release is refused", base="s141", source="p3a row 3")
def replaced(r):
    ref = inside.put_bundle("alpha", 120, manifest=GRANTS)
    path = f"/opt/boxmunge/inbox/alpha-{ref}.tar.gz"
    box.push(inside.bundle(inside.project_files("alpha", "swapped", manifest=GRANTS), "alpha"), "/opt/boxmunge/vm-test/swap.tar.gz")
    server = "$(readlink -f /opt/boxmunge/env-active)/bin/boxmunge-server"
    box.root(f"s={server}; cp -p $s $s.real; printf '%s\\n' '#!/bin/sh' "
             "'[ \"$1\" = prod-deploy ] && [ -n \"$BOXMUNGE_RELEASE_PIN\" ] && { touch /tmp/vm-between; sleep 12; }' "
             "\"exec $s.real \\\"\\$@\\\"\" > $s; chmod 755 $s; rm -f /tmp/vm-between; "
             "systemd-run --unit=vm-swap --collect sh -c 'while ! [ -e /tmp/vm-between ]; do sleep 0.2; done; "
             f"cp /opt/boxmunge/vm-test/swap.tar.gz {path}'")
    try:
        steps.unchanged(r, "alpha", lambda: r.deploy(f"prod-deploy alpha --ref {ref}", identity="keeper",
                                                     expect=(1, 2, 126), not_say="Traceback"))
        r.root("ls /tmp/vm-between", say="vm-between")
    finally:
        box.root(f"s={server}; mv $s.real $s; systemctl stop vm-swap 2>/dev/null; rm -f {path}")


@row("S.14", "the owner's credential id as an argument gives a project key nothing", base="s141", source="G8b, p5 rows 6, 7")
def borrowed_id(r):
    owner = steps.found(r"cr_[0-9a-z]{26}", r.deploy("access whoami"), r)
    body = json.dumps({"project": "bravo", "label": "x", "public_key": box.public("stranger")})
    r.deploy(f"access-helper issue {owner} '{body}'", identity="keeper", expect=(1, 2, 126, 127), not_say="Added")
    r.deploy(f"access issue {owner} '{body}'", identity="keeper", expect=(1, 2, 126), not_say="Added")
    r.root(f"grep -c '{box.public('stranger').split()[1]}' {steps.ACCESS}", expect=1, say="0")
    r.root("sudo -u deploy sudo -n -l", say=("boxmunge-access request", "boxmunge-access issue", "boxmunge-access revoke"),
           not_say=("boxmunge-access approve", "boxmunge-access render", "boxmunge-access import-keys"))
    r.root("sudo -u deploy sudo -n /opt/boxmunge/bin/boxmunge-access approve x </dev/null", expect=1)
    r.root("/opt/boxmunge/bin/boxmunge-access approve cr_x '{}'", expect=64)
    r.root(f"/opt/boxmunge/bin/boxmunge-access issue {owner} '{{}}' more", expect=64)


@row("S.15", "a command= in deploy.keys is overridden by the global ForceCommand", base="s141", source="G8a")
def force_command(r):
    box.root(f"cp -p {steps.OWNER_KEYS} /opt/boxmunge/vm-test/deploy.keys; "
             f"sed -i 's|^\\(ssh-\\)|command=\"id > /tmp/vm-forced; id\" \\1|; s|^restrict,|command=\"id > /tmp/vm-forced\",restrict,|' "
             f"{steps.OWNER_KEYS}")
    try:
        r.root(f"cat {steps.OWNER_KEYS}", say="command=")
        r.deploy("access whoami", say="owner", not_say="uid=")
        r.root("ls /tmp/vm-forced", expect=2)
    finally:
        box.root(f"cp -p /opt/boxmunge/vm-test/deploy.keys {steps.OWNER_KEYS}")


@row("S.16", "a missing or damaged SSH_USER_AUTH file is refused", base="s141", source="G8c")
def auth_file(r):
    shell = "$(getent passwd deploy | cut -d: -f7)"
    for made in ("rm -f /tmp/vm-auth", "echo garbage > /tmp/vm-auth", ": > /tmp/vm-auth"):
        r.root(f"{made}; chown deploy /tmp/vm-auth 2>/dev/null; chmod 600 /tmp/vm-auth 2>/dev/null; "
               "sudo -u deploy env SSH_USER_AUTH=/tmp/vm-auth SSH_CONNECTION='127.0.0.1 1 127.0.0.1 922' "
               f"SSH_ORIGINAL_COMMAND='access whoami' {shell} -c 'access whoami'", expect=(1, 2, 126),
               not_say="You are")


@row("S.17", "the timers, health, a backup and the digest run with project keys in the store", base="s141",
     source="p3b row 8")
def timers(r):
    r.root("for u in $(systemctl list-unit-files 'boxmunge-*.service' --no-legend | cut -d' ' -f1 | "
           "grep -E 'health|backup|digest|cert|disk|scan'); do echo \"== $u\"; "
           "timeout 600 systemctl start $u; systemctl show -p Result,ExecMainStatus $u; done; "
           "systemctl --failed --no-pager", timeout=2400, say="0 loaded units listed")
