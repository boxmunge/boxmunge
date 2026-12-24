# SPDX-License-Identifier: Apache-2.0
"""Steps that several row modules of vm-access-0141.py share."""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import time

import access0141_box as box
import access0141_guest as inside

NOTES = box.CACHE / "notes.json"
PYTHON = "/opt/boxmunge/env-active/bin/python"
ACCESS = "/opt/boxmunge/config/access.yml"
LEDGER = "/var/lib/boxmunge/access/access-tombstones.jsonl"
REQUESTS = "/var/lib/boxmunge/access/requests.jsonl"
AUDIT = "/opt/boxmunge/logs/audit.jsonl"
UPGRADE_LOCK = "/opt/boxmunge/upgrade-root/upgrade.lock"
OWNER_KEYS = "/etc/boxmunge/ssh/deploy.keys"
PROJECT_KEYS = "/opt/boxmunge/env-active/project.keys"
DECIDED = "/root/vm-resolve"

# Every (plugin, project, operation) and whether the box permits it, on both releases.
RESOLVE = """import itertools, json, types
from boxmunge.api import plugin_permissions as p
from boxmunge.paths import BoxPaths
paths, table = BoxPaths(), {}
grants = [types.SimpleNamespace(name=n, access_owner=None, release={'role': 'ui'}) for n in ('ops', 'other')]
for grant, project, name in itertools.product(grants, ('alpha', 'bravo', 'later'), sorted(p.OPERATION_NEEDS)):
    table[f'{grant.name} {project} {name}'] = p.decision(paths, grant, name, {'project': project}).allowed
print(json.dumps(table, indent=0, sort_keys=True))
"""


def keep(name: str, value) -> None:
    """Remember an id for rows run by a later call."""
    known = json.loads(NOTES.read_text()) if NOTES.exists() else {}
    known[name] = value
    NOTES.write_text(json.dumps(known, indent=1))


def kept(name: str):
    known = json.loads(NOTES.read_text()) if NOTES.exists() else {}
    if name not in known:
        raise box.NotRun(f"an earlier row did not leave {name!r}")
    return known[name]


def found(pattern: str, text: str, r: box.Recorder) -> str:
    match = re.search(pattern, text)
    if match is None:
        r.fail(f"nothing matches {pattern!r} in: {text[-500:]}")
    return match[1] if match.groups() else match[0]


def issue(r: box.Recorder, project: str, name: str, extra: str = "", **options) -> str:
    """The owner adds a project key; returns its cr_ id and keeps it under the key's name."""
    said = r.deploy(f"access add {project} --label {name} --public-key {shlex.quote(box.public(name))} {extra}",
                    say="Added key cr_", **options)
    ident = found(r"cr_[0-9a-z]{26}", said, r)
    keep(name, ident)
    return ident


def request(r: box.Recorder, asking: str, words: str) -> str:
    said = r.deploy(f"access request {words}", identity=asking, say="Request rq_")
    return found(r"rq_[0-9a-z]{26}", said, r)


def request_key(r: box.Recorder, asking: str, project: str, name: str) -> str:
    return request(r, asking, f"key {project} --label {name} --public-key {shlex.quote(box.public(name))}")


def record_decisions(r: box.Recorder, name: str) -> None:
    box.push(RESOLVE.encode(), f"{DECIDED}.py")
    r.root(f"{PYTHON} -I {DECIDED}.py > {DECIDED}.{name}; wc -l {DECIDED}.{name}; grep -c true {DECIDED}.{name}")


def refused_everywhere(r: box.Recorder, name: str, say) -> None:
    """The key gets no command and no terminal; the owner's key goes on working."""
    r.deploy("status", identity=name, expect=(1, 2, 126, 255), say=say, quiet=True)
    r.deploy("version", say="0.14")


def alerts(since: int = 0) -> list[dict]:
    # The receiver does not sync its file: a power cut may leave zero bytes where a line was.
    lines = box.root(f"tr -d '\\0' < {inside.ALERTS} | grep .").splitlines()
    return [json.loads(line) for line in lines][since:]


def alerts_since(r: box.Recorder, since: int) -> list[dict]:
    new = alerts(since)
    r.note("alerts received since the row began:\n\n````\n" + "\n".join(json.dumps(a) for a in new) + "\n````")
    return new


def settled(r: box.Recorder) -> None:
    """Past the first minute of boot, with no start queued for the gate and nobody holding the upgrade lock."""
    r.root("until [ $(cut -d. -f1 /proc/uptime) -ge 75 ]; do sleep 2; done; "
           "timeout 180 sh -c 'until systemctl is-active -q boxmunge-gate.service; do sleep 2; done' "
           "|| systemctl status boxmunge-gate.service --no-pager; "
           f"lslocks -o COMMAND,PID,PATH | grep upgrade.lock; ps -C sleep -o pid,ppid,args; flock -w 300 {UPGRADE_LOCK} echo lock free",
           timeout=700, say="lock free")


def settled_lock(r: box.Recorder) -> None:
    """Nobody holds the upgrade lock, on a box without the gate."""
    r.root(f"lslocks -o COMMAND,PID,PATH | grep upgrade.lock; flock -w 600 {UPGRADE_LOCK} echo lock free",
           timeout=700, say="lock free")


def after_stop(r: box.Recorder) -> None:
    """Before a retry after a stopped upgrade: its leftover `sleep 60` can still hold the lock."""
    r.note("Waited 60 s after the stopped upgrade before the next try (see F5).")
    time.sleep(60)
    settled(r)


def refuse_keys(r: box.Recorder) -> None:
    """Make 0.14.1's key step stop: the file differs from what it renders and cannot be replaced.
    A file with the right content is not written, so making it immutable alone would do nothing."""
    r.root(f"echo '# changed by the VM test' >> {OWNER_KEYS}; chattr +i {OWNER_KEYS}; lsattr {OWNER_KEYS}", say="i")


def accept_keys() -> None:
    box.root(f"chattr -i {OWNER_KEYS}")


def tick(r: box.Recorder, **options) -> str:
    """One health tick, as the timer runs it."""
    return r.root("systemctl start boxmunge-health.service; "
                  "journalctl -u boxmunge-health.service -n 25 --no-pager -o cat", **options)


# --- the passkey browser -----------------------------------------------------

def driver(state: str) -> list[str]:
    origins = {host: f"127.0.0.1:{box.HTTPS}" for host in (inside.AUTH, inside.PLUGIN_HOST)}
    return ["node", str(box.REPO / "tests/vm/access0141_passkey.cjs"), str(box.CACHE / "passkeys" / state),
            json.dumps(origins)]


def browse(r: box.Recorder, state: str, *steps: str, **options) -> str:
    return r.local([*driver(state), *steps], **options)


def enroll(r: box.Recorder, state: str, *, user: str = "deploy", label: str = "vm") -> None:
    prefix = "" if user == "deploy" else "sudo -n boxmunge-server "
    command = f"{prefix}ui enroll --label {label}"
    done = box.ssh(user, command)
    r.step(f"{user} with key owner", command, done.returncode,
           re.sub(r"token=\S+", "token=[left out]", done.stdout + done.stderr), 0)
    link = found(r"https://\S+/enroll/\S+", done.stdout, r)
    browse(r, state, f"enroll={link}", say="Passkey enrolled")
    ident = found(r"/enroll/([^#]+)#", link, r)
    r.run(user, f"{prefix}ui enrollment {ident}", say="Passkey enrolled.")


def read(project: str, name: str) -> str:
    """The browser step that has the plugin read `name` with the browser's own session."""
    return f"visit=https://{inside.PLUGIN_HOST}/read/{project}/{name}"


APPROVALS = f"approvals=https://{inside.AUTH}/approvals"


# --- MCP, uploads and open sessions ------------------------------------------

class Mcp:
    """One mcp-serve session over SSH, kept open between calls."""

    def __init__(self, r: box.Recorder, identity: str = "owner") -> None:
        self.r, self.identity, self.number = r, identity, 0
        self.process = subprocess.Popen(box.ssh_argv("deploy", "mcp-serve", identity=identity), text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "vm", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message: dict) -> None:
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def ask(self, method: str, params: dict) -> str:
        self.number += 1
        self.send({"jsonrpc": "2.0", "id": self.number, "method": method, "params": params})
        seen = ""
        for line in self.process.stdout:
            seen += line
            if f'"id":{self.number}' in line.replace(" ", ""):
                return line
        raise box.BoxError(f"mcp-serve ended: {seen[-800:]}")

    def call(self, tool: str, arguments: dict, *, error: bool = False, say=(), not_say=()) -> str:
        began = time.time()
        line = self.ask("tools/call", {"name": tool, "arguments": arguments})
        answer = json.loads(line)
        result = answer.get("result", {})
        text = "\n".join(part.get("text", "") for part in result.get("content", ())) or json.dumps(answer)
        failed = bool("error" in answer or result.get("isError"))
        try:
            failed = failed or json.loads(text).get("exit_code", 0) != 0
        except (ValueError, AttributeError):
            pass
        self.r.step(f"MCP with key {self.identity}", f"{tool} {json.dumps(arguments)}", int(failed), text,
                    time.time() - began)
        self.r.judge(text, int(failed), int(error), say, not_say, False)
        return text

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(60)


def upload(r: box.Recorder, identity: str, data: bytes, **options) -> str:
    path = box.CACHE / "tmp/upload.tar.gz"
    path.write_bytes(data)
    argv = box.ssh_argv("deploy", None, identity=identity)
    argv = ["scp", "-O", *argv[1:-1], str(path), "deploy@localhost:"]
    argv[argv.index("-p")] = "-P"
    return r.local(argv, quiet=True, **options)


def fingerprint(project: str) -> str:
    """A shell command whose output changes when a project's live state does."""
    live = f"/opt/boxmunge/projects/{project}"
    return (f"(cd {live} && find . -path ./data -prune -o -type f -print0 | sort -z | xargs -0 sha256sum; "
            f"docker ps --no-trunc --format '{{{{.ID}}}} {{{{.Names}}}}' | grep ' {project}-') | sort | sha256sum")


def unchanged(r: box.Recorder, project: str, act) -> None:
    earlier = box.root(fingerprint(project))
    act()
    r.root(fingerprint(project), say=earlier.strip())
