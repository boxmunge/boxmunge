# SPDX-License-Identifier: Apache-2.0
"""The one VM of vm-access-0141.py: boot, snapshots, SSH and the transcript.

Everything lives in the worktree's .cache/vm-0141: keys and known_hosts made
for this VM only, the overlay disk, its snapshots (file clones of the powered
off disk) and the verdicts. Ports are bound to 127.0.0.1.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import signal
import subprocess
import time
from pathlib import Path

import vm_guest_access as guest

REPO = Path(__file__).resolve().parents[2]
CACHE = REPO / ".cache/vm-0141"
BASE_IMAGE = Path(os.environ.get(
    "VM_0141_BASE_IMAGE", "/Volumes/TERRA/work/aidev/boxmunge/.cache/vm/debian-13-generic-amd64.qcow2"))
EVIDENCE = Path(os.environ.get(
    "VM_0141_EVIDENCE", "/Volumes/TERRA/work/aidev/boxmunge/.claude/session-notes/rehearsal-gate-0.14.1"))
NAME = "p8vm0141"
DOMAIN = "p8vm0141.example.test"
FIRST_SSH, SSH, HTTP, HTTPS = 47141, 47142, 47143, 47144
DISK, SNAPS, PIDFILE = CACHE / "disk.qcow2", CACHE / "snaps", CACHE / "qemu.pid"
KEYS, KNOWN_HOSTS, SEED = CACHE / "keys", CACHE / "keys/known_hosts", CACHE / "seed.iso"
VERDICTS, TRANSCRIPT = CACHE / "verdicts.json", EVIDENCE / "transcript.md"
# The commit the 0.14.1 under test was built from: one line, written by whoever builds it.
COMMIT = CACHE / "commit"
MAX_LOAD = 25
SHOWN = 12000  # characters of one output kept in the transcript


class BoxError(RuntimeError):
    """The harness itself could not do something."""


def prepare() -> None:
    os.environ["TMPDIR"] = str(CACHE / "tmp")
    for path in (CACHE / "tmp", SNAPS, KEYS, EVIDENCE):
        path.mkdir(parents=True, exist_ok=True)
    KEYS.chmod(0o700)


def wait_for_load() -> None:
    while (load := os.getloadavg()[0]) >= MAX_LOAD:
        print(f"load {load:.1f}: waiting")
        time.sleep(30)


# --- keys --------------------------------------------------------------------

def key(name: str) -> Path:
    path = KEYS / name
    if not path.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{name}@vm-0141",
                        "-f", str(path)], check=True)
    return path


def public(name: str) -> str:
    return key(name).with_suffix(".pub").read_text().strip()


def fingerprint(name: str) -> str:
    out = subprocess.run(["ssh-keygen", "-lf", str(key(name).with_suffix(".pub"))],
                         check=True, capture_output=True, text=True).stdout
    return out.split()[1]


# --- the machine -------------------------------------------------------------

def pid() -> int | None:
    if not PIDFILE.exists():
        return None
    number = int(PIDFILE.read_text())
    listed = subprocess.run(["ps", "-o", "command=", "-p", str(number)], capture_output=True, text=True)
    return number if str(DISK) in listed.stdout else None


def create() -> None:
    """A new disk on the shared read-only image, and its first-boot seed."""
    if pid():
        raise BoxError("the VM is running")
    DISK.unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(BASE_IMAGE),
                    str(DISK), "24G"], check=True)
    host_key = KEYS / "host_ed25519"
    host_public = guest.generate_host_key(host_key)
    KNOWN_HOSTS.unlink(missing_ok=True)
    guest.trust_host_key(host_public, [FIRST_SSH, SSH], KNOWN_HOSTS)
    data = (REPO / "tests/vm/cloud-init/user-data").read_text()
    data = (data.replace("__SSH_PUBLIC_KEY__", public("owner"))
            .replace("__HOST_KEY_CONFIG__", guest.cloud_init_host_key_block(host_key))
            .replace("__OFFLINE_CROWDSEC_CONFIG__", "# CrowdSec is not installed on this VM."))
    seed = CACHE / "tmp/seed"
    shutil.rmtree(seed, ignore_errors=True)
    seed.mkdir()
    (seed / "user-data").write_text(data)
    (seed / "meta-data").write_text(f"instance-id: {NAME}\nlocal-hostname: {NAME}\n")
    subprocess.run(["mkisofs", "-quiet", "-o", str(SEED), "-V", "cidata", "-J", "-R", str(seed)], check=True)
    SEED.chmod(0o600)
    shutil.rmtree(seed)


def start(wait_port: int = SSH) -> None:
    if pid():
        raise BoxError("the VM is running")
    wait_for_load()
    for port in (FIRST_SSH, SSH, HTTP, HTTPS):
        wait_port_free(port)
    forwards = "".join(f",hostfwd=tcp:127.0.0.1:{outer}-:{inner}" for outer, inner in
                       ((FIRST_SSH, 22), (SSH, 922), (HTTP, 80), (HTTPS, 443)))
    with (CACHE / "qemu.log").open("ab") as log:
        machine = subprocess.Popen(
            ["qemu-system-x86_64", "-name", NAME, "-m", "8192", "-smp", "6", "-accel", "hvf",
             "-cpu", "host", "-drive", f"file={DISK},format=qcow2,if=virtio",
             "-drive", f"file={SEED},media=cdrom", "-nic", f"user,model=virtio-net-pci{forwards}",
             "-display", "none", "-monitor", "none", "-serial", f"file:{CACHE / 'console.log'}",
             "-pidfile", str(PIDFILE)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    try:
        machine.wait(3)
    except subprocess.TimeoutExpired:
        wait_ssh(wait_port)
        return
    raise BoxError(f"QEMU ended at once: {(CACHE / 'qemu.log').read_text()[-600:]}")


def wait_port_free(port: int, limit: int = 90) -> None:
    """A connection of the last VM can hold a forwarded port for a moment."""
    deadline = time.time() + limit
    while time.time() < deadline:
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
                return
            except OSError:
                time.sleep(2)
    raise BoxError(f"port {port} is in use")


def wait_ssh(port: int = SSH, limit: int = 300) -> None:
    user = "test" if port == FIRST_SSH else "supervisor"
    deadline = time.time() + limit
    while time.time() < deadline:
        if ssh(user, "true", port=port, timeout=15).returncode == 0:
            return
        time.sleep(3)
    raise BoxError(f"no SSH as {user} on port {port} within {limit}s")


def power_off(*, cut: bool = False) -> None:
    """A clean shutdown, or a power cut (the machine is killed)."""
    number = pid()
    if number is None:
        return
    if cut:
        os.kill(number, signal.SIGKILL)
    else:
        for user, port in (("supervisor", SSH), ("test", FIRST_SSH)):
            if ssh(user, "true", port=port, timeout=20).returncode == 0:
                ssh(user, "sudo systemctl poweroff", port=port, timeout=20)
                break
    deadline = time.time() + 180
    while pid():
        if time.time() > deadline:
            raise BoxError("the VM did not power off within 180s")
        time.sleep(1)
    PIDFILE.unlink(missing_ok=True)


def snapshot(name: str) -> None:
    was_running = pid() is not None
    power_off()
    target = SNAPS / f"{name}.qcow2"
    target.unlink(missing_ok=True)
    subprocess.run(["/bin/cp", "-c", str(DISK), str(target)], check=True)
    if was_running:
        start(FIRST_SSH if name == "raw" else SSH)


def restore(name: str, *, boot: bool = True) -> None:
    source = SNAPS / f"{name}.qcow2"
    if not source.exists():
        raise BoxError(f"no snapshot {name}")
    power_off(cut=True)
    PIDFILE.unlink(missing_ok=True)
    DISK.unlink(missing_ok=True)
    subprocess.run(["/bin/cp", "-c", str(source), str(DISK)], check=True)
    if boot:
        start(FIRST_SSH if name == "raw" else SSH)


# --- SSH ---------------------------------------------------------------------

def ssh_argv(user: str, command: str | None, *, port: int = SSH, identity: str = "owner",
             options: tuple[str, ...] = ()) -> list[str]:
    argv = ["ssh", "-F", "/dev/null", "-i", str(key(identity)), "-p", str(port),
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=8", "-o", "LogLevel=ERROR",
            *options, f"{user}@localhost"]
    return argv if command is None else [*argv, command]


def ssh(user: str, command: str, *, port: int = SSH, identity: str = "owner", timeout: int = 600,
        stdin: str | bytes | None = None, options: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    data = stdin.encode() if isinstance(stdin, str) else stdin
    try:
        done = subprocess.run(ssh_argv(user, command, port=port, identity=identity, options=options),
                              input=data if data is not None else b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        return subprocess.CompletedProcess(error.cmd, 124, (error.stdout or b"").decode("utf-8", "replace"),
                                           f"harness: no answer within {timeout}s")
    return subprocess.CompletedProcess(done.args, done.returncode, done.stdout.decode("utf-8", "replace"),
                                       done.stderr.decode("utf-8", "replace"))


def root_command(script: str) -> str:
    return "sudo -n bash -c " + shlex.quote(script)


def root(script: str, *, check: bool = True, timeout: int = 900, port: int = SSH) -> str:
    """A setup step as root; not a row's evidence."""
    user = "test" if port == FIRST_SSH else "supervisor"
    done = ssh(user, root_command(script), port=port, timeout=timeout)
    if check and done.returncode:
        raise BoxError(f"exit {done.returncode}: {script}\n{done.stdout}{done.stderr}")
    return done.stdout


def push(data: bytes | Path, target: str, *, port: int = SSH, mode: str = "0644") -> None:
    if isinstance(data, Path):
        data = data.read_bytes()
    user = "test" if port == FIRST_SSH else "supervisor"
    quoted = shlex.quote(target)
    done = ssh(user, root_command(f'mkdir -p "$(dirname {quoted})" && cat > {quoted} && chmod {mode} {quoted}'),
               port=port, stdin=data)
    if done.returncode:
        raise BoxError(f"could not write {target}: {done.stderr}")


# --- rows --------------------------------------------------------------------

class RowFailed(AssertionError):
    pass


class NotRun(Exception):
    """This row could not be tried; the text is the reason."""


ROWS: dict[str, dict] = {}


def row(ident: str, title: str, *, base: str, source: str):
    def register(function):
        if ident in ROWS:
            raise BoxError(f"two rows are called {ident}")
        ROWS[ident] = {"title": title, "base": base, "source": source, "run": function}
        return function
    return register


def _clip(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).rstrip()
    if len(text) <= SHOWN:
        return text
    return f"{text[:SHOWN // 2]}\n[... {len(text) - SHOWN} characters left out ...]\n{text[-SHOWN // 2:]}"


class Recorder:
    """Runs one row's steps and writes each to the transcript."""

    def __init__(self, ident: str) -> None:
        self.ident, self.steps = ident, 0

    def note(self, text: str) -> None:
        with TRANSCRIPT.open("a") as out:
            out.write(f"\n{text}\n")

    def step(self, who: str, command: str, code: int, output: str, took: float) -> None:
        self.steps += 1
        fence = "````"
        self.note(f"**{who}** (exit {code}, {took:.1f} s)\n\n{fence}\n$ {_clip(command)}\n{_clip(output)}\n{fence}")

    def judge(self, output: str, code: int, exit_code, say, not_say, quiet: bool) -> None:
        problems = []
        wanted = exit_code if isinstance(exit_code, tuple) else (exit_code,)
        if exit_code is not None and code not in wanted:
            problems.append(f"exit {code}, expected {' or '.join(map(str, wanted))}")
        if not output.strip() and not quiet:
            problems.append("no output")
        flat = " ".join(output.split())
        for text in [say] if isinstance(say, str) else say:
            if " ".join(text.split()) not in flat:
                problems.append(f"missing {text!r}")
        for text in [not_say] if isinstance(not_say, str) else not_say:
            if text in output:
                problems.append(f"unexpected {text!r}")
        if problems:
            self.fail("; ".join(problems) + f" | output: {flat[-700:]}")

    def fail(self, why: str) -> None:
        self.note(f"FAILED CHECK: {why}")
        raise RowFailed(why)

    def check(self, true: bool, what: str) -> None:
        if not true:
            self.fail(f"not so: {what}")
        self.note(f"checked: {what}")

    def run(self, user: str, command: str, *, identity: str = "owner", expect=0, say=(), not_say=(),
            quiet: bool = False, stdin=None, timeout: int = 900, options: tuple[str, ...] = ()) -> str:
        began = time.time()
        done = ssh(user, command, identity=identity, stdin=stdin, timeout=timeout, options=options)
        output = done.stdout + done.stderr
        self.step(f"{user} with key {identity}", command, done.returncode, output, time.time() - began)
        self.judge(output, done.returncode, expect, say, not_say, quiet)
        return output

    def deploy(self, command: str, **options) -> str:
        return self.run("deploy", command, **options)

    def root(self, script: str, **options) -> str:
        began = time.time()
        expect, quiet = options.pop("expect", 0), options.pop("quiet", False)
        say, not_say = options.pop("say", ()), options.pop("not_say", ())
        done = ssh("supervisor", root_command(script), timeout=options.pop("timeout", 1800), **options)
        output = done.stdout + done.stderr
        self.step("root", script, done.returncode, output, time.time() - began)
        self.judge(output, done.returncode, expect, say, not_say, quiet)
        return output

    def local(self, argv: list[str], *, expect=0, say=(), not_say=(), quiet=False, env=None,
              timeout: int = 300, stdin: str | None = None) -> str:
        began = time.time()
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, **(env or {})}, input=stdin)
        output = done.stdout + done.stderr
        self.step("workstation", shlex.join(argv), done.returncode, output, time.time() - began)
        self.judge(output, done.returncode, expect, say, not_say, quiet)
        return output

    def until(self, script: str, say: str, *, limit: int = 180, pause: int = 5) -> str:
        """Repeat a root command until it says the text; only the last run is kept."""
        deadline = time.time() + limit
        while True:
            done = ssh("supervisor", root_command(script), timeout=120)
            output = done.stdout + done.stderr
            if say in output or time.time() > deadline:
                break
            time.sleep(pause)
        self.step(f"root (repeated for up to {limit} s)", script, done.returncode, output, 0)
        self.judge(output, done.returncode, None, say, (), False)
        return output


def run_row(ident: str) -> str:
    entry, recorder = ROWS[ident], Recorder(ident)
    stamp = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime())
    recorder.note(f"## {ident}: {entry['title']}\n\nStarted {stamp}, base `{entry['base']}`, source: {entry['source']}")
    try:
        entry["run"](recorder)
        verdict, why = ("PASS", "") if recorder.steps else ("FAIL", "the row observed nothing")
    except NotRun as reason:
        verdict, why = "NOT RUN", str(reason)
    except (RowFailed, BoxError) as error:
        verdict, why = "FAIL", str(error)
    except Exception as error:  # noqa: BLE001 - one broken row must not end the run; it is a failure
        verdict, why = "FAIL", f"the row itself broke: {error!r}"
    recorder.note(f"Verdict of {ident}: **{verdict}** {why}")
    save_verdict(ident, verdict, why, stamp)
    print(f"{verdict:8} {ident} {entry['title']}" + (f"\n         {why[:900]}" if why else ""), flush=True)
    return verdict


def save_verdict(ident: str, verdict: str, why: str, stamp: str) -> None:
    known = json.loads(VERDICTS.read_text()) if VERDICTS.exists() else {}
    known[ident] = {"verdict": verdict, "why": why, "at": stamp,
                    "commit": COMMIT.read_text().strip()}
    VERDICTS.write_text(json.dumps(known, indent=1))
