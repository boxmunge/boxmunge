# SPDX-License-Identifier: Apache-2.0
"""The plugin API units start under a real systemd as PID 1 on Debian 13.

A plugin's API runs under its mapped host UID, which deliberately has no
account. CI's other tests mock systemctl, so only a real systemd shows
whether the units can start such an instance at all. This boots systemd in a
privileged Debian 13 container, installs the shipped boxmunge-apid@ units
with a stub apid (it serves the activated socket and answers with its own
IDs), and checks the isolation the design needs: the socket belongs to that
UID alone at 0600 (and is never connectable by anyone else, even before the
hand-over), apid runs as that UID with no groups and no capabilities, and any
other UID is refused.
"""
from __future__ import annotations

import re
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
BASE = "debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6"
LABEL = "boxmunge.test=apid-units-systemd"
UID = 1048576 + 62000  # a typical remap offset plus the first plugin UID
SOCK = f"/run/boxmunge/plugins/{UID}/api.sock"
DOCKERFILE = f"""FROM {BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \\
    --no-install-recommends systemd python3 >/dev/null && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
"""
# A stand-in for the host API's worker socket (root's, 0666), as installed.
HOST_API = """import os, socket
path = "/run/boxmunge/app-worker/api.sock"
os.makedirs(os.path.dirname(path), exist_ok=True)
listener = socket.socket(socket.AF_UNIX)
listener.bind(path)
os.chmod(path, 0o666)
listener.listen(8)
while True:
    conn, _ = listener.accept()
    conn.sendall(b"host-api")
    conn.close()
"""
# The stub refuses to serve unless systemd passed it exactly its one socket.
STUB = """#!/usr/bin/python3
import os, socket, sys
if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
    sys.exit("no socket from systemd")
listener = socket.socket(fileno=3)
while True:
    conn, _ = listener.accept()
    with conn:
        # As the real frontend does, reach the host API over its Unix socket.
        host = socket.socket(socket.AF_UNIX)
        host.connect("/run/boxmunge/app-worker/api.sock")
        answer = host.recv(100).decode()
        host.close()
        conn.sendall(f"{os.getuid()} {os.getgid()} {sys.argv[1:]} {answer}".encode())
"""
CONNECT = """import os, socket, sys
uid = int(sys.argv[1])
os.setgroups([]); os.setgid(uid); os.setuid(uid)
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[2])
except PermissionError:
    print("refused")
else:
    print(s.recv(200).decode())
"""


def _docker(*args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise AssertionError(f"docker {' '.join(args[:3])} failed: {result.stdout}{result.stderr}")
    return result


def _sh(box: str, script: str, check: bool = True) -> subprocess.CompletedProcess:
    return _docker("exec", box, "sh", "-c", script, check=check)


def _wait_for_boot(name: str, seconds: int = 90) -> None:
    """Fail, with what systemd said, unless PID 1 reaches running (or
    degraded: units this container cannot run) within `seconds`. A boot
    that cannot happen here (no privileges, no cgroup v2 access) fails the
    test; it is never skipped. Each probe is bounded: --wait alone blocks
    for as long as the boot does."""
    # Until PID 1 is up, systemctl cannot reach it and prints nothing.
    state = _sh(name, f"end=$(($(date +%s) + {seconds})); while [ $(date +%s) -lt $end ]; do "
                      "s=$(timeout 5 systemctl is-system-running --wait 2>/dev/null); "
                      "case $s in running|degraded) echo $s; exit;; esac; sleep 1; done; echo \"${s:-no answer}\"",
                check=False).stdout.strip()
    if state in ("running", "degraded"):
        return
    logs = _docker("logs", "--tail", "60", name, check=False)
    journal = _sh(name, "timeout 10 journalctl --no-pager -n 80", check=False)
    failed = _sh(name, "timeout 10 systemctl --failed --no-pager", check=False)
    raise AssertionError(f"systemd in the Debian 13 container did not reach running within {seconds}s "
                         f"(state: {state!r}). docker logs:\n{logs.stdout}{logs.stderr}\n"
                         f"journal:\n{journal.stdout}{journal.stderr}\nfailed units:\n{failed.stdout}")


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    context = tmp_path_factory.mktemp("systemd-box")
    (context / "Dockerfile").write_text(DOCKERFILE)
    (context / "boxmunge-apid").write_text(STUB)
    image = f"boxmunge-test/apid-units-systemd:{uuid.uuid4().hex[:10]}"
    name = f"bmtest-apid-systemd-{uuid.uuid4().hex[:10]}"
    _docker("build", "-q", "--label", LABEL, "-t", image, str(context), timeout=600)
    try:
        _docker("run", "-d", "--label", LABEL, "--name", name, "--privileged", "--cgroupns=private",
                "-v", f"{REPO / 'systemd'}:/units:ro", "-v", f"{REPO / 'bootstrap'}:/bootstrap:ro",
                "-v", f"{context}:/ctx:ro", image)
        _wait_for_boot(name)
        _docker("exec", "-d", name, "python3", "-c", HOST_API)
        # The places the units mask (InaccessiblePaths, no "-"), made as install does.
        _sh(name, "BOXMUNGE_ROOT=/opt/boxmunge bash /bootstrap/identity-dirs.sh")
        _sh(name, "install -D -m 0755 /ctx/boxmunge-apid /opt/boxmunge/bin/boxmunge-apid && "
                  "cp /units/boxmunge-apid@.socket /units/boxmunge-apid@.service /etc/systemd/system/")
        # Record the socket's owner and mode before the unit's own ExecStartPost
        # lines (reset, then this probe first, then them again in order).
        posts = re.findall(r"^ExecStartPost=.*$", Path(REPO / "systemd/boxmunge-apid@.socket").read_text(), re.M)
        # %% is systemd's escape for a literal %.
        probe = "/usr/bin/stat -c %%u:%%g:%%a -- " + SOCK.replace(str(UID), "%i")
        dropin = "[Socket]\nExecStartPost=\nExecStartPost=" + probe + "\n" + "\n".join(posts) + "\n"
        _sh(name, f"mkdir -p /etc/systemd/system/boxmunge-apid@.socket.d && cat > "
                  f"/etc/systemd/system/boxmunge-apid@.socket.d/probe.conf <<'EOF'\n{dropin}EOF\n"
                  "systemctl daemon-reload")
        start = _sh(name, f"systemctl start boxmunge-apid@{UID}.socket", check=False)
        journal = _sh(name, f"journalctl --no-pager -u boxmunge-apid@{UID}.socket", check=False).stdout
        assert start.returncode == 0, f"socket did not start:\n{start.stderr}\n{journal}"
        yield name, journal
    finally:
        _docker("rm", "-f", name, check=False)
        _docker("rmi", "-f", image, check=False)


def _connect(box: str, uid: int) -> str:
    result = _docker("exec", box, "python3", "-c", CONNECT, str(uid), SOCK, check=False)
    if result.returncode != 0:
        journal = _sh(box, f"journalctl --no-pager -u boxmunge-apid@{UID}.service", check=False).stdout
        raise AssertionError(f"connect as {uid} failed: {result.stderr}\n{journal[-3000:]}")
    return result.stdout.strip()


def test_socket_is_root_only_until_handed_to_the_plugin_uid(box):
    name, journal = box
    before = re.findall(r"\sstat\[\d+\]: (\d+:\d+:\d+)$", journal, re.M)
    assert before == ["0:0:600"], journal
    after = _sh(name, f"stat -c '%F %u:%g:%a' {SOCK}").stdout.strip()
    assert after == f"socket {UID}:{UID}:600"


def test_apid_runs_as_the_plugin_uid_with_nothing_else(box):
    name, _ = box
    # It reaches the host API through the unit's network and address-family limits.
    assert _connect(name, UID) == f"{UID} {UID} ['--installed-uid', '{UID}'] host-api"
    unit = f"boxmunge-apid@{UID}.service"
    pid = _sh(name, f"systemctl show -p MainPID --value {unit}").stdout.strip()
    assert pid not in ("", "0"), _sh(name, f"systemctl status --no-pager {unit}", check=False).stdout
    status = dict(line.split(":", 1) for line in _sh(name, f"cat /proc/{pid}/status").stdout.splitlines())
    fields = {k: " ".join(status[k].split()) for k in
              ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs",
               "Seccomp")}
    zero = "0000000000000000"
    assert fields == {"Uid": f"{UID} {UID} {UID} {UID}", "Gid": f"{UID} {UID} {UID} {UID}", "Groups": "",
                      "CapInh": zero, "CapPrm": zero, "CapEff": zero, "CapBnd": zero, "CapAmb": zero,
                      "NoNewPrivs": "1", "Seccomp": "2"}  # the unit's seccomp filters survive setpriv


def test_another_uid_cannot_connect(box):
    name, _ = box
    assert _connect(name, UID + 1) == "refused"
    assert _connect(name, 1000) == "refused"
