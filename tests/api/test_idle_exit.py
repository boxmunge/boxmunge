# SPDX-License-Identifier: Apache-2.0
"""The gate and per-plugin apid services exit when idle; their systemd socket
keeps listening, so a request that arrives after the exit waits in the
socket's queue and the next start answers it."""
import http.client
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from boxmunge.api import apid
from boxmunge.api.idle_exit import IDLE_EXIT, IdleExitServer

REPO = Path(__file__).resolve().parents[2]


class _App:
    _mode = "installed"

    def __init__(self):
        self.calls = 0

    def handle(self, method, target, body):
        self.calls += 1
        return 200, {"ok": True, "target": target}

    def handle_connection(self, method, target, body, connection):
        return self.handle(method, target, body)


# The server checks SO_ACCEPTCONN on the socket systemd passes; macOS has no such option.
linux_only = pytest.mark.skipif(sys.platform != "linux", reason="SO_ACCEPTCONN is Linux-only")


@pytest.fixture
def listener(sock_path):
    """A listening socket standing in for the one systemd holds."""
    path = str(sock_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(path)
    sock.listen(16)
    yield sock, path
    sock.close()


def _server(sock, app, idle_after):
    return IdleExitServer(Path("systemd"), app, socket_mode=0o600, activated_fd=sock.fileno(),
                          idle_after=idle_after)


def _run(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return thread


def _get(path, target="/v1/x", *, keep=None):
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(5)
    peer.connect(path)
    connection = http.client.HTTPConnection("apid", timeout=5)
    connection.sock = peer
    connection.request("GET", target)
    response = connection.getresponse()
    body = response.read()
    if keep is not None:
        keep.append(connection)
    else:
        connection.close()
    return response.status, body


@linux_only
def test_a_quiet_server_leaves_serve_forever_on_its_own(listener):
    sock, _ = listener
    server = _server(sock, _App(), 0.2)
    started = time.monotonic()
    _run(server).join(5)
    assert server.idled and 0.2 <= time.monotonic() - started < 5
    server.server_close()
    server.drain()


@linux_only
def test_an_open_connection_keeps_it_up_and_idle_counts_from_its_close(listener):
    sock, path = listener
    server = _server(sock, _App(), 0.3)
    thread = _run(server)
    held = []
    assert _get(path, keep=held)[0] == 200  # a keep-alive connection stays open
    time.sleep(0.8)
    assert thread.is_alive() and not server.idled
    closed = time.monotonic()
    held[0].close()
    thread.join(5)
    assert server.idled and time.monotonic() - closed >= 0.3
    server.server_close()
    server.drain()


@linux_only
def test_a_request_after_the_exit_is_answered_by_the_next_start(listener):
    """What systemd does: the exited service's socket still listens; a client
    connects and its request queues until the service starts again."""
    sock, path = listener
    first = _server(sock, _App(), 0.1)
    _run(first).join(5)
    assert first.idled
    first.server_close()
    first.drain()

    answer = []
    client = threading.Thread(target=lambda: answer.append(_get(path, "/v1/after")), daemon=True)
    client.start()
    time.sleep(0.3)  # the request waits in the listening socket's queue
    assert answer == []

    app = _App()
    second = _server(sock, app, 0.2)
    _run(second)
    client.join(5)
    assert answer and answer[0][0] == 200 and b"/v1/after" in answer[0][1] and app.calls == 1
    second.shutdown()
    second.server_close()
    second.drain()


def test_the_default_outlasts_the_screen_poll_and_page_navigation():
    assert IDLE_EXIT >= 120


# --- which services idle-exit (apid.main) ---------------------------------

@pytest.fixture
def activated(monkeypatch):
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    monkeypatch.setenv("LISTEN_FDS", "1")
    served = []
    monkeypatch.setattr(apid, "_serve", lambda *a, **kw: served.append(kw))
    monkeypatch.setattr("boxmunge.api.ui_runtime.build", lambda paths, **kw: object())
    return served


@pytest.mark.parametrize("argv, idles", [(["--gate"], True), (["--app-worker"], False)])
def test_the_gate_idles_and_the_worker_never_does(activated, monkeypatch, argv, idles):
    monkeypatch.setattr(apid.os, "geteuid", lambda: 0)
    apid.main(argv)
    assert activated[0]["idle_exit"] is idles


def test_the_plugin_frontend_idles(activated, monkeypatch):
    uid = 16 * 65536 + 62000
    for name in ("getuid", "geteuid", "getgid", "getegid"):
        monkeypatch.setattr(apid.os, name, lambda: uid)
    monkeypatch.setattr(apid.os, "getgroups", lambda: [])
    monkeypatch.setattr("boxmunge.api.frontend.Client", lambda: object())
    apid.main(["--installed-uid", str(uid)])
    assert activated[0]["idle_exit"] is True


# --- the units ------------------------------------------------------------

@pytest.mark.parametrize("unit", ["boxmunge-apid-gate", "boxmunge-apid@"])
def test_idle_exit_units_restart_only_on_failure_and_start_from_their_socket(unit):
    service = (REPO / "systemd" / f"{unit}.service").read_text()
    sock = (REPO / "systemd" / f"{unit}.socket").read_text()
    # A clean idle exit (status 0) must not be restarted; the socket starts it.
    assert "Restart=on-failure" in service and "Restart=always" not in service
    assert "Requires=" in service and ".socket" in service and "[Install]" not in service
    # Nothing starts these services but a connection.
    assert "Wants=" not in sock and "WantedBy=sockets.target" in sock
    assert "Accept=yes" not in sock
    # Many starts a day: a short failure retries and does not exhaust the limit.
    unit_section, _, service_section = service.partition("[Service]")
    assert "StartLimitIntervalSec=60" in unit_section and "StartLimitBurst=10" in unit_section
    assert "RestartSec=2" in service_section


@linux_only
def test_an_upgrade_hold_keeps_a_quiet_server_up(listener, tmp_path, monkeypatch):
    from boxmunge.api import idle_exit
    hold = tmp_path / "hold"
    hold.touch()
    monkeypatch.setattr(idle_exit, "HOLD", hold)
    sock, _ = listener
    server = _server(sock, _App(), 0.1)
    thread = _run(server)
    time.sleep(0.6)
    assert thread.is_alive() and not server.idled
    hold.unlink()
    thread.join(5)
    assert server.idled
    server.server_close()
    server.drain()


@linux_only
def test_a_stale_hold_is_ignored_and_said_once(listener, tmp_path, monkeypatch, capsys):
    from boxmunge.api import idle_exit
    hold = tmp_path / "hold"
    hold.touch()
    old = time.time() - idle_exit.HOLD_STALE - 60
    os.utime(hold, (old, old))
    monkeypatch.setattr(idle_exit, "HOLD", hold)
    sock, _ = listener
    server = _server(sock, _App(), 0.1)
    _run(server).join(5)
    assert server.idled
    assert server._held() is False
    assert capsys.readouterr().err.count("ignoring the upgrade hold") == 1
    server.server_close()
    server.drain()
