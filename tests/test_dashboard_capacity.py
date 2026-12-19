# SPDX-License-Identifier: Apache-2.0
"""An open project-operations view cannot take the capacity approvals need.

The chain is the installed one: dashboard adapter -> the plugin's apid
frontend (boxmunge-apid@<uid>) -> the host service, modelled with its real
per-plugin admission of PEER_CONNECTIONS ordinary connections.
"""
import base64
import json
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from plugins import dev_server as dev
from boxmunge.api import API_VERSION, app_worker, server as apid_server, sse
from boxmunge.api.frontend import Frontend
from boxmunge.api.local_rpc import Client
from boxmunge.api.server import ok_body
from tests.api.unix_http import UnixHTTPConnection, serving
from tests.test_dashboard_starter import UnixPreview

CONTROLS = {("POST", "/v1/approvals"), ("POST", "/v1/actions/project.pause")}


class HeldStream:
    def frames(self, stopping):
        yield sse.frame("snapshot", {})
        while not stopping.is_set():
            time.sleep(0.02)

    def close(self):
        pass


class HostModel:
    """The host service as one plugin sees it: PEER_CONNECTIONS ordinary
    connections at once; authorized streams leave that budget."""
    separate_stream_capacity = True

    def __init__(self):
        self.short = threading.BoundedSemaphore(app_worker.PEER_CONNECTIONS)
        self.reads_done = threading.Event()
        self.lock, self.reading, self.admitted = threading.Lock(), 0, 0

    def acquire_connection(self, connection):
        if not self.short.acquire(blocking=False):
            return None
        with self.lock:
            self.admitted += 1
        return self.short.release

    def handle_connection(self, method, target, body, connection):
        inner = json.loads(body)
        base64.b64decode(inner["body"])
        if (inner["method"], inner["target"]) not in CONTROLS:
            with self.lock:
                self.reading += 1
            try:
                self.reads_done.wait(10)  # slow panel reads, e.g. app admin endpoints
            finally:
                with self.lock:
                    self.reading -= 1
        data = {"approval_id": "0" * 26, "job_id": "0" * 26}
        return 200, ok_body({"status": 200, "response": {"api_version": API_VERSION, "ok": True, "data": data}})

    def event_stream(self, target, last_ids):
        return HeldStream()


@contextmanager
def installed_chain():
    with tempfile.TemporaryDirectory(prefix="bm-cap-", dir="/tmp") as directory:
        host_path, plugin_path, ui_path = (Path(directory) / name for name in ("h", "p", "u"))
        host = HostModel()
        with serving(host, host_path), serving(Frontend(Client(host_path)), plugin_path):
            assets = Path(__file__).resolve().parents[1] / "plugins" / "dashboard-starter"
            ui = UnixPreview(ui_path, assets, plugin_path)
            ui.production = True
            thread = threading.Thread(target=ui.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield host, ui, ui_path
            finally:
                host.reads_done.set()
                ui.shutdown()
                ui.server_close()
                thread.join(timeout=2)


def browser(path, server, target, body=None):
    connection, streaming = UnixHTTPConnection(path, timeout=20), False
    try:
        connection.putrequest("POST" if body is not None else "GET", target, skip_host=True)
        connection.putheader("Host", server.host)
        if body is not None:
            raw = json.dumps(body).encode()
            connection.putheader("Origin", server.origin)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", str(len(raw)))
        connection.endheaders(raw if body is not None else None)
        response = connection.getresponse()
        if response.getheader("Content-Type") == "text/event-stream":
            streaming = True
            response.readline()  # the stream is open end to end
            return response.status, response, connection
        return response.status, json.loads(response.read()), None
    finally:
        if not streaming:
            connection.close()


def open_stream(path, server, target):
    status, response, connection = browser(path, server, target)
    assert status == 200, f"{target} did not open"
    return response, connection  # the response owns the close-delimited socket


# What one render of the project-operations layout reads at once: its six
# panels, the app panel's catalog and grant checks and two app data reads.
VIEW_READS = ["/api/project?project=shop", "/api/project?project=shop", "/api/security?project=shop",
              "/api/backups?project=shop", "/api/app-catalog?project=shop", "/api/catalog"]


def test_open_project_view_leaves_room_for_approval_and_action():
    with installed_chain() as (host, ui, path):
        streams = [open_stream(path, ui, "/api/live"),
                   open_stream(path, ui, "/api/job-stream?id=01JAAAAAAAAAAAAAAAAAAAAAAA")]
        with ThreadPoolExecutor(len(VIEW_READS)) as pool:
            reads = [pool.submit(browser, path, ui, target) for target in VIEW_READS]
            deadline = time.monotonic() + 5
            while host.reading < dev.READ_LANE and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.2)  # every read that will reach the host has arrived
            approval = browser(path, ui, "/api/approval", {"action": "project.pause", "params": {"project": "shop"}})
            action = browser(path, ui, "/api/platform-action", {"action": "project.pause", "params": {"project": "shop"}})
            assert approval[:2] == (200, {"api_version": API_VERSION, "ok": True, "data": {"approval_id": "0" * 26, "job_id": "0" * 26}}), approval
            assert action[0] == 200 and action[1]["ok"], action
            host.reads_done.set()
            # Panel reads queue for their lane instead of failing.
            assert [future.result()[0] for future in reads] == [200] * len(VIEW_READS)
        for response, connection in streams:
            response.close()
            connection.close()


def test_read_backlog_and_stream_cap_refuse_at_the_adapter_with_reasons():
    with installed_chain() as (host, ui, path):
        streams = [open_stream(path, ui, "/api/live") for _ in range(dev.MAX_STREAMS)]
        status, body, _ = browser(path, ui, "/api/live")
        assert status == 503 and "event streams are already open" in body["error"]["message"], body
        with ThreadPoolExecutor(dev.READ_BACKLOG + 1) as pool:
            reads = [pool.submit(browser, path, ui, "/api/catalog") for _ in range(dev.READ_BACKLOG + 1)]
            deadline = time.monotonic() + 5
            while not any(future.done() for future in reads) and time.monotonic() < deadline:
                time.sleep(0.01)
            done = [future.result() for future in reads if future.done()]
            assert len(done) == 1 and done[0][0] == 503 and "reads waiting" in done[0][1]["error"]["message"]
            host.reads_done.set()
        for response, connection in streams:
            response.close()
            connection.close()


def test_adapter_lanes_fit_the_host_and_frontend_budgets():
    assert dev.HOST_REQUESTS == app_worker.PEER_CONNECTIONS
    assert dev.MAX_STREAMS == sse.MAX_STREAMS
    assert 0 < dev.READ_LANE < dev.HOST_REQUESTS and dev.CONTROL_LANE >= 1
    # Everything the adapter can hold upstream at once fits the plugin's
    # frontend, so its server-wide cap is never what refuses a control.
    assert dev.READ_LANE + dev.CONTROL_LANE + dev.WALL_LANE <= dev.HOST_REQUESTS
    assert dev.WALL_LANE >= 1
    assert dev.MAX_STREAMS + dev.READ_LANE + dev.CONTROL_LANE <= apid_server.MAX_CONNECTIONS
    assert dev.ACCEPT_SLOTS - dev.READ_BACKLOG - dev.MAX_STREAMS >= dev.CONTROL_LANE


def test_per_peer_refusal_names_the_callers_budget_not_the_server_cap():
    import socket
    with tempfile.TemporaryDirectory(prefix="bm-cap-", dir="/tmp") as directory:
        path = Path(directory) / "h"
        host = HostModel()
        with serving(host, path):
            held = []
            for _ in range(app_worker.PEER_CONNECTIONS):
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                peer.connect(str(path))
                held.append(peer)
            deadline = time.monotonic() + 5
            while host.admitted < app_worker.PEER_CONNECTIONS and time.monotonic() < deadline:
                time.sleep(0.01)
            # apid refuses at accept, before reading a request, so a client
            # that writes first can race the close (EPIPE). Read the refusal
            # without writing, as a refused caller sees it.
            extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            extra.settimeout(5)
            extra.connect(str(path))
            raw = b""
            while chunk := extra.recv(65536):
                raw += chunk
            extra.close()
            for peer in held:
                peer.close()
        head, _, payload = raw.partition(b"\r\n\r\n")
        assert head.split(b" ", 2)[1] == b"503"
        message = json.loads(payload)["error"]["message"]
        assert "This caller already has every connection" in message
        assert "already serving" not in message
