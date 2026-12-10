# SPDX-License-Identifier: Apache-2.0
"""Explicit local fixture sockets receive genuine signed data and action calls."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
import yaml

from boxmunge.api import apid
from boxmunge.api.dev.fixture import make_fixture
from boxmunge.api.dev.local_apps import connector
from tests.userns_helpers import ready_dev_box

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk/python"))
from boxmunge_admin import SQLiteReplay, load_project_keys, verify_request  # noqa: E402
from boxmunge_admin.listen import _Server, _Handler  # noqa: E402


@pytest.mark.parametrize("mode", ["--app-worker", "--gate", "--installed-plugin"])
def test_local_app_flag_never_applies_to_installed_modes(mode):
    args = [mode] + (["dashboard"] if mode == "--installed-plugin" else [])
    with pytest.raises(SystemExit) as error:
        apid.main(args + ["--dev-app", "shop=/tmp/not-opened.sock"])
    assert error.value.code == 2


def test_real_local_app_get_and_job_post_verify_fixture_keys_and_change_only_dev_data(tmp_path, monkeypatch):
    paths = make_fixture(tmp_path / "fixture")
    manifest = yaml.safe_load(paths.project_manifest("shop").read_text())
    manifest["admin"] = {"service": next(iter(manifest["services"])),
        "data": {"stats": {"path": "/admin/stats"}}, "actions": {"increment": {
            "path": "/admin/increment", "description": "Increment local counter", "risk": "low",
            "params_schema": {"type": "object", "properties": {"amount": {"type": "integer", "minimum": 1, "maximum": 10}},
                              "required": ["amount"], "additionalProperties": False}}}}
    paths.project_manifest("shop").write_text(yaml.safe_dump(manifest))
    with tempfile.TemporaryDirectory(prefix="bm-local-app-", dir="/tmp") as directory:
        root = Path(directory)
        # macOS temporary directories can inherit a different group; the
        # explicit dev transport, like the installed one, requires both IDs.
        os.chmod(root, 0o700)
        os.chown(root, os.getuid(), os.getgid())
        admin_path = root / "admin.sock"
        ready_dev_box(paths, monkeypatch)
        app = apid.build_dev_app(paths.root, "dashboard", dev_apps=["shop=" + str(admin_path)])
        relay = app._invoker._app_relay
        public = relay.keys.public_dir("shop") / "keys.json"
        assert public.is_file() and "private" not in json.loads(public.read_text())
        replay, count, received = SQLiteReplay(root / "replay.sqlite"), [4], []
        def provider(environ, start):
            length = int(environ.get("CONTENT_LENGTH") or 0)
            raw = environ["wsgi.input"].read(length)
            identity = verify_request(environ["REQUEST_METHOD"], environ["boxmunge.raw_target"], raw,
                                     environ["boxmunge.headers"], **load_project_keys(public), claim_nonce=replay)
            received.append((environ["REQUEST_METHOD"], identity["principal"]))
            if environ["REQUEST_METHOD"] == "POST":
                count[0] += json.loads(raw)["amount"]
            body = json.dumps({"count": count[0]}).encode()
            start("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
            return [body]
        server = _Server(str(admin_path), _Handler)
        server.set_app(provider)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        worker.start()
        try:
            status, read = app.handle("GET", "/v1/apps/shop/data/stats", None)
            assert status == 200 and json.loads(read["data"]["json"])["count"] == 4
            status, queued = app.handle("POST", "/v1/actions/app.action", json.dumps({"params": {
                "project": "shop", "name": "increment", "arguments": '{"amount":3}'}}).encode())
            assert status == 202, queued
            until = time.monotonic() + 2
            while time.monotonic() < until:
                record = app.handle("GET", "/v1/jobs/" + queued["data"]["id"], None)[1]["data"]
                if record["state"] in ("succeeded", "failed"):
                    break
                threading.Event().wait(.01)
            assert record["state"] == "succeeded", record
            assert json.loads(record["result"]["json"])["count"] == count[0] == 7
            assert received == [("GET", "plugin:dashboard"), ("POST", "plugin:dashboard")]
            events = [json.loads(line) for line in (
                paths.jobs_dir / (queued["data"]["id"] + ".events.jsonl")).read_text().splitlines()]
            assert any(event.get("message") == (
                "Calling the configured local admin listener; this action may change local app data.")
                for event in events)
            assert not any("no real app is changed" in event.get("message", "") for event in events)
        finally:
            app.close()
            server.shutdown()
            server.server_close()
            worker.join(2)
        assert not worker.is_alive()


@pytest.mark.parametrize("kind", ["file", "symlink", "fifo", "mode"])
def test_dev_transport_refuses_non_private_or_non_socket_endpoints(tmp_path, kind):
    with tempfile.TemporaryDirectory(prefix="bm-local-bad-", dir="/tmp") as directory:
        root = Path(directory)
        os.chown(root, os.getuid(), os.getgid())
        path = root / "admin.sock"
        peer = None
        if kind == "file":
            path.write_text("plain")
        elif kind == "symlink":
            path.symlink_to(root / "missing")
        elif kind == "fifo":
            os.mkfifo(path)
        else:
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            peer.bind(str(path))
            peer.listen(1)
            path.chmod(0o666)
        try:
            with pytest.raises((OSError, ValueError)):
                connector(path, uid=os.getuid(), gid=os.getgid(), timeout=.1)
        finally:
            if peer is not None:
                peer.close()


@pytest.mark.parametrize("registered", [True, False])
def test_dev_app_mapping_admits_only_registered_platform_names(tmp_path, registered):
    from boxmunge.api.dev.local_apps import mappings
    from boxmunge.paths import InvalidProjectName
    paths = make_fixture(tmp_path / "fixture")
    name = "boxmunge-web"
    paths.project_dir(name).mkdir()
    paths.project_manifest(name).write_text("project: boxmunge-web\n")
    registry = paths.state / "projects.txt"
    registry.write_text("shop\n" + (name + "\n" if registered else ""))
    private = tmp_path / "listener"
    private.mkdir(mode=0o700)
    os.chown(private, os.getuid(), os.getgid())
    path = private / "admin.sock"
    if registered:
        assert mappings(paths, [f"{name}={path}"]) == {name: path}
    else:
        with pytest.raises(InvalidProjectName):
            mappings(paths, [f"{name}={path}"])
