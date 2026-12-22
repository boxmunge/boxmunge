# SPDX-License-Identifier: Apache-2.0
"""The setup helper: a closed, typed lane that writes nothing it was not approved for."""
from __future__ import annotations

import json
import socket
import tempfile
import threading
from pathlib import Path

import pytest
import yaml

import boxmunge.offsite_probe as offsite_probe
from boxmunge import settings_files
from boxmunge.setup_lane import client, server
from boxmunge.setup_lane.binding import bound, digest
from boxmunge.setup_lane.operations import OPERATIONS
from tests.test_commands.test_backup_remote import KEY, KEY_ID, OTHER, YML, FakeRemote

USER_KEY = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG"
APP_TOKEN = "azGDORePK8gMaC0QOYAMyEEuzJnyUi"
SECRETS = (KEY, KEY_ID, USER_KEY, APP_TOKEN)
OFFSITE = {"backend": "b2", "bucket": "my-bucket", "path": "box1.example.com",
           "key_id": KEY_ID, "key": KEY, "max_age": "35d"}
ALERTS = {"user_key": USER_KEY, "app_token": APP_TOKEN}


@pytest.fixture
def box(paths):
    paths.config_file.write_text(YML)
    paths.config_file.chmod(0o640)
    paths.rclone_config_dir.mkdir()
    paths.rclone_config.write_text(OTHER)
    paths.rclone_config.chmod(0o640)
    return paths


@pytest.fixture
def remote(monkeypatch) -> FakeRemote:
    fake = FakeRemote()
    monkeypatch.setattr(offsite_probe, "connect", lambda _paths: fake)
    return fake


class Sent(list):
    """The test notifications sent; `accept` is Pushover's answer."""
    accept = True

    def __call__(self, *args):
        self.append(args)
        return self.accept


@pytest.fixture
def sent(monkeypatch):
    calls = Sent()
    monkeypatch.setattr("boxmunge.alerts_settings.send_notification", calls)
    return calls


def request(paths, operation, params, *, version=None, approval=None):
    return {"operation": operation, "params": params, "binding": {
        "approval": approval or digest(operation, bound(paths, params, create=True)),
        "config_version": version or settings_files.version(paths)}}


def snapshot(paths):
    return paths.config_file.read_bytes(), paths.rclone_config.read_bytes()


def leaked(paths, *texts):
    """Every place a secret could escape to: the answers, the logs."""
    logs = "".join(p.read_text() for p in paths.root.rglob("*.log*") if p.is_file())
    blob = "".join(texts) + logs
    return [s for s in SECRETS if s in blob]


def test_the_operation_set_is_closed():
    assert set(OPERATIONS) == {"offsite.set", "offsite.clear", "alerts.set", "alerts.clear",
                               "alerts.channel.set", "alerts.channel.clear"}
    for op in OPERATIONS.values():
        assert op.params["additionalProperties"] is False


@pytest.mark.parametrize("doc", [
    {"operation": "file.write", "params": {"path": "/etc/shadow"}},
    {"operation": "shell", "params": {"command": "id"}},
], ids=["write", "shell"])
def test_unknown_operation_refused(box, doc):
    before = snapshot(box)
    reply = server.answer(box, {**doc, "binding": {"approval": "0" * 64,
                                                   "config_version": "0" * 64}})
    assert reply == {"ok": False, "code": "refused", "message": reply["message"]}
    assert "unknown setup operation" in reply["message"]
    assert snapshot(box) == before


@pytest.mark.parametrize("params", [
    {**OFFSITE, "extra": "x"},
    {k: v for k, v in OFFSITE.items() if k != "key"},
    {**OFFSITE, "backend": "ftp"},
    {**OFFSITE, "key": 7},
], ids=["extra", "missing", "enum", "type"])
def test_schema_violation_refused_without_echoing_values(box, remote, params):
    before = snapshot(box)
    doc = {"operation": "offsite.set", "params": params,
           "binding": {"approval": "0" * 64, "config_version": "0" * 64}}
    reply = server.answer(box, doc)
    assert reply["ok"] is False and reply["code"] == "refused"
    assert "do not match its schema" in reply["message"]
    assert snapshot(box) == before and remote.argv == []
    assert leaked(box, json.dumps(reply)) == []


def test_malformed_request_refused(box):
    for doc in ([], {"operation": "alerts.clear"}, {"operation": "alerts.clear", "params": {},
                "binding": {"approval": "x", "config_version": "0" * 64}}):
        assert server.answer(box, doc)["code"] == "refused"


def test_params_other_than_the_approved_ones_refused(box, sent):
    before = snapshot(box)
    doc = request(box, "alerts.set", ALERTS)
    doc["params"] = {**ALERTS, "app_token": "b" * 30}
    reply = server.answer(box, doc)
    assert reply["code"] == "refused" and "not the ones the passkey approved" in reply["message"]
    assert snapshot(box) == before and sent == []


def test_stale_approval_writes_nothing(box, remote, sent):
    doc = request(box, "offsite.set", OFFSITE)
    box.config_file.write_text(YML + "# edited at the terminal\n")
    before = snapshot(box)
    reply = server.answer(box, doc)
    assert reply["code"] == "stale" and "Nothing was changed" in reply["message"]
    assert snapshot(box) == before and remote.argv == []
    doc = request(box, "alerts.set", ALERTS)
    box.rclone_config.write_text(OTHER + "\n")
    assert server.answer(box, doc)["code"] == "stale"
    assert sent == []


def test_failed_probe_saves_nothing(box, remote):
    remote.fail = {"lsd": "ERROR : 401 bad_auth: key " + KEY}
    before = snapshot(box)
    reply = server.answer(box, request(box, "offsite.set", OFFSITE))
    assert reply["code"] == "failed" and "nothing was changed" in reply["message"]
    assert "rejected" in reply["message"]
    assert snapshot(box) == before
    assert leaked(box, json.dumps(reply)) == []


def test_another_boxes_path_refused(box, remote):
    remote.listing = ["2026-12-01/"]
    before = snapshot(box)
    reply = server.answer(box, request(box, "offsite.set", OFFSITE))
    assert reply["code"] == "failed" and "another box's" in reply["message"]
    assert snapshot(box) == before


def test_offsite_set_then_clear(box, remote):
    reply = server.answer(box, request(box, "offsite.set", OFFSITE))
    assert reply == {"ok": True, "result": {"remote": "offsite:my-bucket/box1.example.com",
                                            "replaced": False, "left_behind": False}}
    assert yaml.safe_load(box.config_file.read_text())["backup_remote_max_age"] == "35d"
    assert KEY in box.rclone_config.read_text()
    reply = server.answer(box, request(box, "offsite.clear", {}))
    assert reply == {"ok": True, "result": {"section_removed": True}}
    doc = yaml.safe_load(box.config_file.read_text())
    assert doc["backup_remote"] == "" and "backup_remote_max_age" not in doc
    assert box.rclone_config.read_text() == OTHER
    assert leaked(box, json.dumps(reply)) == []


def test_alerts_failed_test_send_saves_nothing(box, sent):
    sent.accept = False
    before = snapshot(box)
    reply = server.answer(box, request(box, "alerts.set", ALERTS))
    assert reply["code"] == "failed" and "Nothing was changed" in reply["message"]
    assert len(sent) == 1 and snapshot(box) == before
    assert leaked(box, json.dumps(reply)) == []


def test_alerts_set_and_clear(box, sent):
    reply = server.answer(box, request(box, "alerts.set", ALERTS))
    assert reply == {"ok": True, "result": {"replaced": False}}
    text = box.config_file.read_text()
    assert yaml.safe_load(text)["pushover"] == ALERTS
    assert "# boxmunge host configuration" in text and "# off-site" in text
    assert sent[0][:2] == (USER_KEY, APP_TOKEN)
    assert server.answer(box, request(box, "alerts.clear", {}))["result"] == {"was_set": True}
    assert yaml.safe_load(box.config_file.read_text())["pushover"] == {
        "user_key": "", "app_token": ""}
    assert leaked(box) == []


def test_busy_when_the_cli_holds_the_lock(box, sent, monkeypatch):
    monkeypatch.setattr(settings_files, "LOCK_WAIT", 0.2)
    doc = request(box, "alerts.set", ALERTS)
    with settings_files.held(box, None, wait=True):
        reply = server.answer(box, doc)
    assert reply["code"] == "busy" and sent == []


def _serve(box, peer_check):
    directory = Path(tempfile.mkdtemp(prefix="bm-", dir="/tmp"))
    path = str(directory / "s.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    thread = threading.Thread(target=server.serve, args=(box, listener),
                              kwargs={"idle": 2, "peer_check": peer_check}, daemon=True)
    thread.start()
    return path, thread, listener


def test_round_trip_over_the_socket(box, sent):
    path, thread, listener = _serve(box, lambda _conn: True)
    try:
        doc = request(box, "alerts.set", ALERTS)
        assert client.call("alerts.set", ALERTS, doc["binding"], path=path) == {"replaced": False}
        with pytest.raises(client.LaneError) as refused:
            client.call("nope.run", {}, doc["binding"], path=path)
        assert refused.value.code == "refused"
    finally:
        thread.join(5)
        listener.close()


def test_a_peer_other_than_the_worker_is_refused(box, sent):
    path, thread, listener = _serve(box, lambda _conn: False)
    try:
        doc = request(box, "alerts.set", ALERTS)
        with pytest.raises(client.LaneError) as refused:
            client.call("alerts.set", ALERTS, doc["binding"], path=path)
        assert refused.value.code == "forbidden"
        assert sent == [] and "pushover" in box.config_file.read_text()
        assert yaml.safe_load(box.config_file.read_text())["pushover"]["user_key"] == ""
    finally:
        thread.join(5)
        listener.close()


def test_no_helper_is_unavailable():
    with pytest.raises(client.LaneError) as missing:
        client.call("alerts.clear", {}, {}, path="/nonexistent/setup.sock", timeout=1)
    assert missing.value.code == "unavailable"


def test_units_only_root_reaches_the_socket():
    repo = Path(__file__).resolve().parents[1]
    sock = (repo / "systemd" / "boxmunge-setupd.socket").read_text()
    for line in ("ListenStream=/run/boxmunge-setup/setup.sock", "SocketUser=root",
                 "SocketGroup=root", "SocketMode=0600", "DirectoryMode=0700", "Accept=no"):
        assert line in sock.splitlines()
    unit = (repo / "systemd" / "boxmunge-setupd.service").read_text()
    assert "ExecStart=/opt/boxmunge/bin/boxmunge-setupd" in unit
    assert "ProtectSystem=strict" in unit and "NoNewPrivileges=yes" in unit
    assert 'boxmunge-setupd = "boxmunge.setup_lane.server:main"' in (repo / "pyproject.toml").read_text()
    assert "/opt/boxmunge/env-active/bin/boxmunge-setupd" in (repo / "install.sh").read_text()
    assert "enable --now boxmunge-setupd.socket" in (repo / "bootstrap" / "systemd-units.sh").read_text()
    assert "ReadWritePaths=/opt/boxmunge/config /opt/boxmunge/upgrade-root /opt/boxmunge/logs" in unit


def test_secret_fields_come_from_the_schemas():
    from boxmunge.setup_lane.binding import SECRET_FIELDS
    assert SECRET_FIELDS == {"key_id", "key", "user_key", "app_token", "topic", "token",
                             "bot_token", "webhook_url", "hmac_secret"}


def test_secrets_are_struck_from_failures_and_their_log(box, monkeypatch):
    def leaky(*_args, **_kwargs):
        raise OSError(f"cannot write {APP_TOKEN} or {USER_KEY}")
    monkeypatch.setattr("boxmunge.alerts_settings.apply", leaky)
    reply = server.answer(box, request(box, "alerts.set", ALERTS))
    assert reply["code"] == "failed" and "****" in reply["message"]
    assert leaked(box, json.dumps(reply)) == []


def test_strike_replaces_the_longest_secret_first():
    from boxmunge.setup_lane.binding import strike
    inner, outer = "abcdefgh", "abcdefgh12345678"
    params = {"key_id": inner, "key": outer}
    assert strike(f"a {outer} and {inner}.", params) == "a **** and ****."


def test_a_crash_traceback_is_printed_with_secrets_struck(box, monkeypatch, capsys):
    def crash(_paths, _doc):
        raise RuntimeError(f"bug near {APP_TOKEN} and {USER_KEY}")
    monkeypatch.setattr(server, "answer", crash)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(json.dumps(request(box, "alerts.set", ALERTS)).encode())
        theirs.shutdown(socket.SHUT_WR)
        server.serve_one(box, ours, lambda _conn: True)
        reply = json.loads(theirs.recv(65536))
    err = capsys.readouterr().err
    assert reply["code"] == "failed" and "RuntimeError" in err and "****" in err
    assert leaked(box, err, json.dumps(reply)) == []


def test_a_request_that_never_arrives_is_refused_in_time(box, monkeypatch):
    monkeypatch.setattr(server, "READ_TIMEOUT", 0.3)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(b'{"operation": ')   # and then nothing, never EOF
        server.serve_one(box, ours, lambda _conn: True)
        reply = json.loads(theirs.recv(65536))
    assert reply["code"] == "refused" and "in time" in reply["message"]


class _Conn:
    """A peer whose SO_PEERCRED says root and whose SO_PEERPIDFD fails."""

    def __init__(self, errno_value):
        self.errno_value = errno_value

    def getsockopt(self, _level, option, *_size):
        import os
        import struct
        from boxmunge.setup_lane import peer
        if option == peer.SO_PEERPIDFD:
            raise OSError(self.errno_value, os.strerror(self.errno_value))
        return struct.pack("3i", os.getpid(), 0, 0)


@pytest.mark.parametrize("errno_name, admitted", [
    ("ENOPROTOOPT", True), ("EBADF", False), ("ENOMEM", False)])
def test_only_a_missing_pidfd_feature_falls_back(monkeypatch, errno_name, admitted):
    import errno
    from boxmunge.setup_lane import peer
    monkeypatch.setattr(peer.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(peer, "_cgroup_lines", lambda _pid: [peer.CGROUP_LINE])
    assert peer.peer_is_worker(_Conn(getattr(errno, errno_name))) is admitted


linux_only = pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"),
                                reason="SO_PEERCRED is Linux's")


@linux_only
@pytest.mark.parametrize("lines, root, admitted", [
    (["0::/system.slice/boxmunge-apid-worker.service"], True, True),
    (["0::/system.slice/boxmunge-apid-worker.service/child"], True, False),
    (["0::/system.slice/evil-boxmunge-apid-worker.service"], True, False),
    (["1:name=systemd:/system.slice/boxmunge-apid-worker.service"], True, False),
    (["0::/system.slice/boxmunge-apid-worker.service"], False, False),
], ids=["worker", "sub-cgroup", "suffix", "v1-line", "not-root"])
def test_the_real_peer_check(monkeypatch, lines, root, admitted):
    import os
    from boxmunge.setup_lane import peer
    # The peer is this process: "root" is whatever uid runs the tests (CI may be root).
    monkeypatch.setattr(peer, "ROOT_UID", os.getuid() if root else os.getuid() + 1)
    read: list[int] = []

    def cgroup(pid):
        read.append(pid)
        return lines
    monkeypatch.setattr(peer, "_cgroup_lines", cgroup)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        assert peer.peer_is_worker(ours) is admitted
    assert read == ([os.getpid()] if root else [])


@linux_only
def test_a_peer_gone_before_the_check_is_refused(monkeypatch):
    import os
    from boxmunge.setup_lane import peer
    monkeypatch.setattr(peer, "ROOT_UID", os.getuid())
    monkeypatch.setattr(peer, "_cgroup_lines", lambda _pid: [peer.CGROUP_LINE])
    monkeypatch.setattr(peer, "_alive", lambda _fd: False)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        pidfd = peer._peer_pidfd(ours)
        if pidfd is not None:
            os.close(pidfd)
        # With a pidfd the peer is checked alive after the read; without, the pid alone decides.
        assert peer.peer_is_worker(ours) is (pidfd is None)
