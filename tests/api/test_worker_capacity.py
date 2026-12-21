# SPDX-License-Identifier: Apache-2.0
"""Kernel-peer budgets preserve worker and operator access under plugin load."""
import http.client
import json
import os
import socket
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.api import app_worker
from boxmunge.api.plugin_grants import PluginGrants
from tests.api.unix_http import serving
from tests.userns_helpers import S, ready_box


@contextmanager
def worker_server(sock_path, paths, monkeypatch, plugin_count):
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(socket, 'SO_PEERCRED', 17, raising=False)
    # Named Unix peers stand in for kernel identities on non-Linux test hosts.
    monkeypatch.setattr(app_worker, '_peer_credentials', lambda connection:
        (123, int(Path(connection.getpeername()).name.split('-')[0]), 0))
    entries = {f'plugin-{number}': {'revision': 'r1', 'grant': {}, 'all': 'observe',
               'host': f'plugin-{number}.example.com', 'uid': 62000 + number}
               for number in range(plugin_count)}
    (paths.config / 'plugins.yml').write_text(json.dumps({'version': 1, 'plugins': entries}))
    (paths.config / 'plugins.yml').chmod(0o600)
    calls = []
    class Requests:
        def __init__(self, service):
            pass
        def call(self, operation, doc, peer):
            calls.append((operation, doc, peer[1]))
            return {}
    monkeypatch.setattr('boxmunge.api.root_requests.RootRequests', Requests)
    service = SimpleNamespace(worker_uid=1000, run=lambda identifier, peer: {'id': identifier})
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid())))
    app = app_worker.AppWorkerApiApp(invoker, service)
    serial = 0
    with ExitStack() as cleanup:
        host = cleanup.enter_context(serving(app, sock_path))
        def connect(uid):
            nonlocal serial
            serial += 1
            peer = sock_path.with_name(f'{uid}-{serial}')
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cleanup.callback(sock.close)
            cleanup.callback(peer.unlink, missing_ok=True)
            sock.settimeout(2)
            sock.bind(str(peer))
            sock.connect(str(sock_path))
            return sock
        def request(uid, path, body):
            sock = connect(uid)
            payload = json.dumps(body).encode()
            wire = (f'POST {path} HTTP/1.1\r\nHost: apid\r\nContent-Length: {len(payload)}\r\n'
                    'Connection: close\r\n\r\n').encode() + payload
            try:
                sock.sendall(wire)
            except BrokenPipeError:
                pass  # Admission refusal can arrive before the client sends.
            response = http.client.HTTPResponse(sock)
            response.begin()
            return response.status, json.loads(response.read())
        def wait_count(count):
            with host._live_changed:
                assert host._live_changed.wait_for(lambda: len(host._live) == count, 2)
        yield SimpleNamespace(app=app, service=service, calls=calls, connect=connect,
                              request=request, wait_count=wait_count)


@pytest.mark.parametrize('plugins', [5, 12])
def test_every_installed_plugin_can_hold_four_requests_without_spending_host_slots(sock_path, paths, monkeypatch, plugins):
    with worker_server(sock_path, paths, monkeypatch, plugins) as worker:
        # One full allowance leaves every other plugin's own allowance usable.
        held = [worker.connect(S + 62000) for _ in range(app_worker.PEER_CONNECTIONS)]
        worker.wait_count(4)
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503
        assert worker.request(S + 62001, '/v1/local/plugin', {})[0] == 200
        worker.wait_count(len(held))
        for uid in range(S + 62001, S + 62000 + plugins):
            for _ in range(app_worker.PEER_CONNECTIONS):
                held.append(worker.connect(uid))
                # Test accepted concurrent work, rather than the kernel's
                # small pending-connect backlog while the registry is read.
                worker.wait_count(len(held))
        worker.wait_count(plugins * app_worker.PEER_CONNECTIONS)
        for uid in range(S + 62000, S + 62000 + plugins):
            assert worker.request(uid, '/v1/local/plugin', {})[0] == 503
        for uid in (0, worker.service.worker_uid):
            assert worker.request(uid, '/v1/local/verify', {'id': 'job'})[0] == 200
            assert worker.request(uid, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
            assert worker.request(uid, '/v1/local/operator', {'operation': 'digest', 'value': ''})[0] == 200
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'app-job'})[0] == 200
        for sock in held:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        worker.wait_count(0)
        assert worker.app._short_peers == {}
        assert worker.app._plugin_connections == worker.app._host_connections == 0
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200


def test_root_can_revoke_sessions_while_deploy_uses_all_its_host_slots(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        deploy = [worker.connect(worker.service.worker_uid)
                  for _ in range(app_worker.HOST_CONNECTIONS - app_worker.ROOT_CONNECTIONS)]
        worker.wait_count(6)
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'seventh'})[0] == 503
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'eighth'})[0] == 503
        roots = [worker.connect(0) for _ in range(app_worker.ROOT_CONNECTIONS - 1)]
        worker.wait_count(7)
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
        assert any(operation == 'operator' and doc['operation'] == 'sessions.revoke'
                   for operation, doc, _ in worker.calls)
        for sock in [*deploy, *roots]:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        worker.wait_count(0)
        assert worker.app._host_connections == worker.app._deploy_connections == 0
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'next'})[0] == 200


def test_plugin_pool_tracks_registration_changes_and_host_requests_ignore_unreadable_grants(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        assert (len(worker.app._active_plugin_uids()) * app_worker.PEER_CONNECTIONS) == 4
        record = json.loads((paths.config / 'plugins.yml').read_text())
        first = record['plugins']['plugin-0']
        record['plugins']['plugin-1'] = {**first, 'uid': 62001, 'host': 'second.example.com'}
        (paths.config / 'plugins.yml').write_text(json.dumps(record))
        assert (len(worker.app._active_plugin_uids()) * app_worker.PEER_CONNECTIONS) == 8
        (paths.config / 'plugins.yml').write_text('plugins: [')
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
        assert worker.request(worker.service.worker_uid, '/v1/local/verify', {'id': 'job'})[0] == 200


def test_worker_tasksmax_reserves_full_plugin_and_stream_capacity():
    unit = Path('systemd/boxmunge-apid-worker.service').read_text()
    tasks = int(next(line.split('=', 1)[1] for line in unit.splitlines() if line.startswith('TasksMax=')))
    required = app_worker.AppWorkerApiApp.max_streams + 2 * (
        app_worker.MAX_PLUGIN_CONNECTIONS + app_worker.HOST_CONNECTIONS) + app_worker.TASK_HEADROOM
    twelve_plugins = app_worker.AppWorkerApiApp.max_streams + 2 * (
        12 * app_worker.PEER_CONNECTIONS + app_worker.HOST_CONNECTIONS) + app_worker.TASK_HEADROOM
    assert twelve_plugins == 656
    assert required == 1584
    # Four refresh threads and four concurrent Docker CLIs, allowing 32
    # tasks and 64 MiB per CLI in addition to the server's existing budget.
    refresh_workers = 4
    required += refresh_workers * (1 + 32)
    assert tasks >= required
    memory = int(next(line.split('=', 1)[1].removesuffix('M') for line in unit.splitlines()
                      if line.startswith('MemoryMax=')))
    assert memory >= 256 + refresh_workers * 64
    from boxmunge import plugin_storage
    assert plugin_storage.REFRESH_WORKERS == refresh_workers
    limit = int(next(line.split('=', 1)[1] for line in unit.splitlines() if line.startswith('LimitNOFILE=')))
    descriptors = app_worker.MAX_STREAMS + app_worker.MAX_PLUGIN_CONNECTIONS + app_worker.HOST_CONNECTIONS + app_worker.LISTENER_FDS + app_worker.FD_HEADROOM
    assert descriptors == 2058
    assert limit >= descriptors


def test_peer_credential_read_failure_has_its_own_refusal(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        def unreadable(*args):
            raise OSError('kernel credentials unavailable')
        monkeypatch.setattr(app_worker, '_peer_credentials', unreadable)
        status, body = worker.request(0, '/v1/local/plugin', {})
        assert status == 503
        assert 'cannot read peer credentials' in body['error']['message'].lower()
        assert 'already serving' not in body['error']['message']
        assert not worker.calls
        assert worker.app._plugin_connections == worker.app._host_connections == 0


def test_unchanged_registry_is_parsed_once_for_repeated_registered_and_unknown_connections(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        grants = worker.app._invoker._authorization.grants
        calls, read = [], grants.read
        def counted(**kwargs):
            calls.append(True)
            return read(**kwargs)
        monkeypatch.setattr(grants, 'read', counted)
        for _ in range(12):
            assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200
            assert worker.request(S + 63000, '/v1/local/plugin', {})[0] == 503
        assert len(calls) == 1
        record = json.loads(grants.path.read_text())
        record['plugins']['second'] = {**record['plugins']['plugin-0'], 'uid': 62001, 'host': 'second.example.com'}
        grants.path.write_text(json.dumps(record))
        assert worker.request(S + 62001, '/v1/local/plugin', {})[0] == 200
        assert len(calls) == 2
        assert (len(worker.app._active_plugin_uids()) * app_worker.PEER_CONNECTIONS) == 8
        assert len(calls) == 2
        # Invalid content is cached as a refusal, not repeatedly parsed on accepts.
        grants.path.write_text('plugins: [')
        for _ in range(4):
            assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503
        assert len(calls) == 3
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200


def test_atomic_registry_replacement_is_detected_even_with_same_size_and_mtime(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        grants = worker.app._invoker._authorization.grants
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200
        before = grants.path.stat()
        replacement = grants.path.with_suffix('.new')
        replacement.write_text(grants.path.read_text().replace('62000', '62001'))
        replacement.chmod(0o600)
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        os.replace(replacement, grants.path)
        after = grants.path.stat()
        assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
        assert after.st_ino != before.st_ino
        assert worker.request(S + 62001, '/v1/local/plugin', {})[0] == 200
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503


def test_unknown_and_inactive_uids_get_no_lease_or_handler_and_preserve_registered_allowance(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 2) as worker:
        grants = worker.app._invoker._authorization.grants
        record = json.loads(grants.path.read_text())
        record['plugins']['plugin-1']['phase'] = 'failed'
        grants.path.write_text(json.dumps(record))
        for uid in (S + 63000, S + 62001):
            assert worker.request(uid, '/v1/local/plugin', {})[0] == 503
            worker.wait_count(0)
            assert worker.app._short_peers == {} and worker.app._plugin_connections == 0
        assert worker.calls == []
        held = []
        for _ in range(app_worker.PEER_CONNECTIONS):
            held.append(worker.connect(S + 62000))
            worker.wait_count(len(held))
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503
        assert worker.app._plugin_connections == 4
        for sock in held:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        worker.wait_count(0)


def test_remapped_active_uids_refuse_a_missing_record(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200
        paths.config_file.write_text('{}')
        for uid in (62000, S + 62000):
            status, body = worker.request(uid, '/v1/local/plugin', {})
            assert status == 503
            assert 'no userns record' in body['error']['message']
        assert worker.app._plugin_cache_uids == frozenset()


def test_cached_grants_still_refuse_changed_unsafe_file_permissions(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200
        grants = worker.app._invoker._authorization.grants
        grants.path.chmod(0o666)
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 503
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200


def test_capacity_uid_prefilter_does_not_replace_handler_remap_validation(sock_path, paths, monkeypatch):
    from boxmunge.api.root_requests import RootRequests
    from boxmunge.api.result import ActionError, ErrorCode
    from boxmunge.userns.offset import RemapError
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        # A valid recorded mapping can spend a capacity lease; the real handler
        # must still refuse when the daemon maps that identity differently.
        paths.config_file.write_text('userns:\n  name: boxmunge-remap\n  offset: 1048576\n')
        paths.config_file.chmod(0o600)
        assert worker.request(1048576 + 62000, '/v1/local/plugin', {})[0] == 200
        worker.service.invoker = worker.app._invoker
        requests = RootRequests(worker.service)
        monkeypatch.setattr('boxmunge.api.root_requests.required_offset', lambda _: 2097152)
        with pytest.raises(ActionError) as exc:
            requests.app((123, 1048576 + 62000, 0))
        assert exc.value.code is ErrorCode.FORBIDDEN
        def disagreement(_):
            raise RemapError('daemon and recorded mapping disagree')
        monkeypatch.setattr('boxmunge.api.root_requests.required_offset', disagreement)
        with pytest.raises(RemapError, match='mapping disagree'):
            requests.app((123, 1048576 + 62000, 0))


def test_grant_reader_borrows_the_exact_descriptor_and_checks_its_file_kind(paths):
    from boxmunge.fs_nofollow import open_regular_nofollow
    from boxmunge.state import StateError
    grants = PluginGrants(paths, owner=os.getuid())
    entry = {'revision': 'r1', 'grant': {}, 'all': 'observe', 'host': 'plugin.example.com', 'uid': 62000}
    grants.path.write_text(json.dumps({'version': 1, 'plugins': {'plugin': entry}}))
    grants.path.chmod(0o600)
    fd = open_regular_nofollow(grants.path, os.O_RDONLY)
    try:
        grants.path.rename(grants.path.with_suffix('.old'))
        grants.path.write_text(json.dumps({'version': 1, 'plugins': {'plugin': {**entry, 'uid': 62001}}}))
        assert grants.read(fd=fd)['plugin'].uid == 62000
        assert os.fstat(fd).st_nlink == 1  # Borrowing never closes the caller's descriptor.
        assert grants.read()['plugin'].uid == 62001
    finally:
        os.close(fd)
    pipe_read, pipe_write = os.pipe()
    try:
        with pytest.raises(StateError, match='plain regular file'):
            grants.read(fd=pipe_read)
    finally:
        os.close(pipe_read)
        os.close(pipe_write)


@pytest.mark.parametrize("source", ["registry", "offset"])
def test_temporary_metadata_read_failure_is_retried_and_logged_once(sock_path, paths, monkeypatch, source):
    import errno
    from boxmunge.state import StateError
    from boxmunge.userns.offset import RemapError
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        grants = worker.app._invoker._authorization.grants
        calls, logs = [], []
        original = grants.read if source == "registry" else __import__("boxmunge.userns.offset", fromlist=["recorded_offset"]).recorded_offset
        def transient(*args, **kwargs):
            calls.append(True)
            if len(calls) <= 2:
                try:
                    raise OSError(errno.EMFILE, "Too many open files")
                except OSError as exc:
                    raise (StateError if source == "registry" else RemapError)("metadata temporarily unreadable") from exc
            return original(*args, **kwargs)
        if source == "registry":
            monkeypatch.setattr(grants, "read", transient)
        else:
            monkeypatch.setattr("boxmunge.userns.offset.recorded_offset", transient)
        monkeypatch.setattr("boxmunge.log.log_error", lambda *args, **kwargs: logs.append(args))
        messages = []
        for _ in range(2):
            status, body = worker.request(S + 62000, "/v1/local/plugin", {})
            assert status == 503
            messages.append(body["error"]["message"])
            worker.wait_count(0)
        assert worker.request(S + 62000, "/v1/local/plugin", {})[0] == 200
        assert all("unreadable" in message for message in messages)
        assert len(calls) == 3
        assert len(logs) == 1
        worker.wait_count(0)
        assert worker.app._plugin_connections == 0


def test_unregistered_peer_has_its_own_refusal(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        status, body = worker.request(S + 63000, "/v1/local/plugin", {})
        assert status == 503
        assert "registered active plugin" in body["error"]["message"]
        assert "already serving" not in body["error"]["message"]
        assert not worker.calls


def test_registration_logging_failure_does_not_escape_admission(sock_path, paths, monkeypatch, capsys):
    import errno
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        def unreadable(**kwargs):
            raise OSError(errno.EMFILE, "registry descriptors exhausted")
        def no_log_descriptor(*args, **kwargs):
            raise OSError(errno.EMFILE, "log descriptors exhausted")
        monkeypatch.setattr(worker.app._invoker._authorization.grants, "read", unreadable)
        monkeypatch.setattr("boxmunge.log.log_error", no_log_descriptor)
        for _ in range(2):
            status, body = worker.request(S + 62000, "/v1/local/plugin", {})
            assert status == 503
            assert "unreadable" in body["error"]["message"]
        assert capsys.readouterr().err.count("registry descriptors exhausted") == 1


@pytest.mark.parametrize('record', ['{}', 'userns: {name: boxmunge-remap, offset: 0}'])
def test_unusable_remap_registers_no_plugin_uids_and_logs_once_per_config_version(
        sock_path, paths, monkeypatch, record):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        original = paths.config_file.read_text()
        logs = []
        monkeypatch.setattr('boxmunge.log.log_error', lambda *args: logs.append(args))
        for version in range(2):
            paths.config_file.write_text(record + '\n' * version)
            for uid in (62000, S + 62000):
                status, body = worker.request(uid, '/v1/local/plugin', {})
                assert status == 503
                assert 'box is not remapped' in body['error']['message']
                assert worker.app._plugin_cache_uids == frozenset()
            assert len(logs) == version + 1
            assert worker.request(0, '/v1/local/operator', {})[0] == 200
        paths.config_file.write_text(original)
        assert worker.request(S + 62000, '/v1/local/plugin', {})[0] == 200


def test_transient_docker_failure_is_not_cached_as_unremapped(sock_path, paths, monkeypatch):
    from boxmunge.userns import offset
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        working, calls = offset.docker_info, []
        def flaky():
            calls.append(True)
            if len(calls) == 1:
                raise offset.RemapError("cannot ask the Docker daemon whether it is remapped: timed out")
            return working()
        monkeypatch.setattr(offset, "docker_info", flaky)
        status, body = worker.request(S + 62000, "/v1/local/plugin", {})
        assert status == 503 and "cannot ask the Docker daemon" in body["error"]["message"]
        worker.wait_count(0)
        assert worker.request(S + 62000, "/v1/local/plugin", {})[0] == 200
        assert len(calls) == 2
