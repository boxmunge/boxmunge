# SPDX-License-Identifier: Apache-2.0
import os
import threading
import time

import pytest

from boxmunge.api import root_state, sse
from boxmunge.api.frontend import Frontend
from boxmunge.api.local_rpc import Client
from boxmunge.api.server import ApiApp
from boxmunge.api.state_events import StateEvents
from boxmunge.api.webauthn import decode
from boxmunge.state import StateError
from tests.api import test_plugin_authorization as shared
from tests.api.test_sse import next_message, open_stream
from tests.api.unix_http import serving
from tests.userns_helpers import S, ready_box

system = shared.system


def test_private_state_changes_wake_the_kernel_watch(paths):
    watch = StateEvents(paths)
    try:
        assert not watch.changed(0)
        root_state.write(root_state.path(paths, 'ui-ceremonies.json'), '{}')
        assert watch.changed(1)
        assert not watch.changed(0)
    finally:
        watch.close()


def test_watch_requires_the_private_state_owner(paths, monkeypatch):
    root_state.directory(paths)
    monkeypatch.setattr(root_state, 'OWNER', os.getuid() + 1)
    with pytest.raises(StateError):
        StateEvents(paths)


def test_fleet_refresh_never_reads_approval_results(system, monkeypatch):
    invoker, auth, _, _, _ = system
    calls = []
    original = auth.ceremonies.states
    def states(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)
    monkeypatch.setattr(auth.ceremonies, 'states', states)
    stream = ApiApp(invoker, shared.PLUGIN, mode='installed').event_stream('/v1/events', None)
    try:
        assert len(calls) == 1
        for _ in range(3):
            stream._poll()
        assert len(calls) == 1
    finally:
        stream.close()


def test_approval_push_crosses_the_frontend_without_a_refresh_timer(system, sock_path, monkeypatch):
    invoker, auth, device, _, _ = system
    monkeypatch.setattr(sse, 'FLEET_POLL_INTERVAL', 3600)
    monkeypatch.setattr(sse, 'HEARTBEAT_INTERVAL', 3600)
    identifier = auth.ceremonies.request_approval(shared.PLUGIN, 'project.pause', {'project': 'myapp'})['approval_id']
    root = ApiApp(invoker, shared.PLUGIN, mode='installed')
    front_path = sock_path.with_name('frontend.sock')
    with serving(root, sock_path):
        with serving(Frontend(Client(sock_path)), front_path):
            connection, response = open_stream(front_path, '/v1/events')
            try:
                assert next_message(response)['event'] == 'snapshot'
                assert next_message(response)['data']['data']['status'] == 'pending'
                pending = auth.ceremonies.pending(identifier, 'approve')
                auth.ceremonies.complete(identifier, 'approve', device.response(decode(pending['challenge']), counter=2))
                started = time.monotonic()
                change = next_message(response)
                assert change['event'] == 'approval'
                assert change['data']['data']['status'] == 'approved'
                assert time.monotonic() - started < 1
            finally:
                response.close()
                connection.close()


def test_remote_stream_shutdown_interrupts_an_idle_host(system, sock_path):
    root = ApiApp(system[0], shared.PLUGIN, mode='installed')
    with serving(root, sock_path):
        stream = Client(sock_path).stream('/v1/events', None)
        stopping = threading.Event()
        thread = threading.Thread(target=lambda: list(stream.frames(stopping)))
        thread.start()
        stopping.set()
        thread.join(2)
        assert not thread.is_alive()
        assert stream.closed


def test_host_stream_capacity_is_per_plugin(system, monkeypatch, paths):
    import socket
    import struct
    from types import SimpleNamespace
    import yaml
    from boxmunge.api.app_worker import AppWorkerApiApp
    invoker, _, _, _, doc = system
    doc['plugins']['other'] = {**doc['plugins']['dashboard'], 'uid': 62001, 'host': 'other.example.com'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    monkeypatch.setattr(socket, 'SO_PEERCRED', 17, raising=False)
    ready_box(paths, monkeypatch)
    app = AppWorkerApiApp(invoker, SimpleNamespace(invoker=invoker))
    def peer(uid):
        return SimpleNamespace(getsockopt=lambda *args: struct.pack('iII', 1, uid, uid))
    opened = []
    try:
        for _ in range(sse.MAX_STREAMS):
            opened.append(app.event_stream_connection('/v1/events', None, peer(S + 62000)))
        from boxmunge.api.result import ActionError, ErrorCode
        with pytest.raises(ActionError) as exc:
            app.event_stream_connection('/v1/events', None, peer(S + 62000))
        assert exc.value.code is ErrorCode.UNAVAILABLE
        opened.append(app.event_stream_connection('/v1/events', None, peer(S + 62001)))
        with pytest.raises(ActionError) as exc:
            app.event_stream_connection('/v1/events', None, peer(S + 62002))
        assert exc.value.code is ErrorCode.FORBIDDEN
    finally:
        for stream in opened:
            stream.close()


def test_host_streams_leave_short_request_slots_free(system, sock_path, monkeypatch):
    from boxmunge.api import server
    from tests.api.unix_http import call
    monkeypatch.setattr(server, 'MAX_CONNECTIONS', 2)
    app = ApiApp(system[0], shared.PLUGIN, mode='installed')
    app.max_streams, app.separate_stream_capacity = 8, True
    connections = []
    with serving(app, sock_path) as host:
        try:
            for _ in range(3):
                connection, response = open_stream(sock_path, '/v1/events')
                assert response.status == 200
                connections.append((connection, response))
            assert len(host._stream_connections) == 3
            assert call(sock_path, 'GET', '/v1/actions')[0] == 200
        finally:
            for connection, response in connections:
                response.close()
                connection.close()


def test_subscribers_share_one_validated_approval_projection(system, monkeypatch):
    _, auth, _, _, _ = system
    ceremonies = auth.ceremonies
    identifier = ceremonies.request_approval(shared.PLUGIN, 'project.pause', {'project': 'myapp'})['approval_id']
    calls, original = [], ceremonies._read
    def read():
        calls.append(True)
        return original()
    monkeypatch.setattr(ceremonies, '_read', read)
    for _ in range(4):
        assert ceremonies.states(shared.PLUGIN)[0]['status'] == 'pending'
    assert len(calls) == 1
    records = original()
    records[identifier]['used'] = True
    ceremonies._write(records)
    assert ceremonies.states(shared.PLUGIN)[0]['status'] == 'failed'
    assert len(calls) == 2
    ceremonies.file.chmod(0o644)
    with pytest.raises(StateError):
        ceremonies.states(shared.PLUGIN)


@pytest.mark.parametrize('kind', ['symlink', 'hardlink', 'fifo'])
def test_private_state_version_refuses_linked_or_nonregular_entries(paths, kind):
    path = root_state.path(paths, 'ui-ceremonies.json')
    target = path.with_name('other.json')
    root_state.write(target, '{}')
    if kind == 'symlink':
        path.symlink_to(target)
    elif kind == 'hardlink':
        os.link(target, path)
    else:
        os.mkfifo(path)
    with pytest.raises(OSError):
        root_state.version(path)


def test_stream_subscribers_share_one_kernel_watch_without_consuming_each_others_events(paths, monkeypatch):
    from boxmunge.api import state_events
    opened, original = [], state_events._KernelEvents
    def kernel(*args):
        watch = original(*args)
        opened.append(watch)
        return watch
    monkeypatch.setattr(state_events, '_KernelEvents', kernel)
    watches = [StateEvents(paths) for _ in range(12)]
    shared = watches[0].shared
    try:
        assert len(opened) == 1
        root_state.write(root_state.path(paths, 'ui-ceremonies.json'), '{}')
        assert all(watch.changed(1) for watch in watches)
        watches[0].close()
        assert shared.thread.is_alive()
        root_state.write(root_state.path(paths, 'ui-ceremonies.json'), '{"next":true}')
        assert all(watch.changed(1) for watch in watches[1:])
    finally:
        for watch in watches:
            watch.close()
    assert not shared.thread.is_alive()
    assert opened[0].fd is None


@pytest.mark.parametrize('operation', ['close', 'gc'])
def test_closed_subscriber_cleanup_never_reenters_the_watcher_registry_lock(paths, operation):
    import subprocess
    import sys
    # A timeout bounds the old self-deadlock, including GC triggered while
    # another subscriber is being registered on the same interpreter thread.
    script = '''
import gc, os, sys, weakref
from pathlib import Path
from boxmunge.api import root_state, state_events
from boxmunge.paths import BoxPaths
root_state.OWNER = os.getuid()
watch = state_events.StateEvents(BoxPaths(Path(sys.argv[1])))
shared = watch.shared
reference = weakref.ref(watch)
if sys.argv[2] == 'gc':
    watch.cycle = watch
    del watch
else:
    watch.close()
with state_events._WATCHERS_LOCK:
    if sys.argv[2] == 'close':
        watch.close()
    else:
        gc.collect()
        assert reference() is None
# The active-GC case deliberately drops a misused subscription. Close its
# retained watcher explicitly before this isolated process exits.
shared.close()
'''
    subprocess.run([sys.executable, '-c', script, str(paths.root), operation],
                   env={**os.environ, 'PYTHONPATH': 'src:.'}, check=True, timeout=4)


def test_failed_shared_watcher_is_replaced_without_old_subscribers_removing_the_replacement(paths, monkeypatch):
    from boxmunge.api import state_events
    kernels = []
    class Kernel:
        def __init__(self, *args):
            self.ready, self.closed = threading.Event(), False
            self.first = not kernels
            kernels.append(self)
        def changed(self, timeout):
            if not self.ready.wait(timeout):
                return False
            self.ready.clear()
            if self.first:
                raise StateError('watch was invalidated')
            return True
        def close(self):
            self.closed = True
    monkeypatch.setattr(state_events, '_KernelEvents', Kernel)
    first = StateEvents(paths)
    replacement = extra = None
    try:
        failed = first.shared
        kernels[0].ready.set()
        failed.thread.join(2)
        assert not failed.thread.is_alive() and kernels[0].closed
        assert first.key not in state_events._WATCHERS
        with pytest.raises(StateError, match='invalidated'):
            first.changed(0)
        replacement = StateEvents(paths)
        assert len(kernels) == 2 and replacement.shared is not failed
        first.close()
        extra = StateEvents(paths)
        assert extra.shared is replacement.shared
        kernels[1].ready.set()
        assert replacement.changed(1) and extra.changed(1)
    finally:
        first.close()
        if replacement is not None:
            replacement.close()
        if extra is not None:
            extra.close()
    assert kernels[1].closed
