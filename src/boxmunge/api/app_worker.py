# SPDX-License-Identifier: Apache-2.0
"""A worker delegates app signing to apid, without receiving a private key.

Only the deploy worker can open this socket. Kernel peer PID/UID, the claimed
job's boot/start identity, its signed admission and its held project lock are
checked before an app request. The worker keeps that lock while waiting for
apid, so apid re-resolves under the same lock without trying to acquire it.
"""
import fcntl
import http.client
import json
import os
import socket
import struct
import sys
import threading
from contextlib import ExitStack
from pathlib import Path

from boxmunge.api.admission import parse, read
from boxmunge.api.jobs import JobStore
from boxmunge.api.plans import revalidate
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, AppError, ErrorCode, remote_error
from boxmunge.api.server import ApiApp, error_body, ok_body
from boxmunge.api.ui_keys import worker_verifier
from boxmunge.api.worker_identity import PROC, WorkerIdentity, is_alive
from boxmunge.lock_file import LockFile

PEER_CONNECTIONS = 4
MAX_PLUGINS = 128
MAX_PLUGIN_CONNECTIONS = MAX_PLUGINS * PEER_CONNECTIONS
HOST_CONNECTIONS = 8
ROOT_CONNECTIONS = 2
MAX_STREAMS = 128 * 4
# Main loop, shutdown, shared state notifications and transient timer teardown.
TASK_HEADROOM = 32
# Connection sockets plus app relays, private-state reads and transient I/O.
FD_HEADROOM = 1024
LISTENER_FDS = 2  # systemd activation descriptor and the server's duplicate

SOCKET = Path("/run/boxmunge/app-worker/api.sock")


def _peer_credentials(connection):
    return struct.unpack("iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


class _RegistryUnreadable(Exception):
    """Checked registration metadata cannot currently admit plugin peers."""


class _WorkerTransportError(ActionError):
    """The local worker transport failed before a response could be decoded."""


class WorkerClient:
    def __init__(self, path=SOCKET):
        self.path = path

    def relay(self, job_id, *, project, endpoint):
        try:
            return self.run(job_id)
        except _WorkerTransportError as exc:
            raise AppError(ErrorCode.APP_UNREACHABLE, project, endpoint, exc.message) from exc

    def run(self, job_id):
        connection = http.client.HTTPConnection("apid-worker", timeout=10)
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(10)
            peer.connect(str(self.path))
            connection.sock = peer
            connection.request("POST", "/v1/worker/action", body=json.dumps({"id": job_id}),
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise OSError("App worker response is too large")
            doc = parse(raw.decode())
            if response.status != 200 or not doc.get("ok"):
                error = doc.get("error", {})
                raise remote_error(error, "App worker API refused the request. Inspect the job and app state over SSH.")
            return doc["data"]
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise _WorkerTransportError(ErrorCode.FAILED, f"Host worker API did not answer: {exc}. The app may already have acted. "
                              f"Inspect job show {job_id} and the app's state before trying again.") from exc
        finally:
            connection.close()
            peer.close()


class AppWorkerService:
    def __init__(self, invoker, relay, worker_uid, *, proc=PROC, verify=worker_verifier):
        self.invoker, self.relay, self.worker_uid, self.proc, self.verify = invoker, relay, worker_uid, proc, verify

    def run(self, job_id, peer):
        pid, uid, _ = peer
        if uid != self.worker_uid:
            raise ActionError(ErrorCode.FORBIDDEN, "Only the host job worker may use app signing.")
        store = JobStore(self.invoker.paths, proc=self.proc, result_schemas=self.invoker._result_schema_of)
        record = store.get(job_id)
        if (record is None or record["state"] != "running" or record["action"] not in {"app.action", "sessions.end"}
                or not record["principal"].startswith("plugin:") or record["worker"] is None):
            raise ActionError(ErrorCode.FORBIDDEN, "App signing needs a running, approved plugin app job. Inspect job show over SSH.")
        identity = WorkerIdentity.from_record(record["worker"])
        if identity.pid != pid or not is_alive(identity, self.proc):
            raise ActionError(ErrorCode.FORBIDDEN, "App signing request is not from the process that claimed this job. Nothing was sent.")
        params = parse(record["params"])
        action = self.invoker._registry.get(record["action"])
        admission = read(self.invoker.paths, record)
        principal, plan, evidence = self.verify(self.invoker.paths, record, admission["plan"], action)
        if action.name == "sessions.end":
            from boxmunge.api.plugin_permissions import enforce
            from boxmunge.api.audit import audit_record
            from boxmunge.api.passkey_audit import outcome
            auth = self.invoker._authorization
            enforce(self.invoker.paths, auth.grants.authorize(principal, params), action.name, params)
            revalidate(action.name, params, self.invoker.paths, plan, resolver=action.resolve)
            audit = self.invoker._audit
            audit.append(audit_record(principal.id, action.name, "accepted", params=params, job=job_id))
            try:
                self.relay._claim(job_id, plan["targets"])
                enforce(self.invoker.paths, auth.grants.authorize(principal, params), action.name, params)
                auth.sessions.end(params["id"])
            except BaseException:
                outcome(audit, self.invoker.paths, principal.id, action.name, "failed", params)
                raise
            outcome(audit, self.invoker.paths, principal.id, action.name, "succeeded", params)
            return {}
        with LockFile(self.invoker.paths.project_lock_file(params["project"])) as lock:
            if lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
                raise ActionError(ErrorCode.FORBIDDEN, "App worker is not holding its project lock. Nothing was sent; inspect the job worker code over SSH.")
        revalidate(action.name, params, self.invoker.paths, plan, resolver=action.resolve)
        return self.relay.action(params, principal, plan, job_id, session=evidence["session"])


class AppWorkerApiApp(ApiApp):
    max_body_bytes = 96 * 1024
    max_streams = MAX_STREAMS
    separate_stream_capacity = True

    def __init__(self, invoker, service):
        super().__init__(invoker, Principal.gate(), mode="app-worker")
        self.service = service
        self._stream_peers, self._stream_lock = {}, threading.Lock()
        self._short_peers, self._short_lock = {}, threading.Lock()
        self._plugin_connections = self._host_connections = self._deploy_connections = 0
        self._plugin_cache_key, self._plugin_cache_uids = object(), frozenset()
        self._plugin_cache_lock = threading.Lock()
        self._plugin_cache_error = None
        self._plugin_error_logged_key = object()

    @staticmethod
    def _file_version(fd, owner):
        from boxmunge.state import StateError
        st = os.fstat(fd)
        if st.st_uid != owner or st.st_mode & 0o022:
            raise StateError("Plugin capacity metadata must be supervisor-owned and not writable by group or others.")
        return st.st_ino, st.st_mtime_ns, st.st_size

    def _active_plugin_uids(self):
        from boxmunge.fs_nofollow import open_regular_nofollow
        from boxmunge.state import StateError
        from boxmunge.userns.offset import RemapError, required_offset
        auth = self._invoker._authorization
        if auth is None:
            return frozenset()
        with ExitStack() as opened:
            fd = open_regular_nofollow(auth.grants.path, os.O_RDONLY)
            opened.callback(os.close, fd)
            registry = self._file_version(fd, auth.grants.owner)
            try:
                config_fd = open_regular_nofollow(self._invoker.paths.config_file, os.O_RDONLY)
            except FileNotFoundError:
                config = None
            else:
                opened.callback(os.close, config_fd)
                config = self._file_version(config_fd, auth.grants.owner)
            key = registry, config
            with self._plugin_cache_lock:
                if key != self._plugin_cache_key:
                    try:
                        grants = auth.grants.read(fd=fd)
                        offset = required_offset(self._invoker.paths)
                        # Cache capacity registrations for this config version.
                        # Handlers recheck the complete daemon mapping.
                        uids = frozenset(offset + grant.uid for grant in grants.values() if grant.phase == "active")
                    except (OSError, ValueError, StateError, RemapError) as exc:
                        self._log_registration_error(exc, key)
                        cause = exc
                        while cause is not None:
                            if isinstance(cause, OSError):
                                raise _RegistryUnreadable(str(exc)) from exc
                            cause = cause.__cause__ or cause.__context__
                        if isinstance(exc, RemapError):
                            # The journal, subid files, daemon.json and the
                            # daemon are not in the key: never cache this, so
                            # a transient Docker failure is retried next time.
                            self._plugin_cache_key, self._plugin_cache_uids = object(), frozenset()
                            raise _RegistryUnreadable(
                                "The box is not remapped or its remapping cannot be verified. "
                                + str(exc)) from exc
                        self._plugin_cache_error = str(exc)
                        uids = frozenset()
                    else:
                        self._plugin_cache_error = None
                        self._plugin_error_logged_key = object()
                    self._plugin_cache_key, self._plugin_cache_uids = key, uids
                if self._plugin_cache_error is not None:
                    raise _RegistryUnreadable(self._plugin_cache_error)
                return self._plugin_cache_uids

    def _log_registration_error(self, exc, key):
        if key != self._plugin_error_logged_key:
            from boxmunge.log import log_error
            self._plugin_error_logged_key = key
            message = f"Cannot read plugin capacity registrations: {exc}"
            try:
                log_error("apid-worker", message, self._invoker.paths)
            except OSError:
                # Descriptor exhaustion can prevent opening the log itself.
                # stderr is already open; preserve the admission refusal.
                try:
                    sys.stderr.write(f"apid-worker: {message}\n")
                except OSError:
                    pass

    def acquire_connection(self, connection):
        """Reserve before starting a thread, using only kernel peer credentials.

        Host workers and SSH operators never compete with plugins. Root keeps
        two host slots when deploy is busy. Every installed plugin can hold its
        four short connections, including incomplete HTTP bodies, concurrently.
        Stream authorization exchanges this lease for its own bounded slots.
        """
        if not hasattr(socket, "SO_PEERCRED"):
            return None
        try:
            _, uid, _ = _peer_credentials(connection)
        except OSError as exc:
            raise ActionError(ErrorCode.UNAVAILABLE,
                              "Cannot read peer credentials. Retry shortly; inspect apid-worker over SSH if this persists.") from exc
        host = uid in {0, self.service.worker_uid}
        if not host:
            from boxmunge.state import StateError
            try:
                plugin_uids = self._active_plugin_uids()
            except _RegistryUnreadable as exc:
                raise ActionError(ErrorCode.UNAVAILABLE, f"Plugin registrations are unreadable: {exc}") from exc
            except (OSError, ValueError, StateError) as exc:
                self._log_registration_error(exc, "metadata-open")
                raise ActionError(ErrorCode.UNAVAILABLE, "Plugin registrations are unreadable. Retry shortly; inspect plugins.yml over SSH if this persists.") from exc
            if uid not in plugin_uids:
                raise ActionError(ErrorCode.UNAVAILABLE, "This UID is not a registered active plugin. Inspect plugin list over SSH.")
            plugin_limit = len(plugin_uids) * PEER_CONNECTIONS
        with self._short_lock:
            if host:
                if self._host_connections >= HOST_CONNECTIONS:
                    raise ActionError(ErrorCode.UNAVAILABLE,
                        f"The server-wide host connection cap ({HOST_CONNECTIONS}) is full; "
                        "wait for a host request to finish, then retry.")
                if uid != 0 and self._deploy_connections >= HOST_CONNECTIONS - ROOT_CONNECTIONS:
                    raise ActionError(ErrorCode.UNAVAILABLE,
                        f"This caller's per-peer connection budget ({HOST_CONNECTIONS - ROOT_CONNECTIONS}) is full; "
                        "wait for one of its requests to finish, then retry. Root keeps reserved host slots.")
                self._host_connections += 1
                if uid != 0:
                    self._deploy_connections += 1
            else:
                count = self._short_peers.get(uid, 0)
                if count >= PEER_CONNECTIONS:
                    raise ActionError(ErrorCode.UNAVAILABLE,
                        f"This caller's per-peer connection budget ({PEER_CONNECTIONS}) is full; "
                        "wait for one of its requests to finish, then retry.")
                if self._plugin_connections >= plugin_limit:
                    raise ActionError(ErrorCode.UNAVAILABLE,
                        f"The shared plugin connection limit ({plugin_limit}) is full; "
                        "wait for existing plugin requests to finish or close unused connections, then retry.")
                self._short_peers[uid] = count + 1
                self._plugin_connections += 1

        def release():
            with self._short_lock:
                if host:
                    self._host_connections -= 1
                    if uid != 0:
                        self._deploy_connections -= 1
                else:
                    self._plugin_connections -= 1
                    remaining = self._short_peers[uid] - 1
                    if remaining:
                        self._short_peers[uid] = remaining
                    else:
                        del self._short_peers[uid]
        return release

    def handle(self, method, target, body):
        return 403, error_body(ActionError(ErrorCode.FORBIDDEN, "Worker requests need kernel peer credentials."))

    def handle_connection(self, method, target, body, connection):
        try:
            if method == "POST" and target.startswith("/v1/local/") and hasattr(socket, "SO_PEERCRED"):
                from boxmunge.api.root_requests import RootRequests
                peer = _peer_credentials(connection)
                return 200, ok_body(RootRequests(self.service).call(target.removeprefix("/v1/local/"), parse(body.decode()) if body else {}, peer))
            if method != "POST" or target not in {"/v1/worker/app", "/v1/worker/action"} or not hasattr(socket, "SO_PEERCRED"):
                raise ActionError(ErrorCode.FORBIDDEN, "Worker socket serves app signing on Linux only.")
            doc = parse(body.decode()) if body else {}
            if not isinstance(doc, dict) or set(doc) != {"id"}:
                raise ActionError(ErrorCode.INVALID_PARAMS, "Send one job id to the worker endpoint.")
            peer = _peer_credentials(connection)
            return 200, ok_body(self.service.run(doc["id"], peer))
        except ActionError as exc:
            return exc.http_status, error_body(exc)
        except Exception as exc:
            from boxmunge.log import log_error
            log_error("apid-worker", str(exc), self._invoker.paths)
            error = ActionError(ErrorCode.FAILED, "App request was refused. Inspect the operational log and app state over SSH before retrying.")
            return error.http_status, error_body(error)

    def event_stream(self, target, last_ids):
        raise ActionError(ErrorCode.FORBIDDEN, "Worker socket does not serve event streams.")

    def event_stream_connection(self, target, last_ids, connection):
        from boxmunge.api.root_requests import RootRequests
        from boxmunge.api.local_stream import LimitedStream
        from boxmunge.api.sse import MAX_STREAMS
        if not hasattr(socket, "SO_PEERCRED"):
            raise ActionError(ErrorCode.FORBIDDEN, "Local event streams need Linux peer credentials.")
        peer = _peer_credentials(connection)
        app = RootRequests(self.service).app(peer)
        with self._stream_lock:
            limit = self._stream_peers.setdefault(peer[1], threading.BoundedSemaphore(MAX_STREAMS))
        if not limit.acquire(blocking=False):
            raise ActionError(ErrorCode.UNAVAILABLE, "This plugin already has four event streams. Close an unused stream and retry.")
        try:
            return LimitedStream(app.event_stream(target, last_ids), limit)
        except BaseException:
            limit.release()
            raise
