# SPDX-License-Identifier: Apache-2.0
"""A bounded, peer-authenticated stream through the existing host socket."""
import http.client
import socket
import threading

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sse import is_stream
from boxmunge.state import StateError


class RemoteStream:
    def __init__(self, path, target, last_ids):
        if not is_stream(target) or (last_ids is not None and len(last_ids) != 1):
            raise ActionError(ErrorCode.INVALID_PARAMS, 'Send one valid event target and resume header.')
        self.connection = http.client.HTTPConnection('boxmunge-local', timeout=15)
        self.peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.response, self.closed, self.lock = None, False, threading.Lock()
        try:
            self.peer.settimeout(15)
            self.peer.connect(str(path))
            self.connection.sock = self.peer
            headers = {'Last-Event-ID': last_ids[0]} if last_ids else {}
            self.connection.request('GET', target, headers=headers)
            self.response = self.connection.getresponse()
            if self.response.status != 200 or self.response.getheader('Content-Type') != 'text/event-stream':
                from boxmunge.api.admission import parse
                raw = self.response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError('oversized response')
                error = parse(raw.decode()).get('error', {})
                try:
                    code = ErrorCode(error.get('code'))
                except ValueError:
                    code = ErrorCode.FAILED
                raise ActionError(code, error.get('message', 'The host refused the event stream. Reconnect after checking plugin grants.'))
        except BaseException:
            self.close()
            raise

    def frames(self, stopping):
        done = threading.Event()
        def interrupt():
            while not done.wait(0.2):
                if stopping.is_set():
                    self.close()
                    return
        watcher = threading.Thread(target=interrupt, daemon=True)
        watcher.start()
        try:
            while not stopping.is_set():
                try:
                    data = self.response.read1(64 * 1024)
                except (OSError, http.client.HTTPException) as exc:
                    if stopping.is_set():
                        return
                    raise StateError('The host event stream disconnected. Reconnect after checking UI services over SSH.') from exc
                if not data:
                    return
                yield data
        finally:
            done.set()
            self.close()
            watcher.join(timeout=1)

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.peer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if self.response is not None:
                self.response.close()
            self.connection.close()
            self.peer.close()


class LimitedStream:
    def __init__(self, stream, limit):
        self.stream, self.limit, self.closed = stream, limit, False

    def frames(self, stopping):
        try:
            yield from self.stream.frames(stopping)
        finally:
            self.close()

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.stream.close()
            finally:
                self.limit.release()
