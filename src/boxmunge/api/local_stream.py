# SPDX-License-Identifier: Apache-2.0
"""A bounded, peer-authenticated stream through the existing host socket."""
import http.client
import socket
import threading

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sse import is_stream
from boxmunge.state import StateError

STREAM_IDLE_TIMEOUT = 310


class RemoteStream:
    def __init__(self, path, target, last_ids):
        if not is_stream(target) or (last_ids is not None and len(last_ids) != 1):
            raise ActionError(ErrorCode.INVALID_PARAMS, 'Send one valid event target and resume header.')
        self.connection = http.client.HTTPConnection('boxmunge-local', timeout=15)
        self.peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.response, self.closed, self.reading, self.lock = None, False, False, threading.Lock()
        self.cancel = None
        try:
            self.peer.settimeout(15)
            self.peer.connect(str(path))
            self.cancel = self.peer.dup()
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
            self.peer.settimeout(STREAM_IDLE_TIMEOUT)
        except BaseException:
            self.close()
            raise

    def frames(self, stopping):
        with self.lock:
            if self.closed:
                return
            self.reading = True
        done = threading.Event()
        def interrupt():
            while not done.wait(0.2):
                if stopping.is_set():
                    self.close()
                    return
        watcher = threading.Thread(target=interrupt, daemon=True)
        watcher.start()
        try:
            while not stopping.is_set() and not self.closed:
                try:
                    data = self.response.read1(64 * 1024)
                except (OSError, http.client.HTTPException) as exc:
                    if stopping.is_set() or self.closed:
                        return
                    raise StateError('The host event stream disconnected. Reconnect after checking UI services over SSH.') from exc
                if not data:
                    return
                yield data
        finally:
            done.set()
            with self.lock:
                self.reading = False
            self.close()
            watcher.join(timeout=1)

    def close(self):
        with self.lock:
            if not self.closed:
                self.closed = True
                if self.cancel is not None:
                    try:
                        self.cancel.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            # Never mutate HTTPResponse.fp while read1 is unwinding. The
            # reader's finally block performs disposal after cancellation.
            if not self.reading:
                if self.response is not None:
                    self.response.close()
                self.connection.close()
                self.peer.close()
                if self.cancel is not None:
                    self.cancel.close()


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
