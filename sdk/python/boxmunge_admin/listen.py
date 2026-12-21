# SPDX-License-Identifier: Apache-2.0
"""One-line Unix socket listeners for existing ASGI and WSGI apps."""
import errno
import os
import socket
import socketserver
import stat
import threading
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, ServerHandler


def socket_path(path=None):
    value = path or os.environ.get("BOXMUNGE_ADMIN_SOCKET")
    if not value:
        raise ValueError("Set BOXMUNGE_ADMIN_SOCKET to the platform's private admin socket path.")
    try:
        entry = os.lstat(value)
    except FileNotFoundError:
        return value
    if not stat.S_ISSOCK(entry.st_mode):
        raise ValueError("Admin socket path is not a socket. Inspect it before restarting the app.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        try:
            probe.connect(value)
        except OSError as exc:
            if exc.errno not in (errno.ECONNREFUSED, errno.EACCES, errno.EPERM):
                raise
            os.unlink(value)
        else:
            raise ValueError("An admin server is already listening. Stop it before restarting the app.")
    return value


class _Server(socketserver.ThreadingMixIn, WSGIServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Busy\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def server_bind(self):
        previous = os.umask(0o177)
        try:
            socketserver.TCPServer.server_bind(self)
        finally:
            os.umask(previous)
        os.chmod(self.server_address, 0o600)
        self.server_name, self.server_port = "localhost", 0
        self.setup_environ()


class _Handler(WSGIRequestHandler):
    def handle(self):
        self.raw_requestline = self.rfile.readline(65537)
        if len(self.raw_requestline) <= 65536:
            if self.parse_request():
                handler = ServerHandler(self.rfile, self.wfile, self.get_stderr(), self.get_environ(), multithread=True)
                handler.request_handler = self
                handler.run(self.server.get_app())
        else:
            self.requestline = self.request_version = self.command = ""
            self.send_error(414)

    def get_environ(self):
        environ = super().get_environ()
        environ["boxmunge.raw_target"] = self.path
        environ["boxmunge.headers"] = list(self.headers.raw_items())
        return environ

    def __init__(self, request, client_address, server):
        super().__init__(request, ("unix", 0), server)


def listen_wsgi(app, path=None):
    """listen_wsgi(app) serves an existing WSGI app on the private socket."""
    with _Server(socket_path(path), _Handler) as server:
        server.set_app(app)
        server.serve_forever()


def listen_asgi(app, path=None):
    """listen_asgi(app) uses the app's installed Uvicorn, without proxy headers."""
    try:
        import uvicorn
    except ImportError as exc:
        raise RuntimeError("Install Uvicorn in your ASGI app, then call listen_asgi(app) again.") from exc
    target = socket_path(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        previous = os.umask(0o177)
        try:
            listener.bind(target)
        finally:
            os.umask(previous)
        os.chmod(target, 0o600)
        listener.listen(64)
        uvicorn.run(app, fd=listener.fileno(), proxy_headers=False)
