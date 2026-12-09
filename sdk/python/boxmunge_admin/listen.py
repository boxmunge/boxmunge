# SPDX-License-Identifier: Apache-2.0
"""One-line Unix socket listeners for existing ASGI and WSGI apps."""
import os
import socket
import socketserver
import stat
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer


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
        except ConnectionRefusedError:
            os.unlink(value)
        else:
            raise ValueError("An admin server is already listening. Stop it before restarting the app.")
    return value


class _Server(WSGIServer):
    address_family = socket.AF_UNIX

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
