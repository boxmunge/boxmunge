# SPDX-License-Identifier: Apache-2.0
"""First-party plugin HTTP adapter, reachable only through Caddy's gate."""
import os
import re
import socketserver
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from plugins.dev_server import ACCEPT_SLOTS, Budget, DevServer, Handler


class PluginServer(DevServer):
    # The shared Handler applies the screen boundary before all owner routes.
    server_bind = socketserver.TCPServer.server_bind  # no hostname/DNS lookup

    def __init__(self, assets, api_socket, host, address=("0.0.0.0", 8000)):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
            raise ValueError("Set BOXMUNGE_UI_HOST to the installed UI hostname.")
        self.assets, self.api_socket = assets, api_socket
        self.fixture_controls, self.production = False, True
        self.slots = threading.BoundedSemaphore(ACCEPT_SLOTS)
        self.budget = Budget()
        self.streams, self.stream_lock = set(), threading.Lock()
        self.closing = threading.Event()
        self.host, self.origin = host, "https://" + host
        ThreadingHTTPServer.__init__(self, address, Handler)


def main():
    plugin = os.environ.get("BOXMUNGE_STARTER", "dashboard-starter")
    if plugin not in {"dashboard-starter", "badge"}:
        raise ValueError("Choose the dashboard-starter or badge image.")
    assets = Path(__file__).resolve().parent / plugin
    with PluginServer(assets, Path(os.environ["BOXMUNGE_API_SOCKET"]), os.environ["BOXMUNGE_UI_HOST"]) as server:
        server.serve_forever(poll_interval=.2)


if __name__ == "__main__":
    main()
