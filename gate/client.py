# SPDX-License-Identifier: Apache-2.0
"""The gate can reach only its own apid Unix socket."""
import http.client
import json
import socket


class AppearanceUnreadable(OSError):
    """Apid explicitly reports unreadable cosmetic state, not an RPC failure."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("apid", timeout=5)
        self.path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class Apid:
    def __init__(self, path):
        self.path = path

    def __call__(self, operation, params):
        connection = UnixConnection(self.path)
        try:
            body = json.dumps(params).encode()
            connection.request("POST", "/v1/gate/" + operation, body,
                               {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(131073)
            if len(raw) > 131072:
                raise ValueError("Apid response is too large. Inspect the apid log over SSH.")
            doc = json.loads(raw)
            if response.status != 200 or not doc.get("ok"):
                error = doc.get("error", {})
                message = error.get("message", "Apid refused the request. Start again.")
                if (operation == "appearance.get" and error.get("code") == "failed"
                        and error.get("details") == {"reason": "appearance_unreadable"}):
                    raise AppearanceUnreadable(message)
                if error.get("code") in ("approval_invalid", "forbidden", "invalid_params"):
                    raise ValueError(message)
                raise OSError(message)
            return doc["data"]
        finally:
            connection.close()
