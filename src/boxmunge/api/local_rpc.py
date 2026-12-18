# SPDX-License-Identifier: Apache-2.0
"""Typed local requests to the host service; peer identity stays on the server."""
import base64
import http.client
import json
import socket

from boxmunge.api.admission import parse
from boxmunge.api.result import remote_error
from boxmunge.state import StateError

SOCKET = "/run/boxmunge/app-worker/api.sock"
MAX_RESPONSE = 8 * 1024 * 1024


class Client:
    def __init__(self, path=SOCKET):
        self.path = path

    def call(self, operation, fields):
        connection = http.client.HTTPConnection("boxmunge-local", timeout=20)
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(20)
            peer.connect(str(self.path))
            connection.sock = peer
            connection.request("POST", "/v1/local/" + operation, body=json.dumps(fields),
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise StateError("The host API response is too large. Inspect the service log over SSH.")
            doc = parse(raw.decode())
            if response.status != 200 or not doc.get("ok"):
                error = doc.get("error", {})
                raise remote_error(error, "The host API refused this request. Inspect its service log over SSH.")
            return doc["data"]
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise StateError("The local host API did not answer. Inspect boxmunge-apid-worker over SSH before retrying.") from exc
        finally:
            connection.close()
            peer.close()

    def stream(self, target, last_ids):
        from boxmunge.api.local_stream import RemoteStream
        return RemoteStream(self.path, target, last_ids)

    def request(self, method, target, body):
        result = self.call("plugin", {"method": method, "target": target,
                                     "body": base64.b64encode(body or b"").decode("ascii")})
        if "asset" in result:
            from boxmunge.api.themes import AssetResponse
            asset = result["asset"]
            return result["status"], AssetResponse(
                base64.b64decode(asset["content"], validate=True), asset["headers"])
        return result["status"], result["response"]


class Operator:
    def __init__(self, client=None):
        self.client = client or Client()

    def enrollment(self, principal, label):
        return self.client.call("operator", {"operation": "enroll", "value": label})

    def pending(self, identifier, purpose):
        if purpose != "enroll":
            raise StateError("SSH only inspects enrollment ceremonies.")
        return self.client.call("operator", {"operation": "enrollment", "value": identifier})

    def listing(self, principal):
        return self.client.call("operator", {"operation": "passkeys.list", "value": ""})["keys"]

    def remove(self, principal, identifier):
        return self.client.call("operator", {"operation": "passkeys.remove", "value": identifier})

    def sessions(self):
        return self.client.call("operator", {"operation": "sessions.list", "value": ""})["sessions"]

    def revoke_session(self, identifier):
        return self.client.call("operator", {"operation": "sessions.revoke", "value": identifier})

    def walls(self, operation, value=""):
        return self.client.call("operator", {"operation": "walls."+operation, "value": value})
