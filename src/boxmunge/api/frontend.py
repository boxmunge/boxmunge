# SPDX-License-Identifier: Apache-2.0
"""Unprivileged plugin transport; trusted work is done by the host service."""
import json
import sys
import traceback

from boxmunge.api import sse
from boxmunge.api.local_rpc import Client
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import error_body


class Frontend:
    _mode = "installed"

    def __init__(self, client=None):
        self.client = client or Client()

    def handle(self, method, target, body):
        try:
            return self.client.request(method, target, body)
        except ActionError as exc:
            return exc.http_status, error_body(exc)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            error = ActionError(ErrorCode.UNAVAILABLE, "The host API is unavailable. Inspect the service log over SSH.")
            return error.http_status, error_body(error)

    def handle_connection(self, method, target, body, connection):
        return self.handle(method, target, body)

    def event_stream(self, target, last_ids):
        def invoke(name, params):
            status, response = self.client.request("POST", "/v1/actions/" + name,
                                                  json.dumps({"params": params}).encode())
            if status != 200 or not response.get("ok"):
                error = response.get("error", {})
                try:
                    code = ErrorCode(error.get("code"))
                except ValueError:
                    code = ErrorCode.FAILED
                raise ActionError(code, error.get("message", "The host API refused this stream."))
            return response["data"]
        def approvals():
            status, response = self.client.request("GET", "/v1/approvals", None)
            if status != 200 or not response.get("ok"):
                raise ActionError(ErrorCode.FORBIDDEN, "Approval states are unavailable; reconnect after checking plugin grants.")
            return response["data"]
        return sse.EventStream(target, last_ids, invoke, approvals=approvals)
