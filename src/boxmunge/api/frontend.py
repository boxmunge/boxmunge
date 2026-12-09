# SPDX-License-Identifier: Apache-2.0
"""Unprivileged plugin transport; trusted work is done by the host service."""
import sys
import traceback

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
        return self.client.stream(target, last_ids)
