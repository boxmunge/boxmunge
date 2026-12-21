# SPDX-License-Identifier: Apache-2.0
"""Gate tests write request headers as dicts; production hands the gate the
email.message.Message that http.server parses. MessageGate converts at the
boundary so the gate keeps a single header type."""
from collections.abc import Mapping
from email.message import Message

from gate.app import Gate


def as_message(headers):
    if isinstance(headers, Message):
        return headers
    assert isinstance(headers, Mapping), type(headers)
    message = Message()
    for key, value in headers.items():
        if value is not None:
            message[key] = value
    return message


class MessageGate(Gate):
    def handle(self, method, target, headers, body):
        return super().handle(method, target, as_message(headers), body)
