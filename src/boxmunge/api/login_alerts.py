# SPDX-License-Identifier: Apache-2.0
"""Aggregate verified passkey failures across gate requests and restarts."""
import hashlib
import ipaddress
import time

from boxmunge.api import root_state
from boxmunge.api.admission import canonical, parse
from boxmunge.state import StateError


def failed(paths, address, *, clock=time.time):
    try:
        parsed = ipaddress.ip_address(address.split('/')[0])
        address = (str(ipaddress.ip_network(str(parsed) + '/64', strict=False))
                   if parsed.version == 6 else str(parsed))
    except ValueError:
        address = "unknown"
    key = hashlib.sha256(address.encode()).hexdigest()
    file = root_state.path(paths, "ui-login-alerts.json")
    send = None
    with root_state.lock(root_state.path(paths, "ui-login-alerts.lock")):
        raw = root_state.read(file, limit=512 * 1024)
        record = parse(raw) if raw else {"last_sent": 0, "failures": 0, "addresses": []}
        if (not isinstance(record, dict) or set(record) != {"last_sent", "failures", "addresses"}
                or type(record["last_sent"]) is not int or type(record["failures"]) is not int
                or not isinstance(record["addresses"], list) or len(record["addresses"]) > 4096
                or any(not isinstance(value, str) or len(value) != 64 for value in record["addresses"])):
            raise StateError("Invalid UI failure counts. Inspect config/ui-state as supervisor.")
        record["failures"] += 1
        if key not in record["addresses"] and len(record["addresses"]) < 4096:
            record["addresses"].append(key)
        now = int(clock())
        if record["failures"] >= 5 and now - record["last_sent"] >= 3600:
            send = (record["failures"], len(record["addresses"]))
            record = {"last_sent": now, "failures": 0, "addresses": []}
        root_state.write(file, canonical(record) + "\n")
    if send:
        from boxmunge.notify import notify
        notify(paths, "boxmunge: repeated UI login failures",
               f"{send[0]} passkey verifications failed from {send[1]} distinct addresses since the previous alert. Inspect the gate access log over SSH.",
               component="ui", priority=1)
