# SPDX-License-Identifier: Apache-2.0
"""Consume pending HTTP request bytes before closing a busy connection."""
import time


def drain_request(request):
    # The host API and the standalone plugin adapter carry this same helper.
    # Refused peers get a short total deadline and a fixed byte allowance;
    # slow or oversized requests cannot hold the serial accept loop open.
    deadline = time.monotonic() + .05
    remaining = 128 * 1024
    while remaining:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            return
        try:
            request.settimeout(timeout)
            data = request.recv(min(4096, remaining))
        except OSError:
            return
        if not data:
            return
        remaining -= len(data)
