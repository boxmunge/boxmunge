# SPDX-License-Identifier: Apache-2.0
"""Consume pending HTTP request bytes before closing a busy connection."""
import re
import time

_LENGTH = re.compile(rb"\r\ncontent-length:[ \t]*(\d{1,9})(?!\d)", re.I)


def drain_request(request):
    # The host API and the standalone plugin adapter carry this same helper.
    # A refused peer's request is read until its headers and the body they
    # announce are in, then the refusal goes out at once: an ordinary request
    # costs the accept loop no waiting. Only a peer that stalls mid-request
    # waits, for at most 50 ms in total and 128 KiB of input.
    deadline = time.monotonic() + .05
    remaining = 128 * 1024
    seen = b""
    need = None                                  # total bytes announced, once the headers are in
    got = 0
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
        got += len(data)
        remaining -= len(data)
        if need is None:
            seen += data
            end = seen.find(b"\r\n\r\n")
            if end >= 0:
                length = _LENGTH.search(seen[:end + 2])
                need = end + 4 + (int(length.group(1)) if length else 0)
        if need is not None and got >= need:
            return
