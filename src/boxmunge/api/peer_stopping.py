# SPDX-License-Identifier: Apache-2.0
"""Observe stream peer closure without HTTP request handling."""
import select
import time


class PeerStopping:
    """End an idle stream when its peer leaves, without waiting for a heartbeat."""
    def __init__(self, stopping, peer):
        self.stopping, self.peer = stopping, peer
        self.poller = select.poll()
        self.poller.register(peer, select.POLLIN | select.POLLHUP | select.POLLERR)

    def is_set(self):
        if self.stopping.is_set():
            return True
        try:
            # Streams take no further input and close after their response.
            # EOF or unexpected pipelined bytes both retire this subscriber.
            return bool(self.poller.poll(0))
        except OSError:
            return True

    def wait(self, timeout):
        deadline = time.monotonic() + timeout
        while not self.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                if self.poller.poll(max(1, int(min(remaining, .2) * 1000))):
                    return True
            except OSError:
                return True
        return True

