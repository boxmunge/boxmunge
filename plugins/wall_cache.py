# SPDX-License-Identifier: Apache-2.0
"""Bounded, short-lived successful values with one computation per in-flight key."""
from collections import OrderedDict
from concurrent.futures import Future
from copy import deepcopy
import threading
import time


class Cache:
    def __init__(self, ttl=10, limit=256):
        self.ttl, self.limit, self.clock = ttl, limit, time.monotonic
        self.values, self.pending = OrderedDict(), {}
        self.lock = threading.Lock()

    def clear(self):
        with self.lock:
            self.values.clear()

    def get(self, key, compute):
        with self.lock:
            cached = self.values.get(key)
            if cached is not None and self.clock() < cached[0]:
                self.values.move_to_end(key)
                return deepcopy(cached[1])
            future = self.pending.get(key)
            leader = future is None
            if leader:
                if len(self.pending) >= self.limit:
                    raise ValueError('Status screen reads are busy. Retry on the next update.')
                future = self.pending[key] = Future()
        if not leader:
            return deepcopy(future.result(timeout=20))
        try:
            value = compute()
            with self.lock:
                self.values[key] = (self.clock() + self.ttl, deepcopy(value))
                self.values.move_to_end(key)
                while len(self.values) > self.limit:
                    self.values.popitem(last=False)
            future.set_result(value)
            return deepcopy(value)
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self.lock:
                self.pending.pop(key, None)
