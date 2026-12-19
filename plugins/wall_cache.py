# SPDX-License-Identifier: Apache-2.0
"""Bounded, short-lived successful values with one computation per in-flight key."""
from collections import OrderedDict
from concurrent.futures import Future
from copy import deepcopy
import threading
import time


class Cache:
    def __init__(self, ttl=10, limit=256, followers=None):
        """followers caps readers waiting on another reader's computation (None: no cap)."""
        self.ttl, self.limit, self.clock = ttl, limit, time.monotonic
        self.max_followers, self.followers = followers, 0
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
            else:
                if self.max_followers is not None and self.followers >= self.max_followers:
                    raise ValueError('Status screen reads are busy. Retry on the next update.')
                self.followers += 1
        if not leader:
            try:
                return deepcopy(future.result(timeout=20))
            finally:
                with self.lock:
                    self.followers -= 1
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
