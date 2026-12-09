# SPDX-License-Identifier: Apache-2.0
"""Bound refusal records while retaining per-principal suppression counts."""
import threading
import time

from boxmunge.api.audit import audit_record


class RefusalBudget:
    def __init__(self, append, *, clock=time.monotonic):
        self.append, self.clock = append, clock
        self.lock, self.records, self.timer = threading.Lock(), {}, None

    def record(self, principal, record):
        with self.lock:
            now = self.clock()
            self._flush(now)
            if principal not in self.records and len(self.records) >= 4096:
                oldest = next(iter(self.records))
                self._summary(oldest, self.records.pop(oldest))
            state = self.records.setdefault(principal, [now, 0, 0])
            if state[1] < 10:
                state[1] += 1
                self.append(record)
            else:
                state[2] += 1
                if self.timer is None:
                    self.timer = threading.Timer(60, self.flush)
                    self.timer.daemon = True
                    self.timer.start()

    def _summary(self, principal, state):
        if state[2]:
            self.append(audit_record(principal, "api.refusals", "refused",
                        message=f"{state[2]} refusals suppressed", params={"count": state[2]}))

    def _flush(self, now):
        for principal, state in list(self.records.items()):
            if now - state[0] >= 60:
                del self.records[principal]
                self._summary(principal, state)

    def flush(self):
        with self.lock:
            self.timer = None
            try:
                self._flush(self.clock())
            except Exception:
                import logging
                logging.getLogger("boxmunge.apid").exception("Cannot record refusal totals")
            if any(state[2] for state in self.records.values()):
                self.timer = threading.Timer(60, self.flush)
                self.timer.daemon = True
                self.timer.start()
