# SPDX-License-Identifier: Apache-2.0
"""The `metrics` messages of `GET /v1/events?metrics=1`.

Every poll is an ordinary metrics.get read (admission, grant and project
filtering each time) for the samples after the last one sent. Readers share
the one sampler, so a viewer costs one buffer copy per interval, not a
sampling pass. Messages carry no SSE id: the fleet and app resume ids stay
as they are, and a client that sees a seq gap fills it with metrics.get.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from boxmunge.api.result import ActionError, ErrorCode

# A connection never sends more than this per poll; a client that fell
# further behind sees the seq gap and reads the rest with metrics.get.
POLL_LIMIT = 30
# Never poll faster than this, whatever interval the sampler reports.
MIN_POLL = 1.0


class MetricsFeed:
    """Metrics for one stream. A metrics failure other than a refusal (a
    stopped sampler) sends one `metrics-error` message and ends metrics on
    this connection only; the fleet stream carries on. A refusal (the grant
    or policy changed) ends the stream, as for every other read."""

    def __init__(self, read: Callable[[str, dict[str, Any]], dict[str, Any]]) -> None:
        self._read = read
        self.interval = MIN_POLL
        self._after: int | None = None
        self.stopped = False
        try:
            data = read("metrics.get", {"limit": 1})
        except ActionError as e:
            self.initial = self._stop(e)
            return
        self.interval = max(float(data["interval_s"]), MIN_POLL)
        self._after = data["samples"][-1]["seq"] if data["samples"] else None
        self.initial = self._frames(data["samples"])

    def _stop(self, error: ActionError) -> list[bytes]:
        if error.code is ErrorCode.FORBIDDEN:
            raise error
        from boxmunge.api.sse import frame
        self.stopped = True
        return [frame("metrics-error", {"code": error.code.value, "message": error.message})]

    def _frames(self, samples: list[dict[str, Any]]) -> list[bytes]:
        from boxmunge.api.sse import frame
        return [frame("metrics", sample) for sample in samples]

    def poll(self) -> list[bytes]:
        if self.stopped:
            return []
        params: dict[str, Any] = {"limit": POLL_LIMIT}
        if self._after is not None:
            params["after"] = self._after
        try:
            samples = self._read("metrics.get", params)["samples"]
        except ActionError as e:
            return self._stop(e)
        if samples:
            self._after = samples[-1]["seq"]
        return self._frames(samples)
