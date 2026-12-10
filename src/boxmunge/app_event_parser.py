# SPDX-License-Identifier: Apache-2.0
"""Incremental bounded SSE input. Provider IDs never become relay IDs."""
import json
import re

from boxmunge.admin_manifest import NAME
from boxmunge.api.admission import parse
from boxmunge.app_bridge import _response_value


class EventParser:
    def __init__(self, maximum):
        self.maximum = maximum
        self.line = bytearray()
        self.long_line = False
        self.started, self.after_cr, self.prefix = False, False, bytearray()
        self._reset()

    def _reset(self):
        self.name, self.data, self.size, self.bad = None, [], 0, False

    def feed(self, chunk):
        """Yield (event name, JSON value, refusal reason) for complete frames."""
        if not chunk:
            return
        if not self.started:
            take = min(3 - len(self.prefix), len(chunk))
            self.prefix.extend(chunk[:take])
            chunk = chunk[take:]
            if len(self.prefix) < 3:
                return
            chunk = bytes(self.prefix).removeprefix(b"\xef\xbb\xbf") + chunk
            self.prefix.clear()
            self.started = True
        if self.after_cr:
            chunk = chunk.removeprefix(b"\n")
            self.after_cr = False
        parts = re.split(rb"(\r\n|\r|\n)", chunk)
        for index in range(0, len(parts), 2):
            part = parts[index]
            if len(self.line) + len(part) > self.maximum + 128:
                self.long_line = True
            if not self.long_line:
                self.line.extend(part)
            if index + 1 == len(parts):
                continue
            raw, oversized = bytes(self.line), self.long_line
            self.line.clear()
            self.long_line = False
            self.after_cr = parts[index + 1] == b"\r" and index + 2 == len(parts) - 1 and parts[-1] == b""
            if oversized:
                self.bad = True
                continue
            if not raw:
                if self.data or self.name is not None or self.bad:
                    yield self._finish()
                self._reset()
                continue
            if raw.startswith(b":"):
                continue
            field, _, value = raw.partition(b":")
            value = value.removeprefix(b" ")
            if field == b"event":
                try:
                    self.name = value.decode("ascii")
                except UnicodeError:
                    self.bad = True
            elif field == b"data":
                self.size += len(value) + bool(self.data)
                if self.size > self.maximum:
                    self.bad = True
                elif not self.bad:
                    self.data.append(value)
            # id/retry/unknown fields are discarded. Only Root issues relay IDs.

    def _finish(self):
        if self.bad:
            return None, None, "event_size_or_fields"
        if (not isinstance(self.name, str) or not NAME.fullmatch(self.name) or
                self.name in {"dropped", "snapshot"} or not self.data):
            return None, None, "event_name_or_data"
        try:
            value = parse(b"\n".join(self.data).decode("utf-8"))
            _response_value(value, 0)
            # Reject overflowing floating-point values too (e.g. 1e999).
            json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, UnicodeError, RecursionError):
            return None, None, "event_json"
        return self.name, value, None
