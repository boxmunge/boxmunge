# SPDX-License-Identifier: Apache-2.0
"""SDK writers keep names, JSON and stream boundaries unambiguous."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from boxmunge_admin import event_bytes, SSE_HEADERS  # noqa: E402


def test_python_event_is_complete_utf8_json_with_stream_headers():
    assert event_bytes("changed", {"message": "café\nhello"}) == 'event: changed\ndata: {"message":"café\\nhello"}\n\n'.encode()
    assert dict(SSE_HEADERS)["Content-Type"] == "text/event-stream"


@pytest.mark.parametrize("name,value", [("ok\n", True), ("ok\r\n", True), ("UPPER", True),
    ("ok", "x" * 16384), ("ok", float("inf")), ("ok", "\ud800")])
def test_python_refuses_bad_events_before_writing(name, value):
    with pytest.raises((ValueError, UnicodeError)):
        event_bytes(name, value)


def test_node_event_writer_preserves_backpressure_and_refuses_bad_frames():
    code = '''import assert from "node:assert/strict";
import {writeEvent} from "./sdk/node/boxmunge-admin.mjs";
const headers = {}, writes = [];
const response = {headersSent: false, setHeader: (key, value) => {headers[key] = value;},
  write: (value) => {writes.push(value); return false;}};
assert.equal(writeEvent(response, "changed", {message: "café\\nhello"}), false);
assert.equal(headers["Content-Type"], "text/event-stream");
assert.equal(writes[0], 'event: changed\\ndata: {"message":"café\\\\nhello"}\\n\\n');
for (const [name, value] of [["ok\\n", true], ["ok\\r\\n", true], ["UPPER", true],
  ["ok", "x".repeat(16384)], ["ok", Infinity], ["ok", "\\ud800"]]) {
  assert.throws(() => writeEvent(response, name, value));
}
assert.equal(writes.length, 1);
console.log(JSON.stringify({passed: 7}));
'''
    result = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"passed": 7}
