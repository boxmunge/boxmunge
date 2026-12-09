# SPDX-License-Identifier: Apache-2.0
import base64
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from boxmunge_admin import SQLiteReplay, VerificationError, verify_request  # noqa: E402
from boxmunge.app_envelope import message  # noqa: E402

VECTORS = json.loads(Path("sdk/vectors.json").read_text())


@pytest.mark.parametrize("vector", VECTORS["cases"], ids=lambda v: v["name"])
def test_python_shared_vectors(vector):
    used = set()
    def claim(key, nonce, expires):
        if (key, nonce) in used:
            return False
        used.add((key, nonce))
        return True
    keys = {VECTORS["key_id"]: base64.urlsafe_b64decode(VECTORS["public_key"] + "=")}
    for expected in vector["expected"]:
        if expected:
            verify_request(vector["method"], vector["path"], base64.b64decode(vector["body_base64"]),
                vector["headers"], audience=vector["audience"], keys=keys, claim_nonce=claim, now=vector["now"])
        else:
            with pytest.raises(VerificationError):
                verify_request(vector["method"], vector["path"], base64.b64decode(vector["body_base64"]),
                    vector["headers"], audience=vector["audience"], keys=keys, claim_nonce=claim, now=vector["now"])


def test_signer_canonical_bytes_match_the_shared_contract():
    vector = VECTORS["cases"][0]
    assert message(vector["method"], vector["path"], base64.b64decode(vector["body_base64"]),
                   dict(vector["headers"])).hex() == VECTORS["canonical_message_hex"]


def test_node_passes_the_same_vectors():
    result = subprocess.run(["node", "sdk/node/test-vectors.mjs"], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["passed"] == len(VECTORS["cases"])


def test_durable_replay_is_atomic_across_workers_and_bounded(tmp_path):
    now = [1000]
    first = SQLiteReplay(tmp_path / "replay.sqlite", capacity=1, clock=lambda: now[0])
    second = SQLiteReplay(tmp_path / "replay.sqlite", capacity=1, clock=lambda: now[0])
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda store: store("key", "nonce", 1065), [first, second])).count(True) == 1
    assert not second("key", "another", 1065)
    now[0] = 1066
    assert second("key", "another", 1125)
    with pytest.raises(ValueError, match="durable"):
        SQLiteReplay(":memory:")


@pytest.mark.parametrize("stack", ["wsgi", "node"])
def test_one_line_socket_listener_really_serves_http(stack):
    import os
    import select
    import tempfile
    import time
    from tests.api.unix_http import UnixHTTPConnection
    with tempfile.TemporaryDirectory(prefix="bm-sdk-", dir="/tmp") as directory:
        socket_path = Path(directory) / "admin.sock"
        env = {**os.environ, "BOXMUNGE_ADMIN_SOCKET": str(socket_path), "PYTHONPATH": str(Path("sdk/python").resolve())}
        if stack == "wsgi":
            code = '''from boxmunge_admin import listen_wsgi

def app(env, start):
    start("200 OK", [("Content-Type", "application/json")])
    return [b'{"ok":true}']
listen_wsgi(app)
'''
            command = [sys.executable, "-c", code]
        else:
            code = '''import {createServer} from "node:http";
import {listenAdmin} from "./sdk/node/boxmunge-admin.mjs";
await listenAdmin(createServer((req, res) => {res.setHeader("Content-Type", "application/json"); res.end('{"ok":true}');}));'''
            command = ["node", "--input-type=module", "-e", code]
        process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            until = time.monotonic() + 4
            while not socket_path.exists() and process.poll() is None and time.monotonic() < until:
                select.select([], [], [], .01)
            assert socket_path.exists(), process.communicate(timeout=1)
            assert socket_path.stat().st_mode & 0o777 == 0o600
            connection = UnixHTTPConnection(socket_path)
            try:
                connection.request("GET", "/admin/stats")
                response = connection.getresponse()
                assert response.status == 200 and json.loads(response.read()) == {"ok": True}
            finally:
                connection.close()
        finally:
            process.terminate()
            process.communicate(timeout=3)
