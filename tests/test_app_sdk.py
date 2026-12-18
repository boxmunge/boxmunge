# SPDX-License-Identifier: Apache-2.0
import base64
import errno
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


@pytest.mark.parametrize('error', [errno.ECONNREFUSED, errno.EACCES, errno.EPERM,
                                  errno.ETIMEDOUT, errno.EIO])
def test_python_stale_socket_probe_errors(monkeypatch, error):
    import stat
    from types import SimpleNamespace
    from boxmunge_admin import listen
    removed = []
    monkeypatch.setattr(listen.os, 'lstat', lambda _: SimpleNamespace(st_mode=stat.S_IFSOCK))
    monkeypatch.setattr(listen.os, 'unlink', removed.append)
    class Probe:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def settimeout(self, seconds):
            assert seconds == 1
        def connect(self, path):
            raise OSError(error, 'probe failed')
    monkeypatch.setattr(listen.socket, 'socket', lambda *a: Probe())
    if error in (errno.ECONNREFUSED, errno.EACCES, errno.EPERM):
        assert listen.socket_path('/private/admin.sock') == '/private/admin.sock'
        assert removed == ['/private/admin.sock']
    else:
        with pytest.raises(OSError) as exc:
            listen.socket_path('/private/admin.sock')
        assert exc.value.errno == error
        assert removed == []


def test_node_stale_socket_probe_errors():
    code = '''import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import {EventEmitter} from "node:events";
import {syncBuiltinESMExports} from "node:module";
let code, removed = [], listening = false;
fs.lstatSync = () => ({isSocket: () => true});
fs.unlinkSync = path => removed.push(path);
fs.chmodSync = () => {};
net.createConnection = () => {
  const probe = new EventEmitter();
  probe.setTimeout = () => {};
  probe.destroy = () => {};
  queueMicrotask(() => probe.emit("error", Object.assign(new Error(code), {code})));
  return probe;
};
syncBuiltinESMExports();
const {listenAdmin} = await import("./sdk/node/boxmunge-admin.mjs");
for (code of ["ECONNREFUSED", "EACCES", "EPERM", "ETIMEDOUT", "EIO"]) {
  removed = []; listening = false;
  const server = new EventEmitter();
  server.listen = (path, ready) => {listening = true; ready();};
  if (["ECONNREFUSED", "EACCES", "EPERM"].includes(code)) {
    await listenAdmin(server, "/private/admin.sock");
    assert.deepEqual(removed, ["/private/admin.sock"]);
    assert.equal(listening, true);
  } else {
    await assert.rejects(listenAdmin(server, "/private/admin.sock"), {code});
    assert.deepEqual(removed, []);
    assert.equal(listening, false);
  }
}
'''
    result = subprocess.run(['node', '--input-type=module', '-e', code],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("vector", VECTORS["cases"], ids=lambda v: v["name"])
def test_python_shared_vectors(vector):
    used = set()
    def claim(key, nonce, expires):
        if vector.get("claim") == "error":
            raise RuntimeError("synthetic replay storage failure")
        if vector.get("claim") == "false":
            return False
        if vector.get("claim") == "truthy":
            return "true"
        if (key, nonce) in used:
            return False
        used.add((key, nonce))
        return True
    assert VECTORS["version"] == 2
    keys = {entry["id"]: base64.urlsafe_b64decode(entry["public"] + "=" * (-len(entry["public"]) % 4))
            for entry in vector.get("keys", VECTORS["keys"])}
    for index, expected in enumerate(vector["expected"]):
        request = {**vector, **vector.get("attempts", [{}] * len(vector["expected"]))[index]}
        def verify():
            return verify_request(request["method"], request["path"], base64.b64decode(request["body_base64"]),
                request["headers"], audience=request["audience"], keys=keys, claim_nonce=claim, now=request["now"])
        if expected:
            verify()
        else:
            with pytest.raises(VerificationError):
                verify()

    if vector["rule"] != "replay" and not any(vector["expected"]):
        assert not used, "Invalid fields or signatures must not consume replay entries."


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
    assert env["boxmunge.raw_target"] == "/admin/stats?cursor=a%2Fb%20c"
    assert [v for k, v in env["boxmunge.headers"] if k.lower() == "x-sdk-value"] == ["one", "two"]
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
            connection = UnixHTTPConnection(socket_path)
            try:
                until = time.monotonic() + 10
                while True:
                    try:
                        connection.connect()
                        break
                    except (ConnectionRefusedError, FileNotFoundError) as exc:
                        if process.poll() is not None:
                            pytest.fail(f"{stack} listener exited: {process.communicate(timeout=1)!r}")
                        if time.monotonic() >= until:
                            pytest.fail(f"{stack} listener did not accept a connection: {exc}")
                        select.select([], [], [], .01)
                assert socket_path.stat().st_mode & 0o777 == 0o600
                connection.putrequest("GET", "/admin/stats?cursor=a%2Fb%20c")
                connection.putheader("X-SDK-Value", "one")
                connection.putheader("X-SDK-Value", "two")
                connection.endheaders()
                response = connection.getresponse()
                assert response.status == 200 and json.loads(response.read()) == {"ok": True}
            finally:
                connection.close()
        finally:
            process.terminate()
            process.communicate(timeout=3)


@pytest.mark.parametrize("stack", ["python", "node"])
def test_action_approval_is_durable_across_fresh_requests_and_workers(tmp_path, stack):
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from boxmunge.app_envelope import sign
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    audience = "12345678-1234-4234-8234-123456789abc"
    keys = {hashlib.sha256(public).hexdigest(): public}
    approval = "01JAAAAAAAAAAAAAAAAAAAAAAA"
    for index in (1, 2):
        headers = sign(key, "POST", "/admin/reset", b"{}", audience, "plugin:dashboard", approval,
                       now=1000, nonce=bytes([index]) * 32)
        store = SQLiteReplay(tmp_path / "approvals.sqlite", clock=lambda: 1000)
        def verify():
            if stack == "node":
                code = '''import {verifyRequest, sqliteReplay} from "./sdk/node/boxmunge-admin.mjs";
import {readFileSync} from "node:fs";
const doc = JSON.parse(readFileSync(0, "utf8"));
const store = await sqliteReplay(doc.database, {clock: () => 1000});
try {
  const result = await verifyRequest({...doc, body: Buffer.from("{}"),
    keys: new Map([[doc.keyId, Buffer.from(doc.public, "base64")]]), claimNonce: store, now: 1000});
  console.log(JSON.stringify(result));
} catch (error) { console.error(error.message); process.exitCode = 1; }
finally { store.close(); }
'''
                result = subprocess.run(["node", "--input-type=module", "-e", code],
                    input=json.dumps({"database": str(tmp_path / "node-approvals.sqlite"),
                        "method": "POST", "path": "/admin/reset", "headers": list(headers.items()),
                        "audience": audience, "keyId": next(iter(keys)), "public": base64.b64encode(public).decode()}),
                    capture_output=True, text=True, timeout=10)
                if result.returncode:
                    raise VerificationError(result.stderr)
                return json.loads(result.stdout)
            return verify_request("POST", "/admin/reset", b"{}", list(headers.items()),
                                  audience=audience, keys=keys, claim_nonce=store, now=1000)
        if index == 1:
            assert verify()["approval"] == approval
        else:
            with pytest.raises(VerificationError, match="approval"):
                verify()


@pytest.mark.parametrize("vector", VECTORS["key_files"], ids=lambda v: v["name"])
def test_python_shared_key_files(vector, tmp_path):
    import os
    from boxmunge_admin import load_project_keys
    target = tmp_path / "keys.json"
    body = vector.get("raw", json.dumps(vector.get("document"))).encode()
    kind = vector.get("kind", "file")
    if kind == "oversize":
        body += b" " * 16385
    source = tmp_path / "source.json"
    source.write_bytes(body)
    if kind == "symlink":
        target.symlink_to(source)
    elif kind == "hardlink":
        os.link(source, target)
    elif kind == "fifo":
        os.mkfifo(target)
    else:
        target.write_bytes(body)
    if vector["expected"]:
        assert len(load_project_keys(target)["keys"]) == len(json.loads(body)["keys"])
    else:
        with pytest.raises((ValueError, OSError)):
            load_project_keys(target)


@pytest.mark.parametrize("clock", [float("nan"), float("inf"), float("-inf")])
def test_python_refuses_invalid_clocks_before_claims(clock):
    vector = VECTORS["cases"][0]
    keys = {entry["id"]: base64.urlsafe_b64decode(entry["public"] + "=") for entry in VECTORS["keys"]}
    def claim(*args):
        pytest.fail("An invalid clock consumed a replay claim.")
    with pytest.raises(VerificationError):
        verify_request(vector["method"], vector["path"], base64.b64decode(vector["body_base64"]),
                       vector["headers"], audience=vector["audience"], keys=keys, claim_nonce=claim, now=clock)


def test_packaged_go_vectors_are_the_official_suite():
    assert Path("sdk/go/testdata/vectors.json").read_bytes() == Path("sdk/vectors.json").read_bytes()


def test_vector_generator_reproduces_official_suite(tmp_path):
    import shutil
    sandbox = tmp_path / "sdk"
    sandbox.mkdir()
    (sandbox / "go").mkdir()
    shutil.copyfile("sdk/generate_vectors.py", sandbox / "generate_vectors.py")
    result = subprocess.run([sys.executable, str(sandbox / "generate_vectors.py")],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert (sandbox / "vectors.json").read_bytes() == Path("sdk/vectors.json").read_bytes()
    assert (sandbox / "go/testdata/vectors.json").read_bytes() == Path("sdk/vectors.json").read_bytes()
