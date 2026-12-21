# SPDX-License-Identifier: Apache-2.0
"""Declared parameters, pinned summaries and overlapping published signers."""
import copy
import hashlib
import json
import os
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from boxmunge.admin_manifest import contract, summary
from boxmunge.api.ceremonies import return_path
from boxmunge.api.plan_text import describe
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.webauthn import VerificationError
from boxmunge.app_bridge import AppRelay, resolve
from tests.test_app_bridge import MANIFEST, SCHEMA, keys as keys_fixture
from tests.userns_helpers import S
from tests.api.test_plugin_authorization import PLUGIN, system as system_fixture

keys, system = keys_fixture, system_fixture


def identity(key):
    return hashlib.sha256(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


def test_publish_before_use_and_overlap_starts_after_publication(keys, monkeypatch):
    import boxmunge.app_keys as module
    original, now, seen = module.KeyFiles.write, [1000000], []
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    old = identity(keys.signer("myapp"))
    def write(self, path, raw, **kwargs):
        if path == keys.private_path("myapp"):
            published = keys.public("myapp")
            new = identity(module.Ed25519PrivateKey.from_private_bytes(raw))
            assert {old, new} <= {k["id"] for k in published["keys"]}
            assert identity(keys.signer("myapp")) == old
            now[0] += 3  # slow fsync does not shorten the overlap
            seen.append(new)
        return original(self, path, raw, **kwargs)
    monkeypatch.setattr(module.KeyFiles, "write", write)
    keys.provision("myapp", 1000, 0, S, rotate=True)
    assert keys.binding("myapp")["key_id"] == seen[0]
    retained = keys._read(keys.private_path("myapp").with_suffix(".retained.json"))
    assert retained[old] == now[0] + 65
    monkeypatch.setattr(module.KeyFiles, "write", original)
    now[0] += 64
    assert old in {k["id"] for k in keys.provision("myapp", 1000, 0, S)["keys"]}
    now[0] += 2
    assert old not in {k["id"] for k in keys.provision("myapp", 1000, 0, S)["keys"]}


def test_interrupted_rotation_keeps_old_signer_usable(keys, monkeypatch):
    import boxmunge.app_keys as module
    original, old = module.KeyFiles.write, identity(keys.signer("myapp"))
    def interrupted(self, path, *args, **kwargs):
        if path == keys.private_path("myapp"):
            raise OSError("interrupted before private replacement")
        return original(self, path, *args, **kwargs)
    monkeypatch.setattr(module.KeyFiles, "write", interrupted)
    with pytest.raises(OSError):
        keys.provision("myapp", 1000, 0, S, rotate=True)
    assert identity(keys.signer("myapp")) == keys.binding("myapp")["key_id"] == old
    assert len(keys.public("myapp")["keys"]) == 2


@pytest.mark.parametrize("arguments,accepted", [('{"message":"café <b>"}', True), ('{}', False),
    ('{"message":7}', False), ('{"message":"ok","extra":true}', False), ('{"message":"a","message":"b"}', False)])
def test_data_parameters_are_validated_before_any_app_request(paths, keys, arguments, accepted):
    manifest = copy.deepcopy(MANIFEST)
    manifest["admin"]["data"]["stats"]["params_schema"] = SCHEMA
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))
    seen = []
    def request(path, uid, gid, method, target, body, headers, timeout, cap):
        seen.append(parse_qs(urlsplit(target).query))
        return b'{}'
    relay = AppRelay(paths, S, keys=keys, transport=SimpleNamespace(request=request))
    params = {"project": "myapp", "name": "stats", "arguments": arguments, "cursor": "a+/ &é"}
    if accepted:
        relay.data(params, PLUGIN)
        assert json.loads(seen[0]["arguments"][0]) == json.loads(arguments)
        assert seen[0]["cursor"] == [params["cursor"]]
        assert json.loads(relay.catalog("myapp")["data"][0]["params_schema"]) == SCHEMA
    else:
        with pytest.raises(ActionError) as exc:
            relay.data(params, PLUGIN)
        assert exc.value.code == ErrorCode.INVALID_PARAMS and not seen


@pytest.mark.parametrize("template", ["{message.__class__}", "{message!r}", "{message:>20}", "{missing}", "{message[0]}"])
def test_summary_refuses_non_parameter_templates(template):
    manifest = copy.deepcopy(MANIFEST)
    manifest["admin"]["actions"]["erase"]["summary"] = template
    with pytest.raises(ValueError):
        contract(manifest)


@pytest.mark.parametrize("message,quoted", [("<img src=x>", '"<img src=x>"'),
    ("bob\u202e\u200b", '"bob\\u202e\\u200b"')])
def test_approval_pins_validated_summary_and_own_host_path(system, paths, keys, message, quoted):
    invoker, auth, device, _, _ = system
    manifest = copy.deepcopy(MANIFEST)
    manifest["admin"]["actions"]["erase"]["summary"] = "Erase counters for {message}"
    paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))
    paths.project_deploy_state("myapp").write_text('{"current_ref":"v1"}')
    action = invoker._registry.get("app.action")
    invoker._registry._actions[action.name] = replace(action, resolve=lambda p, paths: resolve(p, paths, keys=keys))
    params = {"project": "myapp", "name": "erase", "arguments": json.dumps({"message": message}, ensure_ascii=False)}
    result = auth.ceremonies.request_approval(PLUGIN, action.name, params, return_to="/panels?project=myapp#counter")
    payload = auth.ceremonies.pending(result["approval_id"], "approve")["payload"]
    assert payload["return_host"] == "ui.example.com" and payload["return_to"].startswith("/panels")
    text = describe(action.name, params, payload["plan"])
    assert "Summary: Erase counters for " + quoted in text
    assert "\u202e" not in text and "\u200b" not in text
    assert "Description: Erase counters" in text
    from pathlib import Path
    assert '.textContent = options.plan' in Path("gate/static/gate.js").read_text()
    from boxmunge.api.ui_api import UiService
    from boxmunge.api.webauthn import decode
    pending = auth.ceremonies.pending(result["approval_id"], "approve")
    completed = UiService(auth).call("approval.complete", {"id": pending["id"], "address": "test",
        "response": device.response(decode(pending["challenge"]), counter=2)})
    assert completed["return_to"] == "https://ui.example.com/panels?project=myapp#counter"
    assert completed["dashboard"] == "https://ui.example.com/"
    assert auth.ceremonies.pending(pending["id"], "approve")["status"] == "approved"


@pytest.mark.parametrize("path", ["https://other.test/", "//other.test/", "/%2fother.test/", "/\\other.test", "/%5cother.test", "/\r\nLocation:x", "/%0d%0a", "", None, "/a b", "/%ff"])
def test_return_path_refuses_other_hosts_and_ambiguous_paths(path):
    with pytest.raises(VerificationError):
        return_path(path)


def test_python_key_loader_reopens_unlinked_inode(keys, monkeypatch):
    from boxmunge_admin import load_project_keys
    from boxmunge_admin import keys as module
    original, seen = os.fstat, []
    def replaced(fd):
        st = original(fd)
        seen.append(fd)
        if len(seen) == 1:
            return SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size, st_nlink=0)
        return st
    monkeypatch.setattr(module.os, "fstat", replaced)
    loaded = load_project_keys(keys.public_dir("myapp") / "keys.json")
    assert len(seen) == 2 and loaded["audience"] == keys.public("myapp")["project"]


@pytest.mark.parametrize("character", ["\u202e", "\u200b", "\u2028", "\u2029", "\u0085", "\U000e0001"])
def test_filled_summary_escapes_invisible_values(character):
    rendered = summary("Value: {message}", SCHEMA, {"message": "café" + character})
    assert rendered == 'Value: "café' + json.dumps(character)[1:-1] + '"'
    assert character not in rendered
