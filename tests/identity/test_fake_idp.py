# SPDX-License-Identifier: Apache-2.0
"""The fake identity service matches the vendored contract in both directions.

Outbound: every response the fake gives in a full provisioning walk validates
against the schemas, checked both by boxmunge's own validator and by the
reference `jsonschema` implementation (so neither validator can drift alone).
Inbound: requests that break the schemas are refused with the §6.3 code and a
pointer at the offending member.
"""
import base64
import json

import pytest

from boxmunge.identity import contract_schema as cs
from tests.identity.fake_idp import FakeContractDrift, FakeIdp
from tests.identity.idp_fixtures import PNG, apply_args

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")


def _reference_validator(name: str):
    resources = [(f"https://niobiumm.example/contract/v2/{p.name}",
                  referencing.Resource.from_contents(json.loads(p.read_text())))
                 for p in cs.SCHEMA_DIR.glob("*.json") if p.name != "index.json"]
    registry = referencing.Registry().with_resources(resources)
    return jsonschema.Draft202012Validator(cs.load(name), registry=registry)


def _send(fake: FakeIdp, op: str, args: dict, actor="operator:ssh") -> dict:
    request = {"v": 1, "id": "t1", "op": op, "actor": actor, "args": args}
    return fake.handle_line(json.dumps(request).encode() + b"\n")


def _walk(fake: FakeIdp) -> list[tuple[str, dict]]:
    """A provisioning walk over every op; returns (op, response) pairs."""
    out = []

    def go(op, args):
        response = _send(fake, op, args)
        assert response["ok"], (op, response)
        out.append((op, response))
        return response["result"]

    go("ping", {})
    go("realm.apply", apply_args(expected=0, with_brand=False))
    sha = go("asset.put", {"realm": "shop", "data": base64.b64encode(PNG).decode()})["sha256"]
    go("realm.apply", apply_args(expected=1, logo=sha))
    uid = fake.add_user("shop", roles=["admin"], realm_admin=True)
    fake.add_user("shop", roles=["member"])
    other = fake.add_user("shop", roles=["admin"], realm_admin=True, name="Ana")
    for op, args in [("realm.status", {"realm": "shop"}), ("realm.list", {}), ("health", {}),
                     ("invite.create", {"realm": "shop", "roles": ["member"], "realm_admin": True}),
                     ("member.list", {"realm": "shop"}),
                     ("member.disable", {"realm": "shop", "user_id": other}),
                     ("member.enable", {"realm": "shop", "user_id": other}),
                     ("member.reinvite", {"realm": "shop", "user_id": other}),
                     ("client.rotate", {"realm": "shop", "label": "shop", "revoke_previous": True}),
                     ("keys.rotate", {"realm": "shop"}), ("audit.export", {"realm": "shop"}),
                     ("journal.export", {})]:
        go(op, args)
    snap = go("export.snapshot", {"realm": "shop"})
    go("realm.apply", apply_args(expected=2, logo=sha, roles=["admin", "member"], retire=["editor"]))
    go("realm.prune", {"realm": "shop"})
    go("realm.retry_start_up", {})
    fake.place_snapshot(snap["file"])
    go("realm.status", {"realm": "shop"})          # not ready: nulls allowed
    go("restore.finalise", {"realm": "shop", "expected_journal_head": snap["journal_head"]})
    go("realm.tombstone", {"realm": "shop", "confirm": "shop"})
    assert uid
    return out


def test_walk_covers_every_op():
    ops = {op for op, _ in _walk(FakeIdp())}
    assert ops == set(cs.op_names())


@pytest.mark.parametrize("which", ["boxmunge", "reference"])
def test_every_response_validates(which):
    for op, response in _walk(FakeIdp()):
        if which == "boxmunge":
            assert cs.validate(response, "envelope.response.json") == []
            assert cs.validate(response["result"], cs.result_schema(op)) == [], op
        else:
            _reference_validator("envelope.response.json").validate(response)
            _reference_validator(cs.result_schema(op)).validate(response["result"])


@pytest.mark.parametrize("mutate, code, pointer", [
    (lambda r: r["args"].update(extra=1), "unknown_field", "/args/extra"),
    (lambda r: r["args"].pop("expected_revision"), "missing_field", "/args/expected_revision"),
    (lambda r: r["args"]["spec"].update(roles=[f"r{i}" for i in range(65)]), "cap_exceeded", "/args/spec/roles"),
    (lambda r: r["args"].update(realm="Shop"), "invalid_value", "/args/realm"),
    (lambda r: r["args"]["spec"].update(auth_host="auth.example.com\n"), "invalid_value", "/args/spec/auth_host"),
    (lambda r: r.update(op="realm.destroy"), "unknown_op", "/op"),
    (lambda r: r.update(v=2), "unsupported_version", "/v"),
    (lambda r: r.update(surprise=True), "unknown_field", "/surprise"),
])
def test_bad_requests_are_refused_with_contract_codes(mutate, code, pointer):
    fake = FakeIdp()
    request = {"v": 1, "id": "t1", "op": "realm.apply", "actor": "operator:ssh",
               "args": apply_args(expected=0, with_brand=False)}
    mutate(request)
    response = fake.handle_line(json.dumps(request).encode() + b"\n")
    assert response["ok"] is False
    assert (response["error"]["code"], response["error"]["field"]) == (code, pointer)
    _reference_validator("envelope.response.json").validate(response)
    assert fake.realms == {}


def test_bad_requests_agree_with_reference_validator():
    """Every request the fake refuses on schema grounds, jsonschema refuses too."""
    ref = _reference_validator("envelope.request.json")
    good = {"v": 1, "id": "t1", "op": "realm.apply", "actor": "a", "args": apply_args(expected=0, with_brand=False)}
    assert cs.validate(good, "envelope.request.json") == [] and ref.is_valid(good)
    for bad in ({**good, "actor": ""}, {**good, "args": {**good["args"], "mint_for": "x--y"}},
                {**good, "args": {**good["args"], "expected_revision": True}},
                {**good, "args": {**good["args"], "spec": {**good["args"]["spec"], "brand": {"colors": {"accent": "#FFF"}}}}}):
        assert ref.is_valid(bad) == (cs.validate(bad, "envelope.request.json") == [])


def test_fake_drift_is_caught(monkeypatch):
    fake = FakeIdp()
    monkeypatch.setattr(fake, "op_ping", lambda args: {"pong": True, "extra": 1})
    with pytest.raises(FakeContractDrift):
        _send(fake, "ping", {})


def test_refused_op_changes_nothing():
    fake = FakeIdp()
    assert _send(fake, "realm.apply", apply_args(expected=0, with_brand=False))["ok"]
    before = fake.realms["shop"].revision
    bad = apply_args(expected=1, with_brand=False)
    bad["spec"]["clients"][0]["gate_routes"][0]["roles"] = ["ghost"]
    assert _send(fake, "realm.apply", bad)["error"]["code"] == "invalid_value"
    assert fake.realms["shop"].revision == before


@pytest.mark.parametrize("uri", [
    "https://shop.example.com//cb", "https://shop.example.com/a/./cb", "https://shop.example.com/a/../cb",
    "https://shop.example.com/a%2Fb", "https://shop.example.com/a%2e%2e/cb", "https://shop.example.com/a/..",
    "https://10.0.0.1/cb"])
def test_redirect_uris_the_real_service_refuses_are_refused(uri):
    """The schema pattern can't say these; contract §6.5 does, and the real IdP refuses them."""
    fake = FakeIdp()
    args = apply_args(expected=0, with_brand=False)
    args["spec"]["clients"][0]["redirect_uris"] = [uri]
    response = _send(fake, "realm.apply", args)
    assert response["ok"] is False and response["error"]["code"] == "invalid_value"
    assert response["error"]["field"] == "/args/spec/clients/0/redirect_uris/0"
    assert fake.realms == {}


def test_duplicate_redirect_uri_is_refused():
    fake = FakeIdp()
    args = apply_args(expected=0, with_brand=False)
    uri = "https://shop.example.com/auth/callback"
    args["spec"]["clients"][0]["redirect_uris"] = [uri, uri]
    error = _send(fake, "realm.apply", args)["error"]   # the schema's uniqueItems, or the fake's own check
    assert error["code"] == "invalid_value" and error["field"].startswith("/args/spec/clients/0/redirect_uris")


def _second_realm(fake: FakeIdp, auth_host: str, gate_host: str) -> dict:
    args = apply_args(expected=0, with_brand=False)
    args["realm"] = "other"
    args["spec"]["auth_host"] = auth_host
    args["spec"]["clients"][0]["gate_routes"][0]["host"] = gate_host
    return _send(fake, "realm.apply", args)


@pytest.mark.parametrize("which, pointer", [
    ("gate on another realm's gate host", "/args/spec/clients/0/gate_routes/0/host"),
    ("gate on another realm's auth host", "/args/spec/clients/0/gate_routes/0/host"),
    ("gate on its own auth host", "/args/spec/clients/0/gate_routes/0/host"),
    ("auth host another realm gates", "/args/spec/auth_host"),
])
def test_a_gate_host_belongs_to_one_realm_and_is_no_auth_host(which, pointer):
    fake = FakeIdp()
    first = apply_args(expected=0, with_brand=False)
    assert _send(fake, "realm.apply", first)["ok"]
    auth, gate = first["spec"]["auth_host"], first["spec"]["clients"][0]["gate_routes"][0]["host"]
    hosts = {"gate on another realm's gate host": ("auth.other.example", gate),
             "gate on another realm's auth host": ("auth.other.example", auth),
             "gate on its own auth host": ("auth.other.example", "auth.other.example"),
             "auth host another realm gates": (gate, "app.other.example")}
    error = _second_realm(fake, *hosts[which])["error"]
    assert (error["code"], error["field"]) == ("conflict", pointer)
    assert _second_realm(fake, "auth.other.example", "app.other.example")["ok"]


def test_a_client_left_gate_only_loses_its_secret():
    fake = FakeIdp()
    assert _send(fake, "realm.apply", apply_args(expected=0, with_brand=False))["ok"]
    assert fake.realms["shop"].clients["shop"].secret
    args = apply_args(expected=1, with_brand=False, mint=False)
    args["spec"]["clients"][0].update(redirect_uris=[], post_logout_redirect_uris=[])
    assert _send(fake, "realm.apply", args)["ok"]
    client = fake.realms["shop"].clients["shop"]
    assert (client.secret, client.previous_secret, client.rotated_at) == (None, None, None)
