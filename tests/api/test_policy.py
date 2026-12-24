# SPDX-License-Identifier: Apache-2.0
from copy import deepcopy

import pytest

from boxmunge.api.policy import differences, fingerprint, projection
from tests.identity import caddy_gate_cases


def policy(manifest=None, service=None, raw=None):
    model = {"services": {"web": service or {"image": "myapp:latest"}}}
    return projection(manifest or {"services": {"web": {}}}, model,
                      [raw or model], hooks={}, caddy="hash")


@pytest.mark.parametrize("key,value", [
    ("read_only", False), ("user", "0:0"), ("privileged", True),
    ("network_mode", "host"), ("pid", "host"), ("ipc", "host"),
    ("cap_add", ["SYS_ADMIN"]), ("security_opt", ["seccomp:unconfined"]),
    ("devices", ["/dev/mem"]), ("volumes", ["/:/host"]),
    ("ports", ["443:443"]), ("future_isolation_key", True),
    ("build", {"network": "default"}), ("build", {"privileged": True}),
    ("build", {"entitlements": ["security.insecure"]}),
    ("build", {"secrets": ["secret"]}), ("build", {"ssh": ["default"]}),
    ("build", {"extra_hosts": ["host:1.2.3.4"]}),
    ("build", {"additional_contexts": {"host": "/"}}),
])
def test_every_unknown_or_security_leaf_is_governed(key, value):
    before = policy()
    after = policy(service={"image": "myapp:latest", key: value})
    assert fingerprint(before) != fingerprint(after)
    assert differences(before, after)


@pytest.mark.parametrize("service", [
    {"image": "myapp:new"}, {"command": ["serve", "new"]},
    {"environment": {"KEY": "secret"}}, {"build": {"context": "./new", "args": {"V": "2"}}},
])
def test_only_reviewed_code_leaves_are_exempt(service):
    assert fingerprint(policy()) == fingerprint(policy(service=service))


def test_raw_build_setting_lost_by_compose_is_still_governed():
    before = policy(raw={"services": {"web": {"build": {"pull": False}}}})
    after = policy(raw={"services": {"web": {"build": {"pull": True}}}})
    assert fingerprint(before) != fingerprint(after)


def test_manifest_unknown_keys_per_service_security_and_admin_are_governed():
    before = {"services": {"web": {}}, "security": {"posture": "strict"}}
    for change in ({"admin": {"actions": {"clear": {}}}}, {"future_policy": True},
                   {"services": {"web": {"security": {"profile": "off"}}}},
                   {"security": {"posture": "relaxed"}}):
        after = {**deepcopy(before), **change}
        assert fingerprint(policy(before)) != fingerprint(policy(after))


def test_service_set_changes_policy_and_diffs_never_reveal_values():
    before = policy()
    after = deepcopy(before)
    after["effective"]["services"]["db"] = {"user": "private-value"}
    assert fingerprint(before) != fingerprint(after)
    assert differences(before, after) == ["policy.effective.services.db"]


@pytest.mark.parametrize("change", [
    lambda m: m["identity"].update(auth_host="login.example.com"),
    lambda m: m["identity"]["roles"].append("editor"),
    lambda m: m["identity"].update(realm="shop-two"),
    lambda m: m["services"]["web"]["routes"][1].pop("gate"),
])
def test_every_identity_setting_is_governed(change):
    before, after = caddy_gate_cases.manifest(), caddy_gate_cases.manifest()
    after["services"]["web"]["routes"].append({"path": "/x*", "gate": True})
    before["services"]["web"]["routes"].append({"path": "/x*", "gate": True})
    change(after)
    assert differences(policy(manifest=before), policy(manifest=after))


def test_adding_or_dropping_identity_is_governed():
    plain, gated = {"services": {"web": {}}}, caddy_gate_cases.manifest()
    changed = differences(policy(manifest=plain), policy(manifest=gated))
    assert {"policy.manifest.identity", "policy.gates"} <= set(changed)
    assert changed == differences(policy(manifest=gated), policy(manifest=plain))
