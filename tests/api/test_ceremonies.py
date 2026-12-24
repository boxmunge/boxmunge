# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor

import pytest

from boxmunge.api.ceremonies import Ceremonies, binding
from boxmunge.api.actions import build_registry
from boxmunge.api.result import ActionError
from boxmunge.api.principal import Principal
from boxmunge.api.webauthn import VerificationError, decode
from tests.access_helpers import OWNER, OWNER_KEY
from tests.api.software_authenticator import Authenticator

RP = "auth.box.example.com"
PLUGIN = Principal.plugin("dashboard")


@pytest.fixture
def setup(paths, monkeypatch):
    import os
    from boxmunge import plugin_policy
    from tests.api.test_plugin_authorization import consent
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    consent(paths, {"myapp": {"dashboard": "manage"}})
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    paths.project_dir("myapp").mkdir(parents=True)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)
    now = [1000]
    def authorize(principal, params):
        if params.get("project") != "myapp":
            raise VerificationError("Project is outside the installed grant.")
        from boxmunge.api.plugin_grants import PluginGrant
        return PluginGrant(name="dashboard", revision="r1", host="ui.example.com", uid=62000)
    service = Ceremonies(paths, RP, build_registry(), authorize_resource=authorize,
                        clock=lambda: now[0])
    device = Authenticator(-7)
    enrollment = service.enrollment(Principal.operator(), "phone")
    service.complete(enrollment["id"], "enroll", device.response(
        decode(enrollment["publicKey"]["challenge"]), registering=True), token=enrollment["token"])
    return service, device, now


def approve(service, device, *, params=None, counter=2):
    params = params or {"project": "myapp"}
    requested = service.request_approval(PLUGIN, "project.pause", params)
    pending = service.pending(requested["approval_id"], "approve")
    service.complete(pending["id"], "approve", device.response(decode(pending["challenge"]), counter=counter))
    return pending["id"]


def test_approval_bound_to_plugin_action_params_and_plan(setup):
    service, device, now = setup
    identifier = approve(service, device)
    assert service.approved(identifier, PLUGIN, "project.pause", {"project": "myapp"})["payload"]["plan"]["state"]
    for principal, name, params in (
        (Principal.plugin("other"), "project.pause", {"project": "myapp"}),
        (PLUGIN, "project.backup", {"project": "myapp"}),
        (PLUGIN, "project.pause", {"project": "other"}),
    ):
        with pytest.raises(VerificationError, match="another call"):
            service.approved(identifier, principal, name, params)
    now[0] = 1120
    with pytest.raises(VerificationError, match="expired"):
        service.approved(identifier, PLUGIN, "project.pause", {"project": "myapp"})


def test_challenges_are_single_use_and_purpose_bound(setup):
    service, device, _ = setup
    challenge = service.login(nonce_hash="0" * 64)
    assertion = device.response(decode(challenge["publicKey"]["challenge"]), counter=2)
    with pytest.raises(VerificationError, match="purpose"):
        service.complete(challenge["id"], "approve", assertion)
    service.complete(challenge["id"], "login", assertion)
    with pytest.raises(VerificationError, match="already used"):
        service.complete(challenge["id"], "login", assertion)


def test_wrong_origin_consumes_challenge_without_approval(setup):
    service, device, _ = setup
    requested = service.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    record = service.pending(requested["approval_id"], "approve")
    response = device.response(decode(record["challenge"]), counter=2,
                               origin="https://dashboard.box.example.com")
    with pytest.raises(VerificationError, match="origin"):
        service.complete(record["id"], "approve", response)
    with pytest.raises(VerificationError, match="not verified"):
        service.approved(record["id"], PLUGIN, "project.pause", {"project": "myapp"})
    with pytest.raises(VerificationError, match="already used"):
        service.complete(record["id"], "approve", response)


def test_counter_is_persisted_before_approval_state(setup, monkeypatch):
    service, device, _ = setup
    requested = service.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    pending = service.pending(requested["approval_id"], "approve")
    write = service._write
    def checked(records):
        if records[pending["id"]]["status"] == "approved":
            assert service.keys._read()[0]["counter"] == 2
        write(records)
    monkeypatch.setattr(service, "_write", checked)
    service.complete(pending["id"], "approve", device.response(decode(pending["challenge"]), counter=2))


def test_counter_persistence_failure_never_marks_approved(setup, monkeypatch):
    service, device, _ = setup
    requested = service.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    record = service.pending(requested["approval_id"], "approve")
    def failed(*args):
        raise OSError("injected counter write failure")
    monkeypatch.setattr(service.keys, "_write", failed)
    with pytest.raises(OSError, match="counter write"):
        service.complete(record["id"], "approve", device.response(decode(record["challenge"]), counter=2))
    with pytest.raises(VerificationError, match="not verified"):
        service.approved(record["id"], PLUGIN, "project.pause", {"project": "myapp"})


def test_removed_passkey_invalidates_pending_approved_record(setup):
    service, device, _ = setup
    identifier = approve(service, device)
    key = service.keys.listing(Principal.operator())[0]["credential_id"]
    service.keys.remove(Principal.operator(), key)
    with pytest.raises(VerificationError, match="removed"):
        service.approved(identifier, PLUGIN, "project.pause", {"project": "myapp"})


def test_live_resource_grant_is_checked_again(setup):
    service, device, _ = setup
    identifier = approve(service, device)
    def revoked(*args):
        raise VerificationError("Grant revoked")
    service.authorize_resource = revoked
    with pytest.raises(VerificationError, match="revoked"):
        service.approved(identifier, PLUGIN, "project.pause", {"project": "myapp"})


def test_two_simultaneous_assertions_only_one_succeeds(setup):
    service, device, _ = setup
    options = service.login(nonce_hash="0" * 64)
    response = device.response(decode(options["publicKey"]["challenge"]), counter=2)
    def complete(_):
        try:
            service.complete(options["id"], "login", response)
            return True
        except VerificationError:
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(complete, range(2))).count(True) == 1


def test_govern_flags_and_unsupported_plans_cannot_be_approved(setup):
    service, _, _ = setup
    for action, params in (
        ("project.pause", {"project": "myapp", "no_snapshot": True}),
        ("project.recover", {"project": "myapp"}),
        ("project.deploy", {"project": "myapp"}),
    ):
        with pytest.raises((VerificationError, ActionError)):
            service.request_approval(PLUGIN, action, params)


def test_audit_failure_does_not_redeem_a_challenge(setup, monkeypatch):
    from boxmunge.api.audit import AuditError, AuditLog
    service, device, _ = setup
    options = service.login(nonce_hash="0" * 64)
    response = device.response(decode(options["publicKey"]["challenge"]), counter=2)
    def failed(*args):
        raise AuditError("injected audit failure")
    with monkeypatch.context() as patch:
        patch.setattr(AuditLog, "append", failed)
        with pytest.raises(AuditError):
            service.complete(options["id"], "login", response)
    assert not service.pending(options["id"], "login")["used"]
    service.complete(options["id"], "login", response)


def test_ten_thousand_login_starts_do_not_store_state_or_refuse_an_operator(setup):
    service, _, _ = setup
    before = {path.name: path.read_bytes() for path in service.file.parent.iterdir() if path.is_file()}
    for number in range(10000):
        challenge = service.login("ui.example.com", nonce_hash="0" * 64,
                                  address=f"2001:db8:{number:x}::/64")
        assert challenge["publicKey"]["rpId"] == RP
    operator = service.login("ui.example.com", nonce_hash="a" * 64, address="198.51.100.1")
    assert service.pending(operator["id"], "login")["payload"]["nonce_hash"] == "a" * 64
    after = {path.name: path.read_bytes() for path in service.file.parent.iterdir() if path.is_file()}
    assert after == before
    assert not any(record["purpose"] == "login" for record in service._read().values())
    service.enrollment(Principal.operator(), "spare")
    service.request_approval(PLUGIN, "project.pause", {"project": "myapp"})


def test_expired_stateless_login_is_refused(setup):
    service, device, now = setup
    challenge = service.login("ui.example.com", nonce_hash="0" * 64)
    response = device.response(decode(challenge["publicKey"]["challenge"]), counter=2)
    now[0] += 120
    with pytest.raises(VerificationError, match="expired"):
        service.complete(challenge["id"], "login", response)
    assert not service.logins.used_file.exists()


def test_invalid_assertions_do_not_fill_the_used_login_set(setup):
    service, device, _ = setup
    challenge = service.login("ui.example.com", nonce_hash="0" * 64)
    response = device.response(decode(challenge["publicKey"]["challenge"]), counter=2,
                               origin="https://other.example.com")
    for _ in range(3):
        with pytest.raises(VerificationError, match="origin"):
            service.complete(challenge["id"], "login", response)
    assert not service.pending(challenge["id"], "login")["used"]
    assert not service.logins.used_file.exists()
    response = device.response(decode(challenge["publicKey"]["challenge"]), counter=2)
    service.complete(challenge["id"], "login", response)
    assert len(service.logins._used()) == 1


def test_used_logins_are_pruned_after_expiry(setup):
    from boxmunge.api.admission import parse
    service, device, now = setup
    first = service.login("ui.example.com", nonce_hash="0" * 64)
    service.complete(first["id"], "login", device.response(decode(first["publicKey"]["challenge"]), counter=2))
    now[0] += 120
    second = service.login("ui.example.com", nonce_hash="0" * 64)
    service.complete(second["id"], "login", device.response(decode(second["publicKey"]["challenge"]), counter=3))
    saved = parse(service.logins.used_file.read_text())
    assert len(saved["used"]) == 1 and list(saved["used"].values()) == [now[0] + 120]


def test_stateless_login_mac_and_rp_are_checked_before_assertions(setup, monkeypatch):
    from boxmunge.api.login_challenges import Logins
    service, _, _ = setup
    challenge = service.login("ui.example.com", nonce_hash="0" * 64)
    token = challenge["id"]
    def forbidden(*args):
        pytest.fail("untrusted login reached assertion verification")
    monkeypatch.setattr(service.keys, "verify", forbidden)
    body, mac = token.split(".")
    changed = body + "." + ("A" if mac[0] != "A" else "B") + mac[1:]
    for bad in (changed, "x" * 2049, "bad", token + ".suffix"):
        with pytest.raises(VerificationError):
            service.complete(bad, "login", {})
    other_rp = Logins(service.paths, "other.example.com", service.keys, service.clock)
    with pytest.raises(VerificationError):
        other_rp.complete(token, {})


def test_stateless_login_survives_service_restart(setup):
    service, device, now = setup
    challenge = service.login("ui.example.com", nonce_hash="0" * 64)
    restarted = Ceremonies(service.paths, RP, service.registry,
                           authorize_resource=service.authorize_resource, clock=lambda: now[0])
    restarted.complete(challenge["id"], "login", device.response(decode(challenge["publicKey"]["challenge"]), counter=2))
    with pytest.raises(VerificationError, match="already used"):
        service.complete(challenge["id"], "login", {})


@pytest.mark.parametrize("asker, principal, via", [
    (Principal.owner(OWNER, "supervisor", None), OWNER, "supervisor"),
    (Principal.owner(OWNER, "ssh", OWNER_KEY), OWNER, "ssh"),
    (Principal.operator("supervisor"), "operator:supervisor", "supervisor"),
    (Principal.operator("ssh"), "operator:ssh", "ssh"),
])
def test_an_enrollment_keeps_the_route_it_was_asked_through(setup, monkeypatch, asker, principal, via):
    """The owner's id says nothing of the route, so what is stored does."""
    service, _, _ = setup
    added = []
    monkeypatch.setattr(service.keys, "add", lambda who, key, label: added.append(who))
    asked = service.enrollment(asker, "laptop")
    stored = service.pending(asked["id"], "enroll")["payload"]
    assert (stored["principal"], stored["via"], stored["credential"]) == (principal, via, asker.credential)
    service.complete(asked["id"], "enroll", Authenticator(-7).response(
        decode(asked["publicKey"]["challenge"]), registering=True), token=asked["token"])
    assert added == [asker] and added[0].name == via


def test_an_enrollment_asked_through_deploy_is_never_the_supervisors(setup):
    from types import SimpleNamespace
    from boxmunge.api.root_requests import RootRequests
    service, _, _ = setup
    invoker = SimpleNamespace(paths=service.paths, _authorization=SimpleNamespace(ceremonies=service))
    asked = RootRequests(SimpleNamespace(invoker=invoker, worker_uid=1000)).call(
        "operator", {"operation": "enroll", "value": "laptop"}, (1234, 1000, 1000))
    stored = service.pending(asked["id"], "enroll")["payload"]
    assert (stored["principal"], stored["via"]) == ("operator:ssh", "ssh")


def test_an_enrollment_without_a_route_is_not_completed(setup):
    service, _, _ = setup
    asked = service.enrollment(Principal.operator(), "laptop")
    records = service._read()
    payload = records[asked["id"]]["payload"]
    del payload["via"]
    records[asked["id"]]["binding"] = binding(payload)
    service._write(records)
    with pytest.raises(VerificationError, match="run ui enroll over SSH again"):
        service.complete(asked["id"], "enroll", Authenticator(-7).response(
            decode(asked["publicKey"]["challenge"]), registering=True), token=asked["token"])
    assert len(service.keys._read()) == 1
