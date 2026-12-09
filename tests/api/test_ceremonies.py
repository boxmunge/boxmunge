# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor

import pytest

from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.actions import build_registry
from boxmunge.api.result import ActionError
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.webauthn import VerificationError, decode
from tests.api.software_authenticator import Authenticator

RP = "auth.box.example.com"
PLUGIN = Principal.plugin("dashboard", Tier.OPERATE)


@pytest.fixture
def setup(paths, monkeypatch):
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    paths.project_dir("myapp").mkdir(parents=True)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)
    now = [1000]
    def authorize(principal, params):
        if params.get("project") != "myapp":
            raise VerificationError("Project is outside the installed grant.")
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
        (Principal.plugin("other", Tier.OPERATE), "project.pause", {"project": "myapp"}),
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


def test_a_few_addresses_cannot_fill_the_shared_login_pool(setup):
    service, _, _ = setup
    for number in range(8):
        identifiers = [service.login("ui.example.com", nonce_hash="0" * 64,
                       address=f"192.0.2.{number + 1}")["id"] for _ in range(12)]
        for identifier in identifiers[:-2]:
            with pytest.raises(VerificationError, match="unknown"):
                service.pending(identifier, "login")
        for identifier in identifiers[-2:]:
            assert service.pending(identifier, "login")
    operator = service.login("ui.example.com", nonce_hash="0" * 64, address="198.51.100.1")
    assert service.pending(operator["id"], "login")
    assert sum(r["purpose"] == "login" for r in service._read().values()) == 17
    service.enrollment(Principal.operator(), "spare")
    service.request_approval(PLUGIN, "project.pause", {"project": "myapp"})


def test_simultaneous_login_starts_keep_the_per_address_bound(setup):
    service, _, _ = setup
    def start(_):
        return service.login("ui.example.com", nonce_hash="0" * 64, address="2001:db8::/64")
    with ThreadPoolExecutor(max_workers=4) as pool:
        issued = list(pool.map(start, range(12)))
    records = service._read()
    assert len([entry for entry in issued if entry["id"] in records]) == 2
