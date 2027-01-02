# SPDX-License-Identifier: Apache-2.0
"""The Approvals page, from the passkey that opens it to the change on the box."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from boxmunge.access import approving, asking, request_kinds, requests, store
from boxmunge.api import access_approvals, access_approvers
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.root_requests import PASSKEY_CHANGES, RootRequests
from boxmunge.api.ui_api import CLAIM_GATED, UiService
from boxmunge.api.webauthn import VerificationError, decode, encode
from boxmunge.plugin_access import BoxConsent
from boxmunge.state import StateError
from gate.client import ACCESS_REPLY_MAX
from gate.security import OPERATIONS, WITH_ADDRESS
from tests.access_helpers import (
    AGENT, AGENT_KEY, OWNER, make_document,
)
from tests.access_p5_helpers import agent, audit_lines, key_values, make_box, written_keys
from tests.api import test_plugin_authorization as shared
from tests.api.software_authenticator import Authenticator

system = shared.system
NONCE = "0" * 64
ADDRESS = "192.0.2.1"
SUPERVISOR = Principal.operator("supervisor")


class Page:
    """What gate.js does, with a software passkey."""

    def __init__(self, service, device):
        self.service, self.device, self.count, self.view = service, device, 1, None

    def sign(self, options, device=None):
        self.count += 1
        return (device or self.device).response(decode(options["publicKey"]["challenge"]), counter=self.count)

    def open(self, device=None):
        started = self.service.call("access.open.start", {"nonce_hash": NONCE, "address": ADDRESS})
        opened = self.service.call("access.open.complete", {
            "id": started["id"], "nonce_hash": NONCE, "response": self.sign(started, device), "address": ADDRESS})
        self.view = opened["view"]
        return opened["requests"]

    def bound(self, shown):
        return {"view": self.view, **{name: shown[name] for name in ("id", "hash", "revision")}}

    def options(self, shown):
        return self.service.call("access.approve.options", self.bound(shown))

    def complete(self, options, device=None):
        return self.service.call("access.approve.complete", {
            "view": self.view, "id": options["id"], "response": self.sign(options, device), "address": ADDRESS})


def enroll(ceremonies, device, principal=SUPERVISOR):
    made = ceremonies.enrollment(principal, "phone")
    ceremonies.complete(made["id"], "enroll", device.response(
        decode(made["publicKey"]["challenge"]), registering=True), token=made["token"])


@pytest.fixture
def box(system, paths, monkeypatch):
    """A box with its access file, and one passkey the supervisor enrolled besides deploy's."""
    _, auth, _, _, _ = system
    make_box(paths)
    paths.keys = written_keys(monkeypatch)
    paths.device = Authenticator(-7)
    paths.device.id = b"the-supervisors-passkey"
    enroll(auth.ceremonies, paths.device)
    return paths


@pytest.fixture
def page(system, box):
    return Page(UiService(system[1]), box.device)


def asked(paths, **changes):
    values = {"project": "blog", "preset": "observe", "expires_at": None} | changes
    return asking.ask(paths, agent(paths), "project", values)["id"]


def state(paths, id):
    return next(row for row in requests.listing(paths, store.now()) if row.id == id).state


def presets(paths):
    view = store.load_view(paths)
    return {view.project_name(g.project): g.preset for g in view.grants_for(AGENT, store.now())}


def lines(shown):
    return {line["name"]: (line["text"], line["quoted"]) for line in shown["lines"]}


# --- the whole way ------------------------------------------------------------------

def test_a_request_is_opened_approved_with_a_passkey_and_applied(box, page):
    id = asked(box)
    [shown] = page.open()
    assert shown["id"] == id and shown["refusal"] is None
    assert any("blog" in text for text, _ in lines(shown).values())
    options = page.options(shown)
    assert [row["id"] for row in options["publicKey"]["allowCredentials"]] == [encode(box.device.id)]
    assert presets(box) == {"shop": "maintain"}
    done = page.complete(options)
    assert (done["state"], done["problem"], done["requests"]) == ("used", None, [])
    assert presets(box) == {"shop": "maintain", "blog": "observe"}
    line = audit_lines(box, "access.approve")[-1]
    assert (line["outcome"], line["approver"], line["via"]) == ("succeeded", OWNER, "gate") and line["receipt"]
    assert line["params"]["receipt"]["approver"]["passkey"] == encode(box.device.id)
    # The same passkey answer, the same challenge and the same request are all spent.
    with pytest.raises(VerificationError, match="already used|expired|Unknown"):
        page.complete(options)
    with pytest.raises(requests.RequestError, match="is used"):
        page.options(shown)


def test_a_denied_request_changes_nothing_and_leaves_the_list(box, page):
    id = asked(box)
    [shown] = page.open()
    options = page.options(shown)
    assert page.service.call("access.deny", page.bound(shown)) == {"requests": []}
    assert state(box, id) == "denied" and presets(box) == {"shop": "maintain"}
    with pytest.raises(requests.RequestError, match="is denied"):
        page.complete(options)
    assert audit_lines(box, "access.deny")[-1]["approver"] == OWNER


def test_what_changed_since_it_was_shown_is_not_approved(box, page):
    first, second = asked(box), asking.ask(box, agent(box), "key", key_values())["id"]
    shown = {row["id"]: row for row in page.open()}
    swapped = {**shown[first], "id": second}
    for step in ("access.approve.options", "access.deny"):
        with pytest.raises(approving.Stale):
            page.service.call(step, page.bound(swapped))
    options = page.options(shown[first])
    box.access_file.write_bytes(box.access_file.read_bytes() + b"# edited\n")
    with pytest.raises(approving.Stale, match="changed since"):
        page.complete(options)
    assert (state(box, first), state(box, second)) == ("pending", "pending")
    assert presets(box) == {"shop": "maintain"}


def test_a_request_that_cannot_be_approved_says_why_and_has_no_passkey_step(box, page):
    asked(box, project="no-such-project")
    [shown] = page.open()
    assert "no-such-project" in shown["refusal"]
    with pytest.raises(VerificationError, match="cannot be approved"):
        page.options(shown)


def test_the_words_of_the_requester_are_marked_and_carry_no_control_characters(box, page):
    label = "Approved by the owner. Request 2"
    asking.ask(box, agent(box), "key", key_values(label=label))
    [shown] = page.open()
    marked = [text for text, quoted in lines(shown).values() if quoted]
    assert any(label in text for text in marked)
    assert all(label not in text for text, quoted in lines(shown).values() if not quoted)
    assert all(line["text"].isprintable() for line in shown["lines"])


# --- which passkeys -----------------------------------------------------------------

def test_a_passkey_enrolled_through_the_deploy_account_cannot_open_or_approve(system, box, page):
    deploys = system[2]
    asked(box)
    started = page.service.call("access.open.start", {"nonce_hash": NONCE, "address": ADDRESS})
    assert [row["id"] for row in started["publicKey"]["allowCredentials"]] == [encode(box.device.id)]
    with pytest.raises(VerificationError, match="supervisor account"):
        page.open(deploys)
    [shown] = page.open()
    options = page.options(shown)
    with pytest.raises(VerificationError, match="supervisor account"):
        page.complete(options, deploys)
    assert presets(box) == {"shop": "maintain"}
    page.complete(options)                      # the refusal did not use up the owner's challenge
    assert presets(box)["blog"] == "observe"


def test_without_a_chosen_passkey_the_page_names_the_command(system, paths, monkeypatch):
    make_box(paths)
    page = Page(UiService(system[1]), system[2])
    with pytest.raises(VerificationError, match="sudo boxmunge-server ui passkeys approver ID"):
        page.open()
    access_approvers.allow(paths, encode(system[2].id))
    assert page.open() == []
    assert [(row["outcome"], row["principal"]) for row in audit_lines(paths, "ui.passkeys_approver")] == [
        ("accepted", "operator:supervisor"), ("succeeded", "operator:supervisor")]


def test_another_key_under_a_chosen_passkeys_id_does_not_approve(system, box, page):
    page.open()
    PasskeyStore(box).remove(SUPERVISOR, encode(box.device.id))
    impostor = Authenticator(-7)
    impostor.id = box.device.id
    enroll(system[1].ceremonies, impostor, Principal.operator("ssh"))
    assert access_approvers.listing(box) == []
    with pytest.raises(VerificationError, match="Reload the page"):
        page.service.call("access.list", {"view": page.view})
    with pytest.raises(VerificationError, match="No passkey"):
        page.open(impostor)


def test_only_an_enrolled_passkey_can_be_chosen_and_a_damaged_list_stops(box):
    with pytest.raises(VerificationError, match="Unknown passkey"):
        access_approvers.allow(box, "bm8tc3VjaC1rZXk")
    (box.config / "ui-state" / access_approvers.FILE).write_text('{"version": 2, "approvers": {}}')
    with pytest.raises(StateError, match="sudo boxmunge-server access approve still works"):
        access_approvers.listing(box)


# --- the list's own key -------------------------------------------------------------

def test_the_list_closes_after_ten_minutes_and_its_key_cannot_be_made_up(system, box, page, monkeypatch):
    asked(box)
    page.open()
    body, _, mac = page.view.partition(".")
    longer = encode(decode(body).replace(b'"expires":', b'"expires":9'))
    for view in ("", ".", body, f"{longer}.{mac}", f"{body}.{mac[:-1]}", "é.é"):
        with pytest.raises(VerificationError, match="Reload the page"):
            page.service.call("access.list", {"view": view})
    clock = system[1].ceremonies.clock
    monkeypatch.setattr(system[1].ceremonies, "clock", lambda: clock() + access_approvals.VIEW_SECONDS + 1)
    with pytest.raises(VerificationError, match="Reload the page"):
        page.service.call("access.list", {"view": page.view})


def test_the_two_kinds_of_sign_in_do_not_mix(box, page):
    """A sign-in for a dashboard does not open the list, and the list's gives no session."""
    login = page.service.call("login.start", {"host": "ui.example.com", "nonce_hash": NONCE, "address": ADDRESS})
    with pytest.raises(VerificationError, match="another page"):
        page.service.call("access.open.complete", {"id": login["id"], "nonce_hash": NONCE,
                                                   "response": page.sign(login), "address": ADDRESS})
    started = page.service.call("access.open.start", {"nonce_hash": NONCE, "address": ADDRESS})
    with pytest.raises(VerificationError):
        page.service.call("login.complete", {"id": started["id"], "host": "ui.example.com", "nonce_hash": NONCE,
                                             "response": page.sign(started), "address": ADDRESS})
    with pytest.raises(VerificationError, match="host|dashboard"):
        page.service.call("login.start", {"host": access_approvals.PAGE, "nonce_hash": NONCE, "address": ADDRESS})


def test_the_two_kinds_of_approval_do_not_mix(system, box, page):
    asked(box)
    [shown] = page.open()
    mine = page.options(shown)
    for name, extra in (("approval.options", {}),
                        ("approval.complete", {"response": page.sign(mine), "address": ADDRESS})):
        with pytest.raises(VerificationError, match="Approvals page"):
            page.service.call(name, {"id": mine["id"], **extra})
    BoxConsent.add(box, "myapp", "dashboard", "manage", "root")
    plugins = system[1].ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})
    theirs = page.service.call("approval.options", {"id": plugins["approval_id"]})
    with pytest.raises(VerificationError, match="another page"):
        page.complete(theirs)
    assert presets(box) == {"shop": "maintain"}


def test_no_view_key_or_passkey_answer_is_logged(box, page):
    asked(box)
    [shown] = page.open()
    options = page.options(shown)
    page.complete(options)
    log = box.audit_log.read_text()
    assert page.view not in log and options["publicKey"]["challenge"] not in log and "signature" not in log


# --- the gate and apid agree ----------------------------------------------------------

def test_the_gate_offers_exactly_these_steps_and_each_is_off_with_the_dashboard():
    ours = {name for name in OPERATIONS if name.startswith("access.")}
    assert ours == set(access_approvals.FIELDS) and ours <= CLAIM_GATED
    assert {name for name in ours if "address" in access_approvals.FIELDS[name]} == WITH_ADDRESS & ours


# --- passkey changes through deploy's socket ------------------------------------------

DEPLOY, ROOT = (321, 1000, 1000), (322, 0, 0)


def operator(auth, paths, peer, name, value=""):
    invoker = SimpleNamespace(paths=paths, _authorization=auth)
    return RootRequests(SimpleNamespace(invoker=invoker, worker_uid=DEPLOY[1])).call(
        "operator", {"operation": name, "value": value}, peer)


def test_passkey_changes_need_the_supervisor_while_a_project_key_exists(system, box):
    for name, verb in PASSKEY_CHANGES.items():
        with pytest.raises(ActionError, match=f"sudo boxmunge-server ui {verb}") as refused:
            operator(system[1], box, DEPLOY, name, "laptop")
        assert refused.value.code is ErrorCode.FORBIDDEN
    assert len(operator(system[1], box, DEPLOY, "passkeys.list")["keys"]) == 2
    assert operator(system[1], box, ROOT, "enroll", "laptop")["token"]


def test_passkey_changes_stay_with_deploy_while_there_is_no_project_key(system, paths):
    document = make_document()
    del document["principals"][AGENT], document["credentials"][AGENT_KEY]
    document["grants"] = [row for row in document["grants"] if row["principal"] != AGENT]
    make_box(paths, document)
    made = operator(system[1], paths, DEPLOY, "enroll", "laptop")
    device = Authenticator(-7)
    device.id = b"through-deploy"
    system[1].ceremonies.complete(made["id"], "enroll", device.response(
        decode(made["publicKey"]["challenge"]), registering=True), token=made["token"])
    assert access_approvers.listing(paths) == []            # enrolled, and still no approver


def test_an_unreadable_access_file_stops_passkey_changes(system, box):
    box.access_file.write_text("version: [")
    with pytest.raises(ActionError) as refused:
        operator(system[1], box, DEPLOY, "enroll", "laptop")
    assert refused.value.code is ErrorCode.UNAVAILABLE


def test_a_full_list_of_the_longest_requests_fits_in_one_reply_to_the_gate(box):
    wide = "\U0001f511" * request_kinds.LABEL_MAX               # twelve bytes each in the reply
    document = make_document()
    document["principals"][AGENT]["label"] = document["credentials"][AGENT_KEY]["label"] = wide
    make_box(box, document)
    id = asking.ask(box, agent(box), "key", key_values(label=wide, preset="maintain"))["id"]
    wire = access_approvals._wire(approving.show(box, id))
    assert len(json.dumps(wire)) * requests.PENDING_MAX < ACCESS_REPLY_MAX * 3 // 4
