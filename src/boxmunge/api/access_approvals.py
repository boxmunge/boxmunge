# SPDX-License-Identifier: Apache-2.0
"""The gate's Approvals page: see the waiting requests, deny one, approve one.

A passkey opens the list, for ten minutes and for this page only: it gives no
dashboard session. Each approval then needs a passkey of its own. Its challenge
is stored with the request as shown, that request's hash and the access file's
revision, and access.approving checks both again under its lock.

Every step takes only a passkey the supervisor chose (api.access_approvers).
"""
from __future__ import annotations

import hmac

from boxmunge.api import access_approvers
from boxmunge.api.admission import canonical, parse
from boxmunge.api.sessions import nonce_binding
from boxmunge.api.webauthn import VerificationError, decode, encode

FIELDS = {
    "access.open.start": {"nonce_hash", "address"},
    "access.open.complete": {"id", "nonce_hash", "response", "address"},
    "access.list": {"view"},
    "access.deny": {"view", "id", "hash", "revision"},
    "access.approve.options": {"view", "id", "hash", "revision"},
    "access.approve.complete": {"view", "id", "response", "address"},
}
# Stands where a sign-in names its dashboard. No hostname can look like it: it has no dot.
PAGE = "access-approvals"
ACTION = "access.approve"
PRINCIPAL = "gate"
VIEW_SECONDS = 600
APPROVE_SECONDS = 120
VIEW_DOMAIN = b"boxmunge-access-view-v1\0"
AGAIN = "This list was opened too long ago, or its passkey was removed. Reload the page and open it again."


def call(ceremonies, name: str, p: dict) -> dict:
    c = ceremonies
    if name == "access.open.start":
        allowed = _credentials(c)
        started = c.logins.start(PAGE, p["nonce_hash"])
        return {**started, "publicKey": {**started["publicKey"], "allowCredentials": allowed}}
    if name == "access.open.complete":
        return _opened(c, p)
    passkey = _viewer(c, p["view"])
    if name == "access.list":
        return _list(c)
    if name == "access.deny":
        return _deny(c, p, passkey)
    if name == "access.approve.options":
        return _options(c, p)
    if name == "access.approve.complete":
        return _approve(c, p)
    raise AssertionError(name)


def _credentials(c) -> list[dict]:
    approvers = access_approvers.listing(c.paths)
    if not approvers:
        raise VerificationError(access_approvers.NONE)
    return [{"type": "public-key", "id": id} for id in approvers]


def _may_approve(c, credential_id: object) -> None:
    if credential_id not in access_approvers.listing(c.paths):
        raise VerificationError("This passkey may not approve requests for access. Use one the supervisor account "
                                f"chose, or choose this one there: {access_approvers.COMMAND} ID")


# --- opening the list -------------------------------------------------------------

def _opened(c, p) -> dict:
    pending = c.logins.pending(p["id"])["payload"]
    nonce_binding(p["nonce_hash"])
    if pending["host"] != PAGE or not hmac.compare_digest(pending["nonce_hash"], p["nonce_hash"]):
        raise VerificationError("This passkey step belongs to another page. Reload the page and start again.")
    _may_approve(c, p["response"].get("rawId"))
    done = c.logins.complete(p["id"], p["response"])
    body = encode(canonical({"credential": done["credential"], "expires": int(c.clock()) + VIEW_SECONDS}).encode())
    return {"view": f"{body}.{_mac(c, body)}", **_list(c)}


def _mac(c, body: str) -> str:
    return encode(hmac.digest(c.logins.key, VIEW_DOMAIN + body.encode(), "sha256"))


def _viewer(c, view: str) -> str:
    """The passkey that opened the list, while it may approve and the time is not up."""
    body, _, mac = view.partition(".")
    if not body.isascii() or not mac.isascii() or not hmac.compare_digest(_mac(c, body), mac):
        raise VerificationError(AGAIN)
    value = parse(decode(body, maximum=2048).decode())
    if value["expires"] <= c.clock() or value["credential"] not in access_approvers.listing(c.paths):
        raise VerificationError(AGAIN)
    return value["credential"]


# --- the requests -----------------------------------------------------------------

def _list(c) -> dict:
    from boxmunge.access import approving
    approving.settle(c.paths, "gate")
    return {"requests": [_wire(shown) for shown in approving.waiting(c.paths)]}


def _wire(shown) -> dict:
    """One request as plain values. `quoted` marks text its author chose."""
    from boxmunge.access.request_kinds import Quoted
    return {"id": shown.request.id, "hash": shown.hash, "revision": shown.revision, "refusal": shown.refusal,
            "lines": [{"name": name, "text": str(value), "quoted": isinstance(value, Quoted)}
                      for name, value in shown.lines]}


def _as_shown(c, p):
    """The waiting request, when it is still what the page showed."""
    from boxmunge.access import approving
    shown = approving.show(c.paths, p["id"])
    if (shown.hash, shown.revision) != (p["hash"], p["revision"]):
        raise approving.Stale("This request, or who has access on this box, changed since the page was opened. "
                              "Nothing was done. Reload the page and look at it again.")
    return shown


def _deny(c, p, passkey: str) -> dict:
    from boxmunge.access import approving
    _as_shown(c, p)
    approving.deny(c.paths, p["id"], approving.Approver("gate", passkey))
    return _list(c)


def _options(c, p) -> dict:
    shown = _as_shown(c, p)
    if shown.refusal:
        raise VerificationError(f"This request cannot be approved: {shown.refusal}")
    allowed = _credentials(c)
    text = "\n".join(f"{name}: {value}" for name, value in shown.lines)
    record = c._issue("approve", {
        "principal": PRINCIPAL, "action": ACTION,
        "params": {"request": shown.request.asked(), "hash": shown.hash, "revision": shown.revision},
        "plan": {"text": text}}, APPROVE_SECONDS)
    return {"id": record["id"], "publicKey": {
        "challenge": record["challenge"], "rpId": c.rp_id, "userVerification": "required",
        "timeout": APPROVE_SECONDS * 1000,
        "allowCredentials": allowed}}


def _approve(c, p) -> dict:
    from boxmunge.access import approving
    payload = c.pending(p["id"], "approve")["payload"]
    if payload["action"] != ACTION or payload["principal"] != PRINCIPAL:
        raise VerificationError("This passkey step belongs to another page. Reload the page and start again.")
    _may_approve(c, p["response"].get("rawId"))
    done = c.complete(p["id"], "approve", p["response"])
    params = payload["params"]
    request, problem = approving.approve(
        c.paths, params["request"]["id"], approving.Approver("gate", done["credential"]),
        hash=params["hash"], revision=params["revision"])
    return {"id": request.id, "state": request.state, "problem": problem, **_list(c)}

