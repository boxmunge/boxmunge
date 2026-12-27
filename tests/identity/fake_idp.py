# SPDX-License-Identifier: Apache-2.0
"""An in-memory identity service speaking contract v2 on the admin socket.

Built from the vendored schemas and strict in both directions:
- every request is validated against the request envelope and the op's args
  schema, and a failure is refused with the §6.3 code and a JSON Pointer;
- every response it produces is validated against the response envelope and
  the op's result schema before it is returned. A fake that drifts from the
  contract fails the test that used it (`FakeContractDrift`).

Use it as an `AdminClient` transport: `AdminClient(FakeIdp())`.

Fault hooks, for tests of the client's own checks:
- `corrupt[op] = fn(result) -> result` rewrites a result AFTER validation
  (null-when-ready, an extra secret, a secret for another label...);
- `refuse_next[op] = (code, field, message, fix)` refuses the next call;
- `before[op] = fn(fake, args)` runs before the op (another apply landing first);
- `lose_response.add(op)` applies the op, then raises as a lost answer would.
Calls are recorded in `calls` as (op, args) for assertions.

Test-side helpers: `add_user`, `place_snapshot` (an offline restore), `set_state`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import secrets
import socket
from dataclasses import asdict
from datetime import datetime, timedelta, timezone

from boxmunge.identity import contract_schema as cs

from tests.identity.fake_idp_apply import Realm, Refuse, apply, asset_put, brand_images

_CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
VERSION = "0.1.0"
SET_ASIDE = "start_up_failed"


class FakeContractDrift(AssertionError):
    """The fake produced a response the vendored contract forbids."""


def _ulid() -> str:
    first = _CROCKFORD[secrets.randbelow(8)]
    return first + "".join(_CROCKFORD[secrets.randbelow(32)] for _ in range(25))


class FakeIdp:
    def __init__(self, clock: datetime | None = None):
        self.clock = clock or datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
        self.realms: dict[str, Realm] = {}
        self.tombstones: dict[str, str] = {}
        self.retired: dict[str, Realm] = {}       # a tombstoned realm keeps its journal (contract §6.9)
        self.instance_journal: list[dict] = []
        self.exports: dict[str, dict] = {}       # export file name -> payload
        self.snapshots: dict[str, Realm] = {}    # snapshot file -> realm copy
        self.signer = "ok"
        self.store_schema = 4                    # the schema this image writes (an upgrade raises it)
        self.contract_23 = False                 # answers as a contract 2.3 image does
        self.starting = 0                        # seconds of start-up work left after the socket answers
        self.released: set[str] = set()          # set-aside realms that realm.retry_start_up let go
        self.corrupt: dict = {}
        self.refuse_next: dict = {}
        self.before: dict = {}
        self.lose_response: set[str] = set()
        self.calls: list[tuple[str, dict]] = []

    # ---- helpers the op handlers use -------------------------------------
    def now(self) -> str:
        return self.clock.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, seconds: int) -> None:
        self.clock += timedelta(seconds=seconds)

    def later(self, seconds: int) -> str:
        return (self.clock + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def new_id(self, prefix: str = "") -> str:
        return prefix + _ulid()

    def new_keys(self) -> dict:
        kid = lambda: secrets.token_urlsafe(32)  # noqa: E731 - 43 base64url chars
        return {"active_kid": kid(), "next_kid": kid(), "active_since": self.now()}

    @staticmethod
    def applied_config(realm: Realm) -> dict:
        return copy.deepcopy({"clients": realm.clients, "roles": realm.roles, "brand": realm.brand,
                              "revision": realm.revision})

    @staticmethod
    def config_json(realm: Realm) -> dict:
        """The realm's configuration as plain JSON, for a realm.applied journal line (no secrets)."""
        clients = [{k: v for k, v in asdict(c).items() if "secret" not in k and k not in ("previous_valid_until", "rotated_at")}
                   for c in realm.clients.values()]
        return {"clients": clients, "roles": copy.deepcopy(realm.roles), "brand": copy.deepcopy(realm.brand)}

    def epoch(self) -> int:
        return int(self.clock.timestamp())

    def journal(self, realm: Realm, event: str, subject: dict) -> dict:
        """Append one contract 9.5 journal line (schema-valid, canonically hashed) to the realm."""
        prev = realm.journal[-1]["hash"] if realm.journal else "0" * 64
        line = {"jv": 1, "seq": len(realm.journal) + 1, "at": self.epoch(), "origin": "admin",
                "realm_id": realm.realm_id, "event": event, "subject": subject,
                "actor": {"kind": "system"}, "details": {}, "prev": prev}
        line["hash"] = line_hash(prev, line)
        realm.journal.append(line)
        return line

    @staticmethod
    def assigned(realm: Realm, role: str) -> int:
        return sum(1 for u in realm.users if role in u["roles"])

    def rotate_secret(self, client, revoke_previous: bool) -> None:
        if client.secret and not revoke_previous:
            client.previous_secret, client.previous_valid_until = client.secret, self.later(3600)
        else:
            client.previous_secret = client.previous_valid_until = None
        client.secret = "nbmcs_" + secrets.token_urlsafe(32)
        client.rotated_at = self.now()

    def realm_or_refuse(self, slug: str) -> Realm:
        if slug in self.tombstones:
            raise Refuse("realm_tombstoned", "/args/realm", f"Realm {slug} was retired.", "Choose another realm.")
        realm = self.realms.get(slug)
        if realm is None:
            raise Refuse("realm_not_found", "/args/realm", f"Realm {slug} doesn't exist.", "Check the realm name.")
        return realm

    def ready_realm(self, slug: str) -> Realm:
        realm = self.realm_or_refuse(slug)
        if realm.state != "ready":
            raise Refuse("realm_not_ready", "/args/realm", f"Realm {slug} is {realm.state}.",
                         "Finalise the restore first.")
        return realm

    # ---- test-side helpers -----------------------------------------------
    def add_user(self, slug: str, roles=(), realm_admin=False, passkeys=1, state="active", name="Sam") -> str:
        realm = self.realms[slug]
        uid = _ulid()
        realm.users.append({"user_id": uid, "display_name": name, "state": state, "roles": list(roles),
                            "realm_admin": realm_admin, "passkeys": passkeys, "last_sign_in_at": None,
                            "created_at": self.now()})
        self.journal(realm, "user.created", {"user_id": uid})
        return uid

    def start_up_work(self, monkeypatch, seconds: int) -> list[float]:
        """The service answers, with `seconds` of start-up work left; what waits for it passes
        them at once (returned: each sleep)."""
        from boxmunge.identity import idp_starting
        self.starting, slept = seconds, []

        def sleep(s):
            slept.append(s)
            self.starting = max(0, self.starting - s)
        monkeypatch.setattr(idp_starting, "sleep", sleep)
        monkeypatch.setattr(idp_starting, "clock", lambda: float(sum(slept)))
        return slept

    def set_state(self, slug: str, state: str) -> None:
        self.realms[slug].state = state

    def place_snapshot(self, file: str) -> None:
        """Stop, place a snapshot, start: the realm comes back awaiting finalise (a set-aside
        one stays set aside, and takes its finalise all the same)."""
        snap = copy.deepcopy(self.snapshots[file])
        live = self.realms.get(snap.slug)
        snap.journal = copy.deepcopy(live.journal) if live else []
        snap.state = SET_ASIDE if live and live.state == SET_ASIDE else "awaiting_finalise"
        self.realms[snap.slug] = snap

    # ---- transport --------------------------------------------------------
    def exchange(self, line: bytes, timeout: float) -> bytes:
        response = self.handle_line(line)
        return json.dumps(response, separators=(",", ":")).encode() + b"\n"

    def handle_line(self, line: bytes) -> dict:
        if len(line) > cs_max_line():
            return self._refusal(None, "request_too_large", None, "The request is too large.", "Send less.")
        try:
            request = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._refusal(None, "bad_json", None, "The line isn't JSON.", "Send one JSON object per line.")
        if not isinstance(request, dict):
            return self._refusal(None, "bad_json", None, "The line isn't a JSON object.", "Send a JSON object.")
        req_id = request.get("id") if isinstance(request.get("id"), str) and 0 < len(request["id"]) <= 64 else None
        if request.get("v") != 1:
            return self._refusal(req_id, "unsupported_version", "/v", "Only version 1 is supported.", "Send v: 1.")
        op = request.get("op")
        if op not in cs.op_names():
            return self._refusal(req_id, "unknown_op", "/op", f"{op!r} isn't an op.", "Use a contract v2 op.")
        bad = cs.validate(request, "envelope.request.json")
        if bad:
            v = bad[0]
            return self._refusal(req_id, cs.refusal_code(v), v.pointer, f"{v.pointer} {v.message}.",
                                 "Correct the request to match contract v2.")
        if self.contract_23 and op == "restore.finalise" and "expected_instance_head" in request["args"]:
            return self._refusal(req_id, "unknown_field", "/args/expected_instance_head",
                                 "expected_instance_head isn't a field of restore.finalise.", "Remove it.")
        return self._run(req_id, op, request["args"])

    def _run(self, req_id: str, op: str, args: dict) -> dict:
        self.calls.append((op, copy.deepcopy(args)))
        if op in self.before:
            self.before.pop(op)(self, args)
        if op in self.refuse_next:
            code, field, message, fix = self.refuse_next.pop(op)
            return self._refusal(req_id, code, field, message, fix)
        if self.starting and op not in ("ping", "health", "realm.status", "realm.list"):
            return self._refusal(req_id, "admin_starting", None, "The service is finishing its start-up work. "
                                 "Nothing was changed.", "Retry once the realms no longer report starting.")
        alone = self.realms.get(args.get("realm"))
        if alone is not None and alone.state == "starting" and op != "realm.status":
            return self._refusal(req_id, "admin_starting", "/args/realm", f"Realm {alone.slug}'s store could not be "
                                 "checked. Nothing was changed.", "Retry in a moment.")
        if alone is not None and alone.state == SET_ASIDE and op not in ("realm.status", "realm.tombstone",
                                                                         "restore.finalise"):
            return self._refusal(req_id, "realm_not_ready", "/args/realm", f"Realm {alone.slug} was set aside at "
                                 "start-up.", "Run realm.retry_start_up, then restart admin.")
        saved = copy.deepcopy((self.realms, self.tombstones))
        try:
            result = getattr(self, "op_" + op.replace(".", "_"))(args)
        except Refuse as r:
            self.realms, self.tombstones = saved     # a refused op changes nothing
            return self._refusal(req_id, r.code, r.field, r.message, r.fix)
        bad = cs.validate(result, cs.result_schema(op))
        if bad:
            raise FakeContractDrift(f"fake {op} result {bad[0].pointer} {bad[0].message}")
        if op in self.lose_response:
            self.lose_response.discard(op)
            raise socket.timeout(f"lost response to {op}")
        if op in self.corrupt:
            result = self.corrupt.pop(op)(copy.deepcopy(result))
        return {"v": 1, "id": req_id, "ok": True, "result": result}

    def _refusal(self, req_id, code, field, message, fix) -> dict:
        response = {"v": 1, "id": req_id, "ok": False,
                    "error": {"code": code, "field": field, "message": message, "fix": fix}}
        bad = cs.validate(response, "envelope.response.json")
        if bad:
            raise FakeContractDrift(f"fake refusal {bad[0].pointer} {bad[0].message}")
        return response

    # ---- ops ----------------------------------------------------------------
    def op_ping(self, args):
        return {"pong": True}

    def op_realm_apply(self, args):
        return apply(self, args)

    def op_asset_put(self, args):
        return asset_put(self, args)

    def _state(self, r: Realm) -> dict:
        """As the service sends it: the reason is always there, and null unless the realm is starting."""
        state = "starting" if self.starting else r.state
        why = "admin_starting" if self.starting else "store_not_read_in_time"
        return {"state": state, "starting_reason": why if state == "starting" else None}

    def op_realm_status(self, args):
        r = self.realm_or_refuse(args["realm"])
        base = {"realm_id": r.realm_id, "realm": r.slug, "issuer": f"https://{r.auth_host}/r/{r.slug}",
                "auth_host": r.auth_host, **self._state(r)}
        admins = [u for u in r.users if u["realm_admin"] and u["state"] == "active"]
        return {**base, "display_name": r.display_name, "revision": r.revision, "session": dict(r.session),
                "brand": copy.deepcopy(r.brand),
                "brand_assets_missing": sorted(brand_images(r.brand) - set(r.assets)),
                "roles": [{"name": n, "state": v["state"], "disabled_at": v["disabled_at"],
                           "assigned_users": self.assigned(r, n)} for n, v in sorted(r.roles.items())],
                "clients": [{"label": c.label, "client_id": c.client_id,
                             "redirect_uris": list(c.redirect_uris),
                             "post_logout_redirect_uris": list(c.post_logout_redirect_uris),
                             "allowed_roles": list(c.allowed_roles), "gate_routes": copy.deepcopy(c.gate_routes),
                             "has_secret": c.secret is not None, "secret_rotated_at": c.rotated_at,
                             "previous_secret_valid_until": c.previous_valid_until}
                            for c in sorted(r.clients.values(), key=lambda c: c.label)],
                "users": {"active": sum(u["state"] == "active" for u in r.users),
                          "disabled": sum(u["state"] == "disabled" for u in r.users), "invited": len(r.invites)},
                "realm_admins": len(admins), "realm_admins_signable": sum(u["passkeys"] > 0 for u in admins),
                "keys": dict(r.keys), "created_at": r.created_at, "finalised_at": r.finalised_at,
                **({"display_name": None, "revision": None, "clients": None} if r.state == SET_ASIDE else {})}

    def op_realm_list(self, args):
        return {"realms": [{"realm_id": r.realm_id, "realm": r.slug, "auth_host": r.auth_host,
                            "display_name": r.display_name, **self._state(r),
                            "revision": r.revision,
                            "clients": len(r.clients), "users_active": sum(u["state"] == "active" for u in r.users),
                            **(dict.fromkeys(("display_name", "revision", "clients", "users_active"))
                               if r.state == SET_ASIDE else {})}
                           for r in sorted(self.realms.values(), key=lambda r: r.slug)]}

    def op_realm_retry_start_up(self, args):
        """Takes effect at the next start of admin (`restarted`)."""
        self.released = {r.slug for r in self.realms.values() if r.state == SET_ASIDE}
        return {"retried": sorted(self.realms[slug].realm_id for slug in self.released)}

    def restarted(self) -> None:
        """Admin was started again: the realms let go before that come back."""
        for slug in self.released:
            self.set_state(slug, "ready")
        self.released = set()

    def op_realm_prune(self, args):
        r = self.ready_realm(args["realm"])
        names = args.get("roles")
        if names == []:
            raise Refuse("invalid_value", "/args/roles", "roles is empty.", "Omit roles to purge every disabled role.")
        if r.journal and self.epoch() < r.journal[-1]["at"]:
            raise Refuse("conflict", "/args/realm", "The clock reads earlier than the last journal entry.",
                         "Fix the system clock, then prune again.")
        names = names if names is not None else [n for n, v in r.roles.items() if v["state"] == "disabled"]
        purged = []
        for i, name in enumerate(names):
            if r.roles.get(name, {}).get("state") != "disabled":
                raise Refuse("conflict", f"/args/roles/{i}", f"Role {name} isn't disabled.", "Retire it first.")
            removed = self.assigned(r, name)
            for u in r.users:
                u["roles"] = [x for x in u["roles"] if x != name]
            del r.roles[name]
            purged.append({"name": name, "assignments_removed": removed})
        if purged:
            r.revision += 1
            for item in purged:
                self.journal(r, "role.purged", {"role": item["name"]})
        return {"purged": purged, "revision": r.revision}

    def op_realm_tombstone(self, args):
        r = self.realm_or_refuse(args["realm"])
        if args["confirm"] != r.slug:
            raise Refuse("invalid_value", "/args/confirm", "confirm doesn't equal the realm.", "Type the realm name.")
        self.tombstones[r.slug] = r.realm_id
        self.retired[r.slug] = self.realms.pop(r.slug)
        self.instance_journal.append({"event": "realm.tombstoned", "realm": r.slug, "realm_id": r.realm_id,
                                      "at": self.epoch()})
        return {"realm_id": r.realm_id, "tombstoned_at": self.now()}

    def op_client_rotate(self, args):
        r = self.ready_realm(args["realm"])
        c = r.clients.get(args["label"])
        if c is None or not c.redirect_uris:
            raise Refuse("conflict", "/args/label", f"Client {args['label']} has no secret to rotate.",
                         "Name a client with redirect URIs.")
        self.rotate_secret(c, args.get("revoke_previous", False))
        return {"label": c.label, "client_id": c.client_id, "client_secret": c.secret,
                "previous_secret_valid_until": c.previous_valid_until,
                "families_revoked": 3 if args.get("revoke_families") else 0}

    def op_invite_create(self, args):
        r = self.ready_realm(args["realm"])
        for i, role in enumerate(args.get("roles", [])):
            if r.roles.get(role, {}).get("state") != "active":
                raise Refuse("invalid_value", f"/args/roles/{i}", f"Role {role} isn't active.", "Declare it first.")
        return self._invite(r, args.get("roles", []), args.get("realm_admin", False), args.get("ttl_seconds", 259200))

    def _invite(self, r: Realm, roles, realm_admin, ttl, for_user=None) -> dict:
        inv = {"invite_id": self.new_id("inv_"), "roles": list(roles), "realm_admin": realm_admin,
               "expires_at": self.later(ttl), "for_user_id": for_user}
        r.invites.append(inv)
        url = f"https://{r.auth_host}/r/{r.slug}/invite#nbmiv_{secrets.token_urlsafe(32)}"
        return {"invite_id": inv["invite_id"], "url": url, "expires_at": inv["expires_at"]}

    def op_member_list(self, args):
        r = self.ready_realm(args["realm"])
        return {"members": copy.deepcopy(r.users), "pending_invites": copy.deepcopy(r.invites)}

    def _user(self, r: Realm, uid: str) -> dict:
        for u in r.users:
            if u["user_id"] == uid:
                return u
        raise Refuse("invalid_value", "/args/user_id", f"Realm {r.slug} has no user {uid}.", "List members first.")

    def op_member_disable(self, args):
        r = self.ready_realm(args["realm"])
        u = self._user(r, args["user_id"])
        active_admins = [x for x in r.users if x["realm_admin"] and x["state"] == "active"]
        if u["realm_admin"] and u["state"] == "active" and len(active_admins) == 1:
            raise Refuse("conflict", "/args/user_id", "This is the last active realm admin.", "Invite another admin first.")
        voided = [i for i in r.invites if i["for_user_id"] == u["user_id"]]
        r.invites = [i for i in r.invites if i not in voided]
        u["state"] = "disabled"
        self.journal(r, "user.disabled", {"user_id": u["user_id"]})
        return {"user_id": u["user_id"], "state": "disabled", "sessions_ended": 1, "families_revoked": 1,
                "invites_voided": len(voided)}

    def op_member_enable(self, args):
        r = self.ready_realm(args["realm"])
        u = self._user(r, args["user_id"])
        u["state"] = "active"
        self.journal(r, "user.enabled", {"user_id": u["user_id"]})
        return {"user_id": u["user_id"], "state": "active", "sessions_ended": 0, "families_revoked": 0,
                "invites_voided": 0}

    def op_member_reinvite(self, args):
        r = self.ready_realm(args["realm"])
        u = self._user(r, args["user_id"])
        if u["state"] != "active":
            raise Refuse("conflict", "/args/user_id", f"{u['display_name']} is disabled.", "Enable them first.")
        signable = [x for x in r.users if x["realm_admin"] and x["state"] == "active" and x["passkeys"] > 0]
        if u in signable and len(signable) == 1:
            raise Refuse("conflict", "/args/user_id", "This is the last signable realm admin.",
                         "Invite another admin first.")
        removed, u["passkeys"] = u["passkeys"], 0
        out = self._invite(r, u["roles"], u["realm_admin"], args.get("ttl_seconds", 259200), u["user_id"])
        return {**out, "passkeys_removed": removed, "sessions_ended": 1, "families_revoked": 0}

    def op_keys_rotate(self, args):
        r = self.ready_realm(args["realm"])
        old = r.keys["active_kid"]
        r.keys = {"active_kid": r.keys["next_kid"], "next_kid": secrets.token_urlsafe(32), "active_since": self.now()}
        return {"active_kid": r.keys["active_kid"], "next_kid": r.keys["next_kid"],
                "retiring_kid": None if args.get("retire_previous_now") else old}

    def op_export_snapshot(self, args):
        r = self.realm_or_refuse(args["realm"])
        if r.state in ("store_too_new", "store_not_migrated", "journal_too_new"):
            raise Refuse("realm_not_ready", "/args/realm", f"Realm {r.slug} is {r.state}.", "Upgrade the identity service.")
        file = f"{r.realm_id}-{self.clock.strftime('%Y%m%dT%H%M%SZ')}.sqlite"
        self.snapshots[file] = copy.deepcopy(r)
        body = os.urandom(32)
        result = {"file": file, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                  "realm_id": r.realm_id, "realm": r.slug, "store_schema": self.store_schema, "taken_at": self.now()}
        if r.state == "awaiting_finalise":      # the copy attests nothing, and nothing is journaled
            return {**result, "journal_head": {"seq": 0, "hash": "0" * 64}}
        head = r.journal[-1] if r.journal else {"seq": 0, "hash": "0" * 64}
        entry = self.journal(r, "snapshot.taken", {"generation_sha256": hashlib.sha256(body).hexdigest(),
                                                   "head": {"seq": head["seq"], "hash": head["hash"]}})
        result["journal_head"] = {"seq": head["seq"], "hash": head["hash"]}
        return result if self.contract_23 else {**result, "taken_seq": entry["seq"]}

    def op_journal_export(self, args):
        stamp = self.clock.strftime("%Y%m%dT%H%M%SZ")
        files = [{"file": f"journal-instance-{stamp}.jsonl", "journal": "instance",
                  "last_seq": len(self.instance_journal), "last_hash": "0" * 64}]
        for r in sorted([*self.realms.values(), *self.retired.values()], key=lambda r: r.slug):
            last = r.journal[-1] if r.journal else {"seq": 0, "hash": "0" * 64}
            files.append({"file": f"journal-{r.realm_id}-{stamp}.jsonl", "journal": r.realm_id,
                          "last_seq": last["seq"], "last_hash": last["hash"]})
        for f in files:
            body = json.dumps(f).encode()
            f.update(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body))
        return {"files": files}

    def op_audit_export(self, args):
        self.ready_realm(args["realm"])
        return {"file": None, "first_seq": None, "last_seq": None, "records": 0, "more": False}

    def op_restore_finalise(self, args):
        r = self.realm_or_refuse(args["realm"])
        if r.state == "ready":
            raise Refuse("conflict", "/args/realm", f"Realm {r.slug} isn't waiting for a restore to be finalised.",
                         "Nothing to do.")
        if r.state not in ("awaiting_finalise", SET_ASIDE):
            raise Refuse("realm_not_ready", "/args/realm", f"Realm {r.slug} is {r.state}.", "Upgrade the identity service.")
        head = args.get("expected_journal_head")
        if head and not any(e["seq"] == head["seq"] and e["hash"] == head["hash"] for e in r.journal) \
                and not (head["seq"] == 0 and head["hash"] == "0" * 64):
            raise Refuse("conflict", "/args/expected_journal_head",
                         f"The revocation journal for {r.slug} doesn't match the last off-box copy at entry {head['seq']}.",
                         "Put back the newest off-box copy of the journal.")
        has_config = any(e["event"] == "realm.applied" for e in r.journal)
        if not r.journal and not args.get("accept_journal_gap"):
            raise Refuse("conflict", "/args/accept_journal_gap", f"The journal for {r.slug} is missing.",
                         "Put back the newest off-box copy of the journal, or run finalise with accept_journal_gap.")
        invalidated = sum(1 for c in r.clients.values() if c.secret)
        for c in r.clients.values():
            c.secret = c.previous_secret = c.previous_valid_until = None
        if not has_config:
            r.clients, r.brand = {}, {}
        r.state, r.finalised_at = "ready", self.now()
        r.revision += 1
        r.keys = self.new_keys()
        self.journal(r, "realm.applied", {"revision": r.revision, "config": self.config_json(r)})
        admins = [u for u in r.users if u["realm_admin"] and u["state"] == "active" and u["passkeys"] > 0]
        return {"realm_id": r.realm_id, "restore_epoch": self.now(),
                "journal": "complete" if r.journal[:-1] else "missing",
                "journal_entries_replayed": len(r.journal) - 1, "journal_entries_skipped": 0,
                "journal_entries_rejected": 0, "revision": r.revision,
                "configuration": "journal" if has_config else "requires_apply",
                "users_disabled_by_replay": 0, "passkeys_removed_by_replay": 0, "clients_removed_by_replay": 0,
                "users_joined_after_snapshot": 0, "passkeys_added_after_snapshot": 0, "sessions_ended": 0,
                "secrets_invalidated": invalidated, "keys_retired": 2, "realm_admins_signable": len(admins),
                "brand_assets_missing": sorted(brand_images(r.brand) - set(r.assets)),
                "active_kid": r.keys["active_kid"]}

    def op_health(self, args):
        rows = []
        for r in sorted(self.realms.values(), key=lambda r: r.slug):
            ready = r.state == "ready" and not self.starting
            counted = r.state in ("ready", "awaiting_finalise")   # the service read the store, so it can count
            warnings = []
            if ready and not any(u["realm_admin"] and u["state"] == "active" and u["passkeys"] for u in r.users):
                warnings.append({"code": "no_signable_admin", "message": f"Realm {r.slug} has no admin who can sign in."})
            if brand_images(r.brand) - set(r.assets):
                warnings.append({"code": "brand_asset_missing", "message": f"Realm {r.slug} misses a brand image."})
            if r.state == SET_ASIDE:
                warnings.append({"code": "realm_start_up_failed", "message": "Admin stopped twice at step migrate."})
            if r.state == "starting" and not self.starting:
                warnings.append({"code": "store_unsettled", "message": "The realm's store could not be checked: its main "
                                 f"file {r.realm_id}.sqlite could not be read steadily for 500 ms."})
            last = r.journal[-1] if r.journal else None
            rows.append({"realm": r.slug, "realm_id": r.realm_id, "state": "starting" if self.starting else r.state,
                         "store_schema": self.store_schema if ready else None, "active_kid": r.keys["active_kid"] if ready else None,
                         "journal_last_seq": last["seq"] if last else 0, "journal_last_at": _iso(last["at"]) if last else None,
                         "journal_pending": 0 if counted else None, "journal_head_ok": True, "keys_consistent": True,
                         "warnings": warnings, "key_rotation_due_at": self.later(86400 * 90) if ready else None})
        return {"version": VERSION, "contract": 2, "store_schema": self.store_schema, "signer": self.signer,
                "journal_writable": True, "realms": rows, "warnings": [{
                    "code": "admin_starting", "message": "The start-up work isn't finished."}] if self.starting else []}


def line_hash(prev: str, line: dict) -> str:
    """Contract 9.5: sha256(prev bytes || canonical JSON of the line without its hash)."""
    body = json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(bytes.fromhex(prev) + body).hexdigest()


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cs_max_line() -> int:
    from boxmunge.identity.admin_client import MAX_LINE
    return MAX_LINE
