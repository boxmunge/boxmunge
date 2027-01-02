# SPDX-License-Identifier: Apache-2.0
"""Narrow gate socket API. The gate cannot invoke platform actions."""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone

from boxmunge.api import access_approvals
from boxmunge.api.admission import parse
from boxmunge.api.plan_text import describe as plan_text
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp, ok_body
from boxmunge.api.timefmt import format_utc
from boxmunge.api.webauthn import REASONS, ChallengeExpired, ClaimOff, VerificationError
from boxmunge.state import StateError


# Everything but appearance is refused while the dashboard is switched off
# (ui_claim): sign-in, sessions, enrollment, approvals and status screens.
CLAIM_GATED = frozenset({"login.start", "login.complete", "session.exchange", "session.check",
                         "enroll.options", "enroll.complete", "approval.options",
                         "approval.complete", "wall.exchange", "wall.check", *access_approvals.FIELDS})
# A UI state file apid cannot trust or read: the gate shows only this plain text.
STATE_REFUSAL = ("The dashboard's private UI state cannot be read. "
                 "Inspect config/ui-state as supervisor over SSH.")


class UiService:
    def __init__(self, authorization):
        self.auth = authorization
        self.ceremonies, self.sessions = authorization.ceremonies, authorization.sessions
        self.audit = AuditLog(authorization.paths.audit_log, create=False)

    def host_plugin(self, host):
        for grant in self.auth.grants.read().values():
            if grant.host == host:
                return grant.name
        raise VerificationError("Unknown UI host. Ask the operator to inspect plugin list over SSH.")

    def call(self, name: str, params: dict) -> dict:
        fields = {
            "appearance.get": set(),
            "wall.exchange": {"host", "code", "address"}, "wall.check": {"host", "session", "address"},
            "login.start": {"host", "nonce_hash", "address"}, "login.complete": {"host", "id", "response", "address", "nonce_hash"},
            "session.exchange": {"host", "code", "nonce_hash"}, "session.check": {"host", "session"},
            "session.logout": {"session"}, "enroll.options": {"id", "token"},
            "enroll.complete": {"id", "token", "response"}, "approval.options": {"id"},
            "approval.complete": {"id", "response", "address"}, **access_approvals.FIELDS,
        }
        if name not in fields or not isinstance(params, dict) or set(params) != fields[name]:
            raise ActionError(ErrorCode.INVALID_PARAMS, "Unknown gate request or fields. Use the gate's current static pages.")
        if any(not isinstance(value, dict) if key == "response" else
               type(value) is not int if key == "count" else
               not isinstance(value, str) or len(value) > 2048 for key, value in params.items()):
            raise ActionError(ErrorCode.INVALID_PARAMS, "Invalid gate request values. Reload this page and start again.")
        if "host" in params:
            self.host_plugin(params["host"])
        if name in CLAIM_GATED:
            from boxmunge import ui_claim
            if ui_claim.is_off(self.auth.paths):
                if name.startswith("wall."):
                    # Retryable, and the gate keeps the screen's pairing for `ui enable`.
                    raise ActionError(ErrorCode.UNAVAILABLE, ui_claim.screen_refusal())
                raise ClaimOff(ui_claim.refusal(self.auth.paths))
        identifier = params.get("id")
        if name in ("login.complete", "access.open.complete"):
            identifier = hashlib.sha256(identifier.encode()).hexdigest()
        metadata = {"operation": name, "id": identifier, "host": params.get("host")}
        # Do not log cookies, codes, enrollment tokens, assertions or proofs.
        action = "ui." + name.replace(".", "_")
        quiet = name in ("session.check", "session.exchange", "appearance.get", "wall.check", "wall.exchange")
        if not quiet:
            self.audit.append(audit_record("gate", action, "accepted", params=metadata))
        try:
            result = self._call(name, params)
        except BaseException as exc:
            from boxmunge.api.passkeys import PasskeyFailed
            if isinstance(exc, PasskeyFailed):
                from boxmunge.api.login_alerts import failed
                failed(self.auth.paths, params.get("address", "unknown"))
            if not quiet:
                if name == "login.complete":
                    # Fixed code from the exception type; never from its text or the request.
                    metadata = {**metadata, "reason": exc.reason if isinstance(exc, VerificationError) and exc.reason in REASONS else "other"}
                outcome(self.audit, self.auth.paths, "gate", action, "failed", metadata)
            raise
        if name not in ("session.check", "appearance.get", "wall.check", "wall.exchange"):
            outcome(self.audit, self.auth.paths, "gate", action, "succeeded", metadata)
        return result

    def _call(self, name, p):
        if name == "appearance.get":
            from boxmunge.api.appearance import read
            return read(self.auth.paths)
        if name in ('wall.check', 'wall.exchange'):
            from boxmunge.api.wall_sessions import WallSessions
            walls = WallSessions.live(self.auth.paths, actor="gate")
            if name == 'wall.exchange':
                return {'session': walls.exchange(p['code'], p['host'], p['address'])}
            record = walls.check(p['session'], p['host'], p['address'])
            return {'layout': record['layout'], 'project': record['project'], 'plugin': record['plugin'],
                    'expires': format_utc(datetime.fromtimestamp(record['expires'], timezone.utc))}
        c = self.ceremonies
        if name in access_approvals.FIELDS:
            return access_approvals.call(c, name, p)
        if name == "login.start":
            return c.login(p["host"], nonce_hash=p["nonce_hash"], address=p["address"])
        if name == "login.complete":
            pending = c.pending(p["id"], "login")
            from boxmunge.api.sessions import nonce_binding
            nonce_binding(p["nonce_hash"])
            if (pending["payload"]["host"] != p["host"] or
                    not hmac.compare_digest(pending["payload"]["nonce_hash"], p["nonce_hash"])):
                raise VerificationError("Login belongs to another UI host. Start again here.")
            result = c.complete(p["id"], "login", p["response"])
            # A real passkey sign-in claims the dashboard (ui_claim), before
            # any session exists. A window that closed meanwhile refuses it.
            from boxmunge import ui_claim
            if ui_claim.claim(self.auth.paths) == ui_claim.OFF:
                raise ClaimOff(ui_claim.refusal(self.auth.paths))
            return {"code": self.sessions.issue_code(result["credential"], p["host"], pending["payload"]["nonce_hash"])}
        if name == "session.exchange":
            return {"session": self.sessions.exchange(p["code"], p["host"], p["nonce_hash"])}
        if name == "session.check":
            return {**self.sessions.touch(p["session"], p["host"]), "plugin": self.host_plugin(p["host"])}
        if name == "session.logout":
            self.sessions.revoke(p["session"])
            return {}
        if name == "enroll.options":
            pending = c.pending(p["id"], "enroll")
            if pending["used"] or not hmac.compare_digest(hashlib.sha256(p["token"].encode()).hexdigest(),
                                                         pending["payload"]["token_hash"]):
                raise VerificationError("Enrollment link is invalid or used. Run ui enroll over SSH again.")
            return {"id": p["id"], "publicKey": c.registration_options(pending)}
        if name == "enroll.complete":
            return c.complete(p["id"], "enroll", p["response"], token=p["token"])
        if name == "approval.options":
            pending = c.pending(p["id"], "approve")
            payload = _plugins(pending)
            if payload.get("plan") is None:
                raise VerificationError("This approval plan is still being prepared. Wait for its link before confirming.")
            return {"id": pending["id"], "plugin": payload["principal"].removeprefix("plugin:"),
                "plan": "Plugin: " + payload["principal"].removeprefix("plugin:") + ". " + plan_text(payload["action"], payload["params"], payload["plan"]),
                "publicKey": {"challenge": pending["challenge"], "rpId": c.rp_id,
                    "userVerification": "required", "timeout": 120000,
                    "allowCredentials": [{"type": "public-key", "id": key["credential_id"]}
                                         for key in c.keys.listing_for_gate()]}}
        if name == "approval.complete":
            pending = c.pending(p["id"], "approve")
            # Live resource grants are checked before the assertion can be approved.
            principal = self.auth.grants.get(_plugins(pending)["principal"].partition(":")[2]).principal
            grant = self.auth.grants.authorize(principal, pending["payload"]["params"])
            action = self.ceremonies.registry.get(pending["payload"]["action"])
            from boxmunge.api.plugin_permissions import enforce
            enforce(self.auth.paths, grant, action.name, pending["payload"]["params"])
            result = c.complete(p["id"], "approve", p["response"])
            text = "Plugin: " + principal.name + ". " + plan_text(pending["payload"]["action"], pending["payload"]["params"], pending["payload"]["plan"])
            self.audit.append(audit_record(principal.id, "ui.high_risk_approved", "succeeded",
                                           params={"approval": p["id"], "plan": text}))
            payload = pending["payload"]
            grant = self.auth.grants.get(principal.name)
            # Where a same-tab approval page links back to; a popup closes itself instead.
            result = {**result, "dashboard": "https://" + grant.host + "/"}
            if "return_to" in payload:
                from boxmunge.api.ceremonies import return_path
                if grant.host == payload["return_host"]:
                    result = {**result, "return_to": "https://" + grant.host + return_path(payload["return_to"])}
            return result
        raise AssertionError(name)


def _plugins(pending: dict) -> dict:
    """The payload of a plugin's approval; the Approvals page has its own steps."""
    if not pending["payload"]["principal"].startswith("plugin:"):
        raise VerificationError("This approval belongs to the Approvals page. Open /approvals.")
    return pending["payload"]


class GateApiApp(ApiApp):
    """The gate invokes no actions, so it has no invoker: no action set, host
    sampler or live-state collector is loaded into its process."""
    _invoker = None

    def __init__(self, paths, service):
        from boxmunge.api.principal import Principal
        self._paths, self._principal, self._mode = paths, Principal.gate(), "gate"
        self.service = service

    @property
    def paths(self):
        return self._paths

    def _route(self, method, path, body):
        from boxmunge.api.themes import route
        themed = route(self, method, path, gate=True)
        if themed is not None:
            return themed
        if method != "POST" or not path.startswith("/v1/gate/"):
            raise ActionError(ErrorCode.FORBIDDEN, "The gate socket serves login, approval and appearance reads only.")
        try:
            params = parse(body.decode()) if body else {}
            return 200, ok_body(self.service.call(path.removeprefix("/v1/gate/"), params))
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            # The gate page restarts a login only for this reason.
            details = {"reason": "challenge_expired"} if isinstance(exc, ChallengeExpired) else None
            raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc), details) from exc
        except StateError as exc:
            raise ActionError(ErrorCode.FORBIDDEN, STATE_REFUSAL) from exc

    def event_stream(self, target, last_ids):
        raise ActionError(ErrorCode.FORBIDDEN, "The gate cannot read project event streams.")
