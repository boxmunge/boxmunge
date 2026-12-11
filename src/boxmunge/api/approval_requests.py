# SPDX-License-Identifier: Apache-2.0
"""Approval admission validates the current project tier before spending a proof."""
from boxmunge.api.result import ActionError, ErrorCode


def create(app, body):
    from boxmunge.api.server import ok_body
    from boxmunge.api.admission import parse
    from boxmunge.api.principal import PrincipalKind
    if app._principal.kind is not PrincipalKind.PLUGIN or app._invoker._authorization is None:
        raise ActionError(ErrorCode.UNAVAILABLE, "Approvals need an installed plugin and the gate. Ask the operator to run ui setup.")
    from boxmunge.api.webauthn import VerificationError
    from boxmunge.fileutil import LockError
    try:
        doc = parse(body.decode()) if body else {}
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ActionError(ErrorCode.APPROVAL_INVALID, "Send a valid approval request as one JSON object.") from exc
    if (not isinstance(doc, dict) or not {"action", "params", "session_proof"} <= set(doc)
            or set(doc) - {"action", "params", "session_proof", "return_to"}
            or not isinstance(doc["action"], str) or len(doc["action"]) > 128
            or not isinstance(doc["params"], dict) or not isinstance(doc["session_proof"], str)
            or len(doc["session_proof"]) > 1024):
        raise ActionError(ErrorCode.APPROVAL_INVALID, "Send action, params and a live session_proof only.")
    auth = app._invoker._authorization
    action = app._invoker._registry.get(doc["action"])
    from boxmunge.api.schema import validate
    if validate(action.params, doc["params"]):
        raise ActionError(ErrorCode.INVALID_PARAMS, "Approval parameters do not match the action schema.")
    grant = auth.grants.authorize(app._principal, doc["params"])
    if action.name == "sessions.end":
        from boxmunge.api.plugin_grants import require_session_end
        require_session_end(grant)
    grant.require(action.tier, doc["params"].get("project"))
    try:
        result = auth.ceremonies.request_approval(app._principal, doc["action"], doc["params"], return_to=doc.get("return_to"),
            authorize=lambda: auth.sessions.consume(doc["session_proof"], app._principal.name, host=grant.host))
        return 200, ok_body(result)
    except VerificationError as exc:
        raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc
    except LockError as exc:
        raise ActionError(ErrorCode.BUSY, "This project is busy. Wait for the current operation, then retry with a fresh session proof.") from exc
