# SPDX-License-Identifier: Apache-2.0
"""Host-side validation of typed plugin, worker and SSH requests."""
import base64
import re

from boxmunge.api.admission import read
from boxmunge.api.jobs import JOB_ID_PATTERN, JobStore
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.api.worker_identity import WorkerIdentity, is_alive
from boxmunge.userns.offset import required_offset

# What may not go through deploy's account once a project key uses it, and the supervisor's command.
PASSKEY_CHANGES = {"enroll": "enroll", "enrollment": "enrollment ID", "passkeys.remove": "passkeys remove ID"}


def _project_keys(paths) -> bool:
    """Whether a project key is enrolled on this box and has not ended. While
    the revocations cannot be read, every enrolled one counts."""
    from boxmunge.access import store
    try:
        view, now = store.load_view(paths), store.now()
    except (OSError, ValueError) as exc:
        raise ActionError(ErrorCode.UNAVAILABLE, f"Cannot read who has access on this box: {exc}") from exc
    return any(row.principal != view.access.owner and (
        view.ledger.fault or view.credential_refusal(id, now) is None) for id, row in view.access.credentials.items())


class RootRequests:
    def __init__(self, service):
        self.service = service
        self.invoker = service.invoker

    def call(self, operation, doc, peer):
        if not isinstance(doc, dict):
            raise ActionError(ErrorCode.INVALID_PARAMS, "A local request must be an object.")
        if operation == "plugin":
            return self.plugin(doc, peer)
        if operation not in {"verify", "operator"}:
            raise ActionError(ErrorCode.NOT_FOUND, "Unknown local operation.")
        if peer[1] not in {0, self.service.worker_uid}:
            raise ActionError(ErrorCode.FORBIDDEN, "Only the host job worker or SSH operator may use this operation.")
        if operation == "verify":
            record = self.worker(doc, peer)
            action = self.invoker._registry.get(record["action"])
            principal, execution, evidence = self.service.verify(
                self.invoker.paths, record, read(self.invoker.paths, record)["plan"], action)
            return {"principal": principal.id,
                    "execution": execution, "evidence": evidence}
        if isinstance(doc.get('operation'), str) and doc['operation'].startswith('walls.') and peer[1] != 0:
            raise ActionError(ErrorCode.FORBIDDEN, 'Status screen administration requires root.')
        return self.operator(doc, peer)

    def app(self, peer):
        auth = self.invoker._authorization
        if auth is None:
            raise ActionError(ErrorCode.FORBIDDEN, "The peer has no active plugin registration.")
        offset = required_offset(self.invoker.paths)
        grants = [grant for grant in auth.grants.read().values()
                  if offset + grant.uid == peer[1] and grant.phase == "active"]
        if len(grants) != 1:
            raise ActionError(ErrorCode.FORBIDDEN, "The peer has no active plugin registration.")
        grant = grants[0]
        if grant.data_limit_bytes is not None:
            from boxmunge.plugin_storage import require_room
            try:
                require_room(grant.name, {"uid": grant.uid, "data_limit_bytes": grant.data_limit_bytes, "release": grant.release},
                             paths=self.invoker.paths)
            except (ValueError, RuntimeError, OSError) as exc:
                raise ActionError(ErrorCode.UNAVAILABLE, str(exc)) from exc
        return ApiApp(self.invoker, grant.principal, mode="installed")

    def plugin(self, doc, peer):
        app = self.app(peer)
        if (set(doc) != {"method", "target", "body"} or doc["method"] not in {"GET", "POST"}
                or not isinstance(doc["target"], str) or len(doc["target"]) > 2048
                or not doc["target"].startswith("/v1/") or not isinstance(doc["body"], str)
                or len(doc["body"]) > 88000):
            raise ActionError(ErrorCode.INVALID_PARAMS, "Invalid plugin request fields.")
        try:
            body = base64.b64decode(doc["body"], validate=True)
            if len(body) > 65536:
                raise ValueError("body too large")
        except ValueError as exc:
            raise ActionError(ErrorCode.INVALID_PARAMS, "Invalid plugin request body.") from exc
        status, response = app.handle(
            doc["method"], doc["target"], body)
        from boxmunge.api.themes import AssetResponse
        if isinstance(response, AssetResponse):
            return {"status": status, "asset": {
                "content": base64.b64encode(response.body).decode('ascii'),
                "headers": response.headers}}
        return {"status": status, "response": response}

    def worker(self, doc, peer):
        identifier = doc.get("id")
        if set(doc) != {"id"} or not isinstance(identifier, str) or not re.fullmatch(JOB_ID_PATTERN, identifier):
            raise ActionError(ErrorCode.INVALID_PARAMS, "Send one valid job id.")
        record = JobStore(self.invoker.paths, proc=self.service.proc,
                          result_schemas=self.invoker._result_schema_of).get(identifier)
        if (record is None or record["state"] != "running" or record["worker"] is None
                or not record["principal"].startswith("plugin:")):
            raise ActionError(ErrorCode.FORBIDDEN, "A running plugin job is required.")
        identity = WorkerIdentity.from_record(record["worker"])
        if identity.pid != peer[0] or not is_alive(identity, self.service.proc):
            raise ActionError(ErrorCode.FORBIDDEN, "The peer is not this job's active worker.")
        return record

    def operator(self, doc, peer):
        from boxmunge.api.passkeys import PasskeyStore
        if set(doc) != {"operation", "value"} or not isinstance(doc["value"], str) or len(doc["value"]) > 2048:
            raise ActionError(ErrorCode.INVALID_PARAMS, "Invalid operator request fields.")
        if isinstance(doc['operation'], str) and doc['operation'].startswith('walls.'):
            from boxmunge.api.wall_operator import call
            from boxmunge.api.webauthn import VerificationError
            try:
                return call(self.invoker.paths, doc['operation'], doc['value'])
            except VerificationError as exc:
                raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc
            except ValueError as exc:
                raise ActionError(ErrorCode.INVALID_PARAMS, str(exc)) from exc
        if doc["operation"] == "app.health":
            from boxmunge.app_health import listener
            from boxmunge.app_bridge import definition
            from boxmunge.manifest import load_manifest
            definition(self.invoker.paths, doc["value"])
            manifest = load_manifest(self.invoker.paths.project_manifest(doc["value"]))
            return listener(self.invoker.paths, doc["value"], manifest, local=True) or {
                "status": "ok", "message": "No admin listener declared."}
        if doc["operation"] in PASSKEY_CHANGES and peer[1] != 0 and _project_keys(self.invoker.paths):
            raise ActionError(ErrorCode.FORBIDDEN, "a project key exists on this box, so passkey changes need the "
                              "supervisor account: sudo boxmunge-server ui " + PASSKEY_CHANGES[doc["operation"]])
        ceremonies = self.invoker._authorization.ceremonies
        principal = Principal.operator("ssh")
        if doc["operation"] == "sessions.list":
            return {"sessions": self.invoker._authorization.sessions.listing(principal)}
        if doc["operation"] == "sessions.revoke":
            self.invoker._authorization.sessions.revoke_id(principal, doc["value"])
            return {}
        if doc["operation"] == "digest":
            from boxmunge.api.ui_digest import send_nightly
            send_nightly(self.invoker.paths)
            return {}
        if doc["operation"] == "enroll":
            return ceremonies.enrollment(principal, doc["value"])
        if doc["operation"] == "enrollment":
            return ceremonies.pending(doc["value"], "enroll")
        if doc["operation"] == "passkeys.list":
            return {"keys": PasskeyStore(self.invoker.paths).listing(principal)}
        if doc["operation"] == "passkeys.remove":
            PasskeyStore(self.invoker.paths).remove(principal, doc["value"])
            return {}
        raise ActionError(ErrorCode.INVALID_PARAMS, "Unknown operator operation.")
