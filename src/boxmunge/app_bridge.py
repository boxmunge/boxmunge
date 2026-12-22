# SPDX-License-Identifier: Apache-2.0
"""Apid owns app signing and relay. Callers hold the project's lock."""
import hashlib
from functools import wraps
import os
import threading
from urllib.parse import urlencode

from boxmunge.admin_manifest import arguments, contract, summary
from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.plans import state_token
from boxmunge.api.result import ActionError, AppError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.app_envelope import sign
from boxmunge.app_keys import AppKeys
from boxmunge.app_transport import TransportError, UnixTransport
from boxmunge.fs_walk import open_dir_path
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.release import live_ref
from boxmunge.state import StateError
from boxmunge.userns.offset import RemapError


def clause(exc):
    """Exception text ready to be followed by our own full stop."""
    return str(exc).rstrip(". ")


def definition(paths, project, *, absent_is_empty=False):
    """The project's admin contract. A manifest without an admin block declares
    nothing: with absent_is_empty that is an empty contract, otherwise an error."""
    from boxmunge.api.actions._common import existing_project
    from boxmunge.app_offline import refusal, undeployed
    existing_project(paths, project)
    from boxmunge.state import read_state
    if not os.path.lexists(paths.project_manifest(project)) and read_state(paths.project_deploy_state(project)).get("current_ref"):
        raise AppError(ErrorCode.APP_NOT_DECLARED, project, "catalog", f"{project} is deployed but its manifest.yml is missing, so its app admin declaration cannot be read. Run validate {project} over SSH, or deploy it again.")
    state = undeployed(paths, project)
    if state is not None:   # a known state, not a broken declaration
        raise refusal(project, "catalog", state)
    try:
        manifest = load_manifest(paths.project_manifest(project))
        if manifest.get("project") != project:
            raise ValueError("Manifest project does not match the registered name")
        if absent_is_empty and manifest.get("admin") is None:
            return {"data": {}, "actions": {}}
        return contract(manifest)
    except (ValueError, TypeError, ManifestError, KeyError) as exc:
        raise AppError(ErrorCode.APP_NOT_DECLARED, project, "catalog", f"App admin declaration is unavailable: {clause(exc)}. Run validate {project} over SSH and fix its manifest.") from exc


def endpoint(paths, params, kind):
    declared = definition(paths, params["project"])
    item = declared[kind].get(params["name"])
    if item is None:
        raise AppError(ErrorCode.APP_NOT_DECLARED, params["project"], params["name"], "No such declared app endpoint. Read app.catalog for this project before making the request.")
    return declared, item


def resolve(params, paths, *, keys=None):
    """Pin the declared target using public metadata, also readable by deploy."""
    declared, action = endpoint(paths, params, "actions")
    keys = keys or AppKeys(paths)
    # Provision publishes this binding last under the project lock. The
    # privileged relay checks the actual signer against this pinned key id
    # before claiming or sending the request.
    binding = keys.published(params["project"])
    try:
        body = arguments(params["arguments"], action["params_schema"])
        rendered = ({"summary": summary(action["summary"], action["params_schema"], parse(body.decode()))}
                    if "summary" in action else {})
    except (ValueError, TypeError, RecursionError) as exc:
        raise ActionError(ErrorCode.INVALID_PARAMS, str(exc)) from exc
    return {"version": 1, "state": state_token(params, paths), "targets": {
        "environment": "production", "release": live_ref(paths, params["project"]), "project_id": binding["project"], "key_id": binding["key_id"],
        "uid": binding["uid"], "gid": binding["gid"], "service": declared["service"],
        "name": params["name"], "description": action["description"], "risk": action["risk"],
        **rendered,
        "method": "POST", "path": action["path"], "body": body.decode(),
        "contract": hashlib.sha256(canonical(declared).encode()).hexdigest(),
        "timeout_ms": action["timeout_ms"], "max_bytes": action["max_bytes"]}}


def relay_errors(function):
    @wraps(function)
    def wrapped(self, params, *args, **kwargs):
        project = params if isinstance(params, str) else params["project"]
        name = "catalog" if isinstance(params, str) else params["name"]
        try:
            return function(self, params, *args, **kwargs)
        except AppError as exc:
            error = AppError(exc.code, project, name, exc.message)
            error.details = exc.details
            raise error from exc
        except (OSError, StateError, RemapError) as exc:
            raise AppError(ErrorCode.APP_UNREACHABLE, project, name,
                           f"The private app listener is unavailable: {clause(exc)}. Inspect logs {project} over SSH.") from exc
    return wrapped


class AppRelay:
    def __init__(self, paths, offset, *, keys=None, transport=None, event_connector=None):
        self.paths, self._offset, self.event_connector = paths, offset, event_connector
        self.keys, self.transport = keys or AppKeys(paths), transport or UnixTransport()
        self.audit = AuditLog(paths.audit_log, create=False)
        self._event_hub, self._event_lock = None, threading.Lock()

    @property
    def event_hub(self):
        with self._event_lock:
            if self._event_hub is None:
                from boxmunge.app_event_hub import AppEventHub
                self._event_hub = AppEventHub(self)
            return self._event_hub

    def event_specs(self, projects):
        result = {}
        for project in projects:
            try:
                declared = definition(self.paths, project)
            except ActionError:
                continue
            if "events" in declared:
                result[project] = declared["events"]
        return result

    async def open_events(self, project, specification):
        from boxmunge.app_event_transport import EventConnection
        binding = self.keys.binding(project)
        headers = sign(self.keys.signer(project), "GET", specification["path"], b"",
                       binding["project"], "project:" + project)
        if headers["Boxmunge-Key-Id"] != binding["key_id"]:
            raise TransportError("App event signing key changed; reconnect under the current key.")
        return await EventConnection.connect(self.socket_path(project),
                               self.offset + binding["uid"], self.offset + binding["gid"],
                               specification["path"], headers, executor=self.event_hub.executor, connector=self.event_connector)

    def socket_path(self, project):
        return self.keys.socket_dir(project) / "admin.sock"

    @property
    def offset(self):
        if self._offset is None:
            from boxmunge.userns.offset import required_offset
            self._offset = required_offset(self.paths)
        return self._offset

    @relay_errors
    def catalog(self, project):
        declared = definition(self.paths, project, absent_is_empty=True)
        result = {"project": project, "data": [{"name": name, **({"params_schema": canonical(item["params_schema"])}
                          if "params_schema" in item else {})} for name, item in declared["data"].items()],
            "actions": [{"name": name, "description": value["description"], "risk": value["risk"],
                         "params_schema": canonical(value["params_schema"])} for name, value in declared["actions"].items()]}
        if "events" in declared:
            result["events"] = {key: declared["events"][key] for key in ("max_event_bytes", "max_rate")}
        return result

    @relay_errors
    def data(self, params, principal):
        declared, item = endpoint(self.paths, params, "data")
        query = {}
        if "params_schema" in item:
            try:
                query["arguments"] = arguments(params.get("arguments", "{}"), item["params_schema"]).decode()
            except (ValueError, TypeError, RecursionError) as exc:
                raise ActionError(ErrorCode.INVALID_PARAMS, str(exc)) from exc
        elif "arguments" in params:
            raise ActionError(ErrorCode.INVALID_PARAMS, "This endpoint declares no parameters. Omit arguments.")
        if "cursor" in params:
            try:
                query["cursor"] = cursor(params["cursor"])
            except (ValueError, UnicodeError) as exc:
                raise ActionError(ErrorCode.INVALID_PARAMS, str(exc)) from exc
        if query:
            path = item["path"] + "?" + urlencode(query)
            if len(path) > 8192:
                raise ActionError(ErrorCode.INVALID_PARAMS, "Encoded data parameters exceed the 8192-byte signed target limit. Send fewer parameters.")
            item = {**item, "path": path}
        self._refuse_if_stopped(params)
        try:
            binding = self.keys.binding(params["project"])
            target = {**item, **binding, "project_id": binding["project"], "method": "GET", "body": ""}
            return self._request(params, principal.id, target, item.get("response_schema"))
        except (AppError, OSError, StateError) as exc:
            # No listener because production is meant to be down: say so, not a fault.
            from boxmunge.app_offline import refusal, stopped
            unreachable = not isinstance(exc, AppError) or exc.code is ErrorCode.APP_UNREACHABLE
            state = stopped(self.paths, params["project"]) if unreachable else None
            if state is None:
                raise
            raise refusal(params["project"], params["name"], state) from exc

    def _refuse_if_stopped(self, params):
        """Production is meant to be down: say so before any request, audit record or listener lookup."""
        from boxmunge.app_offline import refusal, stopped
        state = stopped(self.paths, params["project"])
        if state is not None:
            raise refusal(params["project"], params["name"], state)

    @relay_errors
    def action(self, params, principal, plan, job_id, *, session=None):
        # Caller has re-resolved under the worker's project lock.
        _, item = endpoint(self.paths, params, "actions")
        self._refuse_if_stopped(params)
        return self._request(params, principal.id, plan["targets"], item.get("response_schema"), job_id, session=session)

    def _request(self, params, principal, target, response_schema, job_id=None, *, session=None):
        project = params["project"]
        metadata = {"project": project, "name": params["name"], "session": session}
        try:
            self.audit.append(audit_record(principal, "app.relay", "accepted", params=metadata, job=job_id))
        except AuditError as exc:
            raise AppError(ErrorCode.APP_REJECTED, project, params["name"], f"Audit log cannot be written: {clause(exc)}. No app request was sent; inspect audit-seal over SSH.") from exc
        try:
            key = self.keys.signer(project)
            body = target["body"].encode()
            headers = sign(key, target["method"], target["path"], body, target["project_id"], principal, job_id)
            if target["method"] == "GET":
                # A read can follow a concurrent rotation before sending anything.
                # Actions retain the exact key pinned in their approval.
                for _ in range(3):
                    if headers["Boxmunge-Key-Id"] == target["key_id"]:
                        break
                    binding = self.keys.binding(project)
                    target = {**target, **binding, "project_id": binding["project"]}
                    headers = sign(self.keys.signer(project), "GET", target["path"], body,
                                   target["project_id"], principal)
            if headers["Boxmunge-Key-Id"] != target["key_id"]:
                raise ActionError(ErrorCode.STALE_APPROVAL, "App signing key changed. Nothing was sent. Request this action again after inspecting the key rotation.")
            if job_id:
                self._claim(job_id, target)
            raw = self.transport.request(self.socket_path(project),
                self.offset + target["uid"], self.offset + target["gid"], target["method"], target["path"], body,
                headers, target["timeout_ms"], target["max_bytes"])
            value = parse(raw.decode("utf-8"))
            _response_value(value, 0)
            if response_schema is not None and validate(response_schema, value):
                raise ValueError("App JSON does not match its declared response schema.")
            result = {"json": canonical(value)}
            if target["method"] == "GET" and isinstance(value, dict) and "next_cursor" in value:
                cursor(value["next_cursor"])
                result["next_cursor"] = value["next_cursor"]
        except TransportError as exc:
            outcome(self.audit, self.paths, principal, "app.relay", "failed", metadata)
            advice = (f" The app may already have acted. Inspect its state and job show {job_id} before asking again."
                      if exc.may_have_run else
                      " Check the private admin service logs for the refusal reason or response failure." if exc.request_started else
                      " No request was delivered. Check the SDK listener and app socket directory.")
            raise AppError(ErrorCode(exc.code), project, params["name"], f"{clause(exc)}.{advice} Run logs {project} over SSH.") from exc
        except (ValueError, UnicodeError, RecursionError) as exc:
            outcome(self.audit, self.paths, principal, "app.relay", "failed", metadata)
            raise AppError(ErrorCode.APP_BAD_RESPONSE, project, params["name"], f"App returned invalid JSON: {clause(exc)}. Inspect logs {project} over SSH. "
                              "For an action, inspect the app's state before asking again.") from exc
        except BaseException:
            outcome(self.audit, self.paths, principal, "app.relay", "failed", metadata)
            raise
        outcome(self.audit, self.paths, principal, "app.relay", "succeeded", metadata)
        return result

    def _claim(self, job_id, target):
        # Persist before contacting the app. A timeout is never a reason to
        # send the same job again. Claims outlive the signed admission window.
        from boxmunge.api.admission import admission_path
        admission_path(self.paths, job_id)  # strict ULID validation
        from boxmunge.api.root_state import directory as state_directory
        directory = open_dir_path(state_directory(self.paths))
        try:
            from boxmunge.api.root_state import prune_claims
            prune_claims(directory)
            try:
                fd = os.open(job_id + ".app-request.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
            except FileExistsError as exc:
                raise ActionError(ErrorCode.CONFLICT, f"App request for job {job_id} was already claimed. "
                                  "Inspect the job and app state; never retry an unknown app outcome automatically.") from exc
            with os.fdopen(fd, "wb") as stream:
                stream.write((canonical({"version": 1, "job": job_id, "target": hashlib.sha256(canonical(target).encode()).hexdigest()}) + "\n").encode())
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory)
        finally:
            os.close(directory)


def _response_value(value, depth):
    if depth > 16:
        raise ValueError("App JSON is nested more than 16 levels.")
    if isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _response_value(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _response_value(item, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")


def cursor(value):
    """A cursor is opaque UTF-8; never decode or normalize its contents."""
    if not isinstance(value, str) or len(value.encode("utf-8")) > 512:
        raise ValueError("A pagination cursor must be a UTF-8 string of at most 512 bytes.")
    return value
