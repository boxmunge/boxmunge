# SPDX-License-Identifier: Apache-2.0
"""A fixed browser API. This is not an arbitrary URL or action proxy."""
import json
import re
from urllib.parse import parse_qs, urlsplit

NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
JOB = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
PLATFORM = {"project.pause", "project.resume", "project.backup", "project.unstage", "project.rescan",
            "project.deploy", "project.stage", "project.promote", "project.rollback", "project.restore"}
POST_ROUTES = {"/api/app-action", "/api/platform-action", "/api/approval", "/api/fixture-confirm", "/api/session-end", "/api/appearance"}


def query(target, fields, *, optional=()):
    values = parse_qs(urlsplit(target).query, keep_blank_values=True, max_num_fields=4, errors="strict")
    if not set(fields) <= set(values) or set(values) - set(fields) - set(optional) or any(len(v) != 1 for v in values.values()):
        raise ValueError("Send each required query field exactly once.")
    result = {k: v[0] for k, v in values.items()}
    for key, value in result.items():
        if key == "arguments":
            if len(value.encode("utf-8")) > 16384:
                raise ValueError("App arguments are limited to 16 KiB.")
            continue
        if key == "cursor":
            if len(value.encode("utf-8")) > 512:
                raise ValueError("Pagination cursors are limited to 512 UTF-8 bytes.")
            continue
        pattern = PROJECT if key == "project" else NAME if key == "name" else JOB
        if not pattern.fullmatch(value):
            raise ValueError("Invalid project, endpoint or approval name.")
    return result


def parse(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("Duplicate request field.")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON number")))


def post_route(path, body, *, fixture):
    if not isinstance(body, dict):
        raise ValueError("Send a JSON object.")
    if path == "/api/appearance":
        if set(body) != {"theme", "mode"} or any(not isinstance(value, str) for value in body.values()):
            raise ValueError("Send the box theme and mode only.")
        return "/v1/actions/appearance.set", {"params": body}
    if path == "/api/fixture-confirm":
        if not fixture or set(body) != {"approval_id"} or not isinstance(body["approval_id"], str) or not JOB.fullmatch(body["approval_id"]):
            raise ValueError("Fixture approval is unavailable or invalid.")
        return "/v1/dev/approval", body
    if path == "/api/session-end":
        if not {"id", "approval_id"} == set(body) or not isinstance(body["id"], str) or not re.fullmatch(r"[0-9a-f]{64}", body["id"]) or not isinstance(body["approval_id"], str) or not JOB.fullmatch(body["approval_id"]):
            raise ValueError("Send a session id and a fresh session-ending approval id.")
        return "/v1/actions/sessions.end", {"params": {"id": body["id"]}, "approval": {"approval_id": body["approval_id"]}}
    if path == "/api/approval":
        if not {"action", "params"} <= set(body) or set(body) - {"action", "params", "return_to"} or body["action"] not in PLATFORM | {"app.action", "sessions.end"}:
            raise ValueError("Choose one of this dashboard's declared actions.")
        return "/v1/approvals", body
    if path == "/api/platform-action" and "params" in body:
        if not {"action", "params"} <= body.keys() or body.keys() - {"action", "params", "approval_id"} or body["action"] not in PLATFORM:
            raise ValueError("Choose a declared platform action with its params only.")
        params = body["params"]
        if not isinstance(params, dict) or not isinstance(params.get("project"), str) or not PROJECT.fullmatch(params["project"]):
            raise ValueError("Platform action params need a valid project.")
        document = {"params": params}
        if "approval_id" in body:
            if not isinstance(body["approval_id"], str) or not JOB.fullmatch(body["approval_id"]):
                raise ValueError("Invalid approval id.")
            document["approval"] = {"approval_id": body["approval_id"]}
        return "/v1/actions/" + body["action"], document
    allowed = {"project", "name", "arguments", "approval_id"} if path == "/api/app-action" else {"project", "action", "approval_id"}
    required = allowed - {"approval_id"}
    if not required <= set(body) or set(body) - allowed or not isinstance(body["project"], str) or not PROJECT.fullmatch(body["project"]):
        raise ValueError("Send this action's project and required fields only.")
    if "approval_id" in body and (not isinstance(body["approval_id"], str) or not JOB.fullmatch(body["approval_id"])):
        raise ValueError("Invalid approval id.")
    if path == "/api/app-action":
        if not isinstance(body["name"], str) or not NAME.fullmatch(body["name"]) or not isinstance(body["arguments"], str):
            raise ValueError("Choose a named app action with JSON arguments.")
        action = "app.action"
        params = {k: body[k] for k in ("project", "name", "arguments")}
    else:
        action = body["action"]
        if action not in PLATFORM:
            raise ValueError("Unknown platform button.")
        params = {"project": body["project"]}
    document = {"params": params}
    if "approval_id" in body:
        document["approval"] = {"approval_id": body["approval_id"]}
    return "/v1/actions/" + action, document


ROUTES = {
    "/api/status": ("status.get", ()),
    "/api/health": ("health.get", ()),
    "/api/jobs": ("jobs.list", ()),
    "/api/project": ("project.get", ("project",)),
    "/api/security": ("security.project", ("project",)),
    "/api/backups": ("backups.list", ("project",)),
    "/api/job": ("job.get", ("id",)),
    "/api/events": ("job.events", ("id",)),
    "/api/metrics": ("metrics.get", ()),
    "/api/traffic": ("traffic.get", ()),
    "/api/shield": ("shield.get", ()),
}
# Optional query fields per read, beyond its required ones.
OPTIONAL = {"jobs.list": {"project"}, "metrics.get": {"project", "after", "limit"}, "traffic.get": {"project"}}
COUNT = re.compile(r"0|[1-9][0-9]{0,15}")
# Largest value per numeric query field: a seq cursor (JSON-safe) and a sample count.
COUNT_MAX = {"after": 2**53 - 1, "limit": 450}


def route_api(target: str) -> tuple[str, dict]:
    parsed = urlsplit(target)
    if parsed.path not in ROUTES:
        raise ValueError("Unknown read route; use the dashboard's project and job links.")
    action, required = ROUTES[parsed.path]
    query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4)
    allowed = set(required) | OPTIONAL.get(action, set())
    if (not set(required) <= set(query) or set(query) - allowed
            or any(len(value) != 1 for value in query.values())):
        raise ValueError(f"Expected only {', '.join(required) or 'no query parameters'}.")
    params = {key: value[0] for key, value in query.items()}
    if "project" in params and not PROJECT.fullmatch(params["project"]):
        raise ValueError("Invalid project name; choose a project from the overview.")
    if "id" in params and not JOB.fullmatch(params["id"]):
        raise ValueError("Invalid job id; choose a job from Recent jobs.")
    for key in ("after", "limit"):
        if key in params:
            if not COUNT.fullmatch(params[key]) or int(params[key]) > COUNT_MAX[key]:
                raise ValueError(f"{key} must be a whole number up to {COUNT_MAX[key]}.")
            params[key] = int(params[key])
    if action == "jobs.list":
        params["limit"] = 12
    return action, params
