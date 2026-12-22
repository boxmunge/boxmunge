# SPDX-License-Identifier: Apache-2.0
"""A fixed browser API. This is not an arbitrary URL or action proxy."""
import json
import re
import unicodedata
from urllib.parse import parse_qs, urlencode, urlsplit

NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
JOB = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
PLATFORM = {"project.pause", "project.resume", "project.backup", "project.unstage", "project.rescan",
            "project.deploy", "project.stage", "project.promote", "project.rollback", "project.restore"}
SCREEN_ACTIONS = {"/api/status-screens/" + operation: "walls." + operation
                  for operation in ("create", "extend", "allow", "link", "end")}
# The shape of a screen's allowed networks; apid checks each range strictly.
SCREEN_NETWORK = re.compile(r"[0-9A-Fa-f.:]{2,39}(?:/[0-9]{1,3})?")
SCREEN_FIELDS = {"walls.create": ({"layout", "label"}, {"project", "days", "allow"}),
                 "walls.extend": ({"id"}, {"days"}), "walls.allow": ({"id", "allow"}, set()),
                 "walls.link": ({"id"}, set()), "walls.end": ({"id"}, set())}
WALLS_LIST_TARGET = "/v1/actions/walls.list"
# Box settings: session-proof reads (empty body, or one channel name) and passkey-approved writes.
SETTINGS_READS = {"/api/settings": "settings.get", "/api/settings/test-alerts": "settings.test_alerts"}
SETTINGS_NAMED_READS = {"/api/settings/test-alert-channel": "settings.test_alert_channel"}
SETTINGS_WRITES = {"/api/settings/" + op.replace("_", "-"): "settings." + op
                   for op in ("set_offsite", "clear_offsite", "set_alerts", "clear_alerts",
                              "set_alert_channel", "clear_alert_channel")}
CHANNEL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
CHANNEL_FIELDS = {"server", "topic", "token", "bot_token", "chat_id", "webhook_url", "hmac_secret", "allow_private"}
LONG_FIELDS = {"server", "webhook_url"}   # URLs: up to 2048 characters, as apid allows
# Controls that wait on the outside world (an off-site storage probe, a test
# alert, saving alert keys: its Pushover send plus the settings lock can take
# ~15 s): the adapter runs them one at a time on a read slot, off the control
# lane. A list so later settings routes (alert channels) can join it. Worst
# case while one runs: owner reads share the other read slot; live-state reads
# answer in milliseconds, a cold app-data read in ~0.6 s, so the 6-read
# backlog clears in ~4 s, well inside the 15 s lane wait.
SLOW_CONTROLS = ["/api/settings/set-offsite", "/api/settings/test-alerts", "/api/settings/set-alerts",
                 "/api/settings/set-alert-channel", "/api/settings/test-alert-channel"]
SETTINGS_FIELDS = {
    "settings.set_offsite": ({"backend", "bucket", "path", "key_id", "key"},
                             {"max_age", "lifecycle_external", "region", "provider", "endpoint"}),
    "settings.clear_offsite": (set(), set()),
    "settings.set_alerts": ({"user_key", "app_token"}, set()),
    "settings.clear_alerts": (set(), set()),
    "settings.set_alert_channel": ({"name", "type"}, CHANNEL_FIELDS),
    "settings.clear_alert_channel": ({"name"}, set()),
}
POST_ROUTES = ({"/api/status-screens", "/api/app-action", "/api/platform-action", "/api/approval", "/api/fixture-confirm", "/api/session-end", "/api/appearance"}
               | SCREEN_ACTIONS.keys() | SETTINGS_READS.keys() | SETTINGS_NAMED_READS.keys() | SETTINGS_WRITES.keys())


def settings_params(action, params):
    """Only the declared settings fields reach an approval; apid checks the values in full."""
    required, optional = SETTINGS_FIELDS[action]
    if not isinstance(params, dict) or not required <= params.keys() or params.keys() - required - optional:
        raise ValueError("Send this settings change's fields only.")
    for key, value in params.items():
        if key in ("lifecycle_external", "allow_private"):
            if value is not True:
                raise ValueError(f"{key} is true or left out.")
        elif key == "name" and action in ("settings.set_alert_channel", "settings.clear_alert_channel"):
            if not isinstance(value, str) or not CHANNEL_NAME.fullmatch(value):
                raise ValueError("A channel name is 1–32 lowercase letters, digits or -.")
        elif not isinstance(value, str) or not 1 <= len(value) <= (2048 if key in LONG_FIELDS else 1024):
            raise ValueError(f"{key} needs 1–{2048 if key in LONG_FIELDS else 1024} characters.")


def screen_params(action, params):
    """Only public status screen fields can enter an approval or execution."""
    required, optional = SCREEN_FIELDS[action]
    if not isinstance(params, dict) or not required <= params.keys() or params.keys() - required - optional:
        raise ValueError("Send this status screen action's required fields only.")
    if action == "walls.create":
        layout, label = params["layout"], params["label"]
        if not isinstance(layout, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", layout):
            raise ValueError("Choose a valid layout for this status screen.")
        if (not isinstance(label, str) or not 1 <= len(label) <= 40 or not label.strip()
                or any(not c.isprintable() or unicodedata.category(c).startswith("C") for c in label)):
            raise ValueError("A status screen label needs 1–40 printable characters without control or bidi characters.")
        if "project" in params and (not isinstance(params["project"], str) or not PROJECT.fullmatch(params["project"])):
            raise ValueError("Choose a valid project for this status screen.")
    else:
        identifier = params["id"]
        if not isinstance(identifier, str) or not (re.fullmatch(r"[0-9a-f]{64}", identifier)
                or action == "walls.end" and identifier == "all"):
            raise ValueError("Choose a status screen id; only End accepts all.")
    if "days" in params and (type(params["days"]) is not int or params["days"] not in (7, 30, 90, 365)):
        raise ValueError("Choose 7, 30, 90 or 365 days for this status screen.")
    if "allow" in params and (not isinstance(params["allow"], list) or len(params["allow"]) > 16
                              or any(not isinstance(item, str) or not SCREEN_NETWORK.fullmatch(item)
                                     for item in params["allow"])):
        raise ValueError("List up to 16 IPv4 or IPv6 ranges such as 81.187.83.0/24.")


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
    if path == "/api/status-screens":
        if body:
            raise ValueError("Status screen listing takes an empty object and no approval.")
        return WALLS_LIST_TARGET, {"params": {}}
    if path in SETTINGS_READS:
        if body:
            raise ValueError("This settings read takes an empty object and no approval.")
        return "/v1/actions/" + SETTINGS_READS[path], {"params": {}}
    if path in SETTINGS_NAMED_READS:
        if (set(body) != {"name"} or not isinstance(body["name"], str)
                or not CHANNEL_NAME.fullmatch(body["name"])):
            raise ValueError("Send one alert channel name only.")
        return "/v1/actions/" + SETTINGS_NAMED_READS[path], {"params": {"name": body["name"]}}
    if path in SETTINGS_WRITES:
        if (set(body) != {"params", "approval_id"} or not isinstance(body["approval_id"], str)
                or not JOB.fullmatch(body["approval_id"])):
            raise ValueError("Send the settings params and a fresh approval id only.")
        action = SETTINGS_WRITES[path]
        settings_params(action, body["params"])
        return "/v1/actions/" + action, {"params": body["params"], "approval": {"approval_id": body["approval_id"]}}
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
    if path in SCREEN_ACTIONS:
        if (set(body) != {"params", "approval_id"} or not isinstance(body["approval_id"], str)
                or not JOB.fullmatch(body["approval_id"])):
            raise ValueError("Send status screen params and a fresh approval id only.")
        action = SCREEN_ACTIONS[path]
        screen_params(action, body["params"])
        return "/v1/actions/" + action, {"params": body["params"], "approval": {"approval_id": body["approval_id"]}}
    if path == "/api/approval":
        if (not {"action", "params"} <= set(body) or set(body) - {"action", "params", "return_to"}
                or not isinstance(body["action"], str)
                or body["action"] not in (PLATFORM | {"app.action", "sessions.end", "security.summary"}
                                          | set(SCREEN_ACTIONS.values()) | set(SETTINGS_FIELDS))):
            raise ValueError("Choose one of this dashboard's declared actions.")
        if body["action"] in SCREEN_ACTIONS.values():
            screen_params(body["action"], body["params"])
        if body["action"] in SETTINGS_FIELDS:
            settings_params(body["action"], body["params"])
        if body["action"] == "security.summary" and body["params"] != {"view": "sessions"}:
            raise ValueError("This dashboard requests only the sessions security view.")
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
    "/api/logs": ("project.logs", ("project",)),
    "/api/backups": ("backups.list", ("project",)),
    "/api/job": ("job.get", ("id",)),
    "/api/events": ("job.events", ("id",)),
    "/api/metrics": ("metrics.get", ()),
    "/api/traffic": ("traffic.get", ()),
    "/api/shield": ("shield.get", ()),
    "/api/usage": ("usage.get", ("window",)),
    "/api/schedule": ("schedule.get", ()),
}
# Optional query fields per read, beyond its required ones.
OPTIONAL = {"jobs.list": {"project"}, "metrics.get": {"project", "after", "limit"}, "traffic.get": {"project"},
            "project.logs": {"service", "tail"}}
COUNT = re.compile(r"0|[1-9][0-9]{0,15}")
# Largest value per numeric query field: a seq cursor (JSON-safe), a sample count, log lines.
COUNT_MAX = {"after": 2**53 - 1, "limit": 450, "tail": 1000}
USAGE_WINDOWS = {"24h", "7d", "30d"}
SERVICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
# Sensitive reads run on the passkey sign-in session: the adapter forwards the gate's proof.
SESSION_READS = frozenset({"project.logs", "security.project"})
SECURITY_VIEWS = {"/api/security/" + view: view for view in ("sessions", "passkeys", "signins", "audit", "shield")}
LOG_VIEWS = {"signins", "audit"}


def security_view_route(target):
    """(method, apid target, document) for one security view.

    With approval_id: GET carrying that single-use passkey approval. Without:
    POST on the sign-in session; the caller adds the gate's session_proof."""
    parsed = urlsplit(target)
    view = SECURITY_VIEWS.get(parsed.path)
    if view is None:
        raise ValueError("Unknown security view.")
    values = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=3, errors="strict")
    allowed = {"approval_id"} | ({"cursor", "limit"} if view in LOG_VIEWS else set())
    if set(values) - allowed or any(len(v) != 1 for v in values.values()):
        raise ValueError("Security views take approval_id, and log views cursor and limit (1–200), at most once.")
    fields = {key: value[0] for key, value in values.items()}
    if "limit" in fields and (not COUNT.fullmatch(fields["limit"]) or not 1 <= int(fields["limit"]) <= 200):
        raise ValueError("limit must be a whole number from 1 to 200.")
    if "cursor" in fields and (not fields["cursor"] or len(fields["cursor"].encode("utf-8")) > 512):
        raise ValueError("Pagination cursors are limited to 512 UTF-8 bytes.")
    approval = fields.pop("approval_id", None)
    if approval is not None and not JOB.fullmatch(approval):
        raise ValueError("Invalid approval id.")
    page = urlencode(fields)
    base = "/v1/security/" + view
    if approval is not None:
        return "GET", base + "?" + urlencode({**fields, "approval_id": approval}), None
    return "POST", base + ("?" + page if page else ""), {}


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
    if "window" in params and params["window"] not in USAGE_WINDOWS:
        raise ValueError("window must be 24h, 7d or 30d.")
    if "service" in params and not SERVICE.fullmatch(params["service"]):
        raise ValueError("Invalid service name; choose a service from the project's manifest.")
    for key in ("after", "limit", "tail"):
        if key in params:
            if not COUNT.fullmatch(params[key]) or int(params[key]) > COUNT_MAX[key]:
                raise ValueError(f"{key} must be a whole number up to {COUNT_MAX[key]}.")
            params[key] = int(params[key])
    if params.get("tail") == 0:
        raise ValueError("tail must be at least 1.")
    if action == "jobs.list":
        params["limit"] = 12
    return action, params
