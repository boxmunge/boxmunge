# SPDX-License-Identifier: Apache-2.0
"""Projects explicitly name every app endpoint the platform may call."""
import json
import re
import unicodedata
from string import Formatter

from boxmunge.api.admission import parse
from boxmunge.api.risk import app_risk
from boxmunge.api.schema import check_schema, keyword_values, validate

NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
PATH = re.compile(r"/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/)*[A-Za-z0-9_.-]*")


def _path(path):
    if (not isinstance(path, str) or not PATH.fullmatch(path) or len(path) > 256 or "//" in path
            or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError("Admin paths must be simple absolute paths without a query, escapes or parent-directory steps.")


def contract(manifest):
    raw = manifest.get("admin")
    if raw is None:
        raise ValueError("This project exposes no admin endpoints. Add an admin block to its manifest and redeploy over SSH.")
    if (not isinstance(raw, dict) or not {"service"} <= set(raw)
            or set(raw) - {"service", "socket", "data", "actions", "events"}
            or raw.get("socket", "admin.sock") != "admin.sock"
            or not isinstance(raw.get("service"), str) or not isinstance(manifest.get("services"), dict)
            or raw["service"] not in manifest["services"]):
        raise ValueError("Admin needs a declared service and the fixed admin.sock socket; only data, actions and events may be added.")
    result = {"service": raw["service"], "socket": "admin.sock", "data": {}, "actions": {}}
    for kind in ("data", "actions"):
        entries = raw.get(kind, {})
        if not isinstance(entries, dict) or len(entries) > 32:
            raise ValueError("Admin allows at most 32 named data endpoints and 32 actions.")
        seen = set()
        for name, entry in entries.items():
            if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(entry, dict):
                raise ValueError("Admin endpoint names use lowercase letters, digits and underscores.")
            allowed = {"path", "timeout_ms", "max_bytes", "response_schema", "params_schema"}
            if kind == "actions":
                allowed |= {"description", "risk", "summary"}
            if "path" not in entry or set(entry) - allowed:
                raise ValueError("Admin endpoint has missing or unknown fields. Check the app bridge example.")
            _path(entry["path"])
            if entry["path"] in seen:
                raise ValueError("Each named admin endpoint needs a different path for its HTTP method.")
            seen.add(entry["path"])
            timeout, cap = entry.get("timeout_ms", 2000), entry.get("max_bytes", 65536)
            timeout_limit = 15000 if kind == "data" else 5000
            if type(timeout) is not int or not 100 <= timeout <= timeout_limit or type(cap) is not int or not 1 <= cap <= 1048576:
                raise ValueError(f"Admin {kind} timeout_ms must be 100–{timeout_limit} and max_bytes must be 1–1048576.")
            endpoint = {**entry, "timeout_ms": timeout, "max_bytes": cap}
            if "response_schema" in entry:
                check_schema(entry["response_schema"])
            if kind == "data" and "params_schema" in entry:
                _params_schema(entry["params_schema"])
            if kind == "actions":
                description = entry.get("description")
                if (not isinstance(description, str) or not 1 <= len(description) <= 200
                        or not description.isprintable() or not description.strip()):
                    raise ValueError("An admin action needs a short, printable one-line description.")
                schema = entry.get("params_schema")
                _params_schema(schema)
                if "summary" in entry:
                    summary(entry["summary"], schema)
                endpoint["risk"] = app_risk(entry).value
            result[kind][name] = endpoint
    if "events" in raw:
        entry = raw["events"]
        if not isinstance(entry, dict) or "path" not in entry or set(entry) - {"path", "max_event_bytes", "max_rate"}:
            raise ValueError("Admin events needs path and optional max_event_bytes and max_rate only.")
        _path(entry["path"])
        maximum, rate = entry.get("max_event_bytes", 4096), entry.get("max_rate", 10)
        if type(maximum) is not int or not 1 <= maximum <= 16384 or type(rate) is not int or not 1 <= rate <= 50:
            raise ValueError("Admin events max_event_bytes must be 1–16384 and max_rate must be 1–50 per second.")
        result["events"] = {**entry, "max_event_bytes": maximum, "max_rate": rate}
    return result


def _params_schema(schema):
    check_schema(schema)
    if schema.get("type") != "object" or True in keyword_values(schema, "secret"):
        raise ValueError("App arguments must be a closed object without secret fields. Configure credentials in the app instead.")


def summary(template, schema, values=None):
    if not isinstance(template, str) or not 1 <= len(template) <= 500 or not template.isprintable():
        raise ValueError("An action summary must be a printable template of at most 500 characters.")
    parts = []
    for text, field, specification, conversion in Formatter().parse(template):
        parts.append(text)
        if field is not None:
            if not NAME.fullmatch(field) or field not in schema.get("required", []) or specification or conversion:
                raise ValueError("Summary placeholders must name required parameters without formatting or attribute access.")
            if values is not None:
                # Escape invisible characters even when JSON permits them literally.
                value = json.dumps(values[field], ensure_ascii=False, separators=(",", ":"))
                parts.append("".join(json.dumps(c)[1:-1] if not c.isprintable()
                                     or unicodedata.category(c) in {"Cf", "Zl", "Zp"} else c for c in value))
    rendered = "".join(parts)
    if len(rendered) > 4096:
        raise ValueError("Filled action summary exceeds 4096 characters. Use shorter parameters.")
    return rendered


def arguments(text, schema):
    if not isinstance(text, str) or len(text.encode()) > 16384:
        raise ValueError("App arguments must be a JSON object of at most 16 KiB.")
    value = parse(text)
    _argument_value(value, 0)
    violations = validate(schema, value)
    if violations:
        raise ValueError("App arguments do not match the declared schema: " + "; ".join(violations[:10]))
    body = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > 16384:
        raise ValueError("App arguments exceed 16 KiB after encoding. Send fewer arguments.")
    return body


def _argument_value(value, depth):
    if depth > 16:
        raise ValueError("App arguments are nested more than 16 levels. Send a smaller object.")
    if isinstance(value, dict):
        for key, item in value.items():
            if not key or any(not 33 <= ord(c) <= 126 for c in key):
                raise ValueError("App argument field names must use visible ASCII characters.")
            _argument_value(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _argument_value(item, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")
    elif type(value) is int:
        if abs(value) > 2**53 - 1:
            raise ValueError("App argument integers must fit JavaScript's exact integer range. Use a string for larger identifiers.")
    elif value is not None and type(value) is not bool:
        raise ValueError("App arguments use integers and strings, not floating-point numbers.")


def problems(manifest):
    if "admin" not in manifest:
        return []
    try:
        contract(manifest)
    except (ValueError, TypeError, KeyError) as exc:
        return [str(exc)]
    return []
