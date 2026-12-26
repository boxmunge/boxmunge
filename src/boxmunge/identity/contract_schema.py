# SPDX-License-Identifier: Apache-2.0
"""Strict validation against the vendored contract v2 JSON Schemas.

A small validator for exactly the JSON Schema keywords the contract uses. A
keyword it doesn't know is a `SchemaUnsupported` error, never skipped: a new
vendored contract that needs more must fail here, loudly, rather than validate
less than it says. No third-party dependency is needed on the box.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

SCHEMA_DIR = Path(__file__).parent / "contract_v2" / "schemas"
_BASE = "https://niobiumm.example/contract/v2/"

# Keywords that carry no validation meaning.
_ANNOTATIONS = frozenset({"$schema", "$id", "title", "description", "default", "$defs"})
_VALIDATING = frozenset({
    "type", "$ref", "properties", "required", "additionalProperties", "items",
    "pattern", "anyOf", "oneOf", "allOf", "if", "then", "else", "not", "enum", "const",
    "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems",
    "uniqueItems", "minProperties", "maxProperties", "propertyNames",
})


class SchemaUnsupported(Exception):
    """The vendored schema uses a keyword this validator does not implement."""


@dataclass(frozen=True)
class Violation:
    pointer: str   # RFC 6901 pointer into the validated instance
    keyword: str   # the schema keyword that failed
    message: str


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


@lru_cache(maxsize=None)
def load(name: str) -> dict:
    """One schema file by its file name (for example `realm.apply.args.json`)."""
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def index() -> dict:
    return load("index.json")


def op_names() -> tuple[str, ...]:
    return tuple(index()["ops"])


def _resolve(ref: str) -> dict:
    if not ref.startswith(_BASE):
        raise SchemaUnsupported(f"$ref outside the vendored contract: {ref}")
    file_part, _, fragment = ref[len(_BASE):].partition("#")
    node = load(file_part)
    for token in [t for t in fragment.split("/") if t]:
        node = node[token.replace("~1", "/").replace("~0", "~")]
    return node


@lru_cache(maxsize=None)
def _pattern(source: str) -> re.Pattern:
    # ECMA `$` never matches before a trailing newline; Python's does.
    if source.endswith("$") and not source.endswith("\\$"):
        source = source[:-1] + r"\Z"
    return re.compile(source, re.ASCII)


def _type_ok(value, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise SchemaUnsupported(f"type {expected!r}")


def _equal(a, b) -> bool:
    # JSON equality: true is not 1.
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


def _check(value, schema: dict, ptr: str, out: list[Violation]) -> None:
    unknown = set(schema) - _VALIDATING - _ANNOTATIONS
    unknown = {k for k in unknown if not k.startswith("x-")}
    if unknown:
        raise SchemaUnsupported(f"keywords {sorted(unknown)} at {ptr or '/'}")
    if "$ref" in schema:
        _check(value, _resolve(schema["$ref"]), ptr, out)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, t) for t in types):
            out.append(Violation(ptr, "type", f"must be {' or '.join(types)}"))
            return
    if "const" in schema and not _equal(value, schema["const"]):
        out.append(Violation(ptr, "const", f"must be {json.dumps(schema['const'])}"))
    if "enum" in schema and not any(_equal(value, e) for e in schema["enum"]):
        out.append(Violation(ptr, "enum", f"must be one of {json.dumps(schema['enum'])}"))
    if isinstance(value, str):
        _check_string(value, schema, ptr, out)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(Violation(ptr, "minimum", f"must be at least {schema['minimum']}"))
        if "maximum" in schema and value > schema["maximum"]:
            out.append(Violation(ptr, "maximum", f"must be at most {schema['maximum']}"))
    if isinstance(value, list):
        _check_array(value, schema, ptr, out)
    if isinstance(value, dict):
        _check_object(value, schema, ptr, out)
    _check_combinators(value, schema, ptr, out)


def _check_string(value: str, schema: dict, ptr: str, out: list[Violation]) -> None:
    if "minLength" in schema and len(value) < schema["minLength"]:
        out.append(Violation(ptr, "minLength", f"must be at least {schema['minLength']} characters"))
    if "maxLength" in schema and len(value) > schema["maxLength"]:
        out.append(Violation(ptr, "maxLength", f"must be at most {schema['maxLength']} characters"))
    if "pattern" in schema and not _pattern(schema["pattern"]).search(value):
        out.append(Violation(ptr, "pattern", f"must match {schema['pattern']}"))


def _check_array(value: list, schema: dict, ptr: str, out: list[Violation]) -> None:
    if "minItems" in schema and len(value) < schema["minItems"]:
        out.append(Violation(ptr, "minItems", f"needs at least {schema['minItems']} entries"))
    if "maxItems" in schema and len(value) > schema["maxItems"]:
        out.append(Violation(ptr, "maxItems", f"allows at most {schema['maxItems']} entries"))
    if schema.get("uniqueItems"):
        seen = [json.dumps(v, sort_keys=True) for v in value]
        if len(set(seen)) != len(seen):
            out.append(Violation(ptr, "uniqueItems", "has duplicate entries"))
    if isinstance(schema.get("items"), dict):
        for i, item in enumerate(value):
            _check(item, schema["items"], f"{ptr}/{i}", out)


def _check_object(value: dict, schema: dict, ptr: str, out: list[Violation]) -> None:
    props = schema.get("properties", {})
    for key in schema.get("required", ()):
        if key not in value:
            out.append(Violation(f"{ptr}/{_escape(key)}", "required", "is required"))
    if "minProperties" in schema and len(value) < schema["minProperties"]:
        out.append(Violation(ptr, "minProperties", f"needs at least {schema['minProperties']} members"))
    if "maxProperties" in schema and len(value) > schema["maxProperties"]:
        out.append(Violation(ptr, "maxProperties", f"allows at most {schema['maxProperties']} members"))
    extra = schema.get("additionalProperties", True)
    for key, item in value.items():
        sub = f"{ptr}/{_escape(key)}"
        if "propertyNames" in schema:
            _check(key, schema["propertyNames"], sub, out)
        if key in props:
            _check(item, props[key], sub, out)
        elif extra is False:
            out.append(Violation(sub, "additionalProperties", "is not a known field"))
        elif isinstance(extra, dict):
            _check(item, extra, sub, out)


def _matches(value, schema: dict, ptr: str) -> list[Violation]:
    found: list[Violation] = []
    _check(value, schema, ptr, found)
    return found


def _check_combinators(value, schema: dict, ptr: str, out: list[Violation]) -> None:
    for sub in schema.get("allOf", ()):
        _check(value, sub, ptr, out)
    if "anyOf" in schema:
        results = [_matches(value, s, ptr) for s in schema["anyOf"]]
        if all(results):
            out.extend(min(results, key=len))
    if "oneOf" in schema:
        results = [_matches(value, s, ptr) for s in schema["oneOf"]]
        passing = [r for r in results if not r]
        if len(passing) != 1:
            out.extend(min(results, key=len) if not passing else
                       [Violation(ptr, "oneOf", "matches more than one alternative")])
    if "not" in schema and not _matches(value, schema["not"], ptr):
        out.append(Violation(ptr, "not", "matches a forbidden form"))
    if "if" in schema:
        branch = "else" if _matches(value, schema["if"], ptr) else "then"
        if branch in schema:
            _check(value, schema[branch], ptr, out)


def validate(instance, schema_name: str, base_pointer: str = "") -> list[Violation]:
    """Every violation of `instance` against the named schema file."""
    return _matches(instance, load(schema_name), base_pointer)


def validate_def(instance, schema_name: str, def_name: str) -> list[Violation]:
    """Every violation of `instance` against one `$defs` entry of a schema file."""
    return _matches(instance, load(schema_name)["$defs"][def_name], "")


def args_schema(op: str) -> str:
    return index()["ops"][op]["args"]


def result_schema(op: str) -> str:
    return index()["ops"][op]["result"]


# Contract §6.3: how a schema failure maps to a refusal code.
def refusal_code(violation: Violation, op_known: bool = True) -> str:
    if not op_known:
        return "unknown_op"
    return {
        "additionalProperties": "unknown_field",
        "required": "missing_field",
        "maxItems": "cap_exceeded",
    }.get(violation.keyword, "invalid_value")
