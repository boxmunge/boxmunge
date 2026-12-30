# SPDX-License-Identifier: Apache-2.0
"""Client for the identity service's admin socket (contract v2 §6).

Only the root helper uses this: being able to connect to the socket is the
authorisation, so nothing else on the box may reach it. Every request is
validated against the vendored schemas before it is sent, and every response
after it arrives, together with the rules the schemas can't express (non-null
fields on a `ready` realm, idle <= absolute, route roles within client roles).
A response that breaks any of them is an `internal`-class refusal naming the op
and the field; nothing is ever defaulted.
"""
from __future__ import annotations

import json
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from boxmunge.identity import contract_schema as cs
from boxmunge.ulid import generate_ulid

ADMIN_SOCKET = "/run/boxmunge-idp/admin/admin.sock"
MAX_LINE = 524_288
DEFAULT_TIMEOUT = 10.0
# These read or convert a whole realm store. An export answers within 100 s. A finalise has no
# time limit of its own; giving up on it early would only make the owner run the restore again.
TIMEOUTS = {"export.snapshot": 120.0, "restore.finalise": 900.0, "keys.rotate": 90.0}
ACTORS = ("operator:ssh", "operator:supervisor")


class IdentityRefusal(Exception):
    """The identity service refused an op, or answered outside the contract.

    `str()` is the operator-facing sentence: the IdP's message and its fix.
    Neither ever carries a secret (contract §6.2).
    """

    def __init__(self, op: str, code: str, field: str | None, message: str, fix: str):
        self.op, self.code, self.field, self.message, self.fix = op, code, field, message, fix
        where = f" (at {field})" if field else ""
        super().__init__(f"Identity service refused {op}{where}: {message} Fix: {fix}")


class NoAnswer(IdentityRefusal):
    """No whole answer came back, so the op may have been carried out, or still be running."""


def _contract_breach(op: str, field: str, what: str) -> IdentityRefusal:
    return IdentityRefusal(
        op, "internal", field,
        f"The identity service's answer to {op} breaks contract v2: {field or '/'} {what}.",
        "Check that the identity service image matches this boxmunge release "
        "(boxmunge health), and report it if it does.")


class Transport(Protocol):
    def exchange(self, line: bytes, timeout: float) -> bytes: ...


class UnixSocketTransport:
    """One connection per request over the admin socket."""

    def __init__(self, path: str = ADMIN_SOCKET):
        self.path = path

    def exchange(self, line: bytes, timeout: float) -> bytes:
        """`timeout` bounds the whole exchange (connect, send and every read), not
        each read: a service trickling bytes can't hold the caller past it."""
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("the exchange's deadline passed")
            return left

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(remaining())
            try:
                sock.connect(self.path)
            except socket.timeout:
                raise
            except OSError as exc:
                raise IdentityRefusal(
                    "connect", "internal", None,
                    f"Can't reach the identity service at {self.path} ({exc.strerror or exc}).",
                    "Check boxmunge health: it names what is wrong with the identity service and the fix.",
                ) from exc
            sock.settimeout(remaining())
            sock.sendall(line)
            buf = bytearray()
            while not buf.endswith(b"\n"):
                sock.settimeout(remaining())
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_LINE + 1:
                    raise _contract_breach("read", "", "is longer than 524,288 bytes")
            return bytes(buf)


@dataclass
class AdminClient:
    transport: Transport
    actor: str = "operator:ssh"
    new_id: Callable[[], str] = generate_ulid

    def __post_init__(self):
        if self.actor not in ACTORS:
            raise ValueError(f"actor must be one of {ACTORS}, not {self.actor!r}")

    def call(self, op: str, args: dict) -> dict:
        if op not in cs.op_names():
            raise ValueError(f"{op!r} is not a contract v2 op")
        request = {"v": 1, "id": self.new_id(), "op": op, "actor": self.actor, "args": args}
        bad = cs.validate(request, "envelope.request.json")
        if bad:
            v = bad[0]
            # Our own request is wrong: a programming error, never sent.
            raise ValueError(f"{op} request {v.pointer} {v.message}")
        problem = request_problem(op, args)
        if problem:
            raise ValueError(f"{op} request {problem[0]} {problem[1]}")
        line = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        if len(line) > MAX_LINE:
            raise IdentityRefusal(op, "request_too_large", None,
                                  f"The {op} request is {len(line)} bytes; the limit is 524,288.",
                                  "Declare fewer clients, routes or roles in this realm.")
        timeout = TIMEOUTS.get(op, DEFAULT_TIMEOUT)
        try:
            raw = self.transport.exchange(line, timeout)
        except socket.timeout as exc:
            raise NoAnswer(op, "internal", None,
                           f"The identity service didn't answer {op} within {timeout:g} seconds.",
                           "Check boxmunge health; retry once the identity service is healthy.") from exc
        except OSError as exc:      # the service went away mid-exchange
            raise NoAnswer(op, "internal", None,
                           f"The connection to the identity service broke before it answered {op} "
                           f"({exc.strerror or exc}), so {op} may or may not have been carried out.",
                           "Check boxmunge health; retry once the identity service is healthy.") from exc
        return self._parse(op, request["id"], raw)

    def _parse(self, op: str, req_id: str, raw: bytes) -> dict:
        if not raw.endswith(b"\n"):
            breach = _contract_breach(op, "", "is not a complete line")
            raise NoAnswer(op, breach.code, breach.field, breach.message, breach.fix)
        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _contract_breach(op, "", "is not JSON") from None
        bad = cs.validate(response, "envelope.response.json")
        if bad:
            raise _contract_breach(op, bad[0].pointer, bad[0].message)
        if response["id"] not in (req_id, None):
            raise _contract_breach(op, "/id", "doesn't echo the request id")
        if response["ok"] is False:
            err = response["error"]
            raise IdentityRefusal(op, err["code"], err["field"], err["message"], err["fix"])
        if response["id"] != req_id:
            raise _contract_breach(op, "/id", "doesn't echo the request id")
        result = response["result"]
        bad = cs.validate(result, cs.result_schema(op), "/result")
        if bad:
            raise _contract_breach(op, bad[0].pointer, bad[0].message)
        problem = result_problem(op, result)
        if problem:
            raise _contract_breach(op, *problem)
        return result


# Rules the schemas don't express (contract §6.5-6.7, §6.16).
_STATUS_NULLABLE_WHEN_READY = {"disabled_at", "secret_rotated_at",
                               "previous_secret_valid_until", "finalised_at",
                               "starting_reason"}       # §6.16: null in every state but `starting`
_LIST_ROW_READY = ("display_name", "revision", "clients", "users_active")
# The only states whose counts may be null: a restore awaiting finalise, the
# not-ready ones and a start-up still at work. Every other state, `ready` and any the schemas add, must count.
NULLABLE_STATES = frozenset({"awaiting_finalise", "store_too_new", "store_not_migrated", "journal_too_new",
                             "starting", "start_up_failed"})
_HEALTH_ROW_READY = ("store_schema", "active_kid", "key_rotation_due_at")


def _nulls(value, ptr: str, allowed: set[str]):
    if isinstance(value, dict):
        for key, item in value.items():
            sub = f"{ptr}/{key}"
            if item is None and key not in allowed:
                yield sub
            else:
                yield from _nulls(item, sub, allowed)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _nulls(item, f"{ptr}/{i}", allowed)


def _session_problem(session, ptr: str):
    if session and session["idle_seconds"] > session["absolute_seconds"]:
        return (f"{ptr}/idle_seconds", "is longer than absolute_seconds")
    return None


def _client_route_problem(clients, ptr: str):
    for i, client in enumerate(clients or ()):
        allowed = set(client["allowed_roles"])
        for j, route in enumerate(client["gate_routes"]):
            extra = sorted(set(route["roles"]) - allowed)
            if extra:
                return (f"{ptr}/{i}/gate_routes/{j}/roles",
                        f"names {', '.join(extra)}, outside the client's allowed_roles")
    return None


def result_problem(op: str, result: dict) -> tuple[str, str] | None:
    """The first prose-only rule `result` breaks, as (pointer, what), or None."""
    if op == "realm.status":
        if result["state"] not in NULLABLE_STATES:
            for ptr in _nulls(result, "/result", _STATUS_NULLABLE_WHEN_READY):
                return (ptr, f"is null on realm {result['realm']}, which is {result['state']}")
        return (_session_problem(result.get("session"), "/result/session")
                or _client_route_problem(result.get("clients"), "/result/clients"))
    if op == "realm.list":
        for i, row in enumerate(result["realms"]):
            if row["state"] not in NULLABLE_STATES:
                for key in _LIST_ROW_READY:
                    if row[key] is None:
                        return (f"/result/realms/{i}/{key}",
                                f"is null on realm {row['realm']}, which is {row['state']}")
    if op == "health":
        for i, row in enumerate(result["realms"]):
            if row["state"] not in NULLABLE_STATES:
                for key in _HEALTH_ROW_READY:
                    if row[key] is None:
                        return (f"/result/realms/{i}/{key}",
                                f"is null on realm {row['realm']}, which is {row['state']}")
    return None


def request_problem(op: str, args: dict) -> tuple[str, str] | None:
    """Prose-only rules on our own `realm.apply` args, checked before sending."""
    if op != "realm.apply":
        return None
    spec = args["spec"]
    return (_session_problem(spec.get("session"), "/args/spec/session")
            or _client_route_problem(spec.get("clients"), "/args/spec/clients"))
