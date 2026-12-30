# SPDX-License-Identifier: Apache-2.0
"""The root identity helper's command line: verbs, arguments and exit codes.

Every argument is validated here, in Python, even though the sudo wrapper
(bootstrap/identity-ensure.sh) already checked the verb and the shape of the
first argument. Nothing about a project's identity block is ever taken from
the command line: the helper reads it from the release on disk.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from boxmunge.identity.manifest import realm_name_problem
from boxmunge.identity.text_rule import normalise, text_problem
from boxmunge.paths import InvalidProjectName, validate_project_name

EXIT_USAGE = 64
EXIT_REFUSED = 65
EXIT_MISSING = 66
EXIT_TRANSPORT = 69
EXIT_BUSY = 75

PROJECT_VERBS = ("ensure", "commit", "revert", "leave", "membership", "status", "rotate")
REALM_VERBS = ("invite", "members", "disable", "enable", "reinvite")
ROOT_VERBS = ("reconcile", "retire", "prune", "offbox-adopt", "keys-rotate", "brand-clear", "journal-quota",
              "retry-start-up")
# Root verbs that ask the owner to type the realm name (they keep stdin).
TYPED_VERBS = ("retire", "offbox-adopt")
# The root verb about every realm at once: it takes no name, and waits for a restart.
RETRY_VERB = "retry-start-up"
# The owner's gate probe of the running Caddy (writes the record identity deploys need).
PROBE_VERB = "probe"
OWNER_VERBS = ROOT_VERBS + (PROBE_VERB,)
VERBS = ("realms", PROBE_VERB) + PROJECT_VERBS + REALM_VERBS + ROOT_VERBS
DATA_VERBS = ("membership", "status", "realms", "invite", "members", "disable", "enable", "reinvite",
              "rotate")
DEPLOY_USER = "deploy"

USER_ID_RE = re.compile(r"[0-7][0-9a-hjkmnp-tv-z]{25}")
ROLE_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
TTL_MIN, TTL_MAX = 600, 1_209_600
NAME_HINT_MAX = 64
JOURNAL_QUOTA_MIN, JOURNAL_QUOTA_MAX = 64, 65_536      # MiB, contract §6.5

_FLAGS = {
    "ensure": {"--staging"},
    "revert": {"--staging"},
    "rotate": {"--staging", "--revoke-previous", "--revoke-sessions"},
    # The name hint is personal data: it comes on stdin, never on argv (ps, sudo logs).
    "invite": {"--realm-admin", "--name-hint-stdin"},
    "keys-rotate": {"--retire-previous-now"},
}
_VALUED = {"invite": {"--role", "--ttl"}, "reinvite": {"--ttl"}}
_USAGE = {
    "realms": "realms", "probe": "probe", "ensure": "ensure <project> [--staging]", "commit": "commit <project>",
    "revert": "revert <project> [--staging]", "leave": "leave <project>", "membership": "membership <project>",
    "status": "status <project>",
    "rotate": "rotate <project> [--staging] [--revoke-previous] [--revoke-sessions]",
    "invite": "invite <realm> [--role R]... [--realm-admin] [--ttl SECONDS] [--name-hint-stdin]",
    "members": "members <realm>", "disable": "disable <realm> <user_id>",
    "enable": "enable <realm> <user_id>", "reinvite": "reinvite <realm> <user_id> [--ttl SECONDS]",
    "reconcile": "reconcile <realm>", "retire": "retire <realm>", "prune": "prune <realm>",
    "offbox-adopt": "offbox-adopt <realm>",
    "keys-rotate": "keys-rotate <realm> [--retire-previous-now]", "brand-clear": "brand-clear <realm>",
    "journal-quota": "journal-quota <realm> <MiB>", "retry-start-up": "retry-start-up",
}


class HelperError(Exception):
    """A refusal: one stderr line `message Fix: fix`, and the exit code."""

    def __init__(self, code: int, message: str, fix: str):
        self.code, self.message, self.fix = code, message.strip(), fix.strip()
        super().__init__(self.line())

    def line(self) -> str:
        return " ".join(f"{self.message} Fix: {self.fix}".split())


def usage(message: str, verb: str | None = None) -> HelperError:
    form = _USAGE.get(verb or "", "<verb> ...")
    return HelperError(EXIT_USAGE, message, f"Use: boxmunge-identity {form}")


@dataclass(frozen=True)
class Request:
    verb: str
    project: str | None = None
    realm: str | None = None
    user_id: str | None = None
    staging: bool = False
    revoke_previous: bool = False
    revoke_sessions: bool = False
    retire_previous_now: bool = False
    realm_admin: bool = False
    roles: tuple[str, ...] = ()
    ttl: int | None = None
    journal_quota_mib: int | None = None
    name_hint_stdin: bool = False
    name_hint: str | None = None      # read from stdin by the helper, never parsed from argv


def _project(value: str, verb: str) -> str:
    try:
        validate_project_name(value)
    except InvalidProjectName as exc:
        raise usage(str(exc), verb) from None
    return value


def _realm(value: str, verb: str) -> str:
    problem = realm_name_problem(value)
    if problem:
        raise usage(f"realm: {problem}", verb)
    return value


def whole_number_in(value: str, low: int, high: int) -> bool:
    """Plain digits within range. The length goes first: int() raises on thousands of digits."""
    return (len(value) <= len(str(high)) and value.isascii() and value.isdigit()
            and low <= int(value) <= high)


def _ttl(value: str, verb: str) -> int:
    if not whole_number_in(value, TTL_MIN, TTL_MAX):
        raise usage(f"--ttl {value!r} must be a whole number of seconds from {TTL_MIN} to {TTL_MAX}", verb)
    return int(value)


def _journal_quota(value: str, verb: str) -> int:
    if not whole_number_in(value, JOURNAL_QUOTA_MIN, JOURNAL_QUOTA_MAX):
        raise usage(f"the journal quota {value!r} must be a whole number of MiB from {JOURNAL_QUOTA_MIN} to "
                    f"{JOURNAL_QUOTA_MAX}", verb)
    return int(value)


def read_name_hint(stream) -> str:
    """The invite's name hint from stdin (--name-hint-stdin): one line, its
    newline dropped, 1 to NAME_HINT_MAX characters under the contract's text rule."""
    raw = stream.buffer.read(NAME_HINT_MAX * 4 + 2) if hasattr(stream, "buffer") else stream.read().encode()
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise usage("the name hint on stdin is not UTF-8", "invite") from None
    value = value[:-1] if value.endswith("\n") else value
    value = normalise(value)
    if not 1 <= len(value) <= NAME_HINT_MAX:
        raise usage(f"the name hint on stdin must be 1 to {NAME_HINT_MAX} characters", "invite")
    if (problem := text_problem(value)) is not None:
        raise usage(f"the name hint on stdin {problem}", "invite")
    return value


def _options(verb: str, rest: list[str]) -> dict:
    flags, valued = _FLAGS.get(verb, set()), _VALUED.get(verb, set())
    out: dict = {"roles": []}
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in flags:
            key = token[2:].replace("-", "_")
            if out.get(key):
                raise usage(f"{token} is given twice", verb)
            out[key] = True
        elif token in valued:
            if i + 1 >= len(rest):
                raise usage(f"{token} needs a value", verb)
            value = rest[i + 1]
            i += 1
            if token == "--role":
                if not ROLE_RE.fullmatch(value):
                    raise usage(f"--role {value!r} must be a lowercase role name such as member", verb)
                if value in out["roles"]:
                    raise usage(f"--role {value} is given twice", verb)
                out["roles"].append(value)
            elif "ttl" in out:
                raise usage(f"{token} is given twice", verb)
            else:
                out["ttl"] = _ttl(value, verb)
        else:
            raise usage(f"unexpected argument {token!r}", verb)
        i += 1
    out["roles"] = tuple(out["roles"])
    return out


def parse_argv(argv: list[str]) -> Request:
    if not argv:
        raise usage("a verb is required")
    verb, rest = argv[0], list(argv[1:])
    if verb not in VERBS:
        raise usage(f"unknown verb {verb!r}; verbs are {', '.join(VERBS)}")
    if verb in ("realms", PROBE_VERB, RETRY_VERB):
        if rest:
            raise usage(f"{verb} takes no arguments", verb)
        return Request(verb)
    if not rest:
        raise usage(f"{verb} needs a {'project' if verb in PROJECT_VERBS else 'realm'} name", verb)
    first, rest = rest[0], rest[1:]
    fields: dict = {}
    if verb in ("disable", "enable", "reinvite"):
        if not rest or not USER_ID_RE.fullmatch(rest[0]):
            raise usage("a user id (26 characters, as identity members lists it) is required", verb)
        fields["user_id"], rest = rest[0], rest[1:]
    if verb == "journal-quota":
        if not rest:
            raise usage("journal-quota needs the new quota in MiB", verb)
        fields["journal_quota_mib"], rest = _journal_quota(rest[0], verb), rest[1:]
    fields.update(_options(verb, rest))
    if verb in PROJECT_VERBS:
        fields["project"] = _project(first, verb)
    else:
        fields["realm"] = _realm(first, verb)
    return Request(verb, **fields)
