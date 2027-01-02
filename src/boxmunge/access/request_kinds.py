# SPDX-License-Identifier: Apache-2.0
"""The changes that can be asked for: their parameters, their words, and the change itself.

- `key`      a new key for one project. The public key comes with the request.
- `project`  another project, or another preset, for whoever asks.
- `plugin`   a plugin's level on one project, or taking it away.

The first two are requests of kind `credential`, the third of kind
`plugin-access`. `check` reads what a caller sent, `describe` puts a request in
plain words for the owner, and `apply` makes the change inside a store.Change.
`apply` refuses whatever no longer fits; it changes nothing by halves.

What a caller typed appears only as a `Quoted` value. The screens put those in
quotation marks, apart from boxmunge's own words.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Container, Mapping

from boxmunge import plugin_store
from boxmunge.access import edit, plugin_grants
from boxmunge.access.ids import IdKind, PublicKey, format_time, mint, parse_public_key, parse_time
from boxmunge.access.presets import CLASSES, PRESETS
from boxmunge.access.requests import Request, RequestError
from boxmunge.access.schema import TIERS, AgentPrincipal, Credential, PresetGrant
from boxmunge.access.view import AccessView
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.safe_text import line

CREDENTIAL, PLUGIN = "credential", "plugin-access"
CHANGES = {"key": CREDENTIAL, "project": CREDENTIAL, "plugin": PLUGIN}
LABEL_MAX = 80
NO_LEVEL = "none"
_FIELDS = {"key": {"project", "preset", "label", "public_key", "expires_at"},
           "project": {"project", "preset", "expires_at"},
           "plugin": {"plugin", "project", "level"}}
# What each class of a preset lets a key do to its project, by its heading. Whoever adds a
# form to a class checks that these words still name what matters to an owner
# (tests/test_access_presets.py).
CLASS_WORDS = {
    "session": ("Access", "see what this key may do, and ask the owner for more. No key can approve a request."),
    "read": ("Reading", "read its status, logs, domains, jobs, backup list, uploads, sign-in setup, and image and "
                        "scan results. This changes nothing, except that a health check runs the project's own "
                        "smoke tests in its containers."),
    "release": ("Releases", "upload new versions and deploy them to staging and production, with the code, images "
                            "and settings they name; and undo the last deploy, which also puts the project's data "
                            "back to just before it."),
    "operate": ("Running", "pause it, which takes it offline, bring it back, and take backups."),
    "supply-chain": ("Images", "hold a service at its current image, release that hold, put a newer image live once "
                               "boxmunge's checks allow it, and end the project's trust in an image signer. Trusting "
                               "a new signer stays with the owner. It may also scan the images, and a scan can take "
                               "the project offline, as the nightly one can."),
    "data": ("Data, secrets", "read, set and remove its secrets; replace its identity secret, and sign everyone out; "
                              "change which user owns a service's data, which stops the service until the next "
                              "deploy; and copy a service's data into a named volume, which stops it meanwhile."),
    "recovery": ("Restore tests", "test-restore a backup, and rehearse it by restoring it into a separate copy. The "
                                  "live project is only read."),
}
NOT_EVERY_COMMAND = "These are the kinds of thing it may do, not a list of every command."
_LEVEL_WORDS = {"observe": "read the app's data", "operate": "read the app's data and run its actions",
                "manage": "read the app's data, run its actions, and run boxmunge's own actions on the project"}


@dataclass(frozen=True)
class Quoted:
    """Text somebody else chose, as it may be shown: one bounded line without a
    control character, and without the mark that ends a quotation."""
    text: str

    @classmethod
    def of(cls, text: str) -> Quoted:
        return cls(line(text, LABEL_MAX + 20).replace('"', "'").replace("“", "'").replace("”", "'"))

    def __str__(self) -> str:
        return f'"{self.text}"'


# --- what a caller sent -------------------------------------------------------

def public_key(value: object) -> PublicKey:
    """A public key as typed or read from a .pub file. Its comment is dropped."""
    words = value.split(None, 2) if isinstance(value, str) else []
    if len(words) < 2:
        raise ValueError('The public key must be one line such as "ssh-ed25519 AAAA...", as in the .pub file.')
    return parse_public_key(words[0], words[1], "The public key")


def level(text: Any) -> str:
    if text not in (*TIERS, NO_LEVEL):
        raise RequestError(f"The level must be one of: {', '.join((*TIERS, NO_LEVEL))}.")
    return text


def label(value: object) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > LABEL_MAX or not value.isprintable()
            or value != value.strip()):
        raise ValueError(f"The label must be one printable line of 1 to {LABEL_MAX} characters.")
    return value


def expiry(value: str | None, now: datetime) -> str | None:
    """The end of `30d`, `12h` or a UTC date `2026-12-31`, which is the end of that day."""
    if value is None:
        return None
    try:
        if span := re.fullmatch(r"([1-9]\d{0,3})([dh])", value, re.ASCII):
            until = now + timedelta(**{{"d": "days", "h": "hours"}[span[2]]: int(span[1])})
        elif re.fullmatch(r"\d{4}-\d\d-\d\d", value, re.ASCII):
            until = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(days=1, seconds=-1)
        else:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("--expires takes a number of days or hours (30d, 12h) or a date (2026-12-31).") from None
    if until <= now:
        raise ValueError(f"--expires {value} is in the past.")
    return format_time(until)


def check(change: object, values: object, now: datetime) -> tuple[str, dict[str, Any]]:
    """(kind, params) of the request a caller sent, checked field by field."""
    if not isinstance(change, str) or change not in CHANGES:
        raise RequestError(f"Ask for one of: {', '.join(CHANGES)}.")
    if not isinstance(values, dict) or set(values) != _FIELDS[change]:
        raise RequestError(f"A request for a {change} needs exactly: {', '.join(sorted(_FIELDS[change]))}.")
    out = dict(values)
    validate_storage_project_name(out["project"])
    if "preset" in out and (not isinstance(out["preset"], str) or out["preset"] not in PRESETS):
        raise RequestError(f"The preset must be one of: {', '.join(PRESETS)}.")
    if out.get("expires_at") is not None and parse_time(out["expires_at"], "expires_at") <= now:
        raise RequestError("The end date is in the past.")
    if change == "key":
        out["label"], out["public_key"] = label(out["label"]), public_key(out["public_key"]).line
    if change == "plugin":
        validate_project_name(out["plugin"])
        level(out["level"])
    return CHANGES[change], {"change": change, **out}


# --- whether it still fits, and what it says ----------------------------------

def _grant(view: AccessView, principal: str, project: str) -> PresetGrant | None:
    row = view.access.projects.get(project)
    return next((grant for grant in view.access.grants if isinstance(grant, PresetGrant)
                 and row and (grant.principal, grant.project) == (principal, row.id)), None)


def _tier(view: AccessView, params) -> str | None:
    held = plugin_grants.find(view.access, params["project"], params["plugin"])
    return held.tier if held else None


def installed(paths, *changes: Mapping[str, Any]) -> Container[str]:
    """The names of the plugins on the box, read only if one of these changes is about a plugin."""
    return plugin_store.installed(paths) if any(params["change"] == "plugin" for params in changes) else ()


def not_installed(params: Mapping[str, Any], plugins: Container[str]) -> str | None:
    """A level is for a plugin that is there: one installed later under the name would
    inherit it. Taking a level away always fits."""
    if params["change"] == "plugin" and params["level"] != NO_LEVEL and params["plugin"] not in plugins:
        return f"Plugin {params['plugin']} is not installed on this box. Install it first, then give it a level."
    return None


def refusal(view: AccessView, request: Request, now: datetime, plugins: Container[str]) -> str | None:
    """Why the request cannot be approved as things stand, or None. *plugins* is `installed`."""
    if view.ledger.fault:
        return view.ledger.fault
    if why := view.credential_refusal(request.credential, now):
        return f"The key that asked can no longer be used. {why}"
    if view.access.credentials[request.credential].principal != request.principal:
        return "The key that asked belongs to somebody else now."
    params = request.params
    end = params.get("expires_at")
    if end and parse_time(end) <= now:
        return f"The access asked for would already have ended, at {end}."
    return unfit(view, params, request.principal, now) or not_installed(params, plugins)


def unfit(view: AccessView, params: Mapping[str, Any], principal: str, now: datetime, *,
          reinstate: bool = False) -> str | None:
    """Why the change itself does not fit the access file, or None. With *reinstate*, a
    key that was revoked fits."""
    row = view.access.projects.get(params["project"])
    if row is None or view.revocation(row.id):
        return f"There is no project {params['project']} on this box."
    if params["change"] == "key":
        key = public_key(params["public_key"])
        if held := view.credential_for_key(key.fingerprint):
            return f"This key is already enrolled, as {held}."
        if not reinstate and (ended := view.newest_for_key(key.fingerprint, key.line)):
            return (f"This key was revoked at {ended.revoked_at}: {line(ended.reason)}. Only the owner can bring it "
                    "back, with: access add --reinstate")
    elif params["change"] == "project":
        if principal == view.access.owner:
            return "The owner's key already covers every project."
        held = _grant(view, principal, params["project"])
        if held and view.grant_refusal(held, now) is None and (held.preset, held.expires_at) == (
                params["preset"], params["expires_at"]):
            return f"This key already has {held.preset} on {params['project']}."
    elif (_tier(view, params) or NO_LEVEL) == params["level"]:
        return f"Plugin {params['plugin']} already has level {params['level']} on {params['project']}."
    return None


def preset_words(preset: str) -> list[tuple[str, str]]:
    """What a preset lets a key do, as (heading, words), one for each of its classes."""
    return [CLASS_WORDS[name] for name in CLASSES if name in PRESETS[preset].classes]


def _may(preset: str) -> list[tuple[str, str | Quoted]]:
    return [("What it may do", f"{preset} allows what follows. {NOT_EVERY_COMMAND}"), *preset_words(preset)]


def _until(end: str | None) -> str:
    return f"It ends at {end}." if end else "It has no end date."


def describe(view: AccessView, request: Request, plugins: Container[str]) -> list[tuple[str, str | Quoted]]:
    """The request as named lines. A `Quoted` value holds text the caller chose.
    *plugins* is `installed`."""
    params, access = request.params, view.access
    who, key = access.principals.get(request.principal), access.credentials.get(request.credential)
    owner = request.principal == access.owner
    lines: list[tuple[str, str | Quoted]] = [
        ("Asked by", "a key of the owner's, which agents may also be using" if owner else "a project key holder"),
        ("Its name", Quoted.of(who.label if who else "not in the access file")),
        ("With key", Quoted.of(key.label if key else "not in the access file")),
        ("Key id", f"{request.credential}" + (f", {key.fingerprint}" if key else "")),
        ("Asked at", request.created_at),
        ("Project", params["project"])]
    if params["change"] == "key":
        lines += [
            ("Change", f"a new key gets access to {params['project']}."),
            ("New key's name", Quoted.of(params["label"])),
            ("New key", public_key(params["public_key"]).fingerprint),
            ("Preset", params["preset"]), ("End", _until(params["expires_at"])), *_may(params["preset"])]
    elif params["change"] == "project":
        held = _grant(view, request.principal, params["project"])
        lines += [
            ("Change", f"every key of the one who asks gets access to {params['project']}."),
            ("Preset", params["preset"]),
            ("Before", f"{held.preset}. {_until(held.expires_at)}" if held else "no access to this project"),
            ("End", _until(params["expires_at"])), *_may(params["preset"])]
    else:
        level, held = params["level"], plugin_grants.find(access, params["project"], params["plugin"])
        lines += [
            ("Change", f"plugin {params['plugin']} " + (
                "loses the level the owner gave it on" if level == NO_LEVEL else f"may {_LEVEL_WORDS[level]}, on")
             + f" {params['project']}."),
            ("Before", f"level {_tier(view, params) or NO_LEVEL}"),
            ("Note", "The project's own manifest can give a plugin a level too. That stays as it is.")]
        if held and held.reads:
            lines.append(("Sensitive reads", f"{', '.join(held.reads)}. These stay as they are."))
        if params["plugin"] not in plugins:
            lines.append(("Not installed", f"There is no plugin {params['plugin']} on this box now."))
    return lines


# --- the change -----------------------------------------------------------------

def enrol_key(work, project_id: str, params: Mapping[str, Any], *, receipt: str | None, origin: str,
              reinstate: bool = False) -> tuple[str, str, str]:
    """A project agent with one key and one grant: (principal, credential, grant)."""
    key, now = public_key(params["public_key"]), format_time(work.now)
    ended = work.view.newest_for_key(key.fingerprint, key.line)
    if reinstate and ended is None:
        raise RequestError("This key was never revoked. Leave out --reinstate.")
    principal, credential, grant = mint(IdKind.PRINCIPAL), mint(IdKind.CREDENTIAL), mint(IdKind.GRANT)
    owner = work.access.owner
    work.access = edit.add_principal(work.access, principal, AgentPrincipal(params["label"], now, owner, receipt))
    work.access = edit.add_credential(work.access, work.ledger, credential, Credential(
        principal, key.kind, key.fingerprint, key.line, params["label"], now, params["expires_at"], origin,
        ended.hash if reinstate else None))
    work.access = edit.add_grant(work.access, PresetGrant(grant, principal, project_id, params["preset"], now, owner,
                                                          receipt, None))
    return principal, credential, grant


def apply(work, paths, request: Request, receipt: str) -> None:
    """Make the change the request asks for. The new rows carry the receipt's id."""
    params = request.params
    if why := refusal(work.view, request, work.now, installed(paths, params)):
        raise RequestError(why)
    project = work.access.projects[params["project"]].id
    if params["change"] == "key":
        enrol_key(work, project, params, receipt=receipt, origin=f"request {request.id}")
    elif params["change"] == "project":
        held = _grant(work.view, request.principal, params["project"])
        if held:
            work.revoke(edit.revoke_grant, held.id, reason=f"replaced by {receipt}")
        work.access = edit.add_grant(work.access, PresetGrant(
            mint(IdKind.GRANT), request.principal, project, params["preset"], format_time(work.now),
            work.access.owner, receipt, params["expires_at"]))
    else:
        tier = None if params["level"] == NO_LEVEL else params["level"]
        plugin_grants.set_tier(work, paths, params["project"], params["plugin"], tier, f"request {receipt}")
