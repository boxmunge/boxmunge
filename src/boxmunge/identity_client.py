# SPDX-License-Identifier: Apache-2.0
"""The deploy side of application identity: every call goes through the root helper.

`sudo -n $BOXMUNGE_ROOT/bin/boxmunge-identity <verb> ...` (no sudo when already
root). The helper alone reaches the identity service's admin socket; this side
passes only names and flags, never an identity block, and never logs what the
helper prints on stdout (member lists and invite links pass through it).

Exit codes from the helper: 65 refused, 66 missing (unknown project, realm or
user), 69 transport (identity service unreachable or out of contract), 75 busy.
Busy, a timeout, a missing helper, malformed output or any other status are
`transport` too: the answer couldn't be had, so nothing can be said about it.
"""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone

from boxmunge.paths import validate_project_name
from boxmunge.release_target import DeployRefused
from boxmunge.safe_text import line
from boxmunge.upgrade_floor import ROLLBACK_SAFETY_FLOOR as _FLOOR

HELPER = "boxmunge-identity"
TIMEOUT_SECONDS = 60
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
ROLLBACK_SAFETY_FLOOR = tuple(int(n) for n in _FLOOR.split("."))
_KINDS = {65: "refused", 66: "missing"}
_STDOUT_LIMIT = 4 * 1024 * 1024


class IdentityHelperError(Exception):
    """The helper refused, found nothing, or couldn't be asked. `kind` says which."""

    def __init__(self, kind: str, message: str, fix: str):
        if kind not in ("refused", "missing", "transport"):
            raise ValueError(f"unknown kind {kind!r}")
        self.kind, self.message, self.fix = kind, message, fix
        super().__init__(f"{message} Fix: {fix}")


def _transport(message: str, fix: str = "Check boxmunge health, then retry.") -> IdentityHelperError:
    return IdentityHelperError("transport", message, fix)


def _text(data) -> str:
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else (data or "")


def _helper_missing() -> IdentityHelperError:
    return _transport("The identity helper is missing.",
                      "Re-run the upgrade (install.sh may not have finished).")


def _run(paths, argv: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess:
    """`stdin_text` (an invite's name hint) goes on stdin, never argv."""
    command = [str(paths.bin / HELPER), *argv]
    if os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    try:
        stdin = {"stdin": subprocess.DEVNULL} if stdin_text is None else {"input": stdin_text.encode("utf-8")}
        result = subprocess.run(command, **stdin, capture_output=True,
                                timeout=TIMEOUT_SECONDS, check=False, env=dict(ENV))
    except FileNotFoundError:
        raise _helper_missing() from None
    except subprocess.TimeoutExpired:
        raise _transport(f"The identity helper didn't answer {argv[0]} within {TIMEOUT_SECONDS} seconds.") from None
    except OSError as exc:
        raise _transport(f"The identity helper couldn't be run ({exc.strerror or exc}).") from None
    if result.returncode == 0:
        return result
    stderr = [text for text in _text(result.stderr).splitlines() if text.strip()]
    last = line(stderr[-1], limit=1000) if stderr else ""
    if result.returncode == 127 or (HELPER in last and ("not found" in last or "No such file" in last)):
        raise _helper_missing()
    message, sep, fix = last.rpartition(" Fix: ")
    if not sep:
        message, fix = last or f"The identity helper exited with status {result.returncode}.", \
            "Check boxmunge health, then retry."
    raise IdentityHelperError(_KINDS.get(result.returncode, "transport"), message, fix)


def _flag(args: dict, key: str) -> bool:
    value = args.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false")
    return value


def _argv(verb: str, args: dict) -> list[str]:
    """The helper's argv for a data verb. Keys as the identity actions pass them."""
    if verb == "realms":
        return ["realms"]
    if verb == "status":
        return ["status", args["project"]]
    if verb == "rotate":
        return ["rotate", args["project"], *(flag for key, flag in (
            ("staging", "--staging"), ("revoke_previous", "--revoke-previous"),
            ("revoke_sessions", "--revoke-sessions")) if _flag(args, key))]
    if verb == "invite":
        out = ["invite", args["realm"]]
        for role in args.get("roles", []):
            out += ["--role", role]
        if _flag(args, "realm_admin"):
            out.append("--realm-admin")
        if args.get("ttl_seconds") is not None:
            out += ["--ttl", str(int(args["ttl_seconds"]))]
        if args.get("name_hint") is not None:
            out.append("--name-hint-stdin")   # the hint itself goes on stdin (_stdin)
        return out
    if verb == "members":
        return ["members", args["realm"]]
    if verb in ("disable", "enable"):
        return [verb, args["realm"], args["user_id"]]
    if verb == "reinvite":
        out = ["reinvite", args["realm"], args["user_id"]]
        if args.get("ttl_seconds") is not None:
            out += ["--ttl", str(int(args["ttl_seconds"]))]
        return out
    raise ValueError(f"{verb!r} is not an identity helper data verb")


def _json(result: subprocess.CompletedProcess, verb: str) -> dict:
    out = _text(result.stdout)
    if len(out) > _STDOUT_LIMIT or out.count("\n") != 1 or not out.endswith("\n"):
        raise _transport(f"The identity helper's answer to {verb} is not one JSON line.",
                         "Report it; check boxmunge health.")
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        raise _transport(f"The identity helper's answer to {verb} is not JSON.",
                         "Report it; check boxmunge health.") from None
    if not isinstance(data, dict):
        raise _transport(f"The identity helper's answer to {verb} is not a JSON object.",
                         "Report it; check boxmunge health.")
    return data


def call(paths, verb: str, args: dict) -> dict:
    """One data verb (realms, status, rotate, invite, members, disable, enable,
    reinvite); the helper's JSON answer. Never logged."""
    argv = _argv(verb, args)
    hint = args.get("name_hint") if verb == "invite" else None
    if hint is not None and (not isinstance(hint, str) or "\n" in hint):
        raise ValueError("name_hint must be one line of text")
    data = _json(_run(paths, argv, None if hint is None else hint + "\n"), verb)
    problem = count_problem(verb, data)
    if problem:
        raise _transport(f"The identity helper's answer to {verb} {problem}",
                         "Check that the identity service image matches this boxmunge release "
                         "(boxmunge health), and report it if it does.")
    return data


# The counts a realm must carry unless it awaits finalise or isn't ready (the
# action schemas allow null for every realm; the per-state rule lives here).
_COUNTS = {"realms": ("revision", "clients", "users_active"), "status": ("revision",)}


def count_problem(verb: str, data: dict) -> str | None:
    """Why the realms or status answer leaves a count null on a realm that
    must have it, or None."""
    from boxmunge.identity.admin_client import NULLABLE_STATES
    if verb not in _COUNTS:
        return None
    rows = data.get("realms") if verb == "realms" else [data]
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return "has no list of realms."
    for row in rows:
        if row.get("state") in NULLABLE_STATES:
            continue
        for key in _COUNTS[verb]:
            if row.get(key) is None:
                return (f"gives realm {row.get('realm')!r}, which is {row.get('state')!r}, no {key} "
                        f"(null or missing); only a realm awaiting finalise or not ready may.")
    return None


def _pass_through(result: subprocess.CompletedProcess) -> None:
    for text in _text(result.stdout).splitlines()[-20:]:
        print(f"  {line(text, limit=1000)}")


def _deploy_refused(what: str, err: IdentityHelperError) -> DeployRefused:
    return DeployRefused([f"Identity {what} failed: {err}"])


# ---- deploy verbs ---------------------------------------------------------------

def _manifest_uses_identity(manifest: dict) -> bool:
    if "identity" in manifest:
        return True
    services = manifest.get("services")
    for svc in (services.values() if isinstance(services, dict) else ()):
        routes = svc.get("routes") if isinstance(svc, dict) else None
        if any(isinstance(r, dict) and "gate" in r for r in (routes if isinstance(routes, list) else ())):
            return True
    return False


def _release_manifest(paths, project: str, staging: bool) -> dict:
    from boxmunge.manifest import load_manifest
    if staging:
        from boxmunge.staged_release import release_dir, slot_dir
        return load_manifest(release_dir(slot_dir(paths, project)) / "manifest.yml")
    return load_manifest(paths.project_manifest(project))


def _semver(text: str) -> tuple[int, int, int] | None:
    import re
    found = re.search(r"([0-9]+)\.([0-9]+)\.([0-9]+)", text)
    return tuple(int(x) for x in found.groups()) if found else None


def slot_version(paths, slot: str) -> tuple[int, int, int] | None:
    """The release a venv slot runs (as the upgrade shim's slot_version reads it)."""
    if slot not in ("a", "b"):
        return None
    try:
        result = subprocess.run([str(paths.root / f"env-{slot}" / "bin" / "boxmunge-server"), "--version"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
                                env=dict(ENV))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return _semver(_text(result.stdout)) if result.returncode == 0 else None


def probation_refusal(paths) -> str | None:
    """§9: while an upgrade is in probation and the slot it would roll back to is
    older than 0.13.4, an automatic rollback would serve gated routes with code
    that doesn't know them. Identity deploys wait for the probation to end."""
    from boxmunge.upgrade_state import read_probation
    prob = read_probation(paths)
    if prob is None:
        return None
    previous = slot_version(paths, str(prob.get("previous_slot")))
    if previous is not None and previous >= ROLLBACK_SAFETY_FLOOR:
        return None
    expires = prob.get("expires_at")
    try:
        when = datetime.fromisoformat(expires).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        when = f"its probation.json gives expires_at {line(repr(expires), limit=80)}"
    return f"Managed identity can be deployed once this upgrade leaves probation ({when})."


def ensure(paths, project: str, *, staging: bool) -> None:
    """Provision the project's identity for the release on disk (production, or the
    staged release). Raises DeployRefused with the helper's own words."""
    validate_project_name(project)
    from boxmunge.manifest import ManifestError
    from boxmunge.upgrade_state import UpgradeStateUnreadable
    try:
        uses = _manifest_uses_identity(_release_manifest(paths, project, staging))
        refusal = probation_refusal(paths) if uses else None
    except (ManifestError, UpgradeStateUnreadable) as exc:
        raise DeployRefused([f"Identity setup refused: {exc}. Nothing was changed. Fix it and deploy "
                             f"again."]) from exc
    if uses:
        if refusal is None:
            from boxmunge.identity import gate_probe
            refusal = gate_probe.deploy_blocked(paths)
        if refusal is not None:
            raise DeployRefused([f"Identity setup refused: {refusal} Nothing was changed."])
    try:
        _pass_through(_run(paths, ["ensure", project, *(["--staging"] if staging else [])]))
    except IdentityHelperError as err:
        raise _deploy_refused("setup", err) from err


def commit(paths, project: str) -> None:
    """Commit the project's staged membership change (the deploy is live and healthy)."""
    validate_project_name(project)
    _pass_through(_run(paths, ["commit", project]))


def revert(paths, project: str, *, staging: bool = False) -> None:
    """Drop the project's staged membership change (the deploy failed), or with
    `staging`, the staging client a failed stage leaves (and identity-staging.env)."""
    validate_project_name(project)
    _pass_through(_run(paths, ["revert", project, *(["--staging"] if staging else [])]))


def leave(paths, project: str) -> None:
    """Project delete: leave the realm now. The last member project is refused."""
    validate_project_name(project)
    try:
        _pass_through(_run(paths, ["leave", project]))
    except IdentityHelperError as err:
        raise _deploy_refused("leave", err) from err


def membership(paths, project: str) -> str | None:
    """The realm the project has committed membership of, or None."""
    validate_project_name(project)
    data = _json(_run(paths, ["membership", project]), "membership")
    realm = data.get("realm")
    if set(data) != {"realm"} or not (realm is None or isinstance(realm, str)):
        raise _transport("The identity helper's answer to membership is malformed.",
                         "Report it; check boxmunge health.")
    return realm
