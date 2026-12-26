# SPDX-License-Identifier: Apache-2.0
"""Root's identity helper: the only path to the identity service's admin socket.

Run as `python -I -m boxmunge.commands.identity_ensure <verb> ...` through the
sudo wrapper `$BOXMUNGE_ROOT/bin/boxmunge-identity` (bootstrap/identity-ensure.sh).
Reaching the admin socket is the authorisation (contract v2 §6.1), so nothing
else on the box connects to it.

Output: data verbs print exactly one JSON line on stdout and nothing else;
ensure, commit, revert and leave print the deploy's lines; root verbs print
what they did. A refusal is one stderr line, `message Fix: fix`, with exit
64 (usage), 65 (refused), 66 (unknown project, realm or user), 69 (the
identity service can't be reached or answered outside the contract) or 75
(a realm lock stayed busy). No secret is ever printed: client secrets go only
into env files. An invite link is printed once, in the JSON result, and is
never logged or audited.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone

from boxmunge.identity import idp_starting, realms
from boxmunge.identity.admin_client import ADMIN_SOCKET, AdminClient, IdentityRefusal, UnixSocketTransport
from boxmunge.identity.helper_args import (
    DATA_VERBS, DEPLOY_USER, EXIT_BUSY, EXIT_MISSING, EXIT_REFUSED, EXIT_TRANSPORT, EXIT_USAGE, OWNER_VERBS,
    PROBE_VERB, RETRY_VERB, ROOT_VERBS, TYPED_VERBS, HelperError, Request, parse_argv, read_name_hint)
from boxmunge.identity.idp_starting import ADMIN_STARTING, StartedClient
from boxmunge.identity.provision import Outcome, ProvisionRefused, Provisioner, staging_before_production
from boxmunge.identity.reconcile import ReconcileRefused
from boxmunge.identity.release_source import (
    ReleaseRefused, active_and_healthy, identity_block, load_release)
from boxmunge.lock_file import LockBusy
from boxmunge.paths import BoxPaths, InvalidProjectName
from boxmunge.state import StateError

_DEFAULT_FIX = "Correct what the message names, then retry."


class _Transport(UnixSocketTransport):
    """The admin socket, with every failure past connect reported as unreachable."""

    def exchange(self, line: bytes, timeout: float) -> bytes:
        try:
            return super().exchange(line, timeout)
        except (IdentityRefusal, socket.timeout):
            raise
        except OSError as exc:
            raise IdentityRefusal("exchange", "internal", None,
                                  f"The connection to the identity service at {self.path} failed ({exc}).",
                                  "Check boxmunge health; retry once the identity service is healthy.") from exc


# The deploy side gives up on the helper after identity_client.TIMEOUT_SECONDS (60 s) and kills sudo,
# which doesn't pass SIGKILL on: the helper ends itself first, so it can't write identity.env after
# the deploy has moved on. Every write it makes is atomic, so this is the same as a crash, which the
# next ensure recovers from.
RUNTIME_LIMIT_SECONDS = 50


def _bound_runtime() -> None:
    import signal
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(RUNTIME_LIMIT_SECONDS)


def _euid() -> int:
    return os.geteuid()


def actor() -> str:
    return "operator:ssh" if os.environ.get("SUDO_USER") else "operator:supervisor"


def admin_client(who: str) -> AdminClient:
    return AdminClient(_Transport(ADMIN_SOCKET), actor=who)


def identity_absent(paths) -> bool:
    """No identity on this box: no realms.json and no admin socket."""
    return not os.path.lexists(realms.realms_path(paths)) and not os.path.lexists(ADMIN_SOCKET)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _split(text: str) -> tuple[str, str]:
    if " Fix: " in text:
        message, _, fix = text.rpartition(" Fix: ")
        return message, fix
    marker = "Nothing was changed."
    if marker in text:
        head, _, tail = text.partition(marker)
        if tail.strip():
            return head + marker, tail
    return text, _DEFAULT_FIX


def as_helper_error(exc: BaseException) -> HelperError:
    """The refusal line and exit code for anything a verb raised."""
    if isinstance(exc, HelperError):
        return exc
    if isinstance(exc, ReleaseRefused):
        return HelperError(EXIT_MISSING if exc.missing else EXIT_REFUSED, exc.message, exc.fix)
    if isinstance(exc, ReconcileRefused):
        return HelperError(EXIT_REFUSED, exc.message, exc.fix)
    if isinstance(exc, LockBusy):
        return HelperError(EXIT_BUSY, "A realm lock stayed busy.", "Retry in a minute.")
    if isinstance(exc, IdentityRefusal):
        code = {"internal": EXIT_TRANSPORT, ADMIN_STARTING: EXIT_TRANSPORT,
                "realm_not_found": EXIT_MISSING}.get(exc.code, EXIT_REFUSED)
        return HelperError(code, str(exc).rpartition(" Fix: ")[0], exc.fix)
    if isinstance(exc, ProvisionRefused):
        if isinstance(exc.__context__, LockBusy):
            return HelperError(EXIT_BUSY, *_split(str(exc)))
        cause = exc.__cause__
        if isinstance(cause, IdentityRefusal) and cause.code in ("internal", ADMIN_STARTING):
            return HelperError(EXIT_TRANSPORT, *_split(str(exc)))
        return HelperError(EXIT_REFUSED, *_split(str(exc)))
    if isinstance(exc, InvalidProjectName):
        return HelperError(EXIT_USAGE, str(exc), "Name a project as boxmunge list shows it.")
    return HelperError(EXIT_REFUSED, *_split(str(exc)))


# ---- deploy verbs -------------------------------------------------------------

def _provisioner(paths, idp: AdminClient, read_image=None) -> Provisioner:
    return Provisioner(paths, idp, now=_now, read_image=read_image)


def _recover_earlier(paths, prov: Provisioner, project: str, release: str, out: Outcome) -> None:
    """Finish an intent an earlier release of this project left open (a crash)."""
    data = realms.load(paths)
    for entry in (data or realms.empty())["realms"].values():
        intent = entry["intent"]
        if intent and intent["project"] == project and intent["release"] != release:
            done = prov.recover(project, active_and_healthy(paths, project, intent["release"]))
            out.lines += done.lines
            out.notices += done.notices
            return


# The service's start and the gate probe share this much of the helper's budget, so the
# provisioning and the auth-host reload after them still fit inside RUNTIME_LIMIT_SECONDS.
SETUP_SECONDS = 40


def start_service(paths) -> list[str]:
    """The identity service's start hook: start it (identity.service.ensure_running),
    then the gate probe it needs before any identity deploy (ensure_probed). Tests replace it."""
    from boxmunge.identity.service import ServiceError, ensure_probed, ensure_running
    deadline = time.monotonic() + SETUP_SECONDS
    try:
        lines = ensure_running(paths)
        return lines + ensure_probed(paths, deadline=deadline)
    except ServiceError as exc:
        raise HelperError(EXIT_TRANSPORT, *_split(str(exc))) from exc


def serve_auth_hosts(paths, *, retry: str = "deploy again") -> None:
    """Caddy serves every live realm's auth host (identity.auth_sites.sync): tests replace it.
    `retry` ends the fix: what the owner runs once Caddy's problem is fixed."""
    from boxmunge.docker import DockerError
    from boxmunge.identity import auth_sites
    try:
        auth_sites.sync(paths)
    except (DockerError, ValueError) as exc:
        raise HelperError(EXIT_TRANSPORT, f"Caddy could not be given the identity realms' sign-in hosts: "
                          f"{str(exc).rstrip('.')}.",
                          f"Fix what it names (boxmunge health shows Caddy's state), then {retry}.") from exc


def ensure(paths, idp_factory, req: Request) -> Outcome:
    release = load_release(paths, req.project, req.staging)
    block = identity_block(paths, release)
    out = Outcome()
    if block is None and identity_absent(paths):
        return out
    if req.staging and block is not None and identity_absent(paths):
        raise ProvisionRefused(staging_before_production(req.project, block["realm"]))
    if block is not None:
        serve_auth_hosts(paths)               # the realms' sign-in hosts, which the probe checks
        out.lines += start_service(paths)     # the first identity deploy starts the service and probes
    idp = idp_factory()
    prov = _provisioner(paths, idp, release.read_image)
    if not req.staging:
        _recover_earlier(paths, prov, req.project, release.ref, out)
    done = prov.ensure(req.project, block, staging=req.staging, release=release.ref)
    out.lines += done.lines
    out.notices += done.notices
    if block is not None:
        serve_auth_hosts(paths)               # a new realm's auth host, before the deploy probes it
    return out


def _open_release(paths, project: str) -> str | None:
    """The release the project's open intent was staged for, or None."""
    for entry in (realms.load(paths) or realms.empty())["realms"].values():
        if entry["intent"] and entry["intent"]["project"] == project:
            return entry["intent"]["release"]
    return None


def commit(paths, idp_factory, req: Request) -> Outcome:
    """Commit only what the deploy state records as live and deployed: the
    intent's own release, with outcome "deployed". Anything else (a rollback
    recorded over a failed join, say) is refused and the intent stays open."""
    if identity_absent(paths):
        return Outcome()
    release = _open_release(paths, req.project)
    if release is None:
        return Outcome()
    if not active_and_healthy(paths, req.project, release):
        raise ProvisionRefused(
            f"{req.project}'s identity change was staged for release {release}, which the deploy state "
            f"doesn't record as live and deployed, so it is not committed. Nothing was changed. Deploy "
            f"{req.project} again: its deploy finishes or reverts the change.")
    return _provisioner(paths, idp_factory()).commit(req.project)


def revert(paths, idp_factory, req: Request) -> Outcome:
    if identity_absent(paths):
        return Outcome()
    prov = _provisioner(paths, idp_factory())
    return prov.revert_staging(req.project) if req.staging else prov.revert(req.project)


def leave(paths, idp_factory, req: Request) -> Outcome:
    """Project delete: drop any open change, then stage the leave and commit it at once.
    The last member project is refused (only `identity retire` ends a realm)."""
    if identity_absent(paths):
        return Outcome()
    prov = _provisioner(paths, idp_factory())
    out = prov.revert(req.project)
    data = prov._load()
    realm = realms.realm_of(data, req.project)
    if realm is None:
        return out
    prov._stage_leave(data, req.project, realm, "project-delete")   # its "once live" line doesn't apply
    done = prov.commit(req.project)
    out.lines += done.lines
    out.notices += done.notices
    return out


def membership(paths, req: Request) -> dict:
    """The realm `project` has committed membership of (for the rollback check)."""
    data = realms.load(paths)
    for name, entry in sorted((data or realms.empty())["realms"].items()):
        member = entry["members"].get(req.project)
        if member is not None and member["deployed"] is not None:
            return {"realm": name}
    return {"realm": None}


# The verbs that only show a realm's state: `starting` is shown, not waited for.
DISPLAYS = ("status", "realms")

DEPLOY = {"ensure": ensure, "commit": commit, "revert": revert, "leave": leave}


# ---- entry point --------------------------------------------------------------

def _ask_tty(prompt: str) -> str:
    from boxmunge.commands.confirm import ask
    typed = ask("identity", prompt.removesuffix(": "),
                retry="run it in an interactive SSH session: sudo boxmunge-server identity <verb> <realm>")
    if typed is None:
        raise HelperError(EXIT_REFUSED, "This step asks you to type the realm name, and nothing was typed.",
                          "Run it in an interactive SSH session: sudo boxmunge-server identity <verb> <realm>")
    return typed


def repair_auth_host_list(paths) -> None:
    """Rewrite deploy's auth-host list from realms.json (byte-compared, so
    usually no write). A crash between the two writes, or realms.json put
    back alone, would otherwise leave deploy's reserved-host check blind
    until the next realms change."""
    from boxmunge.identity import auth_host_list
    with realms.file_lock(paths):
        data = realms.load(paths)
        if data is not None:
            auth_host_list.write(paths, data)


def _started_factory(req: Request, factory):
    """Clients that wait while the identity service finishes its start-up work: within the
    helper's own budget, or as long as an owner's typed verb can (those have no alarm)."""
    if req.verb in DISPLAYS + (RETRY_VERB,):       # retry-start-up waits for its own restart
        return factory
    until = None if req.verb in TYPED_VERBS else idp_starting.clock() + SETUP_SECONDS
    return lambda: StartedClient(factory(), until)


def run(paths, req: Request, *, idp_factory=None, ask=_ask_tty) -> int:
    who = actor()
    repair_auth_host_list(paths)
    idp_factory = _started_factory(req, idp_factory or (lambda: admin_client(who)))
    from boxmunge.identity.notices import deliver
    if req.verb == PROBE_VERB:
        from boxmunge.identity.gate_probe_cmd import run as run_probe
        for text in run_probe(paths):
            print(text)
        return 0
    if req.name_hint_stdin:
        req = replace(req, name_hint=read_name_hint(sys.stdin))
    if req.verb in ROOT_VERBS:
        from boxmunge.commands.identity_admin_cmd import ROOT
        idp = idp_factory()
        args = (paths, idp, req.realm, who) + ((ask,) if req.verb in TYPED_VERBS else ())
        options = {"keys-rotate": {"retire_previous_now": req.retire_previous_now},
                   "journal-quota": {"journal_quota_mib": req.journal_quota_mib}}.get(req.verb, {})
        lines, notices = ROOT[req.verb](*args, **options)
        for text in lines:
            print(text)
        deliver(paths, who, None, notices)
        return 0
    if req.verb == "membership":
        result = membership(paths, req)
    elif req.verb in DATA_VERBS:
        from boxmunge.identity.helper_views import DATA
        result = DATA[req.verb](paths, idp_factory(), req)
    else:
        out = DEPLOY[req.verb](paths, idp_factory, req)
        for text in out.lines:
            print(text)
        deliver(paths, who, req.project, out.notices)
        return 0
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    return 0


def main(argv: list[str] | None = None, *, paths=None, idp_factory=None, ask=_ask_tty) -> int:
    try:
        req = parse_argv(sys.argv[1:] if argv is None else argv)
        if _euid() != 0:
            raise HelperError(EXIT_REFUSED, "The identity helper must run as root.",
                              f"Run it through sudo: sudo boxmunge-identity {req.verb} ...")
        if req.verb in OWNER_VERBS and os.environ.get("SUDO_USER") == DEPLOY_USER:
            shown = "brand clear" if req.verb == "brand-clear" else req.verb
            what = f"sudo {(paths or BoxPaths()).bin / 'boxmunge-identity'} probe" if req.verb == PROBE_VERB \
                else f"sudo boxmunge-server identity {' '.join(filter(None, (shown, req.realm)))}"
            if req.verb == "journal-quota":
                what += f" {req.journal_quota_mib}"
            raise HelperError(EXIT_USAGE, f"{req.verb} is the owner's step and can't be run by the deploy user.",
                              f"As the supervisor: {what}")
        return run(paths or BoxPaths(), req, idp_factory=idp_factory, ask=ask)
    except (HelperError, ReleaseRefused, ReconcileRefused, LockBusy, IdentityRefusal, ProvisionRefused,
            realms.RealmsFileError, StateError, OSError, ValueError) as exc:
        err = as_helper_error(exc)
        print(err.line(), file=sys.stderr)
        return err.code


if __name__ == "__main__":
    if (sys.argv[1:2] or [""])[0] not in TYPED_VERBS + (PROBE_VERB, RETRY_VERB):   # interactive, or minutes of Docker
        _bound_runtime()
    sys.exit(main())
