# SPDX-License-Identifier: Apache-2.0
"""`identity restore <realm> <snapshot>|--pre-upgrade` (root only; contract v1 §9.2, brief §4.1).

A realm restore is a security event and a visible outage, so it is the
owner's explicit step and never runs unattended:
1. refused for a retired (tombstoned) realm; lists the member projects and
   says every realm on the box pauses while the identity service restarts;
2. with an off-box destination, the off-box head and journal copies are
   always read and checked against their signatures (restore_source); a
   record signed by a key this box doesn't trust is used only once the owner
   types the realm name;
3. under the realm lock: stop the three containers, place the snapshot, and
   on a rebuilt box (no journal for the realm) the newest journal copies;
   start; the realm is then `awaiting_finalise` and serves nothing. A place
   that fails starts the containers again only if the old store is intact;
4. `restore.finalise` with the newer of the box's and the off-box journal
   head. A journal gap, or a box whose journal is older than the off-box
   head (rolled back), is accepted only when the owner types the realm name
   at a prompt quoting the identity service's message; never with --yes,
   never from a script. `replay_until_seq` only with --incident-cut;
5. spec, brand images and a new secret for every member client
   (restore_apply), with the realm lock held until the spec is whole; then
   the off-box records it checked become this box's own (offbox_adopt);
6. names the step that recreates each member's OIDC service, which reads
   its new secret only when its container is created (a redeploy).

The identity backup lock is held throughout, so the shipping tick skips.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass

from boxmunge.identity import realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup import LOCK_WAIT
from boxmunge.identity.backup_store import INSTANCE, BackupsBusy, Store
from boxmunge.identity.idp_runtime import IdpRuntimeError, PlaceError, Runtime, wait_for_realm
from boxmunge.identity.offbox import Offbox, OffboxError
from boxmunge.identity.offbox_adopt import baseline
from boxmunge.identity.offbox_seal import Sealer, SealRefused, untrusted_notice
from boxmunge.identity.provision import ProvisionRefused, realm_lock
from boxmunge.identity.restore_apply import AfterFinalise, RestoreError, members_of
from boxmunge.identity.restore_source import (
    SourceRefused, View, apply, checked_plain, listing, newest_journal, pick_snapshot, survey)
from boxmunge.identity.root_dir import RootDirError

USAGE = ("sudo boxmunge-server identity restore <realm> (<snapshot> | --pre-upgrade) "
         "[--incident-cut <seq>] [--yes]")


class Refused(Exception):
    """The restore stops here: (message, fix)."""

    def __init__(self, message: str, fix: str):
        self.message, self.fix = message, fix
        super().__init__(f"{message} Fix: {fix}")


@dataclass(frozen=True)
class Args:
    realm: str
    snapshot: str | None
    pre_upgrade: bool
    incident_cut: int | None
    yes: bool


def parse(argv: list[str]) -> Args:
    from boxmunge.identity.manifest import realm_name_problem
    rest, flags, cut = [], set(), None
    it = iter(argv)
    for arg in it:
        if arg == "--incident-cut":
            value = next(it, "")
            if not value.isdigit() or int(value) < 1:
                raise Refused("--incident-cut takes the journal entry (a number, 1 or more) to cut after.", USAGE)
            cut = int(value)
        elif arg in ("--pre-upgrade", "--yes"):
            flags.add(arg)
        elif arg.startswith("-"):
            raise Refused(f"Unknown option {arg}.", USAGE)
        else:
            rest.append(arg)
    if not rest or len(rest) > 2:
        raise Refused("Name the realm, and the snapshot or --pre-upgrade.", USAGE)
    problem = realm_name_problem(rest[0])
    if problem:
        raise Refused(problem, USAGE)
    snapshot = rest[1] if len(rest) == 2 else None
    if snapshot is not None and "--pre-upgrade" in flags:
        raise Refused("Name a snapshot or --pre-upgrade, not both.", USAGE)
    return Args(rest[0], snapshot, "--pre-upgrade" in flags, cut, "--yes" in flags)


@dataclass
class Restore:
    paths: object
    idp: AdminClient
    runtime: Runtime
    store: Store
    offbox: Offbox
    sealer: Sealer
    ask: Callable[[str], str | None]
    notice: Callable[[str], None]                   # audited and sent as a priority-0 notice
    out: Callable[[str], None] = print

    def _check_realm(self, realm: str) -> dict | None:
        entry = (realms.load(self.paths) or realms.empty())["realms"].get(realm)
        if entry and entry["state"] == "retired":
            raise Refused(f"Realm {realm} was retired; a retired realm is never restored.",
                          "Choose another realm name for a new realm.")
        try:
            self.idp.call("realm.status", {"realm": realm})
        except IdentityRefusal as exc:
            if exc.code == "realm_tombstoned":
                raise Refused(f"Realm {realm} was retired; a retired realm is never restored.",
                              "Choose another realm name for a new realm.") from exc
            if exc.code != "realm_not_found":
                raise
        return entry

    def _confirm(self, args: Args, record: dict, members) -> None:
        names = ", ".join(m.project for m in members) or "none deployed"
        self.out(f"Restoring realm {args.realm} from {record['file']} (taken {record['taken_at']}).")
        self.out(f"Member projects: {names}.")
        self.out("Every realm on this box pauses while the identity service restarts (about a minute). Sessions "
                 "since the snapshot end, every member app's OIDC secret is replaced, and their OIDC services are "
                 "recreated. Revocations made since the snapshot are replayed from the journal.")
        if args.yes:
            return
        typed = self.ask(f"Type the realm name ({args.realm}) to restore it: ")
        if typed is None or typed.strip() != args.realm:
            raise Refused("The realm name wasn't typed, so nothing was restored.",
                          f"Run the restore again in an interactive SSH session and type {args.realm}.")

    def _head(self, args: Args, view: View) -> tuple[dict | None, dict | None]:
        """(the head finalise is checked against: the newer of the box's and the off-box one;
        the box's own head when it is older than the off-box one, else None)."""
        local = self.store.head(args.realm)
        off = view.head.record if view.head is not None else None
        if local is None or off is None:
            return local or off, None
        if local["seq"] == off["seq"] and local["hash"] != off["hash"]:
            raise Refused(f"The journal head of realm {args.realm} on this box and off-box are both at entry "
                          f"{local['seq']} but differ, so neither can be trusted to check the restore.",
                          "Find out which was changed (compare the box's backups with the off-box store) "
                          "before restoring.")
        if local["seq"] < off["seq"]:
            self.out(f"This box's journal head of realm {args.realm} (entry {local['seq']}) is older than the "
                     f"off-box one (entry {off['seq']}): the box was rolled back or lost state. Finalise is "
                     f"checked against the off-box head.")
            return off, local
        return local, None

    def _accept(self, args: Args, message: str, prompt: str, stays: str) -> None:
        """The owner's typed realm name, at the terminal; never with --yes."""
        if args.yes:
            raise Refused(f"{message} Accepting it needs the owner at the terminal, so --yes stops here. {stays}",
                          f"Run the restore again without --yes: {USAGE}")
        typed = self.ask(f"Type the realm name ({args.realm}) {prompt}: ")
        if typed is None or typed.strip() != args.realm:
            raise Refused(f"It wasn't accepted. {stays}", f"Run the restore again and type {args.realm} at the "
                                                          f"prompt, or put back what is missing first.")

    def _finalise(self, args: Args, journal_placed: bool | None, head: dict | None,
                  behind: dict | None) -> dict:
        """`journal_placed`: None when the box kept its journal; else whether a copy was placed."""
        call = {"realm": args.realm}
        stays = f"Realm {args.realm} stays paused (awaiting finalise)."
        if head is not None and journal_placed is False:
            self.out(f"No journal copy of realm {args.realm} could be placed, so there is no journal to check "
                     f"against the recorded head (entry {head['seq']}).")
        elif head is not None:
            call["expected_journal_head"] = {"seq": head["seq"], "hash": head["hash"]}
        else:
            self.out(f"No off-box journal head is recorded for realm {args.realm}; finalise checks the journal "
                     f"against the snapshot only.")
        if args.incident_cut is not None:
            call["replay_until_seq"] = args.incident_cut
        try:
            return self.idp.call("restore.finalise", call)
        except IdentityRefusal as exc:
            gap = exc.code == "conflict" and "accept_journal_gap" in exc.fix
            rolled_back = behind is not None and exc.code == "conflict" and exc.field == "/args/expected_journal_head"
            if not (gap or rolled_back):
                raise Refused(f"{exc} {stays}", "Fix what the identity service names, then run the restore "
                                                "again.") from exc
            self.out(f"The identity service says: {exc.message}")
            if rolled_back:
                self.out(f"This box's journal ends before the off-box head (entry {head['seq']}). Finalising "
                         f"against this box's own head (entry {behind['seq']}) accepts that revocations "
                         f"journaled after it (disabled users, removed passkeys, ended sessions) can't be "
                         f"re-applied.")
                call["expected_journal_head"] = {"seq": behind["seq"], "hash": behind["hash"]}
            else:
                self.out("Finalising anyway accepts that revocations missing from the journal (disabled users, "
                         "removed passkeys, ended sessions) can't be re-applied.")
            self._accept(args, exc.message, "to accept the gap", stays)
            return self.idp.call("restore.finalise", {**call, "accept_journal_gap": True})

    def _place(self, args: Args, record: dict) -> bool | None:
        """Place the snapshot (and journals on a rebuilt box); see _finalise for the result."""
        realm_id = record["realm_id"]
        placed: bool | None = None
        plain = checked_plain(self.store, self.store.snapshots(args.realm), record)
        journals: list[tuple[str, int]] = []
        try:
            if not self.runtime.has_journal(f"{realm_id}.jsonl"):
                for owner, name in ((args.realm, f"{realm_id}.jsonl"), (INSTANCE, "instance.jsonl")):
                    copy = newest_journal(self.store, owner)
                    if copy is None or self.runtime.has_journal(name):
                        continue
                    journals.append((name, checked_plain(self.store, *copy)))
                self.out(f"This box has no journal for realm {args.realm}: placing the newest copies "
                         f"({', '.join(n for n, _ in journals) or 'none found'}).")
                placed = any(n == f"{realm_id}.jsonl" for n, _ in journals)
            self._swap(args, realm_id, plain, journals)
        finally:
            for fd in [plain] + [fd for _, fd in journals]:
                os.close(fd)
        return placed

    def _swap(self, args: Args, realm_id: str, plain: int, journals: list[tuple[str, int]]) -> None:
        """Stop, place, start. When placing fails, the containers start again only if the
        realm's old store is intact; otherwise they stay stopped and the owner is told."""
        intact = True
        try:
            self.runtime.stop()
            try:
                self.runtime.place_snapshot(realm_id, plain)
            except PlaceError as exc:
                intact = exc.intact
                raise
            intact = False
            for name, fd in journals:
                self.runtime.place_journal(name, fd)
        except BaseException as exc:
            if intact:
                self.runtime.start()
                raise
            raise Refused(f"Placing the snapshot of realm {args.realm} failed after its store was replaced "
                          f"({exc}). The identity service is left stopped, so every realm on this box stays "
                          f"paused rather than serving a half-placed store.",
                          f"Fix what it names, then run the restore again; it places everything again: {USAGE}") \
                from exc
        self.runtime.start()

    def run(self, args: Args) -> int:
        with self.store.lock(LOCK_WAIT, "identity restore"):
            return self._run(args)

    def _sources(self, args: Args) -> View:
        """The checked off-box records, accepted by the owner when signed by an unknown key."""
        view = survey(self.store, self.offbox, self.sealer, args.realm)
        if view.untrusted():
            self.out(untrusted_notice(view.untrusted()))
            self._accept(args, "Off-box records signed by a key this box doesn't trust.",
                         "to use records signed by that key", "Nothing was restored.")
        for rel in apply(self.store, self.offbox, view, args.realm):
            self.out(f"Fetched {rel} from the off-box copy.")
        return view

    def _run(self, args: Args) -> int:
        entry = self._check_realm(args.realm)
        view = self._sources(args)
        if args.snapshot is None and not args.pre_upgrade:
            self.out(f"Snapshots of realm {args.realm} (newest first):")
            for text in listing(self.store, args.realm) or ["  none"]:
                self.out(text)
            raise Refused("Name the snapshot to restore, or --pre-upgrade.", USAGE)
        record = pick_snapshot(self.store, args.realm, args.snapshot)
        members = members_of(self.paths, args.realm, entry)
        head, behind = self._head(args, view)
        self._confirm(args, record, members)
        with realm_lock(self.paths, args.realm, "identity restore"):
            journal_placed = self._place(args, record)
            status = wait_for_realm(self.idp, args.realm)
            if status["state"] != "awaiting_finalise":
                raise Refused(f"Realm {args.realm} is {status['state']} after the snapshot was placed, not "
                              f"awaiting finalise.", "Check boxmunge health; report it if the realm is ready.")
            result = self._finalise(args, journal_placed, head, behind)
            self.notice(f"Realm {args.realm} was restored from snapshot {record['file']} by the owner.")
            self.out(f"Finalised realm {args.realm}: journal {result['journal']}, {result['journal_entries_replayed']} "
                     f"entries replayed, {result['sessions_ended']} sessions ended, "
                     f"{result['secrets_invalidated']} secrets invalidated.")
            for text in baseline(self.store, view, args.realm):
                self.out(text)
            after = AfterFinalise(self.paths, self.idp, args.realm, result["revision"], _read_image(self.paths))
            try:
                if not members:
                    self.out(f"No project is deployed with realm {args.realm}; its clients come back with "
                             f"their next deploy.")
                else:
                    if result["configuration"] == "journal" and result["brand_assets_missing"]:
                        after.put_images(members, only=result["brand_assets_missing"])
                    after.reapply(members, result["configuration"] == "requires_apply")
                after.rebuild_entry()
            except (RestoreError, IdentityRefusal, realms.RealmsFileError) as exc:
                for text in after.lines:
                    self.out(text)
                raise Refused(f"Realm {args.realm} was finalised and serves again, but restoring its "
                              f"configuration stopped: {exc}",
                              f"Run: sudo boxmunge-server identity reconcile {args.realm}, then deploy each "
                              f"member project ({', '.join(m.project for m in members)}).") from exc
        for text in after.lines:
            self.out(text)
        failures = list(after.failures)
        self._next_steps(members, after.minted)
        self._summary(args.realm, result)
        for problem in failures:
            self.out(f"ERROR: {problem}")
        return 1 if failures else 0

    def _next_steps(self, members, minted: list[tuple[str, bool]]) -> None:
        """Containers read identity.env when they are created, so each member's OIDC service
        needs recreating. Starting project containers is deploy's job (with its start checks),
        so the restore names the step rather than doing it."""
        for member in members:
            oidc = member.block["oidc"]
            if oidc is None:
                continue
            if (member.project, False) in minted:
                self.out(f"Next: recreate {member.project}'s {oidc['service']} so it reads its new secret; its "
                         f"OIDC login fails until then. Run: boxmunge prod-deploy {member.project} --redeploy")
            if (member.project, True) in minted:
                self.out(f"Next: stage {member.project} again so staging reads its new secret.")

    def _summary(self, realm: str, result: dict) -> None:
        joined, added = result["users_joined_after_snapshot"], result["passkeys_added_after_snapshot"]
        if joined:
            self.out(f"{joined} people joined after this snapshot and must be invited again.")
        if added:
            self.out(f"{added} passkeys were added after this snapshot and must be added again.")
        if result["realm_admins_signable"] == 0:
            self.out(f"Realm {realm} has no admin who can sign in. Invite one: boxmunge identity invite {realm} "
                     f"--realm-admin")


def _read_image(paths) -> Callable[[str, str], bytes]:
    from boxmunge.identity.release_source import load_release
    return lambda project, rel: load_release(paths, project, False).read_image(project, rel)


def _ask_tty(prompt: str) -> str | None:
    from boxmunge.commands.confirm import ask
    return ask("identity restore", prompt.removesuffix(": "), retry=f"run it in an interactive SSH session: {USAGE}")


def main(argv: list[str] | None = None) -> int:
    from boxmunge.commands.identity_ensure import admin_client
    from boxmunge.config import ConfigError
    from boxmunge.identity.backup_store import AgeCipher
    from boxmunge.identity.idp_runtime import HostRuntime
    from boxmunge.identity.notices import deliver
    from boxmunge.identity.offbox import from_config
    from boxmunge.paths import BoxPaths
    try:
        args = parse(sys.argv[1:] if argv is None else argv)
        if os.geteuid() != 0 or os.environ.get("SUDO_USER") == "deploy":
            raise Refused("identity restore is the owner's step and runs as root.", USAGE)
        paths = BoxPaths()
        who = "operator:ssh" if os.environ.get("SUDO_USER") else "operator:supervisor"
        restore = Restore(paths, admin_client(who), HostRuntime(paths), Store(paths, AgeCipher(paths)),
                          from_config(paths), Sealer(paths), _ask_tty,
                          lambda text: deliver(paths, who, None, [text]))
        return restore.run(args)
    except (Refused, SourceRefused, RestoreError, IdpRuntimeError, IdentityRefusal, ProvisionRefused,
            OffboxError, SealRefused, BackupsBusy, RootDirError, ConfigError, realms.RealmsFileError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    sys.exit(main())
